//! Generic shortest-path-first (Dijkstra) over a directed graph, with ECMP
//! first-hop sets and reverse distances. No NOS dependencies.
//!
//! Two flags exist from the start so IS-IS needs no API change later:
//! a vertex with `transit_allowed == false` can be a destination but never an
//! intermediate hop (the IS-IS overload bit, ISO 10589 section 7.2.8.1), and
//! an edge with `usable == false` is skipped (maximum-metric links).
//!
//! [`lfa`] adds RFC 5286 loop-free alternates and RFC 7490 remote LFA,
//! [`ti_lfa`] the TI-LFA repair stack (RFC 9855), [`flex`] the RFC 9350
//! flexible algorithm rules.

pub mod flex;
pub mod lfa;
pub mod ti_lfa;

use std::cmp::Reverse;
use std::collections::BinaryHeap;

/// One vertex's flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Vertex {
    /// When false, paths may end here but not pass through (the root is exempt).
    pub transit_allowed: bool,
}

impl Default for Vertex {
    fn default() -> Self {
        Self {
            transit_allowed: true,
        }
    }
}

/// One directed edge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Edge {
    /// Index of the head vertex.
    pub to: usize,
    /// Cost, added to the path distance.
    pub metric: u32,
    /// When false the edge is ignored (for example a maximum-metric link).
    pub usable: bool,
}

/// A directed graph; vertices are dense indices `0..len`.
#[derive(Debug, Clone, Default)]
pub struct Graph {
    vertices: Vec<Vertex>,
    edges: Vec<Vec<Edge>>,
}

impl Graph {
    /// An empty graph.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a vertex and returns its index.
    pub fn add_vertex(&mut self, vertex: Vertex) -> usize {
        self.vertices.push(vertex);
        self.edges.push(Vec::new());
        self.vertices.len() - 1
    }

    /// Adds a usable directed edge `from -> to` and returns its position in
    /// `from`'s edge list (the value [`Spf::first_hops`] reports).
    ///
    /// # Panics
    /// When `from` or `to` is not a vertex.
    pub fn add_edge(&mut self, from: usize, to: usize, metric: u32) -> usize {
        self.add_edge_with(
            from,
            Edge {
                to,
                metric,
                usable: true,
            },
        )
    }

    /// Adds `edge` to `from`'s list; returns its position there.
    ///
    /// # Panics
    /// When `from` or `edge.to` is not a vertex.
    pub fn add_edge_with(&mut self, from: usize, edge: Edge) -> usize {
        assert!(edge.to < self.vertices.len(), "edge head is not a vertex");
        self.edges[from].push(edge);
        self.edges[from].len() - 1
    }

    /// Number of vertices.
    #[must_use]
    pub fn len(&self) -> usize {
        self.vertices.len()
    }

    /// True when the graph has no vertex.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.vertices.is_empty()
    }

    fn reversed(&self) -> Graph {
        let mut r = Graph {
            vertices: self.vertices.clone(),
            edges: vec![Vec::new(); self.len()],
        };
        for (from, list) in self.edges.iter().enumerate() {
            for e in list {
                r.edges[e.to].push(Edge { to: from, ..*e });
            }
        }
        r
    }
}

/// The result of one run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spf {
    dist: Vec<Option<u64>>,
    first_hops: Vec<Vec<usize>>,
}

impl Spf {
    /// Shortest distance to `v`; `None` when unreachable.
    #[must_use]
    pub fn distance(&self, v: usize) -> Option<u64> {
        self.dist.get(v).copied().flatten()
    }

    /// The equal-cost first hops toward `v`, as positions in the root's edge
    /// list, sorted and de-duplicated. Empty for the root and for an
    /// unreachable vertex.
    #[must_use]
    pub fn first_hops(&self, v: usize) -> &[usize] {
        self.first_hops.get(v).map_or(&[], Vec::as_slice)
    }
}

/// Dijkstra from `root`. Ties keep every first hop (ECMP).
///
/// # Panics
/// When `root` is not a vertex of `graph`.
#[must_use]
pub fn compute(graph: &Graph, root: usize) -> Spf {
    assert!(root < graph.len(), "root is not a vertex");
    let n = graph.len();
    let mut dist: Vec<Option<u64>> = vec![None; n];
    let mut hops: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut done = vec![false; n];
    let mut heap = BinaryHeap::new();
    dist[root] = Some(0);
    heap.push(Reverse((0u64, root)));
    while let Some(Reverse((d, u))) = heap.pop() {
        if done[u] {
            continue;
        }
        done[u] = true;
        if u != root && !graph.vertices[u].transit_allowed {
            continue;
        }
        for (idx, e) in graph.edges[u].iter().enumerate() {
            if !e.usable || done[e.to] {
                continue;
            }
            let nd = d + u64::from(e.metric);
            let inherited: Vec<usize> = if u == root {
                vec![idx]
            } else {
                hops[u].clone()
            };
            match dist[e.to] {
                Some(old) if old < nd => {}
                Some(old) if old == nd => {
                    hops[e.to].extend(inherited);
                    hops[e.to].sort_unstable();
                    hops[e.to].dedup();
                }
                _ => {
                    dist[e.to] = Some(nd);
                    hops[e.to] = inherited;
                    heap.push(Reverse((nd, e.to)));
                }
            }
        }
    }
    Spf {
        dist,
        first_hops: hops,
    }
}

/// Shortest distance from `root` to every vertex: [`compute`] without the first
/// hops.
fn distances(graph: &Graph, root: usize) -> Vec<Option<u64>> {
    let mut dist: Vec<Option<u64>> = vec![None; graph.len()];
    let mut heap = BinaryHeap::new();
    dist[root] = Some(0);
    heap.push(Reverse((0u64, root)));
    while let Some(Reverse((d, u))) = heap.pop() {
        if dist[u] != Some(d) || (u != root && !graph.vertices[u].transit_allowed) {
            continue;
        }
        for e in graph.edges[u].iter().filter(|e| e.usable) {
            let nd = d + u64::from(e.metric);
            if dist[e.to].is_none_or(|old| nd < old) {
                dist[e.to] = Some(nd);
                heap.push(Reverse((nd, e.to)));
            }
        }
    }
    dist
}

/// Distance from every vertex to `target` (Dijkstra on the reversed graph);
/// `None` where `target` is unreachable. A non-transit vertex other than
/// `target` is never an intermediate hop of a counted path.
///
/// # Panics
/// When `target` is not a vertex of `graph`.
#[must_use]
pub fn reverse_distances(graph: &Graph, target: usize) -> Vec<Option<u64>> {
    distances(&graph.reversed(), target)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(n: usize) -> Graph {
        let mut g = Graph::new();
        for _ in 0..n {
            g.add_vertex(Vertex::default());
        }
        g
    }

    #[test]
    fn ecmp_keeps_both_first_hops() {
        // 0 -> 1 -> 3 and 0 -> 2 -> 3, equal cost; 0 -> 3 direct is worse.
        let mut g = line(4);
        let a = g.add_edge(0, 1, 10);
        let b = g.add_edge(0, 2, 10);
        g.add_edge(0, 3, 50);
        g.add_edge(1, 3, 10);
        g.add_edge(2, 3, 10);
        let s = compute(&g, 0);
        assert_eq!(s.distance(3), Some(20));
        assert_eq!(s.first_hops(3), &[a, b]);
        assert_eq!(s.first_hops(0), &[] as &[usize]);
    }

    #[test]
    fn a_shorter_path_replaces_the_hops() {
        let mut g = line(3);
        g.add_edge(0, 1, 100);
        let via2 = g.add_edge(0, 2, 1);
        g.add_edge(2, 1, 1);
        let s = compute(&g, 0);
        assert_eq!(s.distance(1), Some(2));
        assert_eq!(s.first_hops(1), &[via2]);
    }

    #[test]
    fn unreachable_has_no_distance() {
        let mut g = line(3);
        g.add_edge(0, 1, 1);
        let s = compute(&g, 0);
        assert_eq!(s.distance(2), None);
        assert_eq!(s.first_hops(2), &[] as &[usize]);
    }

    #[test]
    fn overloaded_vertex_is_a_leaf_not_a_transit() {
        let mut g = line(3);
        g.vertices[1].transit_allowed = false;
        g.add_edge(0, 1, 1);
        g.add_edge(1, 2, 1);
        let s = compute(&g, 0);
        assert_eq!(s.distance(1), Some(1), "still reachable itself");
        assert_eq!(s.distance(2), None, "but not transited");
        // The root is exempt from its own flag.
        let mut g = line(2);
        g.vertices[0].transit_allowed = false;
        g.add_edge(0, 1, 1);
        assert_eq!(compute(&g, 0).distance(1), Some(1));
    }

    #[test]
    fn unusable_edge_is_skipped() {
        let mut g = line(3);
        g.add_edge_with(
            0,
            Edge {
                to: 1,
                metric: 1,
                usable: false,
            },
        );
        let alt = g.add_edge(0, 2, 5);
        g.add_edge(2, 1, 5);
        let s = compute(&g, 0);
        assert_eq!(s.distance(1), Some(10));
        assert_eq!(s.first_hops(1), &[alt]);
    }

    #[test]
    fn reverse_distances_follow_edge_direction() {
        let mut g = line(3);
        g.add_edge(0, 1, 2);
        g.add_edge(1, 2, 3);
        let d = reverse_distances(&g, 2);
        assert_eq!(d, vec![Some(5), Some(3), Some(0)]);
        // Nothing reaches 0 (edges only point away from it).
        assert_eq!(reverse_distances(&g, 0), vec![Some(0), None, None]);
    }

    #[test]
    fn reverse_distances_respect_transit() {
        let mut g = line(3);
        g.vertices[1].transit_allowed = false;
        g.add_edge(0, 1, 1);
        g.add_edge(1, 2, 1);
        let d = reverse_distances(&g, 2);
        assert_eq!(d[1], Some(1));
        assert_eq!(
            d[0], None,
            "0 would have to transit the overloaded vertex 1"
        );
    }

    #[test]
    fn zero_metric_cycles_terminate() {
        let mut g = line(3);
        g.add_edge(0, 1, 0);
        g.add_edge(1, 0, 0);
        g.add_edge(1, 2, 0);
        let s = compute(&g, 0);
        assert_eq!(s.distance(2), Some(0));
    }

    #[test]
    fn size_accessors() {
        let mut g = Graph::new();
        assert!(g.is_empty());
        g.add_vertex(Vertex::default());
        assert_eq!(g.len(), 1);
        assert!(!g.is_empty());
    }
}
