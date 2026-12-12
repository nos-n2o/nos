//! TI-LFA (draft-bashandy-rtgwg-segment-routing-ti-lfa): a backup that
//! follows the post-convergence path as a stack of segments, so it needs no
//! LFA/PQ node to exist.
//!
//! [`PostConvergence::new`] removes the protected link or node, runs the
//! shortest-path search from the root without it and keeps the path to every
//! destination on demand; [`PostConvergence::repair`] turns that path into
//! segments:
//!
//! - the first hop `N` is the post-convergence next hop; the labels are
//!   forwarded from `N` by the pre-failure shortest paths;
//! - `Q` is the earliest vertex of the path whose pre-failure shortest paths
//!   to the destination all avoid the protected resource and follow the path
//!   (Q-space); the packet leaves the stack there, as plain IP;
//! - from `N` to `Q` greedily the furthest vertex whose Node-SID is a shortest
//!   path avoiding the resource (P-space, the last one is `P`), else the
//!   Adj-SID of the next edge. `P == Q` is one Node-SID; `N == Q` is no
//!   segment at all (a basic LFA).
//!
//! `ponytail:` ingress protection only (the caller installs the stack at the
//! root); one forward Dijkstra per path vertex, cached for the life of one
//! [`PostConvergence`]; no SRLG, no microloop avoidance; a LAN (pseudonode)
//! on the post-convergence path is crossed by node segments only, and the
//! caller says which vertices carry a Node-SID and which edges an Adj-SID
//! ([`Sids`]).

use std::collections::HashMap;

use crate::lfa::Backup;
use crate::{compute, reverse_distances, Graph, Spf};

/// What the repair path must avoid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protect {
    /// The link of the root's edge at this position (both directions).
    Link(usize),
    /// This vertex, the root's neighbour, with every edge to or from it.
    Node(usize),
}

/// One segment of a repair stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Segment {
    /// The Node-SID of this vertex.
    Node(usize),
    /// The Adj-SID of the edge `from -> to`.
    Adj {
        /// The vertex advertising the adjacency.
        from: usize,
        /// The neighbour it leads to.
        to: usize,
    },
}

/// A TI-LFA repair: leave over `first_hop`, push `segments` (outermost first).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Repair {
    /// The post-convergence first hop (the root's edge and its head).
    pub first_hop: Backup,
    /// Empty when the first hop's own shortest path already avoids the
    /// protected resource.
    pub segments: Vec<Segment>,
}

/// Which segments the caller can encode.
pub struct Sids<'a> {
    /// A vertex that has a Node-SID (a router with a Prefix-SID).
    pub node: &'a dyn Fn(usize) -> bool,
    /// A directed edge `from -> to` that has an Adj-SID.
    pub adj: &'a dyn Fn(usize, usize) -> bool,
}

/// The topology without the protected resource, from one root.
#[derive(Debug)]
pub struct PostConvergence<'a> {
    graph: &'a Graph,
    root: usize,
    protect: Protect,
    /// Original shortest paths from the root.
    pre: Spf,
    /// `graph` without the protected resource.
    pruned: Graph,
    /// The protected neighbour and the cost of the protected link.
    far: usize,
    cost: u64,
    /// Cost of the reverse direction of the protected link, when it exists.
    back: Option<u64>,
    from: HashMap<usize, Spf>,
}

impl<'a> PostConvergence<'a> {
    /// `None` when `protect` names no usable root edge or vertex.
    #[must_use]
    pub fn new(graph: &'a Graph, root: usize, protect: Protect) -> Option<Self> {
        let mut pruned = graph.clone();
        let (far, cost) = match protect {
            Protect::Link(i) => {
                let e = *graph.edges[root].get(i)?;
                if !e.usable {
                    return None;
                }
                pruned.edges[root][i].usable = false;
                for r in &mut pruned.edges[e.to] {
                    if r.to == root {
                        r.usable = false;
                    }
                }
                (e.to, u64::from(e.metric))
            }
            Protect::Node(v) => {
                if v == root || v >= graph.len() {
                    return None;
                }
                for l in &mut pruned.edges {
                    for e in l.iter_mut().filter(|e| e.to == v) {
                        e.usable = false;
                    }
                }
                pruned.edges[v].iter_mut().for_each(|e| e.usable = false);
                let c = graph.edges[root]
                    .iter()
                    .filter(|e| e.to == v && e.usable)
                    .map(|e| u64::from(e.metric))
                    .min()?;
                (v, c)
            }
        };
        let back = graph.edges[far]
            .iter()
            .filter(|e| e.to == root && e.usable)
            .map(|e| u64::from(e.metric))
            .min();
        Some(Self {
            graph,
            root,
            protect,
            pre: compute(graph, root),
            pruned,
            far,
            cost,
            back,
            from: HashMap::new(),
        })
    }

    fn d(&mut self, from: usize, to: usize) -> Option<u64> {
        if from == self.root {
            return self.pre.distance(to);
        }
        let g = self.graph;
        self.from
            .entry(from)
            .or_insert_with(|| compute(g, from))
            .distance(to)
    }

    /// Length of the cheapest path `a -> b` that crosses the protected
    /// resource.
    fn through(&mut self, a: usize, b: usize) -> Option<u64> {
        let far_b = self.d(self.far, b);
        let mut best: Option<u64> = None;
        let mut keep = |x: Option<u64>| {
            if let Some(x) = x {
                best = Some(best.map_or(x, |y| y.min(x)));
            }
        };
        match self.protect {
            Protect::Link(_) => {
                let (root, cost, far, back) = (self.root, self.cost, self.far, self.back);
                keep(
                    self.d(a, root)
                        .zip(far_b)
                        .map(|(x, y)| x.saturating_add(cost).saturating_add(y)),
                );
                if let Some(back) = back {
                    let to_far = self.d(a, far);
                    let from_root = self.d(root, b);
                    keep(
                        to_far
                            .zip(from_root)
                            .map(|(x, y)| x.saturating_add(back).saturating_add(y)),
                    );
                }
            }
            Protect::Node(_) => {
                let far = self.far;
                keep(
                    self.d(a, far)
                        .zip(far_b)
                        .map(|(x, y)| x.saturating_add(y)),
                );
            }
        }
        best
    }

    /// True when `a`'s shortest path(s) to `b` exist, have length `len` and
    /// none crosses the protected resource.
    fn safe(&mut self, a: usize, b: usize, len: u64) -> bool {
        self.d(a, b) == Some(len) && self.through(a, b).is_none_or(|t| t > len)
    }

    /// The repair for `dest`; `None` when the primary path is ECMP or does not
    /// cross the protected resource, `dest` is the protected node, nothing
    /// reaches `dest` without the resource, or a segment has no SID.
    #[must_use]
    pub fn repair(&mut self, dest: usize, sids: &Sids<'_>) -> Option<Repair> {
        let hops = self.pre.first_hops(dest);
        let on_primary = match (self.protect, hops) {
            (Protect::Link(i), [h]) => *h == i,
            (Protect::Node(v), [h]) => self.graph.edges[self.root][*h].to == v && dest != v,
            _ => false,
        };
        if !on_primary {
            return None;
        }
        // The post-convergence path, lowest edge first on ties.
        let rd = reverse_distances(&self.pruned, dest);
        let mut path = vec![self.root];
        let mut lens = vec![0u64];
        let mut first = None;
        let mut u = self.root;
        while u != dest {
            let du = rd[u]?;
            let (idx, e) = self.pruned.edges[u].iter().enumerate().find(|(_, e)| {
                e.usable
                    && rd[e.to].is_some_and(|r| r + u64::from(e.metric) == du)
                    && (e.to == dest || self.pruned.vertices[e.to].transit_allowed)
            })?;
            first.get_or_insert(idx);
            lens.push(lens[lens.len() - 1] + u64::from(e.metric));
            u = e.to;
            path.push(u);
            if path.len() > self.graph.len() {
                return None;
            }
        }
        let total = lens[lens.len() - 1];
        let first_edge = first?;
        let n = path.len() - 1;
        // Q: the earliest vertex whose own shortest path finishes the trip.
        let mut q = None;
        for j in 1..=n {
            if (sids.node)(path[j]) && self.safe(path[j], dest, total - lens[j]) {
                q = Some(j);
                break;
            }
        }
        let q = q?;
        let mut segments = Vec::new();
        let mut cur = 1;
        while cur < q {
            let furthest = (cur + 1..=q).rev().find(|&z| {
                (sids.node)(path[z]) && self.safe(path[cur], path[z], lens[z] - lens[cur])
            });
            if let Some(z) = furthest {
                segments.push(Segment::Node(path[z]));
                cur = z;
            } else if (sids.adj)(path[cur], path[cur + 1]) {
                segments.push(Segment::Adj {
                    from: path[cur],
                    to: path[cur + 1],
                });
                cur += 1;
            } else {
                return None;
            }
        }
        let vertex = path[1];
        Some(Repair {
            first_hop: Backup {
                edge: first_edge,
                vertex,
            },
            segments,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Vertex;

    fn graph(n: usize, links: &[(usize, usize, u32, u32)]) -> Graph {
        let mut g = Graph::new();
        for _ in 0..n {
            g.add_vertex(Vertex::default());
        }
        for &(a, b, ab, ba) in links {
            g.add_edge(a, b, ab);
            g.add_edge(b, a, ba);
        }
        g
    }

    fn all() -> Sids<'static> {
        Sids {
            node: &|_| true,
            adj: &|_, _| true,
        }
    }

    fn rep(g: &Graph, protect: Protect, dest: usize) -> Option<Repair> {
        PostConvergence::new(g, 0, protect)?.repair(dest, &all())
    }

    /// Ring 0-1-2-3-4-0 (A=0, B=1, C=2, D=3, E=4) with the C-D link heavy.
    fn five_ring(cd: u32) -> Graph {
        graph(
            5,
            &[
                (0, 1, 10, 10),
                (1, 2, 10, 10),
                (2, 3, cd, cd),
                (3, 4, 10, 10),
                (4, 0, 10, 10),
            ],
        )
    }

    #[test]
    fn five_ring_with_one_heavy_link_needs_node_and_adj_segments() {
        // A protects A-B toward B: post path A-E-D-C-B. D-C costs 100, so
        // C is no shortest path from D: Node(D), the adjacency D->C, then
        // C's own path to B.
        let g = five_ring(100);
        let r = rep(&g, Protect::Link(0), 1).unwrap();
        assert_eq!(r.first_hop, Backup { edge: 1, vertex: 4 });
        assert_eq!(
            r.segments,
            vec![Segment::Node(3), Segment::Adj { from: 3, to: 2 }]
        );
    }

    #[test]
    fn a_cheap_ring_needs_only_the_q_node() {
        // All links 10: post path A-E-D-C-B (40). E reaches B over A-B
        // (20, crosses the link: unsafe); D reaches B over D-C-B (20, avoids
        // the link and follows the path): Q = P = D, one Node-SID.
        let g = five_ring(10);
        let r = rep(&g, Protect::Link(0), 1).unwrap();
        assert_eq!(r.first_hop.vertex, 4);
        assert_eq!(r.segments, vec![Segment::Node(3)]);
    }

    #[test]
    fn q_is_the_first_hop_when_it_already_avoids_the_link() {
        // Triangle 0-1, 0-2, 2-1 (cost 5): from 2 the way to 1 is direct.
        let g = graph(3, &[(0, 1, 1, 1), (0, 2, 1, 1), (2, 1, 1, 1)]);
        let r = rep(&g, Protect::Link(0), 1).unwrap();
        assert_eq!(r.first_hop, Backup { edge: 1, vertex: 2 });
        assert_eq!(r.segments, Vec::<Segment>::new());
    }

    #[test]
    fn unreachable_without_the_link_has_no_repair() {
        let g = graph(2, &[(0, 1, 1, 1)]);
        assert_eq!(rep(&g, Protect::Link(0), 1), None);
    }

    #[test]
    fn an_ecmp_primary_needs_no_repair() {
        // 0-1-3 and 0-2-3, equal cost.
        let g = graph(4, &[(0, 1, 1, 1), (0, 2, 1, 1), (1, 3, 1, 1), (2, 3, 1, 1)]);
        assert_eq!(rep(&g, Protect::Link(0), 3), None);
    }

    #[test]
    fn a_destination_off_the_protected_link_is_not_repaired() {
        let g = five_ring(10);
        // 0 -> 4 goes over edge 1, not the protected edge 0.
        assert_eq!(rep(&g, Protect::Link(0), 4), None);
    }

    #[test]
    fn node_protection_avoids_the_neighbour_for_a_destination_behind_it() {
        // Square 0-1-3, 0-2-3, 1-3: dest 3 via 1 (cost 2); node 1 failure
        // leaves 0-2-3.
        let g = graph(4, &[(0, 1, 1, 1), (0, 2, 5, 5), (1, 3, 1, 1), (2, 3, 5, 5)]);
        let r = rep(&g, Protect::Node(1), 3).unwrap();
        assert_eq!(r.first_hop, Backup { edge: 1, vertex: 2 });
        // Link protection gives the same here.
        assert_eq!(rep(&g, Protect::Link(0), 3).unwrap().first_hop.vertex, 2);
    }

    #[test]
    fn node_protection_of_the_destination_itself_is_refused() {
        let g = graph(3, &[(0, 1, 1, 1), (0, 2, 5, 5), (1, 2, 1, 1)]);
        assert_eq!(rep(&g, Protect::Node(1), 1), None);
        assert!(rep(&g, Protect::Link(0), 1).is_some());
    }

    #[test]
    fn node_protection_may_have_no_path_where_link_protection_has_one() {
        // 0-1, 1-2, 0-3, 3-1 (a second route to 1), dest 2 behind 1.
        // Link 0-1 down: 0-3-1-2 works. Node 1 down: 2 is unreachable.
        let g = graph(4, &[(0, 1, 1, 1), (1, 2, 1, 1), (0, 3, 1, 1), (3, 1, 1, 1)]);
        assert_eq!(rep(&g, Protect::Node(1), 2), None);
        // 0-3-1-2 costs 3 against 2 pre-failure: 3 reaches 2 by itself.
        let r = rep(&g, Protect::Link(0), 2);
        assert!(r.is_some());
    }

    #[test]
    fn a_missing_sid_stops_the_repair() {
        let g = five_ring(100);
        let none = Sids {
            node: &|v| v != 3,
            adj: &|_, _| true,
        };
        let mut pc = PostConvergence::new(&g, 0, Protect::Link(0)).unwrap();
        // Without a Node-SID of D (3) the stack starts with the adjacency
        // E->D, then D->C.
        let r = pc.repair(1, &none).unwrap();
        assert_eq!(
            r.segments,
            vec![
                Segment::Adj { from: 4, to: 3 },
                Segment::Adj { from: 3, to: 2 }
            ]
        );
        let no_adj = Sids {
            node: &|v| v != 3,
            adj: &|_, _| false,
        };
        assert_eq!(pc.repair(1, &no_adj), None);
    }

    #[test]
    fn asymmetric_costs_use_the_right_direction() {
        // Same ring but E->D costs 100 only toward D: the post path is the
        // same, only the length changes; still repaired.
        let g = graph(
            5,
            &[
                (0, 1, 10, 10),
                (1, 2, 10, 10),
                (2, 3, 10, 10),
                (3, 4, 10, 100),
                (4, 0, 10, 10),
            ],
        );
        assert!(rep(&g, Protect::Link(0), 1).is_some());
    }

    #[test]
    fn a_maximum_metric_link_is_not_a_path() {
        let mut g = five_ring(10);
        g.edges[3][1].usable = false;
        g.edges[4][0].usable = false;
        // 3->4 and 4->3: the ring is cut elsewhere, so no repair.
        assert_eq!(rep(&g, Protect::Link(0), 1), None);
    }

    #[test]
    fn a_bad_protect_target_is_refused() {
        let g = five_ring(10);
        assert!(PostConvergence::new(&g, 0, Protect::Link(9)).is_none());
        assert!(PostConvergence::new(&g, 0, Protect::Node(0)).is_none());
        assert!(PostConvergence::new(&g, 0, Protect::Node(9)).is_none());
        // A node that is not a neighbour.
        assert!(PostConvergence::new(&g, 0, Protect::Node(2)).is_none());
    }
}
