//! TI-LFA (RFC 9855): a backup that follows the post-convergence path as a
//! stack of segments, so it needs no LFA/PQ node to exist.
//!
//! [`Planner`] is what a daemon calls: it gives a graph, what each root edge
//! belongs to (LAN, shared risk groups) and closures that encode a segment as
//! a label; it gets back the first hop and the label stack per destination.
//!
//! Underneath, `PostConvergence` removes one set of failed resources
//! ([`Protect`]) and turns the shortest path that remains into segments:
//!
//! - the first hop `N` is the post-convergence next hop; the labels are
//!   forwarded from `N` by the pre-failure shortest paths;
//! - `Q` is the earliest vertex of the path whose pre-failure shortest paths
//!   to the destination all avoid the failed resources and follow the path
//!   (Q-space); the packet leaves the stack there, as plain IP;
//! - from `N` to `Q` greedily the furthest vertex whose Node-SID is a shortest
//!   path avoiding the resources (P-space, the last one is `P`), else the
//!   Adj-SID of the next adjacency, over a LAN too. `P == Q` is one Node-SID;
//!   `N == Q` is no segment at all (a basic LFA).
//!
//! `ponytail:` ingress protection only (the caller installs the stack at the
//! root), no microloop avoidance, and a [`Budget`] bounds the searches of one
//! SPF run: past it the remaining destinations get no repair.

use std::collections::HashMap;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};

use crate::lfa::Backup;
use crate::{compute, distances, Graph, Spf};

/// The work of one shortest-path check per path compared: a few hash lookups.
const CHECK_WORK: usize = 4;

/// The most labels a repair may push (hardware limits, #1811).
pub const MAX_LABELS: usize = 6;

/// The work of one SPF run, about the vertices and edges its searches visit.
/// The link-state database is peer input, and a repair needs a search per
/// destination and per failure, so the cost grows with the square of its size.
/// See `cost_of_a_large_area` for the time this gives.
pub const MAX_WORK: usize = 20_000_000;

/// What the [`Planner`]s of one SPF run (every level, topology and area) may
/// still spend.
#[derive(Debug)]
pub struct Budget(AtomicUsize);

impl Default for Budget {
    fn default() -> Self {
        Self(AtomicUsize::new(MAX_WORK))
    }
}

impl Budget {
    /// True once it ran out: some destinations have no repair for that
    /// reason only.
    #[must_use]
    pub fn exhausted(&self) -> bool {
        self.0.load(Ordering::Relaxed) == 0
    }

    /// Accounts for `cost` more steps; false when the budget is used up. One
    /// thread runs an SPF: atomic only so that a future can hold it.
    fn spend(&self, cost: usize) -> bool {
        let left = self.0.load(Ordering::Relaxed).saturating_sub(cost);
        self.0.store(left, Ordering::Relaxed);
        left > 0
    }
}

/// Resources that fail together, adjacent to the root.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
struct Protect {
    /// Root edges, by position.
    edges: Vec<usize>,
    /// Vertices whose edges into the root fail (the other direction of
    /// `edges`: a neighbour, or the pseudonode of a LAN).
    back: Vec<usize>,
    /// Vertices that fail with every edge to and from them.
    vertices: Vec<usize>,
}

impl Protect {
    fn with(&self, other: &Protect) -> Protect {
        let join = |a: &[usize], b: &[usize]| {
            let mut v = [a, b].concat();
            v.sort_unstable();
            v.dedup();
            v
        };
        Protect {
            edges: join(&self.edges, &other.edges),
            back: join(&self.back, &other.back),
            vertices: join(&self.vertices, &other.vertices),
        }
    }
}

/// One segment of a repair stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Segment {
    /// The Node-SID of this vertex.
    Node(usize),
    /// The Adj-SID of the adjacency `from -> to`.
    Adj {
        /// The vertex advertising the adjacency.
        from: usize,
        /// The pseudonode it crosses (a LAN-Adj-SID); `None` on a
        /// point-to-point link.
        via: Option<usize>,
        /// The neighbour it leads to.
        to: usize,
    },
}

/// A TI-LFA repair: leave over `first_hop`, push `segments` (outermost first).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Repair {
    /// The post-convergence first hop (the root's edge and its head).
    first_hop: Backup,
    /// Empty when the first hop's own shortest path already avoids the
    /// failed resources.
    segments: Vec<Segment>,
    /// The label of each segment.
    labels: Vec<u32>,
}

/// How the caller encodes a segment.
pub struct Labels<'a> {
    /// `(at, vertex)`: the label that `at` forwards along its shortest path to
    /// `vertex` (a Node-SID in `at`'s label block); `None` when `vertex` has no
    /// usable Node-SID or `at` no label block.
    pub node: &'a dyn Fn(usize, usize) -> Option<u32>,
    /// `(from, via, to)`: the label of `from`'s adjacency to `to`, over the
    /// pseudonode `via` when it is `Some`; `None` when there is none, `via` is
    /// no pseudonode included.
    pub adj: &'a dyn Fn(usize, Option<usize>, usize) -> Option<u32>,
}

/// Pre-failure distances, one search per vertex asked for.
#[derive(Debug)]
struct Base<'a> {
    graph: &'a Graph,
    root: usize,
    pre: Spf,
    /// `u64::MAX`: unreachable (half the size of an `Option`, and there may
    /// be thousands of these).
    from: HashMap<usize, Vec<u64>>,
    /// The cost of one search.
    size: usize,
    budget: &'a Budget,
}

impl<'a> Base<'a> {
    fn new(graph: &'a Graph, root: usize, budget: &'a Budget) -> Self {
        Self {
            graph,
            root,
            pre: compute(graph, root),
            from: HashMap::new(),
            size: graph.len() + graph.edges.iter().map(Vec::len).sum::<usize>(),
            budget,
        }
    }

    /// `None` is "no path" or "budget used up": [`PostConvergence::repair`]
    /// refuses every answer found on a used up budget.
    fn d(&mut self, from: usize, to: usize) -> Option<u64> {
        if from == self.root {
            return self.pre.distance(to);
        }
        if !self.from.contains_key(&from) {
            if !self.budget.spend(self.size) {
                return None;
            }
            let d = distances(self.graph, from);
            let d = d.into_iter().map(|d| d.unwrap_or(u64::MAX)).collect();
            self.from.insert(from, d);
        }
        Some(self.from[&from][to]).filter(|d| *d != u64::MAX)
    }
}

/// The topology without the failed resources, from one root.
#[derive(Debug)]
struct PostConvergence {
    protect: Protect,
    /// `graph` without the failed resources, and the same reversed.
    pruned: Graph,
    reversed: Graph,
    /// The failed edges as `(tail, metric, head)`.
    cut: Vec<(usize, u64, usize)>,
}

impl PostConvergence {
    /// `None` when `protect` holds no usable root edge or neighbour.
    fn new(graph: &Graph, root: usize, protect: Protect) -> Option<Self> {
        let mut pruned = graph.clone();
        let mut cut = Vec::new();
        for &i in &protect.edges {
            let e = pruned.edges[root].get_mut(i)?;
            if e.usable {
                e.usable = false;
                cut.push((root, u64::from(e.metric), e.to));
            }
        }
        let neighbour = protect.vertices.iter().any(|v| {
            *v != root
                && graph.edges[root]
                    .iter()
                    .any(|e| e.to == *v && (e.usable || protect.edges.is_empty()))
        });
        if cut.is_empty() && !neighbour {
            return None;
        }
        for &b in &protect.back {
            for e in pruned.edges[b]
                .iter_mut()
                .filter(|e| e.to == root && e.usable)
            {
                e.usable = false;
                cut.push((b, u64::from(e.metric), root));
            }
        }
        if !protect.vertices.is_empty() {
            for (from, list) in pruned.edges.iter_mut().enumerate() {
                let failed = protect.vertices.contains(&from);
                for e in list {
                    if failed || protect.vertices.contains(&e.to) {
                        e.usable = false;
                    }
                }
            }
        }
        Some(Self {
            reversed: pruned.reversed(),
            protect,
            pruned,
            cut,
        })
    }

    /// Length of the cheapest path `a -> b` that crosses a failed resource.
    fn through(&self, base: &mut Base<'_>, a: usize, b: usize) -> Option<u64> {
        let mut best: Option<u64> = None;
        let mut keep = |x: Option<u64>, m: u64, y: Option<u64>| {
            if let (Some(x), Some(y)) = (x, y) {
                let t = x.saturating_add(m).saturating_add(y);
                best = Some(best.map_or(t, |o| o.min(t)));
            }
        };
        for &(u, m, w) in &self.cut {
            keep(base.d(a, u), m, base.d(w, b));
        }
        for &v in &self.protect.vertices {
            keep(base.d(a, v), 0, base.d(v, b));
        }
        best
    }

    /// True when `a`'s shortest path(s) to `b` exist, have length `len` and
    /// none crosses a failed resource.
    fn safe(&self, base: &mut Base<'_>, a: usize, b: usize, len: u64) -> bool {
        base.budget.spend(CHECK_WORK * (1 + self.cut.len()))
            && base.d(a, b) == Some(len)
            && self.through(base, a, b).is_none_or(|t| t > len)
    }

    /// The repair for `dest`; `None` when the primary path is ECMP or does not
    /// cross a failed resource, `dest` is one, nothing reaches `dest` without
    /// them, a segment has no label, the stack is over [`MAX_LABELS`] or the
    /// budget ran out.
    fn repair(&self, base: &mut Base<'_>, dest: usize, sids: &Labels<'_>) -> Option<Repair> {
        let [hop] = *base.pre.first_hops(dest) else {
            return None;
        };
        let head = base.graph.edges[base.root][hop].to;
        let failed = &self.protect.vertices;
        if failed.contains(&dest) || !(self.protect.edges.contains(&hop) || failed.contains(&head))
        {
            return None;
        }
        if !base.budget.spend(base.size) {
            return None;
        }
        // The post-convergence path, lowest edge first on ties.
        let rd = distances(&self.reversed, dest);
        let mut path = vec![base.root];
        let mut lens = vec![0u64];
        let mut first = None;
        let mut u = base.root;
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
            if path.len() > base.graph.len() {
                return None;
            }
        }
        let total = lens[lens.len() - 1];
        let first_edge = first?;
        // Q: the earliest vertex whose own shortest path finishes the trip.
        let q = (1..path.len()).find(|&j| {
            let v = path[j];
            (sids.node)(v, v).is_some() && self.safe(base, v, dest, total - lens[j])
        })?;
        let (mut segments, mut labels) = (Vec::new(), Vec::new());
        let mut cur = 1;
        while cur < q {
            if labels.len() == MAX_LABELS {
                return None;
            }
            let from = path[cur];
            let furthest = (cur + 1..=q).rev().find_map(|z| {
                let label = (sids.node)(from, path[z])?;
                self.safe(base, from, path[z], lens[z] - lens[cur])
                    .then_some((z, label))
            });
            let (seg, label) = if let Some((z, label)) = furthest {
                cur = z;
                (Segment::Node(path[z]), label)
            } else if let Some(label) = (sids.adj)(from, None, path[cur + 1]) {
                cur += 1;
                (
                    Segment::Adj {
                        from,
                        via: None,
                        to: path[cur],
                    },
                    label,
                )
            } else if cur + 2 <= q {
                let via = Some(path[cur + 1]);
                cur += 2;
                let to = path[cur];
                (Segment::Adj { from, via, to }, (sids.adj)(from, via, to)?)
            } else {
                return None;
            };
            segments.push(seg);
            labels.push(label);
        }
        // On a used up budget a path over the failed resources may have gone
        // unseen (`through`): the stack is not known to be safe.
        (!base.budget.exhausted()).then_some(Repair {
            first_hop: Backup {
                edge: first_edge,
                vertex: path[1],
            },
            segments,
            labels,
        })
    }
}

/// What the caller knows of one root edge.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RootLink {
    /// The pseudonode of the LAN the edge crosses: LAN neighbours are direct
    /// root edges, and their edges back go through the pseudonode.
    pub lan: Option<usize>,
    /// The locally configured shared risk link groups.
    pub srlg: Vec<u32>,
}

/// What a repair protects against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protected {
    /// The neighbour router and the link to it.
    Node,
    /// The link and the other local links of its shared risk groups.
    Srlg,
    /// The link alone.
    Link,
}

/// A repair ready to install.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The root edge to leave by.
    pub edge: usize,
    /// The labels to push, outermost first; empty for a loop-free neighbour.
    pub labels: Vec<u32>,
    /// What it protects against.
    pub protects: Protected,
}

/// Finds the repair of every destination of one root.
#[derive(Debug)]
pub struct Planner<'a> {
    base: Base<'a>,
    links: Vec<RootLink>,
    node: bool,
    /// The failures to try per primary root edge.
    failures: HashMap<usize, Rc<[(Protected, Protect)]>>,
    targets: HashMap<Protect, Option<PostConvergence>>,
    done: HashMap<(usize, bool), Option<Plan>>,
}

impl<'a> Planner<'a> {
    /// `links` describes the root's edges, by position; `node` asks for node
    /// protection first; `budget` is that of the whole SPF run.
    ///
    /// # Panics
    /// When `root` is not a vertex of `graph`.
    #[must_use]
    pub fn new(
        graph: &'a Graph,
        root: usize,
        links: Vec<RootLink>,
        node: bool,
        budget: &'a Budget,
    ) -> Self {
        Self {
            base: Base::new(graph, root, budget),
            links,
            node,
            failures: HashMap::new(),
            targets: HashMap::new(),
            done: HashMap::new(),
        }
    }

    /// The root edge of the only shortest path to `dest`; `None` when it is
    /// unreachable or has several.
    #[must_use]
    pub fn primary(&self, dest: usize) -> Option<usize> {
        match *self.base.pre.first_hops(dest) {
            [hop] => Some(hop),
            _ => None,
        }
    }

    /// The failure of root edge `i` alone: on a LAN the whole LAN first, then
    /// only this router's interface to it.
    fn link_failures(&self, i: usize) -> Vec<Protect> {
        let Some(pn) = self.links.get(i).and_then(|l| l.lan) else {
            return vec![self.edge(i)];
        };
        let interface = Protect {
            edges: (0..self.links.len())
                .filter(|j| self.links[*j].lan == Some(pn))
                .collect(),
            back: vec![pn],
            vertices: Vec::new(),
        };
        let lan = interface.with(&Protect {
            vertices: vec![pn],
            ..Protect::default()
        });
        vec![lan, interface]
    }

    /// Both directions of root edge `i`.
    fn edge(&self, i: usize) -> Protect {
        let head = self.base.graph.edges[self.base.root][i].to;
        let lan = self.links.get(i).and_then(|l| l.lan);
        Protect {
            edges: vec![i],
            back: vec![lan.unwrap_or(head)],
            vertices: Vec::new(),
        }
    }

    /// The failures to try for primary root edge `i`, best protection first.
    fn failures(&self, i: usize) -> Vec<(Protected, Protect)> {
        let link = self.link_failures(i);
        let mut out = Vec::new();
        if self.node {
            let node = Protect {
                vertices: vec![self.base.graph.edges[self.base.root][i].to],
                ..Protect::default()
            };
            out.extend(link.iter().map(|l| (Protected::Node, l.with(&node))));
        }
        if let Some(own) = self.links.get(i) {
            let shared = (0..self.links.len())
                .filter(|j| *j != i && self.links[*j].srlg.iter().any(|g| own.srlg.contains(g)))
                .fold(Protect::default(), |mut p, j| {
                    // Sorted and without duplicates once joined with the link.
                    let e = self.edge(j);
                    p.edges.extend(e.edges);
                    p.back.extend(e.back);
                    p
                });
            out.extend(
                link.iter()
                    .map(|l| (Protected::Srlg, l.with(&shared)))
                    .filter(|(_, p)| !link.contains(p)),
            );
        }
        out.extend(link.into_iter().map(|l| (Protected::Link, l)));
        out
    }

    /// The repair of `dest`, whose segments `sids` encodes. `v6` keys the
    /// cache: the answer is kept per destination and address family, since the
    /// labels of the two may differ.
    pub fn plan(&mut self, dest: usize, v6: bool, sids: &Labels<'_>) -> Option<Plan> {
        if let Some(done) = self.done.get(&(dest, v6)) {
            return done.clone();
        }
        let plan = self.search(dest, sids);
        self.done.insert((dest, v6), plan.clone());
        plan
    }

    fn search(&mut self, dest: usize, sids: &Labels<'_>) -> Option<Plan> {
        let hop = self.primary(dest)?;
        let failures = if let Some(f) = self.failures.get(&hop) {
            Rc::clone(f)
        } else {
            let f: Rc<[_]> = self.failures(hop).into();
            self.failures.insert(hop, Rc::clone(&f));
            f
        };
        let (graph, root, budget) = (self.base.graph, self.base.root, self.base.budget);
        for (protects, failure) in failures.iter() {
            // Hashing the failure of a big LAN; two copies of the graph.
            let known = self.targets.contains_key(failure);
            let copies = if known { 0 } else { 8 * self.base.size };
            if !budget.spend(1 + self.links.len() + copies) {
                return None;
            }
            let target = self
                .targets
                .entry(failure.clone())
                .or_insert_with_key(|f| PostConvergence::new(graph, root, f.clone()));
            let found = target
                .as_ref()
                .and_then(|t| t.repair(&mut self.base, dest, sids));
            if let Some(r) = found {
                return Some(Plan {
                    edge: r.first_hop.edge,
                    labels: r.labels,
                    protects: *protects,
                });
            }
        }
        None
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

    /// Every router has a Node-SID and every point-to-point link an Adj-SID.
    fn all() -> Labels<'static> {
        Labels {
            node: &|_, _| Some(1),
            adj: &|_, via, _| via.is_none().then_some(2),
        }
    }

    /// Both directions of root edge `i`.
    fn link(g: &Graph, i: usize) -> Protect {
        Protect {
            edges: vec![i],
            back: g.edges[0].get(i).map(|e| e.to).into_iter().collect(),
            vertices: vec![],
        }
    }

    fn planner(g: &Graph, links: Vec<RootLink>, node: bool) -> Planner<'_> {
        Planner::new(g, 0, links, node, Box::leak(Box::default()))
    }

    fn node(v: usize) -> Protect {
        Protect {
            vertices: vec![v],
            ..Protect::default()
        }
    }

    fn rep_with(g: &Graph, protect: Protect, dest: usize, sids: &Labels<'_>) -> Option<Repair> {
        PostConvergence::new(g, 0, protect)?.repair(
            &mut Base::new(g, 0, &Budget::default()),
            dest,
            sids,
        )
    }

    fn rep(g: &Graph, protect: Protect, dest: usize) -> Option<Repair> {
        rep_with(g, protect, dest, &all())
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
        let r = rep(&g, link(&g, 0), 1).unwrap();
        assert_eq!(r.first_hop, Backup { edge: 1, vertex: 4 });
        assert_eq!(
            r.segments,
            vec![
                Segment::Node(3),
                Segment::Adj {
                    from: 3,
                    via: None,
                    to: 2
                }
            ]
        );
    }

    #[test]
    fn a_cheap_ring_needs_only_the_q_node() {
        // All links 10: post path A-E-D-C-B (40). E reaches B over A-B
        // (20, crosses the link: unsafe); D reaches B over D-C-B (20, avoids
        // the link and follows the path): Q = P = D, one Node-SID.
        let g = five_ring(10);
        let r = rep(&g, link(&g, 0), 1).unwrap();
        assert_eq!(r.first_hop.vertex, 4);
        assert_eq!(r.segments, vec![Segment::Node(3)]);
    }

    #[test]
    fn q_is_the_first_hop_when_it_already_avoids_the_link() {
        // Triangle 0-1, 0-2, 2-1 (cost 5): from 2 the way to 1 is direct.
        let g = graph(3, &[(0, 1, 1, 1), (0, 2, 1, 1), (2, 1, 1, 1)]);
        let r = rep(&g, link(&g, 0), 1).unwrap();
        assert_eq!(r.first_hop, Backup { edge: 1, vertex: 2 });
        assert_eq!(r.segments, Vec::<Segment>::new());
    }

    #[test]
    fn unreachable_without_the_link_has_no_repair() {
        let g = graph(2, &[(0, 1, 1, 1)]);
        assert_eq!(rep(&g, link(&g, 0), 1), None);
    }

    #[test]
    fn an_ecmp_primary_needs_no_repair() {
        // 0-1-3 and 0-2-3, equal cost.
        let g = graph(4, &[(0, 1, 1, 1), (0, 2, 1, 1), (1, 3, 1, 1), (2, 3, 1, 1)]);
        assert_eq!(rep(&g, link(&g, 0), 3), None);
    }

    #[test]
    fn a_destination_off_the_protected_link_is_not_repaired() {
        let g = five_ring(10);
        // 0 -> 4 goes over edge 1, not the protected edge 0.
        assert_eq!(rep(&g, link(&g, 0), 4), None);
    }

    #[test]
    fn node_protection_avoids_the_neighbour_for_a_destination_behind_it() {
        // Square 0-1-3, 0-2-3, 1-3: dest 3 via 1 (cost 2); node 1 failure
        // leaves 0-2-3.
        let g = graph(4, &[(0, 1, 1, 1), (0, 2, 5, 5), (1, 3, 1, 1), (2, 3, 5, 5)]);
        let r = rep(&g, node(1), 3).unwrap();
        assert_eq!(r.first_hop, Backup { edge: 1, vertex: 2 });
        // Link protection gives the same here.
        assert_eq!(rep(&g, link(&g, 0), 3).unwrap().first_hop.vertex, 2);
    }

    #[test]
    fn node_protection_of_the_destination_itself_is_refused() {
        let g = graph(3, &[(0, 1, 1, 1), (0, 2, 5, 5), (1, 2, 1, 1)]);
        assert_eq!(rep(&g, node(1), 1), None);
        assert!(rep(&g, link(&g, 0), 1).is_some());
    }

    #[test]
    fn node_protection_may_have_no_path_where_link_protection_has_one() {
        // 0-1, 1-2, 0-3, 3-1 (a second route to 1), dest 2 behind 1.
        // Link 0-1 down: 0-3-1-2 works. Node 1 down: 2 is unreachable.
        let g = graph(4, &[(0, 1, 1, 1), (1, 2, 1, 1), (0, 3, 1, 1), (3, 1, 1, 1)]);
        assert_eq!(rep(&g, node(1), 2), None);
        // 0-3-1-2 costs 3 against 2 pre-failure: 3 reaches 2 by itself.
        let r = rep(&g, link(&g, 0), 2);
        assert!(r.is_some());
    }

    #[test]
    fn a_missing_sid_stops_the_repair() {
        let g = five_ring(100);
        let none = Labels {
            node: &|_, v| (v != 3).then_some(1),
            adj: &|_, via, _| via.is_none().then_some(2),
        };
        // Without a Node-SID of D (3) the stack starts with the adjacency
        // E->D, then D->C.
        let r = rep_with(&g, link(&g, 0), 1, &none).unwrap();
        assert_eq!(
            r.segments,
            vec![
                Segment::Adj {
                    from: 4,
                    via: None,
                    to: 3
                },
                Segment::Adj {
                    from: 3,
                    via: None,
                    to: 2
                }
            ]
        );
        let no_adj = Labels {
            node: &|_, v| (v != 3).then_some(1),
            adj: &|_, _, _| None,
        };
        assert_eq!(rep_with(&g, link(&g, 0), 1, &no_adj), None);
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
        assert!(rep(&g, link(&g, 0), 1).is_some());
    }

    #[test]
    fn a_maximum_metric_link_is_not_a_path() {
        let mut g = five_ring(10);
        g.edges[3][1].usable = false;
        g.edges[4][0].usable = false;
        // 3->4 and 4->3: the ring is cut elsewhere, so no repair.
        assert_eq!(rep(&g, link(&g, 0), 1), None);
    }

    #[test]
    fn a_bad_protect_target_is_refused() {
        let g = five_ring(10);
        assert!(PostConvergence::new(&g, 0, link(&g, 9)).is_none());
        assert!(PostConvergence::new(&g, 0, node(0)).is_none());
        assert!(PostConvergence::new(&g, 0, node(9)).is_none());
        // A node that is not a neighbour.
        assert!(PostConvergence::new(&g, 0, node(2)).is_none());
    }

    /// Root 0 and routers 1, 2 on LAN 5; 1-3, 2-3, 0-4, 4-3 point-to-point.
    /// Root's own edges: 0 to 1, 1 to 2 (over the LAN), 2 to 4.
    fn lan_graph() -> (Graph, Vec<RootLink>) {
        let mut g = graph(6, &[(1, 3, 10, 10), (2, 3, 10, 10), (4, 3, 15, 15)]);
        g.add_edge(0, 1, 10);
        g.add_edge(0, 2, 15);
        g.add_edge(0, 4, 10);
        g.add_edge(4, 0, 10);
        for r in [1, 2] {
            g.add_edge(r, 5, 10);
            g.add_edge(5, r, 0);
        }
        g.add_edge(5, 0, 0);
        let lan = RootLink {
            lan: Some(5),
            srlg: vec![],
        };
        (g, vec![lan.clone(), lan, RootLink::default()])
    }

    #[test]
    fn a_lan_primary_never_stays_on_the_interface() {
        // Router 2 is the next best first hop to 1 and 3, but over the same
        // interface: only the way by 4 survives the cable.
        let (g, links) = lan_graph();
        let mut p = planner(&g, links, false);
        let plan = p.plan(3, false, &all()).unwrap();
        assert_eq!((plan.edge, plan.protects), (2, Protected::Link), "{plan:?}");
        // Protecting edge 0 only (the old link protection) goes to router 2.
        assert_eq!(rep(&g, link(&g, 0), 3).unwrap().first_hop.edge, 1);
    }

    #[test]
    fn a_lan_is_avoided_whole_then_only_our_interface() {
        // Destination 1 with the LAN gone: 0-4-3-1. Without 1-3 the only way
        // crosses the LAN from router 2: our interface failed, not the LAN.
        let (g, links) = lan_graph();
        let whole = planner(&g, links.clone(), false).failures(0);
        assert_eq!(whole[0].1.vertices, [5]);
        assert_eq!(whole[1].1.vertices, Vec::<usize>::new());
        assert_eq!(whole[1].1.edges, [0, 1]);
        let mut cut = g.clone();
        cut.edges[1][0].usable = false;
        cut.edges[3][0].usable = false;
        let labels = Labels {
            node: &|_, v| (v != 5).then_some(100 + u32::try_from(v).unwrap()),
            adj: &|f, via, t| (via == Some(5)).then(|| u32::try_from(1000 + 10 * f + t).unwrap()),
        };
        let mut p = planner(&cut, links, false);
        let plan = p.plan(1, false, &labels).unwrap();
        // 4 reaches 1 back over us, 3 reaches it by 2 and the LAN: Node(3).
        assert_eq!((plan.edge, plan.labels), (2, vec![103]));
    }

    #[test]
    fn a_lan_on_the_path_is_crossed_by_a_lan_adj_sid() {
        // 0-1 primary; 0-2, 2 -> LAN 4 -> 3 at cost 100, 3-1. Node 2 reaches 3
        // cheaper by 0-1, so only the adjacency over the LAN helps.
        let mut g = graph(5, &[(0, 1, 10, 10), (0, 2, 10, 10), (3, 1, 10, 10)]);
        for (r, m) in [(2, 100), (3, 100)] {
            g.add_edge(r, 4, m);
            g.add_edge(4, r, 0);
        }
        let labels = Labels {
            node: &|_, v| (v != 4).then_some(1),
            adj: &|f, via, t| (via == Some(4) && (f, t) == (2, 3)).then_some(24001),
        };
        let r = rep_with(&g, link(&g, 0), 1, &labels).unwrap();
        assert_eq!(
            r.segments,
            [Segment::Adj {
                from: 2,
                via: Some(4),
                to: 3
            }]
        );
        assert_eq!(r.labels, [24001]);
        let no_lan_adj = Labels {
            adj: &|_, _, _| None,
            ..labels
        };
        assert_eq!(rep_with(&g, link(&g, 0), 1, &no_lan_adj), None);
    }

    #[test]
    fn a_shared_risk_link_is_avoided_when_possible() {
        // Three ways to 4: by 1 (primary), 2 and 3 (dearer). Links 0 and 1
        // share a group.
        let mut links = vec![(0, 1, 1, 1), (0, 2, 2, 2), (1, 4, 1, 1), (2, 4, 1, 1)];
        let risk = |srlg: &[&[u32]]| -> Vec<RootLink> {
            srlg.iter()
                .map(|s| RootLink {
                    lan: None,
                    srlg: s.to_vec(),
                })
                .collect()
        };
        let two = graph(5, &links);
        // No other way: the fallback protects the link alone.
        let mut p = planner(&two, risk(&[&[7], &[7]]), false);
        let plan = p.plan(4, false, &all()).unwrap();
        assert_eq!((plan.edge, plan.protects), (1, Protected::Link));
        links.extend([(0, 3, 9, 9), (3, 4, 9, 9)]);
        let g = graph(5, &links);
        let mut p = planner(&g, risk(&[&[7], &[8, 7], &[]]), false);
        let plan = p.plan(4, false, &all()).unwrap();
        assert_eq!((plan.edge, plan.protects), (2, Protected::Srlg));
        // Another group: no shared risk.
        let mut p = planner(&g, risk(&[&[7], &[8], &[]]), false);
        let plan = p.plan(4, false, &all()).unwrap();
        assert_eq!((plan.edge, plan.protects), (1, Protected::Link));
    }

    #[test]
    fn parallel_root_links_protect_each_other() {
        // Two links 0-1 (10 and 20), and a long way by 2.
        let g = graph(
            3,
            &[
                (0, 1, 10, 10),
                (0, 1, 20, 20),
                (0, 2, 50, 50),
                (2, 1, 50, 50),
            ],
        );
        let links = vec![RootLink::default(); 3];
        let mut p = planner(&g, links.clone(), false);
        let plan = p.plan(1, false, &all()).unwrap();
        assert_eq!((plan.edge, plan.labels), (1, vec![]));
        // Equal costs are ECMP: nothing to repair.
        let e = graph(2, &[(0, 1, 10, 10), (0, 1, 10, 10)]);
        assert_eq!(planner(&e, links, true).plan(1, false, &all()), None);
    }

    #[test]
    fn node_protection_comes_first_and_the_answer_is_kept_per_family() {
        // Dest 3 behind 1; ways by 2 that avoid router 1.
        let g = graph(4, &[(0, 1, 1, 1), (0, 2, 5, 5), (1, 3, 1, 1), (2, 3, 5, 5)]);
        let mut p = planner(&g, vec![RootLink::default(); 2], true);
        assert_eq!(p.plan(3, false, &all()).unwrap().protects, Protected::Node);
        // Router 1 itself is protected against its link only.
        assert_eq!(p.plan(1, false, &all()).unwrap().protects, Protected::Link);
        let none = Labels {
            node: &|_, _| None,
            adj: &|_, _, _| None,
        };
        assert!(p.plan(3, false, &none).is_some(), "cached");
        assert_eq!(p.plan(3, true, &none), None, "no IPv6 SID");
    }

    #[test]
    fn a_stack_over_the_limit_is_refused() {
        // A ring whose far side has only Adj-SIDs to use: 0-1 fails, the way
        // round is `n` hops with node segments never safe (cost 100 each).
        let ring = |n: usize| {
            let mut l = vec![(0, 1, 1, 1)];
            l.extend((1..n).map(|i| (i, i + 1, 100, 100)));
            l.push((n, 0, 1, 1));
            graph(n + 1, &l)
        };
        // Path 0-n-(n-1)..-1: Q is router 2 at the earliest.
        let adj_only = Labels {
            node: &|a, v| (a == v).then_some(1),
            adj: &|_, via, _| via.is_none().then_some(2),
        };
        let depth = |n| rep_with(&ring(n), link(&ring(n), 0), 1, &adj_only).map(|r| r.labels.len());
        assert_eq!(depth(7), Some(MAX_LABELS - 3));
        assert_eq!(depth(20), None);
    }

    /// Every point where the budget can end: no repair, or one whose segments
    /// all keep to paths off the failed link. A budget that ends inside a check
    /// must not read as "no path over the link".
    #[test]
    fn a_used_up_budget_never_gives_an_unsafe_repair() {
        // Router 2 has two shortest paths to 1, one over the failed link.
        let square = graph(
            4,
            &[
                (0, 1, 10, 10),
                (0, 2, 10, 10),
                (2, 3, 10, 10),
                (3, 1, 10, 10),
            ],
        );
        // The label tells the segment: 100 + vertex, or 1000 + 10 from + to.
        let labels = Labels {
            node: &|_, v| Some(100 + u32::try_from(v).unwrap()),
            adj: &|f, via, t| {
                via.is_none()
                    .then(|| u32::try_from(1000 + 10 * f + t).unwrap())
            },
        };
        for g in [square, five_ring(10), five_ring(100)] {
            // True when a shortest path from `a` to `b` uses the link 0-1.
            let crosses = |a: usize, b: usize| {
                let d = |x: usize, y: usize| distances(&g, x)[y].unwrap();
                d(a, 0) + 10 + d(1, b) == d(a, b) || d(a, 1) + 10 + d(0, b) == d(a, b)
            };
            let run = |work: usize| {
                let budget = Budget(AtomicUsize::new(work));
                let links = vec![RootLink::default(); 2];
                let plan = Planner::new(&g, 0, links, false, &budget).plan(1, false, &labels);
                (plan, budget.exhausted())
            };
            let full = run(MAX_WORK).0.expect("a repair");
            let mut seen = [false; 2];
            for work in 1..=2000 {
                let (plan, exhausted) = run(work);
                seen[usize::from(plan.is_some())] = true;
                let Some(plan) = plan else {
                    assert!(exhausted, "budget {work}");
                    continue;
                };
                let same = plan == full && !exhausted;
                let mut at = g.edges[0][plan.edge].to;
                for l in plan.labels {
                    let l = usize::try_from(l).unwrap();
                    if l >= 1000 {
                        assert_eq!(at, (l - 1000) / 10);
                        at = (l - 1000) % 10;
                    } else {
                        assert!(!crosses(at, l - 100), "budget {work}: segment {l}");
                        at = l - 100;
                    }
                }
                assert!(!crosses(at, 1), "budget {work}: exit at {at}");
                assert!(same, "budget {work}");
            }
            assert_eq!(seen, [true, true], "the sweep covers both ends");
        }
    }

    #[test]
    fn one_budget_serves_every_planner_of_a_run() {
        let g = five_ring(100);
        let budget = Budget(AtomicUsize::new(500));
        let plans: Vec<bool> = (0..4)
            .map(|_| {
                let links = vec![RootLink::default(); 2];
                Planner::new(&g, 0, links, false, &budget)
                    .plan(1, false, &all())
                    .is_some()
            })
            .collect();
        assert_eq!((plans[0], plans[3]), (true, false), "{plans:?}");
        assert!(budget.exhausted());
    }

    /// Cost of a planner over a whole area (`--ignored`, `--release`).
    #[test]
    #[ignore = "a measurement, not a check"]
    fn cost_of_a_large_area() {
        let run = |name: &str, g: &Graph, links: Vec<RootLink>, node: bool, l: &Labels<'_>| {
            let budget = Budget::default();
            let t = std::time::Instant::now();
            let mut p = Planner::new(g, 0, links, node, &budget);
            let n = g.len();
            let found = (1..n).filter(|d| p.plan(*d, false, l).is_some()).count();
            println!(
                "{name} {n}: {found} repairs, used up {}, {:?}",
                budget.exhausted(),
                t.elapsed()
            );
        };
        for n in [1000usize, 2000, 3000, 5000, 20000] {
            // A ring plus chords, so every destination has one primary.
            let m = |i: usize| 10 + u32::try_from(i * 7 % 13).unwrap();
            let links: Vec<_> = (0..n)
                .flat_map(|i| [(i, (i + 1) % n, m(i)), (i, (i * 3 + 7) % n, 40 + m(i))])
                .filter(|(a, b, _)| a != b)
                .map(|(a, b, m)| (a, b, m, m))
                .collect();
            let g = graph(n, &links);
            let plain = vec![RootLink::default(); g.edges[0].len()];
            run("chords", &g, plain, true, &all());
            // A plain ring: the longest paths to walk and check.
            let links: Vec<_> = (0..n).map(|i| (i, (i + 1) % n, 1, 1)).collect();
            run(
                "ring",
                &graph(n, &links),
                vec![RootLink::default(); 2],
                true,
                &all(),
            );
            // The same without a usable Node-SID beyond the root's.
            let none = Labels {
                node: &|a, v| (a == v).then_some(1),
                adj: &|_, _, _| None,
            };
            run(
                "ring, no SID",
                &graph(n, &links),
                vec![RootLink::default(); 2],
                true,
                &none,
            );
        }
        // A LAN of 300 neighbours that share a risk group, and what is behind.
        for n in [2000usize, 10000] {
            let mut g = graph(n, &[]);
            let pn = n - 1;
            g.add_edge(pn, 0, 0);
            for r in 1..=300 {
                g.add_edge(0, r, 10);
                g.add_edge(r, pn, 10);
                g.add_edge(pn, r, 0);
            }
            for v in 301..pn {
                for (u, m) in [(1 + v % 300, 5), (1 + v * 7 % 300, 9), (v - 1, 3)] {
                    g.add_edge(u, v, m);
                    g.add_edge(v, u, m);
                }
            }
            let lan = RootLink {
                lan: Some(pn),
                srlg: vec![1],
            };
            run("lan", &g, vec![lan; 300], true, &all());
        }
    }
}
