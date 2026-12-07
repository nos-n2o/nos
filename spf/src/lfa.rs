//! Loop-free alternates over [`Graph`]: RFC 5286 basic LFA (link
//! protection) and RFC 7490 remote LFA (PQ nodes).
//!
//! Use: run [`compute`] from the root once, build one [`Lfa`] over that
//! result, then ask [`Lfa::pick_backup`] (and, where it finds nothing,
//! [`Lfa::remote_lfa`]) once per destination vertex.
//!
//! The graph must hold the edges *into* the root as well (the neighbours'
//! own links back), or no neighbour's distance to the root is known and the
//! loop-free checks pass trivially. An edge is unusable (`usable == false`)
//! when either direction is at maximum metric (RFC 5286 section 3.5).
//!
//! `ponytail:` one forward Dijkstra per neighbour, per pseudonode and per PQ
//! candidate, plus two reverse ones per protected edge, all cached for the
//! life of one [`Lfa`]; RFC 7490 section 4.4's incremental computation is
//! the upgrade for a router with hundreds of neighbours. Link protection
//! only: no node protection, no downstream-path criterion.

use std::collections::HashMap;

use crate::{compute, reverse_distances, Edge, Graph, Spf};

/// One first hop out of the root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Backup {
    /// Position of the edge in the root's edge list (as in [`Spf::first_hops`]).
    pub edge: usize,
    /// The edge's head: the neighbour the traffic leaves to.
    pub vertex: usize,
}

/// One PQ node: a remote-LFA tunnel endpoint (RFC 7490).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PqNode {
    /// The PQ vertex, the tunnel's far end.
    pub vertex: usize,
    /// The first hop toward it that avoids the protected edge.
    pub first_hop: Backup,
    /// The root's cost to the PQ node over `first_hop`.
    pub distance: u64,
}

/// The LFA computation of one root, for one SPF result. Caches every
/// per-vertex Dijkstra it needs, so build one per SPF run.
#[derive(Debug)]
pub struct Lfa<'a> {
    graph: &'a Graph,
    root: usize,
    spf: &'a Spf,
    lan: &'a [Option<usize>],
    from: HashMap<usize, Spf>,
    to: HashMap<usize, Vec<Option<u64>>>,
    pq: HashMap<usize, Vec<PqNode>>,
}

/// RFC 5286 inequality `n_d < a + b`, an unknown term being infinite.
fn loop_free(n_d: u64, a: Option<u64>, b: Option<u64>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => n_d < a.saturating_add(b),
        _ => true,
    }
}

impl<'a> Lfa<'a> {
    /// `spf` is `compute(graph, root)`. `lan[i]` is the pseudonode vertex of
    /// the broadcast link the root's `i`-th edge crosses (`None`, or out of
    /// range, for a point-to-point link): the IS-IS caller models a LAN
    /// neighbour as a direct root edge, so this says which edges share a LAN.
    #[must_use]
    pub fn new(graph: &'a Graph, root: usize, spf: &'a Spf, lan: &'a [Option<usize>]) -> Self {
        Self {
            graph,
            root,
            spf,
            lan,
            from: HashMap::new(),
            to: HashMap::new(),
            pq: HashMap::new(),
        }
    }

    fn lan_of(&self, edge: usize) -> Option<usize> {
        self.lan.get(edge).copied().flatten()
    }

    fn root_edges(&self) -> Vec<(usize, Edge)> {
        self.graph.edges[self.root]
            .iter()
            .copied()
            .enumerate()
            .collect()
    }

    fn transit(&self, v: usize) -> bool {
        self.graph.vertices[v].transit_allowed
    }

    /// Shortest distance `from -> to`.
    fn d(&mut self, from: usize, to: usize) -> Option<u64> {
        if from == self.root {
            return self.spf.distance(to);
        }
        let g = self.graph;
        self.from
            .entry(from)
            .or_insert_with(|| compute(g, from))
            .distance(to)
    }

    /// Distances from every vertex to `target`.
    fn rev(&mut self, target: usize) -> &[Option<u64>] {
        let g = self.graph;
        self.to
            .entry(target)
            .or_insert_with(|| reverse_distances(g, target))
    }

    /// The single primary first hop toward `dest`; `None` when unreachable
    /// or ECMP (an ECMP route is its own protection).
    fn primary(&self, dest: usize) -> Option<usize> {
        match self.spf.first_hops(dest) {
            [p] => Some(*p),
            _ => None,
        }
    }

    /// RFC 5286 basic LFA for `dest`: among the root's usable edges other
    /// than the primary one, those whose neighbour N satisfies
    /// `D(N,D) < D(N,S) + D(S,D)` (section 3.1); when the primary crosses a
    /// LAN, N also satisfies `D(N,D) < D(N,PN) + D(PN,D)` and is not on that
    /// LAN (section 3.3, link protection). An overloaded N (no transit) is
    /// only an alternate toward itself (section 3.5). The cheapest
    /// `cost(S,N) + D(N,D)` wins; ties go to the lower vertex, then edge.
    ///
    /// `None` when `dest` is unreachable, has ECMP first hops, or has no LFA.
    pub fn pick_backup(&mut self, dest: usize) -> Option<Backup> {
        let p = self.primary(dest)?;
        let s_d = self.spf.distance(dest);
        let lan = self.lan_of(p);
        let pn_d = lan.and_then(|pn| self.d(pn, dest));
        let mut best: Option<(u64, usize, usize)> = None;
        for (i, e) in self.root_edges() {
            // An edge back to the root itself fails the inequality below.
            if i == p || !e.usable {
                continue;
            }
            if lan.is_some() && self.lan_of(i) == lan {
                continue;
            }
            if e.to != dest && !self.transit(e.to) {
                continue;
            }
            let n_s = self.d(e.to, self.root);
            let Some(n_d) = self.d(e.to, dest).filter(|&n_d| loop_free(n_d, n_s, s_d)) else {
                continue;
            };
            if let Some(pn) = lan {
                let n_pn = self.d(e.to, pn);
                if !loop_free(n_d, n_pn, pn_d) {
                    continue;
                }
            }
            let key = (u64::from(e.metric).saturating_add(n_d), e.to, i);
            best = Some(best.map_or(key, |b| b.min(key)));
        }
        best.map(|(_, vertex, edge)| Backup { edge, vertex })
    }

    /// RFC 7490 PQ nodes protecting the root's point-to-point edge `edge`
    /// (toward E), sorted by distance from the root, then vertex:
    ///
    /// - P-space: vertices no shortest path from the root reaches over
    ///   `edge`; extended P-space adds the vertices Y a neighbour N reaches
    ///   loop-free (`D(N,Y) < D(N,S) + D(S,Y)`), first hop = the edge to N.
    /// - Q-space of E: `D(Y,E) < D(Y,S) + cost(S,E)` (reverse distances,
    ///   since costs may be asymmetric).
    /// - Never the root, E, or a vertex without transit (overload).
    ///
    /// Empty for an unusable edge, a LAN edge, or an edge out of range.
    pub fn pq_nodes(&mut self, edge: usize) -> Vec<PqNode> {
        if let Some(v) = self.pq.get(&edge) {
            return v.clone();
        }
        let v = self.find_pq_nodes(edge);
        self.pq.insert(edge, v.clone());
        v
    }

    fn find_pq_nodes(&mut self, edge: usize) -> Vec<PqNode> {
        let edges = self.root_edges();
        let Some(&(_, e)) = edges.get(edge) else {
            return Vec::new();
        };
        if !e.usable || self.lan_of(edge).is_some() {
            return Vec::new();
        }
        let (root, tgt, cost) = (self.root, e.to, u64::from(e.metric));
        let to_e = self.rev(tgt).to_vec();
        let to_s = self.rev(root).to_vec();
        let mut out = Vec::new();
        for y in 0..self.graph.len() {
            if y == root || y == tgt || !self.transit(y) {
                continue;
            }
            let Some(q_e) = to_e[y] else { continue };
            if !loop_free(q_e, to_s[y], Some(cost)) {
                continue;
            }
            let s_y = self.spf.distance(y);
            let hops = self.spf.first_hops(y);
            // (distance, edge) of the best way in, plain P-space first.
            let mut best = match (s_y, hops) {
                (Some(d), [h, ..]) if !hops.contains(&edge) => Some((d, *h)),
                _ => None,
            };
            for &(i, n) in &edges {
                if i == edge || !n.usable || (n.to != y && !self.transit(n.to)) {
                    continue;
                }
                let n_s = self.d(n.to, root);
                if let Some(n_y) = self.d(n.to, y).filter(|&n_y| loop_free(n_y, n_s, s_y)) {
                    let key = (u64::from(n.metric).saturating_add(n_y), i);
                    best = Some(best.map_or(key, |b| b.min(key)));
                }
            }
            if let Some((distance, h)) = best {
                out.push(PqNode {
                    vertex: y,
                    first_hop: Backup {
                        edge: h,
                        vertex: edges[h].1.to,
                    },
                    distance,
                });
            }
        }
        out.sort_by_key(|q| (q.distance, q.vertex));
        out
    }

    /// RFC 7490 remote LFA for `dest`: the PQ node of the primary edge
    /// closest to the root (ties: lower vertex). Point-to-point primaries only.
    ///
    /// No per-destination check is needed: the primary path is `S -> E`
    /// then E's shortest path, so for a PQ node
    /// `D(PQ,D) <= D(PQ,E) + D(E,D) < D(PQ,S) + cost(S,E) + D(E,D) = D(PQ,S) + D(S,D)`.
    ///
    /// Call it when [`Lfa::pick_backup`] returns `None`; `None` for an
    /// unreachable or ECMP `dest`, or when no PQ node fits.
    pub fn remote_lfa(&mut self, dest: usize) -> Option<PqNode> {
        let p = self.primary(dest)?;
        self.pq_nodes(p).first().copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Vertex;

    /// `n` vertices; each link `(a, b, cost a->b, cost b->a)`.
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

    /// A ring 0-1-…-(n-1)-0; `cost(i, j)` is i's cost toward j. Root 0's
    /// edges: 0 = toward 1, 1 = toward n-1.
    fn ring(n: usize, cost: impl Fn(usize, usize) -> u32) -> Graph {
        let links: Vec<_> = (0..n)
            .map(|i| {
                let j = (i + 1) % n;
                (i, j, cost(i, j), cost(j, i))
            })
            .collect();
        graph(n, &links)
    }

    fn backup(g: &Graph, root: usize, dest: usize) -> Option<Backup> {
        let spf = compute(g, root);
        Lfa::new(g, root, &spf, &[]).pick_backup(dest)
    }

    fn rlfa(g: &Graph, root: usize, dest: usize) -> Option<PqNode> {
        let spf = compute(g, root);
        Lfa::new(g, root, &spf, &[]).remote_lfa(dest)
    }

    /// Triangle 0-1, 0-2, 1-2 (unit costs except 1-2).
    fn triangle(c12: u32, c21: u32) -> Graph {
        graph(3, &[(0, 1, 1, 1), (0, 2, 1, 1), (1, 2, c12, c21)])
    }

    #[test]
    fn triangle_inequality() {
        // 2 reaches 1 directly: 1 < D(2,0) 1 + D(0,1) 1.
        assert_eq!(
            backup(&triangle(1, 1), 0, 1),
            Some(Backup { edge: 1, vertex: 2 })
        );
        // 2's best way to 1 is back through 0: 2 < 2 fails.
        assert_eq!(backup(&triangle(10, 10), 0, 1), None);
        // 2 cannot reach the root (an unknown D(N,S) is infinite).
        let mut g = graph(3, &[(0, 1, 1, 1)]);
        g.add_edge(0, 2, 1);
        assert_eq!(backup(&g, 0, 1), None, "2 has no way to 1");
        g.add_edge(2, 1, 1);
        assert_eq!(backup(&g, 0, 1), Some(Backup { edge: 1, vertex: 2 }));
    }

    #[test]
    fn asymmetric_costs_use_the_neighbours_direction() {
        // 2 -> 1 costs 1 (1 -> 2 costs 10): loop-free.
        assert!(backup(&triangle(10, 1), 0, 1).is_some());
        // 2 -> 1 costs 10: 2 goes through 0 (cost 2), 2 < 2 fails.
        assert_eq!(backup(&triangle(1, 10), 0, 1), None);
    }

    #[test]
    fn ring_of_three_has_a_backup() {
        let g = ring(3, |_, _| 1);
        assert_eq!(backup(&g, 0, 1), Some(Backup { edge: 1, vertex: 2 }));
        assert_eq!(backup(&g, 0, 2), Some(Backup { edge: 0, vertex: 1 }));
        // Root and unreachable vertices: nothing.
        assert_eq!(backup(&g, 0, 0), None);
    }

    #[test]
    fn overloaded_neighbour_is_no_transit() {
        let mut g = triangle(1, 1);
        g.vertices[2].transit_allowed = false;
        assert_eq!(backup(&g, 0, 1), None);
        // But it is an alternate toward itself (a parallel link here).
        let mut g = graph(2, &[(0, 1, 1, 1), (0, 1, 5, 5)]);
        g.vertices[1].transit_allowed = false;
        assert_eq!(backup(&g, 0, 1), Some(Backup { edge: 1, vertex: 1 }));
    }

    #[test]
    fn maximum_metric_edge_is_no_alternate() {
        let mut g = triangle(1, 1);
        g.edges[0][1].usable = false;
        assert_eq!(backup(&g, 0, 1), None);
    }

    #[test]
    fn ecmp_primary_gets_no_backup() {
        // Ring of four: 0 reaches 2 over both 1 and 3.
        let g = ring(4, |_, _| 1);
        assert_eq!(compute(&g, 0).first_hops(2).len(), 2);
        assert_eq!(backup(&g, 0, 2), None);
        assert_eq!(rlfa(&g, 0, 2), None);
    }

    /// Root 0 on LAN 5 (pseudonode) with A=1 and B=2; C=3 by p2p to 0 (cost
    /// 10) and to B; D=4 behind A. Root edges: 0 = A (LAN), 1 = B (LAN),
    /// 2 = C. `cd`: an extra C-D link.
    fn lan(cd: Option<u32>) -> Graph {
        let mut links = vec![
            (0, 3, 10, 10),
            (3, 2, 1, 1),
            (1, 4, 1, 1),
            (5, 1, 0, 1),
            (5, 2, 0, 1),
        ];
        links.extend(cd.map(|c| (3, 4, c, c)));
        let mut g = graph(6, &[]);
        // Root edges first, so their positions are 0, 1, 2.
        g.add_edge(0, 1, 1);
        g.add_edge(0, 2, 1);
        // The LAN neighbours are direct root edges, so no root -> PN edge.
        g.add_edge(5, 0, 0);
        for (a, b, ab, ba) in links {
            g.add_edge(a, b, ab);
            g.add_edge(b, a, ba);
        }
        g
    }

    #[test]
    fn broadcast_link_needs_the_pseudonode_inequality() {
        let pn = [Some(5), Some(5), None];
        let g = lan(None);
        let spf = compute(&g, 0);
        assert_eq!(spf.first_hops(4), &[0]);
        // Without the LAN view, B (same LAN) passes the basic inequality.
        assert_eq!(
            Lfa::new(&g, 0, &spf, &[]).pick_backup(4),
            Some(Backup { edge: 1, vertex: 2 })
        );
        // With it: B shares the LAN; C (3 < 2 + 2) reaches D over the
        // pseudonode (3 < 2 + 1 fails).
        assert_eq!(Lfa::new(&g, 0, &spf, &pn).pick_backup(4), None);
        // A C-D link of cost 2 avoids the LAN: 2 < 3.
        let g = lan(Some(2));
        let spf = compute(&g, 0);
        assert_eq!(
            Lfa::new(&g, 0, &spf, &pn).pick_backup(4),
            Some(Backup { edge: 2, vertex: 3 })
        );
        // No remote LFA over a LAN primary.
        assert_eq!(Lfa::new(&g, 0, &spf, &pn).remote_lfa(4), None);
    }

    #[test]
    fn ring_of_five_gets_a_remote_lfa() {
        let g = ring(5, |_, _| 1);
        let spf = compute(&g, 0);
        let mut lfa = Lfa::new(&g, 0, &spf, &[]);
        assert_eq!(lfa.pick_backup(1), None);
        // P {4, 3} (+ extended {2} via 4) ∩ Q of 1 {2, 3}.
        let via4 = Backup { edge: 1, vertex: 4 };
        assert_eq!(
            lfa.pq_nodes(0),
            vec![
                PqNode {
                    vertex: 3,
                    first_hop: via4,
                    distance: 2
                },
                PqNode {
                    vertex: 2,
                    first_hop: via4,
                    distance: 3
                },
            ]
        );
        // The one closest to the root.
        assert_eq!(lfa.remote_lfa(1).map(|q| q.vertex), Some(3));
        // Cached: same answer.
        assert_eq!(lfa.pq_nodes(0).len(), 2);
        // A LAN or out-of-range edge has none.
        assert_eq!(lfa.pq_nodes(9), vec![]);
    }

    #[test]
    fn extended_p_space_in_a_wider_ring() {
        // Ring of seven, protect 0-1: plain P {6, 5, 4} ∩ Q of 1 {2, 3, 4}
        // = {4}; extended P via 6 adds 3 (3 < 1 + 3), not 2 (3 < 1 + 2
        // fails). 4 (distance 3) wins over 3 (distance 4).
        let g = ring(7, |_, _| 1);
        let spf = compute(&g, 0);
        let mut lfa = Lfa::new(&g, 0, &spf, &[]);
        let pq: Vec<usize> = lfa.pq_nodes(0).iter().map(|q| q.vertex).collect();
        assert_eq!(pq, vec![4, 3]);
        assert_eq!(lfa.remote_lfa(1).map(|q| q.vertex), Some(4));
    }

    #[test]
    fn remote_lfa_on_the_other_side_and_unreachable() {
        // Protect 0-4: P {1, 2} (+ extended 3 via 1) ∩ Q of 4 {3, 2}.
        let g = ring(5, |_, _| 1);
        let spf = compute(&g, 0);
        let mut lfa = Lfa::new(&g, 0, &spf, &[]);
        assert_eq!(lfa.remote_lfa(4).map(|q| q.vertex), Some(2));
        // An isolated vertex is neither a destination nor in any Q-space.
        let mut g = ring(5, |_, _| 1);
        g.add_vertex(Vertex::default());
        let spf = compute(&g, 0);
        let mut lfa = Lfa::new(&g, 0, &spf, &[]);
        assert_eq!(lfa.remote_lfa(5), None);
        assert_eq!(lfa.pq_nodes(0).len(), 2);
    }

    #[test]
    fn overloaded_and_unusable_never_pq() {
        let mut g = ring(5, |_, _| 1);
        g.vertices[3].transit_allowed = false;
        g.vertices[2].transit_allowed = false;
        assert_eq!(rlfa(&g, 0, 1), None);
        // An overloaded neighbour gives no extended P-space.
        let mut g = ring(5, |_, _| 1);
        g.vertices[4].transit_allowed = false;
        let spf = compute(&g, 0);
        assert_eq!(Lfa::new(&g, 0, &spf, &[]).pq_nodes(0), vec![]);
        let mut g = ring(5, |_, _| 1);
        g.edges[0][0].usable = false;
        let spf = compute(&g, 0);
        assert_eq!(Lfa::new(&g, 0, &spf, &[]).pq_nodes(0), vec![]);
    }

    /// The `ospf/src/spf.rs` ring tests, routers 1..=n as vertices 0..n-1,
    /// root router 1, destination router 2's loopback (vertex 1). Expected
    /// values copied from those tests.
    #[test]
    fn same_choices_as_the_ospf_ring_tests() {
        // five_node_ring_gets_a_remote_lfa_to_the_pq_node: no basic LFA,
        // tunnel to R4 (vertex 3).
        let g = ring(5, |_, _| 1);
        assert_eq!(backup(&g, 0, 1), None);
        assert_eq!(rlfa(&g, 0, 1).map(|q| q.vertex), Some(3));
        // q_space_uses_reverse_distances: R4 -> R3 costs 10, no backup at all.
        let g = ring(5, |i, j| if (i, j) == (3, 2) { 10 } else { 1 });
        assert_eq!(backup(&g, 0, 1), None);
        assert_eq!(rlfa(&g, 0, 1), None);
        // an_ecmp_route_gets_no_tunnel: ring of four, R3 (vertex 2).
        let g = ring(4, |_, _| 1);
        assert_eq!(rlfa(&g, 0, 2), None);
        // triangle_gets_loop_free_alternate_via_the_other_neighbor and
        // neighbor_whose_best_path_loops_through_root_is_not_an_alternate.
        assert_eq!(backup(&triangle(1, 1), 0, 1).map(|b| b.vertex), Some(2));
        assert_eq!(backup(&triangle(10, 10), 0, 1), None);
    }
}
