//! What a new RPKI data set changes in the RIB: origin validation (RFC 6811)
//! and ASPA path verification of the held unicast routes, re-run only for
//! the routes a changed record can touch, one peer per lock hold (#2062).

use super::{info, AsPath, BgpRib, HashMap, IpAddr, IpNet, RibRoute};
use crate::rpki::{aspa, AspaTable, RpkiData, RpkiDelta};
use nos_proto::{AspaState, BgpRole};

/// What ASPA verification needs to know about the peer a route came from.
#[derive(Clone, Copy)]
pub(super) struct AspaPeer {
    asn: u32,
    /// Ours toward it (RFC 9234).
    role: BgpRole,
}

/// `None`: not evaluated. Without any record there is nothing to judge by,
/// and an `AS_SET` would make a route Invalid on a router with no cache.
pub(super) fn aspa_state(
    table: &AspaTable,
    peer: Option<AspaPeer>,
    path: &AsPath,
    added_hops: u16,
) -> Option<AspaState> {
    let peer = peer.filter(|_| !table.is_empty())?;
    Some(match added_hops {
        0 => aspa::verify(path, peer.asn, peer.role, table),
        n => aspa::verify(&path.without_first(n.into()), peer.asn, peer.role, table),
    })
}

/// How a policy sees the state: a route not evaluated is unknown.
pub(super) fn rpl_aspa(state: Option<AspaState>) -> nos_rpl::AspaState {
    match state {
        Some(AspaState::Valid) => nos_rpl::AspaState::Valid,
        Some(AspaState::Invalid) => nos_rpl::AspaState::Invalid,
        Some(AspaState::Unknown) | None => nos_rpl::AspaState::Unknown,
    }
}

/// What `revalidate_peer` did.
#[derive(Debug, Default)]
pub struct Revalidated {
    /// How many distinct paths were verified against the ASPA table.
    pub verified: usize,
    /// The prefixes to `redecide`.
    pub touched: Vec<IpNet>,
}

impl BgpRib {
    /// The peer's side of a verification; `None` for a peer without a role.
    pub(super) fn aspa_peer(&self, peer: IpAddr) -> Option<AspaPeer> {
        Some(AspaPeer {
            asn: *self.peer_asns.get(&peer)?,
            role: *self.role_peers.get(&peer)?,
        })
    }

    /// The data set in force.
    pub fn rpki(&self) -> &RpkiData {
        &self.rpki
    }

    /// Installs a new data set, `delta` being its difference to the one in
    /// force: from here every UPDATE is judged by it. The held routes follow
    /// peer by peer (`revalidate_peer`); only the redistributed ones are done
    /// here.
    pub fn set_rpki(&mut self, data: RpkiData, delta: &RpkiDelta) {
        self.rpki = data;
        let local: Vec<IpNet> = self
            .redistribute_raw
            .keys()
            .filter(|p| delta.vrps.touches_prefix(**p))
            .copied()
            .collect();
        for prefix in local {
            if self.refilter_redistribute(prefix) {
                self.recompute_and_propagate(prefix);
            }
        }
    }

    /// Every peer with a held unicast route.
    pub fn unicast_peers(&self) -> Vec<IpAddr> {
        self.adj_rib_in.keys().copied().collect()
    }

    /// Validates again, in place, the routes of `peer` that `delta` can
    /// touch. An import policy reading a state needs the routes again
    /// (rejected ones aren't held): that is the caller's route refresh or
    /// re-evaluation (`SessionManager::apply_rpki`).
    pub fn revalidate_peer(&mut self, peer: IpAddr, delta: &RpkiDelta) -> Revalidated {
        let mut out = Revalidated::default();
        let aspa_peer = self.aspa_peer(peer).filter(|_| delta.aspas.any());
        if aspa_peer.is_none() && !delta.vrps.any() {
            return out;
        }
        let local = self.confed_id.unwrap_or(self.local_asn);
        // One UPDATE's prefixes share one path. The pointers stay valid keys
        // while the table holds the paths.
        let mut seen: HashMap<(*const AsPath, u16), Option<AspaState>> = HashMap::new();
        for (prefix, paths) in self.adj_rib_in.get_mut(&peer).into_iter().flatten() {
            let vrps = delta.vrps.touches_prefix(*prefix);
            for (_, route) in paths.iter_mut() {
                let ov = if vrps {
                    super::ov_state(
                        &self.rpki.vrps,
                        *prefix,
                        crate::rpki::origin_as(&route.as_path, local),
                        route.received_ov,
                    )
                } else {
                    route.validation_state
                };
                let external = !route.learned_via_ibgp && !route.learned_via_confed;
                let aspa = if aspa_peer.is_some()
                    && external
                    && delta.aspas.touches_path(&route.as_path)
                {
                    let key = (std::sync::Arc::as_ptr(&route.as_path), route.added_hops);
                    *seen.entry(key).or_insert_with(|| {
                        out.verified += 1;
                        aspa_state(
                            &self.rpki.aspas,
                            aspa_peer,
                            &route.as_path,
                            route.added_hops,
                        )
                    })
                } else {
                    route.aspa_state
                };
                if ov != route.validation_state || rpl_aspa(aspa) != rpl_aspa(route.aspa_state) {
                    out.touched.push(*prefix);
                } else if aspa != route.aspa_state {
                    // Not evaluated to unknown or back: no policy and no
                    // selection can tell, so the copy in the Loc-RIB only
                    // has to stay the same route.
                    if let Some(best) = self.loc_rib.get_mut(prefix)
                        && best == route
                    {
                        best.aspa_state = aspa;
                    }
                }
                route.validation_state = ov;
                route.aspa_state = aspa;
            }
        }
        out.touched.dedup();
        out
    }

    /// Decides `prefixes` again.
    pub fn redecide(&mut self, prefixes: &[IpNet]) {
        for prefix in prefixes {
            self.recompute_and_propagate(*prefix);
        }
    }

    /// Whether the selection may use `route` of `peer`: not when it is ASPA
    /// Invalid and the peer-group says `aspa-reject-invalid`.
    pub(super) fn aspa_eligible(&self, peer: IpAddr, route: &RibRoute) -> bool {
        route.aspa_state != Some(AspaState::Invalid) || !self.aspa_reject_peers.contains(&peer)
    }

    /// `aspa-reject-invalid` of `peer`'s group, applied at once to what it
    /// holds: no session reset and no route refresh, the routes are there.
    pub fn set_peer_aspa_reject(&mut self, peer: IpAddr, on: bool) {
        let changed = if on {
            self.aspa_reject_peers.insert(peer)
        } else {
            self.aspa_reject_peers.remove(&peer)
        };
        if !changed {
            return;
        }
        let invalid: Vec<IpNet> = self
            .adj_rib_in
            .get(&peer)
            .into_iter()
            .flatten()
            .filter(|(_, paths)| {
                paths
                    .iter()
                    .any(|(_, r)| r.aspa_state == Some(AspaState::Invalid))
            })
            .map(|(p, _)| *p)
            .collect();
        info!(peer = %peer, on, routes = invalid.len(), evt = "aspa-reject-invalid", "aspa-reject-invalid applied");
        self.redecide(&invalid);
    }

    /// The whole of a new data set in one call.
    #[cfg(test)]
    pub fn apply_rpki(&mut self, data: RpkiData) -> usize {
        let delta = data.delta(&self.rpki);
        self.set_rpki(data, &delta);
        let mut verified = 0;
        for peer in self.unicast_peers() {
            let r = self.revalidate_peer(peer, &delta);
            verified += r.verified;
            self.redecide(&r.touched);
        }
        verified
    }

    /// `apply_rpki` for the VRPs alone.
    #[cfg(test)]
    pub fn set_vrps(&mut self, vrps: std::sync::Arc<crate::rpki::VrpTable>) {
        self.apply_rpki(RpkiData {
            vrps,
            ..self.rpki.clone()
        });
    }
}
