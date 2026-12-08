//! `default-originate` (#1740): a synthetic `0.0.0.0/0` / `::/0` sent to a
//! peer-group's peers, built per peer through `build_advertisement_with`
//! (next hop, AS prepend, knobs) but never filtered by the export policy.
//! With a policy it is sent only while that policy accepts a Loc-RIB route
//! of the family; the count is kept in `DefaultOrig` and updated on every
//! Loc-RIB change (`default_originate_track`).
//!
//! ponytail: when the Loc-RIB holds a real default, the normal fan-out
//! (export policy applies) owns it and this module stays out of the way.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;

use super::decision::{build_advertisement_with, redistributed_route};
use super::{to_policy_input, BgpRib, OutboundUpdate, RibRoute};

fn default_prefix(v6: bool) -> IpNet {
    if v6 {
        IpNet::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0).expect("/0")
    } else {
        IpNet::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0).expect("/0")
    }
}

/// Whether `policy` accepts `route` as a Loc-RIB entry of `prefix`.
fn accepts(policy: &nos_rpl::CompiledPolicy, prefix: IpNet, route: &RibRoute) -> bool {
    let segs = super::policy_segments(route);
    matches!(
        nos_rpl::vm::run(policy, &to_policy_input(prefix, route, &segs, None, None)),
        nos_rpl::vm::Verdict::Accept { .. }
    )
}

impl BgpRib {
    /// Is `prefix` the synthetic default this peer is sent right now?
    pub(super) fn is_synthetic_default(&self, peer: IpAddr, prefix: IpNet) -> bool {
        prefix.prefix_len() == 0
            && !self.loc_rib.contains_key(&prefix)
            && self.peer_outboxes.get(&peer).is_some_and(|o| {
                let v6 = prefix.addr().is_ipv6();
                match o.default_orig.slot(v6) {
                    None => false,
                    Some(None) => true,
                    Some(Some(_)) => o.default_orig.matches[usize::from(v6)] > 0,
                }
            })
    }

    /// Brings `peer` in line with its `default-originate` for both families:
    /// announces the synthetic route when it is wanted, withdraws it when
    /// not.
    pub(super) fn sync_default(&mut self, peer: IpAddr) {
        for v6 in [false, true] {
            let prefix = default_prefix(v6);
            let Some(outbox) = self.peer_outboxes.get(&peer) else {
                return;
            };
            if outbox.default_orig.slot(v6).is_none() || self.loc_rib.contains_key(&prefix) {
                continue;
            }
            let adv = self
                .is_synthetic_default(peer, prefix)
                .then(|| {
                    build_advertisement_with(
                        prefix,
                        &redistributed_route(),
                        peer,
                        outbox,
                        self.local_asn,
                        false,
                        self.cluster_id,
                        None,
                        true,
                    )
                })
                .flatten();
            let sent = self
                .adj_rib_out
                .get(&peer)
                .is_some_and(|s| s.contains(&prefix));
            match adv {
                Some(adv) => {
                    outbox.tx.send(OutboundUpdate::Announce(adv));
                    self.adj_rib_out.entry(peer).or_default().insert(prefix);
                }
                None if sent => {
                    outbox.tx.send(OutboundUpdate::Withdraw(
                        prefix,
                        outbox.mp_bgp_negotiated,
                        None,
                    ));
                    if let Some(s) = self.adj_rib_out.get_mut(&peer) {
                        s.remove(&prefix);
                    }
                }
                None => {}
            }
        }
    }

    /// After a peer's initial dump: count the Loc-RIB routes its conditional
    /// policy accepts, then send the defaults.
    pub(super) fn default_originate_initial(&mut self, peer: IpAddr) {
        let Some(outbox) = self.peer_outboxes.get_mut(&peer) else {
            return;
        };
        if outbox.default_orig.v4.is_none() && outbox.default_orig.v6.is_none() {
            return;
        }
        let mut counts = [0u32; 2];
        if outbox.default_orig.conditional() {
            for (prefix, route) in &self.loc_rib {
                let v6 = prefix.addr().is_ipv6();
                if let Some(Some(p)) = outbox.default_orig.slot(v6)
                    && prefix.prefix_len() != 0
                    && accepts(p, *prefix, route)
                {
                    counts[usize::from(v6)] += 1;
                }
            }
        }
        outbox.default_orig.matches = counts;
        self.sync_default(peer);
    }

    /// A Loc-RIB entry of `prefix` changed from `old` to `new`: keep every
    /// conditional peer's count and re-sync the ones whose answer flipped.
    pub(super) fn default_originate_track(
        &mut self,
        prefix: IpNet,
        old: Option<&RibRoute>,
        new: Option<&RibRoute>,
    ) -> Vec<IpAddr> {
        let v6 = prefix.addr().is_ipv6();
        let mut flipped = Vec::new();
        for (peer, outbox) in &mut self.peer_outboxes {
            let d = &mut outbox.default_orig;
            if prefix.prefix_len() == 0 {
                // The real default replaces or yields to the synthetic one.
                if d.slot(v6).is_some() {
                    flipped.push(*peer);
                }
                continue;
            }
            let Some(Some(p)) = d.slot(v6).clone() else {
                continue;
            };
            let was = old.is_some_and(|r| accepts(&p, prefix, r));
            let is = new.is_some_and(|r| accepts(&p, prefix, r));
            let n = &mut d.matches[usize::from(v6)];
            let before = *n > 0;
            *n = (*n + u32::from(is)).saturating_sub(u32::from(was));
            if before != (*n > 0) {
                flipped.push(*peer);
            }
        }
        flipped
    }
}
