//! AFI/SAFI disable (RFC 7606 section 7.11, RFC 4760 section 7, #2063): a
//! family whose `MP_REACH_NLRI`/`MP_UNREACH_NLRI` did not decode is switched
//! off for the rest of the session. `fsm::disable_malformed_families` decides
//! whether that or a reset applies; this file does it.

use std::net::IpAddr;

use nos_proto::AddressFamily;

use super::{info, BgpRib, Instant};

impl BgpRib {
    /// Switches `family` off for `peer`'s session: every route of it from
    /// the peer goes (stale ones included, RFC 4760 section 7), later ones
    /// are ignored (`drop_unnegotiated`), and the selection deferral stops
    /// waiting for its End-of-RIB. We keep sending our own routes of the
    /// family. Returns how many routes went; 0 when it was off already.
    pub fn disable_family(&mut self, peer: IpAddr, family: AddressFamily) -> usize {
        let Some(outbox) = self.peer_outboxes.get_mut(&peer) else {
            return 0;
        };
        if !outbox.disabled.insert(family) {
            return 0;
        }
        let removed = if crate::fsm::is_vpn_flow(family) {
            self.drop_peer_vpn_flows_of(peer, family)
        } else {
            // Everything of the family counts as stale, then goes: the one
            // purge path every family already has (RFC 7313).
            self.begin_refresh_in(peer, family);
            self.end_refresh_in(peer, family)
        };
        info!(peer = %peer, family = %family, removed, evt = "family-routes-removed", "bgp: routes of the disabled family removed");
        if let Some(deferral) = self.deferral.as_mut() {
            deferral.end_of_rib(peer, family);
            self.maybe_end_deferral(Instant::now());
        }
        removed
    }

    /// The families switched off for `peer`'s session, in config order.
    pub fn disabled_families(&self, peer: IpAddr) -> Vec<AddressFamily> {
        self.peer_outboxes.get(&peer).map_or_else(Vec::new, |o| {
            AddressFamily::ALL
                .into_iter()
                .filter(|f| o.disabled.contains(f))
                .collect()
        })
    }

    /// `disabled_families` as wire `(AFI, SAFI)` pairs.
    pub fn disabled_wire(&self, peer: IpAddr) -> Vec<(u16, u8)> {
        self.disabled_families(peer)
            .into_iter()
            .map(crate::gr::afi_safi)
            .collect()
    }

    /// Removes `peer`'s SAFI 134 rules of `family`; how many.
    fn drop_peer_vpn_flows_of(&mut self, peer: IpAddr, family: AddressFamily) -> usize {
        let keys: Vec<_> = self
            .vpn_flow_adj_rib_in
            .get(&peer)
            .into_iter()
            .flat_map(|t| t.keys().filter(|k| (k.0 .0) == family).cloned())
            .collect();
        if let Some(s) = self.vpn_flow_stale.get_mut(&peer) {
            s.retain(|k| k.0 .0 != family);
        }
        keys.iter().filter(|k| self.drop_vpn_flow(peer, k)).count()
    }
}
