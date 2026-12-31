//! The RIB side of BMP Loc-RIB monitoring (RFC 9069, #2063): a tap at every
//! Loc-RIB write (the best path only, no path id, nothing during a selection
//! deferral), and the reads of the station's dump and statistics. The wire
//! half is `bmp::Hub::loc_route` and `bmp::monitor`'s `*_to_update`.

use ipnet::IpNet;
use nos_proto::AddressFamily;

use super::{BgpRib, FlowspecKey, OpaqueKey, RtcKey, VpnFlowKey};
use crate::bmp::monitor;
use crate::bmp::stats::Stat;
use crate::bmp::Hub;
use crate::evpn::EvpnNlri;
use crate::message::{UpdateMessage, SAFI_EVPN, SAFI_LABELED, SAFI_RTC, SAFI_VPN};
use crate::vpn::VpnKey;

/// One Loc-RIB entry's identity: a dump snapshot is a list of these, each
/// re-read per chunk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LocKey {
    Prefix(IpNet),
    Labeled(IpNet),
    Evpn(EvpnNlri),
    Flow(FlowspecKey),
    Vpn(VpnKey<IpNet>),
    VpnFlow(VpnFlowKey),
    Rtc(RtcKey),
    Opaque(OpaqueKey),
}

impl BgpRib {
    /// The hub when a station wants the Loc-RIB and a selection exists (not
    /// while deferring: `Hub::resync_loc` sends everything once it ends).
    fn loc_hub(&self) -> Option<&Hub> {
        self.bmp
            .as_deref()
            .filter(|h| h.loc_enabled() && !self.deferring())
    }

    /// Sends the current state of `key` (its best path, or its withdrawal).
    fn loc_tap(&self, key: &LocKey) {
        if let Some(h) = self.loc_hub() {
            h.loc_route(|| self.loc_update(key));
        }
    }

    pub(super) fn loc_tap_prefix(&self, prefix: IpNet) {
        self.loc_tap(&LocKey::Prefix(prefix));
    }

    pub(super) fn loc_tap_labeled(&self, prefix: IpNet) {
        self.loc_tap(&LocKey::Labeled(prefix));
    }

    pub(super) fn loc_tap_evpn(&self, key: &EvpnNlri) {
        if self.loc_hub().is_some() {
            self.loc_tap(&LocKey::Evpn(key.clone()));
        }
    }

    pub(super) fn loc_tap_flow(&self, key: &FlowspecKey) {
        if self.loc_hub().is_some() {
            self.loc_tap(&LocKey::Flow(key.clone()));
        }
    }

    pub(super) fn loc_tap_vpn(&self, key: &VpnKey<IpNet>) {
        self.loc_tap(&LocKey::Vpn(*key));
    }

    pub(super) fn loc_tap_vpn_flow(&self, key: &VpnFlowKey) {
        if self.loc_hub().is_some() {
            self.loc_tap(&LocKey::VpnFlow(key.clone()));
        }
    }

    pub(super) fn loc_tap_rtc(&self, key: &RtcKey) {
        self.loc_tap(&LocKey::Rtc(*key));
    }

    pub(super) fn loc_tap_opaque(&self, key: &OpaqueKey) {
        if self.loc_hub().is_some() {
            self.loc_tap(&LocKey::Opaque(key.clone()));
        }
    }

    /// A selection deferral ended: nothing was sent meanwhile, the stations
    /// dump the Loc-RIB again.
    pub(super) fn loc_resync(&self) {
        if let Some(h) = self.bmp.as_deref().filter(|h| h.loc_enabled()) {
            h.resync_loc();
        }
    }

    /// The UPDATE announcing `key`'s best path, or withdrawing it.
    fn loc_update(&self, key: &LocKey) -> UpdateMessage {
        match key {
            LocKey::Prefix(p) => match self.loc_rib.get(p) {
                Some(r) => monitor::rib_route_to_update(*p, 0, r, false),
                None => monitor::rib_withdraw_to_update(*p, 0, false),
            },
            LocKey::Labeled(p) => match self.labeled.loc.get(p) {
                Some(l) => monitor::labeled_to_update(*p, l.label, &l.route),
                None => monitor::labeled_withdraw_to_update(*p),
            },
            LocKey::Evpn(k) => match self.evpn_best(k) {
                Some(r) => monitor::evpn_to_update(r),
                None => monitor::evpn_withdraw_to_update(k),
            },
            LocKey::Flow(k) => match self.flowspec_loc.get(k) {
                Some((_, r)) => monitor::flowspec_to_update(r),
                None => monitor::flowspec_withdraw_to_update(k),
            },
            LocKey::Vpn(k) => match self.vpn_loc.get(k) {
                Some((_, _, r)) => monitor::vpn_to_update(&(*k, 0), r, false),
                None => monitor::vpn_withdraw_to_update(&(*k, 0), false),
            },
            LocKey::VpnFlow(k) => {
                let mut u = match self.vpn_flow_loc.get(k) {
                    Some((_, _, r)) => monitor::vpn_flowspec_to_update(&(k.clone(), 0), r),
                    None => monitor::vpn_flowspec_withdraw_to_update(&(k.clone(), 0)),
                };
                // No path id in the Loc-RIB (the multipath set is not sent).
                for m in &mut u.mp_reach {
                    m.nlri_path_ids.clear();
                }
                for m in &mut u.mp_unreach {
                    m.withdrawn_path_ids.clear();
                }
                u
            }
            LocKey::Rtc(k) => match self.rtc_loc.get(k) {
                Some((_, r)) => monitor::rtc_to_update(*k, r),
                None => monitor::rtc_withdraw_to_update(*k),
            },
            LocKey::Opaque(k) => match self.opaque.loc.get(k) {
                Some(r) => monitor::opaque_to_update(k, r),
                None => monitor::opaque_withdraw_to_update(k),
            },
        }
    }

    /// Every Loc-RIB key, for a station's dump; `None` while a selection
    /// deferral runs (the dump follows its end).
    pub(crate) fn bmp_loc_keys(&self) -> Option<Vec<LocKey>> {
        if self.deferring() {
            return None;
        }
        let mut out: Vec<LocKey> = self.loc_rib.keys().map(|p| LocKey::Prefix(*p)).collect();
        out.extend(self.labeled.loc.keys().map(|p| LocKey::Labeled(*p)));
        out.extend(self.evpn_loc.keys().cloned().map(LocKey::Evpn));
        out.extend(self.flowspec_loc.keys().cloned().map(LocKey::Flow));
        out.extend(self.vpn_loc.keys().copied().map(LocKey::Vpn));
        out.extend(self.vpn_flow_loc.keys().cloned().map(LocKey::VpnFlow));
        out.extend(self.rtc_loc.keys().copied().map(LocKey::Rtc));
        out.extend(self.opaque.loc.keys().cloned().map(LocKey::Opaque));
        Some(out)
    }

    /// The announcement of each key still in the Loc-RIB (one withdrawn since
    /// the snapshot yields nothing).
    pub(crate) fn bmp_loc_updates(&self, keys: &[LocKey]) -> Vec<UpdateMessage> {
        keys.iter()
            .filter(|k| self.loc_has(k))
            .map(|k| self.loc_update(k))
            .collect()
    }

    fn loc_has(&self, key: &LocKey) -> bool {
        match key {
            LocKey::Prefix(p) => self.loc_rib.contains_key(p),
            LocKey::Labeled(p) => self.labeled.loc.contains_key(p),
            LocKey::Evpn(k) => self.evpn_loc.contains_key(k),
            LocKey::Flow(k) => self.flowspec_loc.contains_key(k),
            LocKey::Vpn(k) => self.vpn_loc.contains_key(k),
            LocKey::VpnFlow(k) => self.vpn_flow_loc.contains_key(k),
            LocKey::Rtc(k) => self.rtc_loc.contains_key(k),
            LocKey::Opaque(k) => self.opaque.loc.contains_key(k),
        }
    }

    /// Loc-RIB size per (AFI, SAFI), zero ones left out.
    pub(crate) fn bmp_loc_counts(&self) -> Vec<(u16, u8, u64)> {
        let v4 = self.loc_rib.keys().filter(|p| p.addr().is_ipv4()).count() as u64;
        let lv4 = self
            .labeled
            .loc
            .keys()
            .filter(|p| p.addr().is_ipv4())
            .count() as u64;
        let vpn4 = self.vpn_loc.keys().filter(|k| k.1.addr().is_ipv4()).count() as u64;
        let count_flow = |safi: u8, afi: u16| {
            self.flowspec_loc
                .keys()
                .filter(|k| crate::gr::afi_safi(k.0) == (afi, safi))
                .count() as u64
        };
        let count_vpn_flow = |afi: u16| {
            self.vpn_flow_loc
                .keys()
                .filter(|k| crate::gr::afi_safi(k.0) == (afi, crate::message::SAFI_FLOWSPEC_VPN))
                .count() as u64
        };
        let all = [
            (1, 1, v4),
            (2, 1, self.loc_rib.len() as u64 - v4),
            (1, SAFI_LABELED, lv4),
            (2, SAFI_LABELED, self.labeled.loc.len() as u64 - lv4),
            (1, SAFI_VPN, vpn4),
            (2, SAFI_VPN, self.vpn_loc.len() as u64 - vpn4),
            (
                crate::message::AFI_L2VPN,
                SAFI_EVPN,
                self.evpn_loc.len() as u64,
            ),
            (
                1,
                crate::message::SAFI_FLOWSPEC,
                count_flow(crate::message::SAFI_FLOWSPEC, 1),
            ),
            (
                2,
                crate::message::SAFI_FLOWSPEC,
                count_flow(crate::message::SAFI_FLOWSPEC, 2),
            ),
            (1, crate::message::SAFI_FLOWSPEC_VPN, count_vpn_flow(1)),
            (2, crate::message::SAFI_FLOWSPEC_VPN, count_vpn_flow(2)),
            (1, SAFI_RTC, self.rtc_loc.len() as u64),
        ];
        let opaque = [
            AddressFamily::LinkState,
            AddressFamily::Ipv4SrPolicy,
            AddressFamily::Ipv6SrPolicy,
        ]
        .map(|f| {
            let (afi, safi) = crate::gr::afi_safi(f);
            let n = self.opaque.loc.keys().filter(|k| k.0 == f).count() as u64;
            (afi, safi, n)
        });
        all.into_iter()
            .chain(opaque)
            .filter(|(.., n)| *n > 0)
            .collect()
    }

    /// The Loc-RIB peer's Statistics Report: type 8 (all routes) and type 10
    /// (per AFI/SAFI), RFC 9069 section 5.6.
    pub(crate) fn bmp_loc_stats(&self) -> Vec<Stat> {
        let counts = self.bmp_loc_counts();
        let mut out = vec![Stat::Gauge(8, counts.iter().map(|c| c.2).sum())];
        out.extend(
            counts
                .into_iter()
                .map(|(afi, safi, n)| Stat::AfiSafi(10, afi, safi, n)),
        );
        out
    }
}
