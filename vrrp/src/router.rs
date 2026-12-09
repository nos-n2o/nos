//! What one virtual router task needs besides its socket (`socket.rs`): its
//! resolved config, the machine parameters from config plus tracking, the
//! frames to send, and the shared status `show vrrp` reads.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nos_proto::schema::vrrp::VirtualRouter;
use nos_proto::schema::{VrrpPreempt, VrrpRouterId};
use nos_proto::{VrrpRouterStatus, VrrpState};

use crate::link_client::{gate, Gate, LinkTable};
use crate::packet::{self, Advert};
use crate::state::Params;

/// One virtual router with what `reconcile` resolved for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VrCfg {
    pub vr: VirtualRouter,
    /// Kernel device of the attach point.
    pub device: String,
    /// Our primary address on it: the first IPv4 address (IPv4) or the
    /// link-local (IPv6), the advertisements' source.
    pub primary: IpAddr,
}

impl VrCfg {
    #[must_use]
    pub fn id(&self) -> VrrpRouterId {
        self.vr.id()
    }

    #[must_use]
    pub fn family(&self) -> &'static str {
        if self.vr.v6 {
            "ipv6"
        } else {
            "ipv4"
        }
    }

    /// The machine parameters now: the configured priority less the tripped
    /// tracks (`links` for `track interface`, `bfd_up` for `track bfd`).
    #[must_use]
    pub fn params(
        &self,
        links: &LinkTable,
        bfd_up: &BTreeSet<IpAddr>,
        preempt_after: Option<Instant>,
    ) -> Params {
        let g = &self.vr.group;
        Params {
            priority: g.effective_priority(
                |i| matches!(gate(links, i), Gate::Down(_)),
                |a| !bfd_up.contains(&a),
            ),
            interval: g.advertisement_interval,
            preempt: g.preempt == VrrpPreempt::Enabled,
            preempt_after,
            primary: self.primary,
        }
    }

    /// The instant preemption is allowed from, for a router started `now`.
    #[must_use]
    pub fn preempt_after(&self, now: Instant) -> Option<Instant> {
        let d = self.vr.group.preempt_delay;
        (d > 0).then(|| now + Duration::from_secs(u64::from(d)))
    }

    /// The advertisement frame with `priority`.
    #[must_use]
    pub fn advert_frame(&self, priority: u8) -> Vec<u8> {
        let a = Advert {
            vrid: self.vr.group.vrid,
            priority,
            interval: self.vr.group.advertisement_interval,
            addresses: self.vr.addresses.clone(),
        };
        packet::advert_frame(&a, self.vr.vmac(), self.primary)
    }

    /// A gratuitous ARP or unsolicited NA per virtual address.
    #[must_use]
    pub fn announce_frames(&self) -> Vec<Vec<u8>> {
        let vmac = self.vr.vmac();
        self.vr
            .addresses
            .iter()
            .filter_map(|a| match (a, self.primary) {
                (IpAddr::V4(v), _) => Some(packet::garp(vmac, *v)),
                (IpAddr::V6(v), IpAddr::V6(src)) => Some(packet::unsolicited_na(vmac, src, *v)),
                (IpAddr::V6(_), IpAddr::V4(_)) => None,
            })
            .collect()
    }

    /// A fresh status row.
    #[must_use]
    pub fn status(&self) -> VrrpRouterStatus {
        VrrpRouterStatus {
            attach: self.vr.attach.to_string(),
            device: self.device.clone(),
            vrid: self.vr.group.vrid,
            family: self.family().to_string(),
            state: VrrpState::Initialize,
            priority: self.vr.group.priority,
            effective_priority: self.vr.group.priority,
            active_address: None,
            advertisement_interval: self.vr.group.advertisement_interval,
            virtual_addresses: self.vr.addresses.clone(),
            accept_mode: self.vr.group.accept_mode,
            ..VrrpRouterStatus::default()
        }
    }
}

/// Every running virtual router's status, keyed by id.
#[derive(Clone, Default)]
pub struct Status(Arc<Mutex<BTreeMap<VrrpRouterId, VrrpRouterStatus>>>);

impl Status {
    /// Runs `f` on `id`'s row (created from `cfg` when absent).
    pub fn update(&self, cfg: &VrCfg, f: impl FnOnce(&mut VrrpRouterStatus)) {
        let mut m = self.0.lock().unwrap();
        let row = m.entry(cfg.id()).or_insert_with(|| cfg.status());
        f(row);
    }

    pub fn remove(&self, id: &VrrpRouterId) {
        self.0.lock().unwrap().remove(id);
    }

    /// Every row, in key order (attach point, vrid, family).
    #[must_use]
    pub fn rows(&self) -> Vec<VrrpRouterStatus> {
        self.0.lock().unwrap().values().cloned().collect()
    }
}

#[cfg(test)]
#[allow(
    clippy::assert_is_empty,
    reason = "machine action lists read best as empty"
)]
pub(crate) mod tests {
    use super::*;
    use nos_proto::schema::vrrp::virtual_routers;
    use nos_proto::schema::{
        Interface, InterfaceAddress, RoutingTable, Subinterface, VrrpGroup, VrrpTrackBfd,
        VrrpTrackInterface,
    };
    use nos_proto::{Config, InterfaceEvent, LinkState};

    pub(crate) fn cfg(vips: &[&str]) -> Vec<VrCfg> {
        let c = Config {
            routing_tables: vec![RoutingTable {
                name: "rt".into(),
                ..Default::default()
            }],
            interfaces: vec![Interface {
                name: "eth1".into(),
                subinterfaces: vec![Subinterface {
                    tag: 0,
                    routing_table: Some("rt".into()),
                    addresses: vec![InterfaceAddress {
                        address: "10.0.0.2/24".parse().unwrap(),
                        label: None,
                    }],
                    vrrp_groups: vec![VrrpGroup {
                        vrid: 9,
                        priority: 200,
                        preempt_delay: 5,
                        virtual_addresses: vips.iter().map(|v| v.parse().unwrap()).collect(),
                        track_interfaces: vec![VrrpTrackInterface {
                            interface: "eth2".into(),
                            decrement: 50,
                        }],
                        track_bfd: vec![VrrpTrackBfd {
                            remote_address: "10.0.0.9".parse().unwrap(),
                            profile: "f".into(),
                            decrement: 20,
                        }],
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
                ..Default::default()
            }],
            ..Default::default()
        };
        virtual_routers(&c)
            .into_iter()
            .map(|vr| VrCfg {
                primary: if vr.v6 {
                    "fe80::2".parse().unwrap()
                } else {
                    "10.0.0.2".parse().unwrap()
                },
                device: "eth1".into(),
                vr,
            })
            .collect()
    }

    #[test]
    fn params_apply_the_tracks() {
        let c = &cfg(&["10.0.0.1"])[0];
        let mut links = LinkTable::default();
        let up = BTreeSet::from(["10.0.0.9".parse().unwrap()]);
        // No link snapshot yet: interfaces are not gated.
        assert_eq!(c.params(&links, &up, None).priority, 200);
        assert_eq!(c.params(&links, &BTreeSet::new(), None).priority, 180);
        crate::link_client::apply(
            &mut links,
            InterfaceEvent::LinkSnapshot {
                observed: true,
                links: vec![LinkState {
                    name: "eth1".into(),
                    ifindex: 2,
                    admin_up: true,
                    carrier: true,
                    port_aggregate: None,
                    mirror_session: None,
                }],
            },
        );
        let p = c.params(&links, &BTreeSet::new(), None);
        assert_eq!(p.priority, 130, "eth2 absent and bfd down");
        assert!(p.preempt);
        assert_eq!(p.interval, 100);
        let t = Instant::now();
        assert_eq!(c.preempt_after(t), Some(t + Duration::from_secs(5)));
        assert_eq!(c.family(), "ipv4");
    }

    #[test]
    fn frames_and_status() {
        let all = cfg(&["10.0.0.1", "2001:db8::1"]);
        let (v4, v6) = (&all[0], &all[1]);
        let f = v4.advert_frame(200);
        let got = packet::decode(&f[14..], false).unwrap();
        assert_eq!((got.advert.vrid, got.advert.priority), (9, 200));
        assert_eq!(f[6..12], [0, 0, 0x5e, 0, 1, 9]);
        assert_eq!(v4.announce_frames().len(), 1);
        assert_eq!(v6.announce_frames()[0][..6], [0x33, 0x33, 0, 0, 0, 1]);
        assert_eq!(v6.family(), "ipv6");
        let mut odd = v6.clone();
        odd.primary = "10.0.0.2".parse().unwrap();
        assert!(odd.announce_frames().is_empty());

        let s = Status::default();
        s.update(v4, |r| r.state = VrrpState::Active);
        s.update(v6, |_| {});
        let rows = s.rows();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].state, VrrpState::Active);
        assert_eq!(rows[0].attach, "eth1.0");
        assert_eq!(rows[1].family, "ipv6");
        s.remove(&v4.id());
        assert_eq!(s.rows().len(), 1);
    }
}
