//! `nos-isisd`'s side of `nos_daemon::bfd_client` (RFC 6213): one
//! single-hop session per neighbor and address family on a circuit with a
//! `bfd-profile`, keyed by (neighbor address, interface): IPv4 from TLV 132,
//! IPv6 the link-local from TLV 232. A session `Up` opens the adjacency gate,
//! a session `Down` brings the adjacency down (`Adjacencies::bfd_session_*`).

use std::collections::BTreeSet;
use std::future::Future;
use std::net::IpAddr;

use nos_daemon::bfd_client::{Host, Target, Want};
use nos_proto::BfdDiag;
use tracing::debug;

use crate::adjacency::Event;
use crate::circuit::log_events;
use crate::instance::Instance;

impl Instance {
    /// The sessions wanted now; forgets the `Up` state of the others.
    #[must_use]
    pub fn bfd_target(&self) -> Target {
        let wants = self.bfd.lock().unwrap().clone();
        let mut target = Target::new();
        for (name, c) in self.shared.lock().unwrap().iter_mut() {
            let Some(adj) = c.adj.as_mut() else { continue };
            let Some(profile) = wants.get(name) else {
                adj.bfd_retain(&BTreeSet::new());
                continue;
            };
            let peers = adj.bfd_peers();
            adj.bfd_retain(&peers.iter().map(|(p, _)| *p).collect());
            let device = c.spec.device.clone();
            for (peer, local) in peers {
                target.insert(
                    (peer, Some(device.clone())),
                    Want {
                        profile: profile.clone(),
                        local: Some(local),
                        interface: Some(device.clone()),
                    },
                );
            }
        }
        target
    }

    /// The session to `peer` on `interface` failed: its adjacencies go down.
    pub fn bfd_down(&self, peer: IpAddr, interface: Option<&str>, diag: BfdDiag) {
        debug!(peer = %peer, diag = %diag, evt = "isis-bfd-session-down", "isis: bfd session down");
        let mut logs: Vec<(String, Vec<Event>)> = Vec::new();
        for (name, c) in self.shared.lock().unwrap().iter_mut() {
            if Some(c.spec.device.as_str()) != interface {
                continue;
            }
            if let Some(adj) = c.adj.as_mut() {
                logs.push((
                    name.clone(),
                    adj.bfd_session_down(peer, std::time::Instant::now()),
                ));
            }
        }
        for (name, events) in &logs {
            log_events(name, events);
        }
        // The circuit tasks republish their view to the engine.
        self.engine.kick();
    }

    /// The session to `peer` on `interface` is `Up`: the gate opens.
    pub fn bfd_up(&self, peer: IpAddr, interface: Option<&str>) {
        for c in self.shared.lock().unwrap().values_mut() {
            if Some(c.spec.device.as_str()) == interface
                && let Some(adj) = c.adj.as_mut()
            {
                adj.bfd_session_up(peer);
            }
        }
    }
}

impl Host for Instance {
    fn target(&self) -> impl Future<Output = Target> + Send {
        std::future::ready(self.bfd_target())
    }

    fn down(
        &self,
        peer: IpAddr,
        interface: Option<String>,
        diag: BfdDiag,
    ) -> impl Future<Output = ()> + Send {
        self.bfd_down(peer, interface.as_deref(), diag);
        std::future::ready(())
    }

    fn up(&self, peer: IpAddr, interface: Option<String>) -> impl Future<Output = ()> + Send {
        self.bfd_up(peer, interface.as_deref());
        std::future::ready(())
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::time::Instant;

    use super::*;
    use crate::adjacency::{Adjacencies, CircuitConfig};
    use crate::circuit::{CircuitShared, CircuitSpec, Stats};
    use crate::lsdb::Timers;
    use crate::packet::{IihLan, LanId, SystemId, Tlv, NLPID_IPV4};
    use nos_proto::schema::{BfdProfile, IsisNetworkType, IsisType};
    use nos_proto::IsisAdjState;

    const PEER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

    /// One LAN circuit `eth1` with one neighbor at `PEER` advertising TLV 148.
    fn instance(bfd: bool) -> Instance {
        let inst = Instance::new(Timers::default());
        let spec = CircuitSpec {
            name: "eth1".into(),
            device: "eth1".into(),
            interface: "eth1".into(),
            tag: 0,
            network: IsisNetworkType::Broadcast,
            circuit_type: IsisType::Level1,
            system_id: SystemId([0, 0, 0, 0, 0, 1]),
            areas: vec![vec![0x49, 0, 1]],
            hostname: None,
            hello_interval: [10, 10],
            hello_multiplier: 3,
            priority: [64, 64],
            metric: [10, 10],
            passive: false,
            padding: false,
            hello_auth: None,
            mt_ipv6: false,
        };
        let mut adj = Adjacencies::new(CircuitConfig {
            network: spec.network,
            circuit_type: spec.circuit_type,
            system_id: spec.system_id,
            areas: spec.areas.clone(),
            hello_interval: [10, 10],
            hello_multiplier: 3,
            priority: [64, 64],
            snpa: [2, 0, 0, 0, 0, 1],
            circuit_id: 1,
            ext_circuit_id: 2,
            hostname: None,
            mt_ipv6: false,
        });
        adj.set_addresses(vec![Ipv4Addr::new(10, 0, 0, 1)], None);
        adj.set_bfd(bfd);
        adj.on_lan_iih(
            Instant::now(),
            [2, 0, 0, 0, 0, 2],
            &IihLan {
                level: nos_proto::IsisLevel::L1,
                circuit_type: 1,
                source: SystemId([0, 0, 0, 0, 0, 2]),
                holding_time: 30,
                priority: 64,
                lan_id: LanId::default(),
                tlvs: vec![
                    Tlv::AreaAddresses(vec![vec![0x49, 0, 1]]),
                    Tlv::IsNeighbors(vec![[2, 0, 0, 0, 0, 1]]),
                    Tlv::Ipv4Addresses(vec![PEER]),
                    Tlv::BfdEnabled(vec![(0, NLPID_IPV4)]),
                ],
            },
        );
        inst.shared.lock().unwrap().insert(
            "eth1".into(),
            CircuitShared {
                spec,
                adj: Some(adj),
                stats: Stats::default(),
                up: true,
                ifindex: 2,
                mtu: 1500,
                prefixes: Vec::new(),
            },
        );
        if bfd {
            inst.bfd
                .lock()
                .unwrap()
                .insert("eth1".into(), BfdProfile::default());
        }
        inst
    }

    fn bfd_state(inst: &Instance) -> Option<&'static str> {
        let g = inst.shared.lock().unwrap();
        let adj = g["eth1"].adj.as_ref().unwrap();
        adj.neighbors().first().and_then(|(_, n)| adj.bfd_state(n))
    }

    fn state(inst: &Instance) -> Option<IsisAdjState> {
        let g = inst.shared.lock().unwrap();
        g["eth1"]
            .adj
            .as_ref()
            .unwrap()
            .neighbors()
            .first()
            .map(|(_, n)| n.state)
    }

    #[tokio::test]
    async fn one_session_per_neighbor_family_with_the_device_as_interface() {
        let inst = instance(true);
        let t = inst.target().await;
        assert_eq!(t.len(), 1);
        let want = &t[&(IpAddr::V4(PEER), Some("eth1".into()))];
        assert_eq!(want.local, Some("10.0.0.1".parse().unwrap()));
        assert_eq!(want.interface.as_deref(), Some("eth1"));
        // No profile: no session.
        assert!(instance(false).target().await.is_empty());
    }

    #[tokio::test]
    async fn up_opens_the_gate_and_a_dropped_profile_forgets_it() {
        let inst = instance(true);
        assert_eq!(state(&inst), Some(IsisAdjState::Initializing));
        assert_eq!(bfd_state(&inst), Some("waiting"));
        inst.up(IpAddr::V4(PEER), Some("eth9".into())).await;
        assert_eq!(bfd_state(&inst), Some("waiting"), "another interface");
        inst.up(IpAddr::V4(PEER), Some("eth1".into())).await;
        assert_eq!(bfd_state(&inst), Some("up"));
        // Still wanted: the state survives the poll.
        inst.target().await;
        assert_eq!(bfd_state(&inst), Some("up"));
        // The profile goes: the Up state is forgotten.
        inst.bfd.lock().unwrap().clear();
        assert!(inst.target().await.is_empty());
        assert_eq!(bfd_state(&inst), Some("waiting"));
    }

    #[tokio::test]
    async fn down_drops_the_adjacency_on_its_interface_only() {
        let inst = instance(false);
        assert_eq!(state(&inst), Some(IsisAdjState::Up));
        inst.down(IpAddr::V4(PEER), Some("eth9".into()), BfdDiag::NoDiagnostic)
            .await;
        assert_eq!(state(&inst), Some(IsisAdjState::Up));
        inst.down(
            IpAddr::V4(PEER),
            Some("eth1".into()),
            BfdDiag::ControlDetectionTimeExpired,
        )
        .await;
        assert_eq!(state(&inst), None);
    }
}
