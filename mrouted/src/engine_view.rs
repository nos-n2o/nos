//! What `show` sees of an `Engine`: the `nos_proto::mroute` reply types.

use nos_proto::mroute::{
    FilterMode, MembershipEntry, MrouteEntry, MrouteKind, MulticastInterfaceState, PimBsrState,
    PimNeighborEntry, PimRpEntry, PimRpHash, RpSource,
};

use super::{
    family_of, membership, params, Engine, Family, Instant, IpAddr, Key, Membership, Neighbors,
    RegisterState, VifId,
};
use crate::pim::rp::RpOrigin;

fn left(now: Instant, t: Instant) -> u64 {
    t.saturating_duration_since(now).as_secs()
}

impl Engine {
    fn vif_name(f: &Family, v: VifId) -> String {
        f.links.values().find(|l| l.vif == v).map_or_else(
            || {
                if f.v6 {
                    "pim6reg".into()
                } else {
                    "pimreg".into()
                }
            },
            |l| l.device.clone(),
        )
    }

    /// Every `(S,G)` kernel entry and every `(*,G)` join state.
    pub fn mroutes(&self, now: Instant) -> Vec<MrouteEntry> {
        let mut out = Vec::new();
        for f in &self.fams {
            for ((s, g), fl) in &f.flows {
                let m = fl.installed.as_ref();
                out.push(MrouteEntry {
                    table: self.table.clone(),
                    source: Some(*s),
                    group: *g,
                    kind: MrouteKind::Sg,
                    iif: m.map(|m| Self::vif_name(f, m.iif)),
                    oifs: m.map_or_default(|m| {
                        m.oifs.iter().map(|(v, _)| Self::vif_name(f, *v)).collect()
                    }),
                    rp: self.rp_of(*g),
                    rpf_neighbor: self.rpf.get(s).cloned().flatten().and_then(|r| r.neighbor),
                    spt: fl.spt,
                    register: fl.register.map_or("none", RegisterState::name).to_string(),
                    packets: fl.packets,
                    bytes: fl.bytes,
                    wrong_if: fl.wrong,
                    uptime_secs: now.duration_since(fl.created).as_secs(),
                });
            }
            for k in f.tree.keys() {
                if let Key::StarG(g) = k {
                    let rp = self.rp_of(g);
                    let r = rp.and_then(|a| self.rpf.get(&a).cloned().flatten());
                    out.push(MrouteEntry {
                        table: self.table.clone(),
                        source: None,
                        group: g,
                        kind: MrouteKind::StarG,
                        iif: r.as_ref().map(|r| r.link.clone()),
                        oifs: f
                            .tree
                            .links(k)
                            .iter()
                            .filter_map(|i| f.links.get(i))
                            .map(|l| l.device.clone())
                            .collect(),
                        rp,
                        rpf_neighbor: r.and_then(|r| r.neighbor),
                        spt: false,
                        register: "none".into(),
                        packets: 0,
                        bytes: 0,
                        wrong_if: 0,
                        uptime_secs: 0,
                    });
                }
            }
        }
        out
    }

    /// Every IGMP/MLD group.
    pub fn membership(&self, now: Instant) -> Vec<MembershipEntry> {
        let mut out = Vec::new();
        for f in &self.fams {
            for l in f.links.values() {
                let Some(m) = &l.membership else { continue };
                for v in m.groups(now) {
                    out.push(MembershipEntry {
                        table: self.table.clone(),
                        interface: l.device.clone(),
                        group: v.group,
                        mode: match v.mode {
                            membership::FilterMode::Include => FilterMode::Include,
                            membership::FilterMode::Exclude => FilterMode::Exclude,
                        },
                        sources: v.sources.clone(),
                        version: v.version,
                        last_reporter: v.last_reporter,
                        expires_secs: v.expires.as_secs(),
                    });
                }
            }
        }
        out
    }

    /// Every multicast link and family.
    pub fn interfaces(&self, now: Instant) -> Vec<MulticastInterfaceState> {
        let mut out = Vec::new();
        for f in &self.fams {
            for l in f.links.values() {
                if l.own.is_none() {
                    continue;
                }
                let m = l.membership.as_ref();
                out.push(MulticastInterfaceState {
                    table: self.table.clone(),
                    interface: l.device.clone(),
                    ipv6: f.v6,
                    vif: l.vif,
                    membership: m.is_some(),
                    version: m.map_or(0, |_| params(&l.cfg, f.v6).version),
                    querier: m.is_some_and(Membership::is_querier),
                    querier_address: m.and_then(Membership::querier_address),
                    pim: l.pim.is_some(),
                    dr: l.pim.as_ref().map(Neighbors::dr),
                    is_dr: l.pim.as_ref().is_some_and(Neighbors::is_dr),
                    neighbors: l
                        .pim
                        .as_ref()
                        .map_or(0, |n| u32::try_from(n.list().len()).unwrap_or(u32::MAX)),
                    groups: m.map_or(0, |m| {
                        u32::try_from(m.groups(now).len()).unwrap_or(u32::MAX)
                    }),
                    ssm_ignored: m.map_or(0, Membership::ssm_ignored),
                });
            }
        }
        out
    }

    /// Every PIM neighbor.
    pub fn neighbors(&self, now: Instant) -> Vec<PimNeighborEntry> {
        let mut out = Vec::new();
        for f in &self.fams {
            for l in f.links.values() {
                let Some(n) = &l.pim else { continue };
                for nb in n.list() {
                    out.push(PimNeighborEntry {
                        table: self.table.clone(),
                        interface: l.device.clone(),
                        address: nb.address,
                        dr_priority: nb.dr_priority,
                        generation_id: nb.generation_id,
                        dr: n.dr() == nb.address,
                        uptime_secs: now.duration_since(nb.first_seen).as_secs(),
                        expires_secs: left(now, nb.expires),
                    });
                }
            }
        }
        out
    }

    /// The RP-Set.
    pub fn rp_set(&self, now: Instant) -> Vec<PimRpEntry> {
        let mut out = Vec::new();
        for f in &self.fams {
            for e in f.rp.entries() {
                let (source, r#override, expires_secs) = match e.origin {
                    RpOrigin::Static { override_bsr } => (RpSource::Static, override_bsr, 0),
                    RpOrigin::Bsr { expires } => (RpSource::Bsr, false, left(now, expires)),
                };
                let set = self.routing.anycast(e.rp);
                out.push(PimRpEntry {
                    table: self.table.clone(),
                    groups: e.range,
                    rp: e.rp,
                    priority: e.priority,
                    source,
                    r#override,
                    expires_secs,
                    anycast_self: set.map(|a| a.self_address),
                    anycast_peers: set.map_or_default(|a| a.peers.clone()),
                });
            }
        }
        out
    }

    /// The RP of one group.
    pub fn rp_hash(&self, group: IpAddr) -> PimRpHash {
        let ssm = self.routing.is_ssm(group);
        let hit = if ssm {
            None
        } else {
            self.fams[family_of(group)].rp.rp_for(group)
        };
        PimRpHash {
            table: self.table.clone(),
            group,
            rp: hit.as_ref().map(|h| h.0),
            source: hit.map(|h| if h.1 { RpSource::Static } else { RpSource::Bsr }),
            ssm,
        }
    }

    /// BSR state per family with PIM.
    pub fn bsr(&self, now: Instant) -> Vec<PimBsrState> {
        self.fams
            .iter()
            .filter_map(|f| {
                let b = f.bsr.as_ref()?;
                let e = b.elected();
                Some(PimBsrState {
                    table: self.table.clone(),
                    ipv6: f.v6,
                    bsr: e.map(|e| e.0),
                    priority: e.map_or(0, |e| e.1),
                    hash_mask_len: e.map_or(0, |e| e.2),
                    elected: b.is_elected(),
                    candidate: self
                        .routing
                        .bsr_candidates
                        .iter()
                        .any(|c| c.address.is_ipv6() == f.v6),
                    expires_secs: b.expires_in(now).as_secs(),
                })
            })
            .collect()
    }
}
