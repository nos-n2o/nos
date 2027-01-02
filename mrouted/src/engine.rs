//! The multicast routing of one table, both families (pure): IGMP/MLD per
//! link, PIM neighbors, join state, RP-Set/BSR, Register, the SPT switch, and
//! the kernel MFC entries they add up to. `table.rs` feeds it inputs and
//! executes its outputs; nothing here touches a socket, so every rule is
//! unit-tested (`engine_tests.rs`).
//!
//! The one place that turns state into kernel entries is [`Family::desired`]:
//! iif from RPF (source tree) or RPF(RP)/the register VIF (shared tree), oifs
//! from local membership and PIM joins, minus the iif.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use ipnet::IpNet;
use nos_mroute::{Mfc, Upcall, UpcallKind, VifId, MAX_VIFS};
use nos_proto::mroute::InterestEntry;
use nos_proto::{AnycastRp, MulticastInterface, MulticastRouting, SptThreshold};
use tracing::{debug, info, warn};

use crate::membership::{self, Membership, Message, Params};
use crate::pim::bsr::{Bsr, BsrAction, Candidate};
use crate::pim::codec::{
    self, CandidateRpAdv, EncodedSource, Hello, JoinPrune, JpGroup, PimMessage, Register,
    RegisterStop,
};
use crate::pim::neighbor::{NeighborEvent, Neighbors};
use crate::pim::rp::RpSet;
use crate::rpf::Rpf;
use crate::tree::{Key, Tree};
use crate::{igmp, mld};

/// A flow with no packet for this long is removed (a paused stream comes
/// back through `NOCACHE`). ponytail: fixed, below RFC 7761's 210 s
/// Keepalive so an idle entry leaves in an operator's time; configurable if
/// anyone needs the RFC value.
pub const FLOW_IDLE: Duration = Duration::from_secs(30);
/// How often the flows' kernel counters are read.
pub const COUNTER_PERIOD: Duration = Duration::from_secs(10);
/// Register-Stop probe time (4.4.1, `Register_Probe_Time`).
pub const REGISTER_PROBE: Duration = Duration::from_secs(5);
/// At most one "wrong Anycast-RP Register" warning per this time.
pub const ANYCAST_WARN: Duration = Duration::from_secs(60);
/// PIM link MTU assumed for Bootstrap fragmentation.
const PIM_MTU: usize = 1500;

/// One multicast link of the table, as the shell found it in the kernel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkInfo {
    /// Kernel device.
    pub device: String,
    /// Its ifindex.
    pub ifindex: u32,
    /// Its addresses (the IPv6 link-local included).
    pub addrs: Vec<IpNet>,
    /// Its settings.
    pub cfg: MulticastInterface,
    /// The broadcast domain whose SVI this is (OISM interest is per domain).
    pub domain: Option<String>,
    /// It is the table's OISM Supplementary Broadcast Domain (RFC 9625).
    pub sbd: bool,
}

/// Something the shell hands the engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    /// The full set of links (on start and on every change).
    Links(Vec<LinkInfo>),
    /// The table's `multicast-routing` section.
    Routing(MulticastRouting),
    /// Every address configured in the table, links without multicast (the
    /// loopback) included.
    Locals(BTreeSet<IpAddr>),
    /// An IGMP packet (IPv4, IP header included) or MLD message (IPv6).
    Membership {
        /// IPv6.
        v6: bool,
        /// Arrival link.
        ifindex: u32,
        /// IP source.
        source: IpAddr,
        /// The bytes.
        data: Vec<u8>,
    },
    /// A PIM packet (IPv4: IP header included; IPv6: the message).
    Pim {
        /// IPv6.
        v6: bool,
        /// Arrival link (0: unknown).
        ifindex: u32,
        /// IP source.
        source: IpAddr,
        /// IP destination.
        destination: Option<IpAddr>,
        /// TTL or hop limit it arrived with.
        ttl: u8,
        /// The bytes.
        data: Vec<u8>,
    },
    /// A kernel upcall.
    Upcall(Upcall),
    /// The answer to an `Output::Lookup`.
    Rpf {
        /// The address looked up.
        addr: IpAddr,
        /// Its RPF; `None`: unreachable.
        rpf: Option<Rpf>,
    },
    /// `nos-ribd` says routes changed: every RPF is looked up again.
    RoutesChanged,
    /// The answer to `Output::ReadCounters` (`None`: entry gone).
    Counters {
        /// Source.
        source: IpAddr,
        /// Group.
        group: IpAddr,
        /// Packets, bytes, wrong-interface packets.
        counts: Option<(u64, u64, u64)>,
    },
    /// OISM (RFC 9625): the flows remote PEs want out of `domain`'s SVI
    /// (`nos-fdbd`'s `PushInterest`), replacing the last set.
    Interest {
        /// Broadcast domain.
        domain: String,
        /// Wanted flows.
        interest: BTreeSet<InterestEntry>,
    },
    /// OISM PEG (RFC 9625 section 6.1.4): this PE is (or stops being) the
    /// PEG DR of `domain`.
    GatewayDr {
        /// Broadcast domain.
        domain: String,
        /// PEG DR.
        dr: bool,
    },
    /// OISM IPMG (RFC 9625 section 5.2.1): the sources behind non-OISM PEs
    /// on `domain` (`nos-fdbd`'s `PushRelaySources`), replacing the last set.
    RelaySources {
        /// Broadcast domain.
        domain: String,
        /// The sources.
        sources: BTreeSet<IpAddr>,
    },
}

/// Something the engine asks the shell to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    /// Add a VIF (`ifindex` `None`: the register VIF).
    AddVif {
        /// IPv6.
        v6: bool,
        /// VIF.
        vif: VifId,
        /// Link; `None` for the register VIF.
        ifindex: Option<u32>,
        /// TTL threshold.
        threshold: u8,
    },
    /// Remove a VIF.
    DelVif {
        /// IPv6.
        v6: bool,
        /// VIF.
        vif: VifId,
        /// Link; `None` for the register VIF.
        ifindex: Option<u32>,
    },
    /// Join a group on the MRT socket (IGMPv3/MLDv2 report groups).
    JoinGroup {
        /// Link.
        ifindex: u32,
        /// Group.
        group: IpAddr,
    },
    /// Join All-PIM-Routers on the PIM socket.
    JoinPim {
        /// IPv6.
        v6: bool,
        /// Link.
        ifindex: u32,
    },
    /// Add or overwrite an MFC entry.
    AddMfc(Mfc),
    /// Delete an MFC entry.
    DelMfc {
        /// Source.
        source: IpAddr,
        /// Group.
        group: IpAddr,
        /// Its iif.
        iif: VifId,
    },
    /// Send an IGMP/MLD message.
    SendMembership {
        /// Link.
        ifindex: u32,
        /// Destination.
        dst: IpAddr,
        /// The message.
        data: Vec<u8>,
    },
    /// Send a PIM message (multicast out of `ifindex`, or unicast when 0).
    SendPim {
        /// Link; 0 for unicast.
        ifindex: u32,
        /// Destination.
        dst: IpAddr,
        /// The message.
        data: Vec<u8>,
    },
    /// Send a unicast PIM message from a given address.
    SendPimFrom {
        /// One of our addresses.
        source: IpAddr,
        /// TTL or hop limit; `None`: the system default.
        ttl: Option<u8>,
        /// Destination.
        dst: IpAddr,
        /// The message.
        data: Vec<u8>,
    },
    /// Look up the RPF of an address (answer: `Input::Rpf`).
    Lookup(IpAddr),
    /// Read an entry's counters (answer: `Input::Counters`).
    ReadCounters {
        /// Source.
        source: IpAddr,
        /// Group.
        group: IpAddr,
    },
    /// Enslave the family's register device to the VRF.
    EnslaveRegister {
        /// IPv6.
        v6: bool,
    },
}

/// Register state of a first-hop DR for one flow (4.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterState {
    /// Registering: the register VIF is an oif.
    Join,
    /// Register-Stop heard: suppressed until the timer.
    Prune(Instant),
    /// Probing with a Null-Register until the timer.
    JoinPending(Instant),
}

impl RegisterState {
    fn name(self) -> &'static str {
        match self {
            Self::Join => "join",
            Self::Prune(_) => "prune",
            Self::JoinPending(_) => "join-pending",
        }
    }
}

/// One kernel `(S,G)` entry and what the engine knows about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flow {
    /// The installed entry (`None` until the iif is known).
    pub installed: Option<Mfc>,
    /// The SPT bit (4.1.3): the flow arrives on the source tree.
    pub spt: bool,
    /// When the flow was first seen.
    pub created: Instant,
    /// Last packet counter read and when it last moved.
    pub packets: u64,
    /// Bytes counter.
    pub bytes: u64,
    /// Wrong-interface counter.
    pub wrong: u64,
    /// When `packets` last moved.
    pub active: Instant,
    /// First-hop DR register state (`None`: not registering).
    pub register: Option<RegisterState>,
    /// The RP saw Registers for it (RP side): it joins toward the source.
    pub registered_at_rp: bool,
    /// The VIF of the first packet (`NOCACHE`): the iif until the RPF
    /// lookup answers, so the kernel's 3-packet unresolved queue never
    /// overflows while it runs.
    pub arrival: Option<VifId>,
}

impl Flow {
    fn new(now: Instant) -> Self {
        Self {
            installed: None,
            spt: false,
            created: now,
            packets: 0,
            bytes: 0,
            wrong: 0,
            active: now,
            register: None,
            registered_at_rp: false,
            arrival: None,
        }
    }
}

/// Per-link state of one family.
#[derive(Debug)]
pub struct Link {
    /// Kernel device.
    pub device: String,
    /// VIF.
    pub vif: VifId,
    /// Addresses of this family.
    pub prefixes: Vec<IpNet>,
    /// Our address on the link (IPv6: the link-local).
    pub own: Option<IpAddr>,
    /// Settings.
    pub cfg: MulticastInterface,
    /// IGMP/MLD router side.
    pub membership: Option<Membership>,
    /// PIM neighbors (`None`: no PIM here).
    pub pim: Option<Neighbors>,
    /// Next Hello.
    pub next_hello: Instant,
    /// Our Generation ID.
    pub gen_id: u32,
    /// Its broadcast domain, see `LinkInfo::domain`.
    pub domain: Option<String>,
    /// The OISM SBD.
    pub sbd: bool,
}

/// Upstream join state we last sent, per key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Up {
    /// `(*,G)` join toward the RP.
    StarG(IpAddr),
    /// `(S,G)` join toward the source.
    Sg(IpAddr, IpAddr),
    /// `(S,G,rpt)` prune toward the RP.
    SgRpt(IpAddr, IpAddr),
}

/// Where an upstream message goes: link, neighbor, and for `(*,G)` the RP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Target {
    /// Link ifindex.
    pub ifindex: u32,
    /// Upstream neighbor.
    pub neighbor: IpAddr,
    /// The RP (for `(*,G)`/`(S,G,rpt)`).
    pub rp: Option<IpAddr>,
}

/// Everything of one family (IPv4 or IPv6) in the table.
#[derive(Debug)]
pub struct Family {
    /// IPv6.
    pub v6: bool,
    /// Links by ifindex.
    pub links: BTreeMap<u32, Link>,
    /// `Input::Locals` of this family.
    pub locals: BTreeSet<IpAddr>,
    /// The register VIF, while PIM runs here.
    pub register_vif: Option<VifId>,
    /// Kernel entries by `(S,G)`.
    pub flows: BTreeMap<(IpAddr, IpAddr), Flow>,
    /// Downstream join state.
    pub tree: Tree,
    /// Upstream state we last sent.
    pub upstream: BTreeMap<Up, Target>,
    /// Next periodic Join/Prune.
    pub next_jp: Instant,
    /// RP-Set.
    pub rp: RpSet,
    /// BSR machine (with PIM).
    pub bsr: Option<Bsr>,
    /// A Bootstrap message waiting for the RPF of its BSR.
    pub pending_bsm: Option<(u32, IpAddr, codec::Bootstrap)>,
}

/// The whole table.
#[derive(Debug)]
pub struct Engine {
    /// Table name.
    pub table: String,
    /// Its `multicast-routing`.
    pub routing: MulticastRouting,
    /// IPv4 and IPv6.
    pub fams: [Family; 2],
    /// RPF answers by address (`None`: unreachable).
    pub rpf: HashMap<IpAddr, Option<Rpf>>,
    /// Lookups asked and not answered yet.
    pending: BTreeSet<IpAddr>,
    /// Next counter read.
    next_counters: Instant,
    /// A seed for Generation IDs.
    seed: u32,
    /// When the next "wrong Anycast-RP Register" warning may come.
    anycast_warn: Instant,
    /// OISM remote interest by domain (`Input::Interest`).
    pub remote: BTreeMap<String, BTreeSet<InterestEntry>>,
    /// OISM domains this PE is PEG DR of (`Input::GatewayDr`).
    pub gateway_dr: BTreeSet<String>,
    /// OISM IPMG: sources behind non-OISM PEs, by domain
    /// (`Input::RelaySources`); never routed into the SBD.
    pub relayed: BTreeMap<String, BTreeSet<IpAddr>>,
    /// The table task's input queue, for the IPC server's pushes (set by
    /// `reconcile`; never used by the engine itself).
    pub feed: Option<tokio::sync::mpsc::Sender<Input>>,
}

fn family_of(a: IpAddr) -> usize {
    usize::from(a.is_ipv6())
}

fn is_link_local(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(v) => v.octets()[..3] == [224, 0, 0],
        IpAddr::V6(v) => v.is_multicast() && (v.segments()[0] & 0x000f) <= 2,
    }
}

fn secs(d: Option<u16>, default: u64) -> Duration {
    Duration::from_secs(d.map_or(default, u64::from))
}

/// Membership parameters of a link from its settings.
#[must_use]
pub fn params(cfg: &MulticastInterface, v6: bool) -> Params {
    Params {
        ipv6: v6,
        version: if v6 {
            cfg.mld_version.unwrap_or(2)
        } else {
            cfg.igmp_version.unwrap_or(3)
        },
        robustness: cfg.robustness.unwrap_or(2),
        query_interval: secs(cfg.query_interval, 125),
        query_response: secs(cfg.query_response, 10),
        last_member_query: Duration::from_millis(cfg.last_member_query.map_or(1000, u64::from)),
    }
}

fn jp_interval(cfg: &MulticastInterface) -> Duration {
    secs(cfg.pim.join_prune_interval, 60)
}

fn hello_interval(cfg: &MulticastInterface) -> Duration {
    secs(cfg.pim.hello_interval, 30)
}

impl Family {
    fn new(v6: bool, now: Instant) -> Self {
        Self {
            v6,
            links: BTreeMap::new(),
            locals: BTreeSet::new(),
            register_vif: None,
            flows: BTreeMap::new(),
            tree: Tree::default(),
            upstream: BTreeMap::new(),
            next_jp: now,
            rp: RpSet::new(),
            bsr: None,
            pending_bsm: None,
        }
    }

    fn pim_on(&self) -> bool {
        self.links.values().any(|l| l.pim.is_some())
    }

    fn link_by_device(&self, dev: &str) -> Option<u32> {
        self.links
            .iter()
            .find(|(_, l)| l.device == dev)
            .map(|(i, _)| *i)
    }

    /// Whether `a` is one of our addresses.
    fn is_ours(&self, a: IpAddr) -> bool {
        self.locals.contains(&a)
            || self
                .links
                .values()
                .any(|l| l.prefixes.iter().any(|p| p.addr() == a))
    }

    /// Links whose local members want `(s, g)` and on which we forward for
    /// them: no PIM there, or we are its DR (4.1.6 `local_receiver_include`).
    fn local(&self, s: IpAddr, g: IpAddr) -> BTreeSet<u32> {
        self.links
            .iter()
            .filter(|(_, l)| {
                l.membership.as_ref().is_some_and(|m| m.wants(g, s))
                    && l.pim.as_ref().is_none_or(Neighbors::is_dr)
            })
            .map(|(i, _)| *i)
            .collect()
    }

    /// Links with local `(*,G)` interest (EXCLUDE mode) on which we are DR.
    fn local_star(&self, g: IpAddr, now: Instant) -> BTreeSet<u32> {
        self.links
            .iter()
            .filter(|(_, l)| {
                l.pim.as_ref().is_none_or(Neighbors::is_dr)
                    && l.membership.as_ref().is_some_and(|m| {
                        m.groups(now)
                            .iter()
                            .any(|v| v.group == g && v.mode == membership::FilterMode::Exclude)
                    })
            })
            .map(|(i, _)| *i)
            .collect()
    }

    /// Links with local `(S,G)` INCLUDE interest on which we are DR.
    fn local_sources(&self, now: Instant) -> BTreeSet<(IpAddr, IpAddr)> {
        let mut out = BTreeSet::new();
        for l in self.links.values() {
            if !l.pim.as_ref().is_none_or(Neighbors::is_dr) {
                continue;
            }
            if let Some(m) = &l.membership {
                for v in m.groups(now) {
                    if v.mode == membership::FilterMode::Include {
                        out.extend(v.sources.iter().map(|s| (*s, v.group)));
                    }
                }
            }
        }
        out
    }
}

impl Engine {
    /// A table with no link yet.
    #[must_use]
    pub fn new(table: String, now: Instant, seed: u32) -> Self {
        Self {
            table,
            routing: MulticastRouting::default(),
            fams: [Family::new(false, now), Family::new(true, now)],
            rpf: HashMap::new(),
            pending: BTreeSet::new(),
            next_counters: now + COUNTER_PERIOD,
            seed,
            anycast_warn: now,
            remote: BTreeMap::new(),
            gateway_dr: BTreeSet::new(),
            relayed: BTreeMap::new(),
            feed: None,
        }
    }

    /// Handles one input.
    pub fn handle(&mut self, now: Instant, input: Input) -> Vec<Output> {
        let mut out = Vec::new();
        match input {
            Input::Links(links) => self.set_links(now, &links, &mut out),
            Input::Routing(r) => self.set_routing(now, r, &mut out),
            Input::Locals(a) => {
                for f in &mut self.fams {
                    f.locals = a.iter().copied().filter(|x| x.is_ipv6() == f.v6).collect();
                }
                self.recompute(now, &mut out);
            }
            Input::Membership {
                v6,
                ifindex,
                source,
                data,
            } => self.on_membership(now, v6, ifindex, source, &data, &mut out),
            Input::Pim {
                v6,
                ifindex,
                source,
                destination,
                ttl,
                data,
            } => self.on_pim(
                now,
                v6,
                ifindex,
                (source, destination, ttl),
                &data,
                &mut out,
            ),
            Input::Upcall(u) => self.on_upcall(now, &u, &mut out),
            Input::Rpf { addr, rpf } => {
                self.pending.remove(&addr);
                if self.rpf.get(&addr) != Some(&rpf) {
                    debug!(table = %self.table, %addr, ?rpf, "rpf changed");
                    self.rpf.insert(addr, rpf);
                    self.recompute(now, &mut out);
                }
                self.replay_bsm(now, addr, &mut out);
            }
            Input::RoutesChanged => {
                let addrs: Vec<IpAddr> = self.rpf.keys().copied().collect();
                for a in addrs {
                    if self.pending.insert(a) {
                        out.push(Output::Lookup(a));
                    }
                }
            }
            Input::Counters {
                source,
                group,
                counts,
            } => self.on_counters(now, source, group, counts, &mut out),
            Input::Interest { domain, interest } => {
                let old = if interest.is_empty() {
                    self.remote.remove(&domain)
                } else {
                    self.remote.insert(domain.clone(), interest.clone())
                };
                if old.as_ref() != Some(&interest) && !(old.is_none() && interest.is_empty()) {
                    let flows: Vec<String> = interest.iter().map(fmt_interest).collect();
                    info!(table = %self.table, domain = %domain, flows = %flows.join(","), evt = "oism-remote-interest-changed", "oism remote interest changed");
                    self.recompute(now, &mut out);
                }
            }
            Input::GatewayDr { domain, dr } => {
                let changed = if dr {
                    self.gateway_dr.insert(domain.clone())
                } else {
                    self.gateway_dr.remove(&domain)
                };
                if changed {
                    info!(table = %self.table, domain = %domain, dr, evt = "oism-peg-dr-changed", "oism peg dr changed");
                    self.recompute(now, &mut out);
                }
            }
            Input::RelaySources { domain, sources } => {
                let old = if sources.is_empty() {
                    self.relayed.remove(&domain)
                } else {
                    self.relayed.insert(domain.clone(), sources.clone())
                };
                if old.unwrap_or_default() != sources {
                    let list: Vec<String> = sources.iter().map(ToString::to_string).collect();
                    info!(table = %self.table, domain = %domain, sources = %list.join(","), evt = "oism-relayed-sources-changed", "oism relayed sources changed");
                    self.recompute(now, &mut out);
                }
            }
        }
        out
    }

    /// The RPF of `a`, asking for it once when unknown.
    fn rpf_of(&mut self, a: IpAddr, out: &mut Vec<Output>) -> Option<Rpf> {
        if let Some(r) = self.rpf.get(&a) {
            r.clone()
        } else {
            if self.pending.insert(a) {
                out.push(Output::Lookup(a));
            }
            None
        }
    }

    fn set_routing(&mut self, now: Instant, r: MulticastRouting, out: &mut Vec<Output>) {
        self.routing = r;
        let statics: Vec<(IpAddr, Vec<IpNet>, bool)> = self
            .routing
            .rp
            .iter()
            .map(|e| (e.address, e.groups.clone(), e.r#override))
            .collect();
        for f in &mut self.fams {
            f.rp.set_static(
                statics
                    .iter()
                    .filter(|e| e.0.is_ipv6() == f.v6)
                    .cloned()
                    .collect(),
            );
        }
        self.reconfigure_bsr(now);
        self.recompute(now, out);
    }

    fn reconfigure_bsr(&mut self, now: Instant) {
        let period = secs(None, 60);
        for i in 0..2 {
            let v6 = i == 1;
            let pim = self.fams[i].pim_on();
            let cand = self
                .routing
                .bsr_candidates
                .iter()
                .find(|c| c.address.is_ipv6() == v6)
                .map(|c| Candidate {
                    address: c.address,
                    priority: c
                        .priority
                        .unwrap_or(nos_proto::schema::multicast::BSR_PRIORITY_DEFAULT),
                    hash_mask_len: c.hash_mask_len.unwrap_or(if v6 { 126 } else { 30 }),
                });
            let rp = self
                .routing
                .rp_candidates
                .iter()
                .find(|c| c.address.is_ipv6() == v6);
            let adv_period = rp.map_or(period, |c| secs(c.adv_period, 60));
            let rp_adv = rp.map(|c| CandidateRpAdv {
                priority: c
                    .priority
                    .unwrap_or(nos_proto::schema::multicast::RP_PRIORITY_DEFAULT),
                holdtime: u16::try_from(adv_period.as_secs() * 5 / 2).unwrap_or(u16::MAX),
                rp: c.address,
                groups: c.groups.clone(),
            });
            let f = &mut self.fams[i];
            if !pim {
                f.bsr = None;
            } else if let Some(b) = &mut f.bsr {
                b.reconfigure(now, cand, rp_adv, adv_period);
            } else {
                f.bsr = Some(Bsr::new(now, cand, rp_adv, adv_period, PIM_MTU));
            }
        }
    }

    fn set_links(&mut self, now: Instant, links: &[LinkInfo], out: &mut Vec<Output>) {
        for i in 0..2 {
            let v6 = i == 1;
            let wanted: BTreeMap<u32, &LinkInfo> = links.iter().map(|l| (l.ifindex, l)).collect();
            let gone: Vec<u32> = self.fams[i]
                .links
                .keys()
                .filter(|k| !wanted.contains_key(k))
                .copied()
                .collect();
            for k in gone {
                self.remove_link(i, k, out);
            }
            for l in links {
                self.upsert_link(now, i, l, out);
            }
            let pim = self.fams[i].pim_on();
            let f = &mut self.fams[i];
            match (pim, f.register_vif) {
                (true, None) => {
                    if let Some(vif) = free_vif(f) {
                        f.register_vif = Some(vif);
                        out.push(Output::AddVif {
                            v6,
                            vif,
                            ifindex: None,
                            threshold: 1,
                        });
                        out.push(Output::EnslaveRegister { v6 });
                    }
                }
                (false, Some(vif)) => {
                    f.register_vif = None;
                    out.push(Output::DelVif {
                        v6,
                        vif,
                        ifindex: None,
                    });
                }
                _ => {}
            }
        }
        self.reconfigure_bsr(now);
        self.recompute(now, out);
    }

    fn remove_link(&mut self, i: usize, ifindex: u32, out: &mut Vec<Output>) {
        let f = &mut self.fams[i];
        if let Some(l) = f.links.remove(&ifindex) {
            info!(table = %self.table, interface = %l.device, ipv6 = f.v6, "multicast link removed");
            out.push(Output::DelVif {
                v6: f.v6,
                vif: l.vif,
                ifindex: Some(ifindex),
            });
            f.tree.remove_link(ifindex);
        }
    }

    #[allow(clippy::many_single_char_names, reason = "RFC 7761 names: S, G, I")]
    fn upsert_link(&mut self, now: Instant, i: usize, l: &LinkInfo, out: &mut Vec<Output>) {
        let v6 = i == 1;
        let prefixes: Vec<IpNet> = l
            .addrs
            .iter()
            .filter(|p| p.addr().is_ipv6() == v6)
            .copied()
            .collect();
        let own = if v6 {
            prefixes
                .iter()
                .map(IpNet::addr)
                .find(|a| matches!(a, IpAddr::V6(v) if v.segments()[0] & 0xffc0 == 0xfe80))
        } else {
            prefixes.first().map(IpNet::addr)
        };
        let wants_membership = if v6 { l.cfg.mld } else { l.cfg.igmp };
        let seed = self.seed;
        let f = &mut self.fams[i];
        if !f.links.contains_key(&l.ifindex) {
            let Some(vif) = free_vif(f) else {
                warn!(table = %self.table, interface = %l.device, "no free VIF (32 per table)");
                return;
            };
            out.push(Output::AddVif {
                v6,
                vif,
                ifindex: Some(l.ifindex),
                threshold: l.cfg.ttl_threshold.unwrap_or(1),
            });
            if v6 {
                for g in [
                    nos_mroute::MLDV2_REPORTS,
                    "ff02::2".parse().expect("constant"),
                ] {
                    out.push(Output::JoinGroup {
                        ifindex: l.ifindex,
                        group: IpAddr::V6(g),
                    });
                }
            } else {
                for g in [
                    nos_mroute::IGMPV3_REPORTS,
                    std::net::Ipv4Addr::new(224, 0, 0, 2),
                ] {
                    out.push(Output::JoinGroup {
                        ifindex: l.ifindex,
                        group: IpAddr::V4(g),
                    });
                }
            }
            info!(table = %self.table, interface = %l.device, ipv6 = v6, vif, "multicast link added");
            f.links.insert(
                l.ifindex,
                Link {
                    device: l.device.clone(),
                    vif,
                    prefixes: Vec::new(),
                    own: None,
                    cfg: MulticastInterface::default(),
                    membership: None,
                    pim: None,
                    next_hello: now,
                    gen_id: seed ^ l.ifindex.rotate_left(16),
                    domain: None,
                    sbd: false,
                },
            );
        }
        let link = f.links.get_mut(&l.ifindex).expect("inserted above");
        link.device.clone_from(&l.device);
        link.prefixes = prefixes;
        link.own = own;
        link.cfg = l.cfg.clone();
        link.domain.clone_from(&l.domain);
        link.sbd = l.sbd;
        match (&mut link.membership, wants_membership, own) {
            (None, true, Some(a)) => {
                link.membership = Some(Membership::new(params(&l.cfg, v6), a, now));
            }
            (Some(m), true, Some(a)) => {
                m.set_params(params(&l.cfg, v6));
                m.set_own_address(a);
            }
            (Some(_), _, _) => link.membership = None,
            (None, _, _) => {}
        }
        let prio = l.cfg.pim.dr_priority.unwrap_or(1);
        match (&mut link.pim, l.cfg.pim.enabled, own) {
            (None, true, Some(a)) => {
                link.pim = Some(Neighbors::new(a, prio));
                link.next_hello = now;
                out.push(Output::JoinPim {
                    v6,
                    ifindex: l.ifindex,
                });
            }
            (Some(n), true, Some(a)) => n.set_own(a, prio),
            (Some(_), _, _) => {
                link.pim = None;
                f.tree.remove_link(l.ifindex);
            }
            (None, _, _) => {}
        }
    }

    fn on_membership(
        &mut self,
        now: Instant,
        v6: bool,
        ifindex: u32,
        source: IpAddr,
        data: &[u8],
        out: &mut Vec<Output>,
    ) {
        let msg = if v6 {
            mld::decode(data)
        } else {
            match igmp::strip_ip_header(data) {
                Some((m, ..)) => igmp::decode(m),
                None => return,
            }
        };
        let Ok(msg) = msg else {
            debug!(table = %self.table, ifindex, "undecodable igmp/mld message");
            return;
        };
        let routing = self.routing.clone();
        let i = usize::from(v6);
        let Some(link) = self.fams[i].links.get_mut(&ifindex) else {
            return;
        };
        let Some(m) = &mut link.membership else {
            return;
        };
        if link.own == Some(source) {
            return;
        }
        let actions = match &msg {
            Message::Query(q) => {
                m.on_query(now, source, q);
                Vec::new()
            }
            Message::Report(r) => m.on_report(now, source, r, &|g| {
                routing.is_ssm(g).then(|| routing.mapped_sources(g))
            }),
        };
        let proto = if v6 { "mld" } else { "igmp" };
        if let Message::Report(r) = &msg {
            info!(
                table = %self.table, interface = %link.device, from = %source,
                report = ?r, "{proto} membership report"
            );
        }
        let device = link.device.clone();
        self.membership_actions(now, i, ifindex, &device, actions, out);
    }

    fn membership_actions(
        &mut self,
        now: Instant,
        i: usize,
        ifindex: u32,
        device: &str,
        actions: Vec<membership::Action>,
        out: &mut Vec<Output>,
    ) {
        let v6 = i == 1;
        let mut changed = false;
        for a in actions {
            match a {
                membership::Action::Send { dst, query } => out.push(Output::SendMembership {
                    ifindex,
                    dst,
                    data: if v6 {
                        mld::encode_query(&query)
                    } else {
                        igmp::encode_query(&query)
                    },
                }),
                membership::Action::Changed => changed = true,
            }
        }
        if changed {
            let proto = if v6 { "mld" } else { "igmp" };
            if let Some(m) = self.fams[i]
                .links
                .get(&ifindex)
                .and_then(|l| l.membership.as_ref())
            {
                let groups: Vec<String> = m
                    .groups(now)
                    .iter()
                    .map(|g| format!("{}:{:?}{:?}", g.group, g.mode, g.sources))
                    .collect();
                info!(table = %self.table, interface = %device, groups = ?groups, "{proto} membership changed");
            }
            self.recompute(now, out);
        }
    }

    /// Re-derives every kernel entry and the upstream join state.
    pub fn recompute(&mut self, now: Instant, out: &mut Vec<Output>) {
        for i in 0..2 {
            self.reconcile_flows(now, i, out);
            self.reconcile_upstream(now, i, false, out);
        }
    }

    /// OISM PEG (RFC 9625 section 6.1.4): the `(S,G)`s a PIM neighbor
    /// joined (directly, or through `(*,G)` while the flow runs) for a source
    /// inside the EVPN domains (RPF on a domain SVI or the SBD). The PEG
    /// announces each as an SBD-SMET `(S,G)` so the source's PE sends it here.
    /// A joined `(*,G)` whose RP is this PE or inside the domains (section 7)
    /// is announced as `(*,G)`: no Register tells that RP of a source there.
    #[must_use]
    pub fn sg_interest(&self) -> Vec<nos_proto::mroute::SgInterestEntry> {
        // A PEG, or (RFC 9625 section 7) tenant routers on a PIM domain:
        // a PIM join for an EVPN source becomes an SBD-SMET, never a join
        // over the SBD.
        let pim_domain = self.fams.iter().any(|f| {
            f.links
                .values()
                .any(|l| l.domain.is_some() && l.pim.is_some())
        });
        if !self.routing.oism.enabled || !(self.routing.oism.peg || pim_domain) {
            return Vec::new();
        }
        let entry = |source, group| nos_proto::mroute::SgInterestEntry {
            table: self.table.clone(),
            source,
            group,
        };
        let mut out = BTreeSet::new();
        for f in &self.fams {
            let pim_joined = |k: Key| {
                f.tree
                    .links(k)
                    .iter()
                    .any(|l| f.links.get(l).is_some_and(|l| l.pim.is_some()))
            };
            let internal = |s: IpAddr| {
                self.rpf
                    .get(&s)
                    .and_then(Option::as_ref)
                    .and_then(|r| f.link_by_device(&r.link))
                    .and_then(|k| f.links.get(&k))
                    .is_some_and(|l| l.domain.is_some())
            };
            let mut sg: BTreeSet<(IpAddr, IpAddr)> = f
                .tree
                .keys()
                .into_iter()
                .filter_map(|k| match k {
                    Key::Sg(s, g) if pim_joined(k) => Some((s, g)),
                    _ => None,
                })
                .collect();
            sg.extend(
                f.flows
                    .keys()
                    .filter(|(_, g)| pim_joined(Key::StarG(*g)))
                    .copied(),
            );
            out.extend(
                sg.into_iter()
                    .filter(|(s, _)| internal(*s))
                    .map(|(s, g)| entry(Some(s), g)),
            );
            out.extend(f.tree.keys().into_iter().filter_map(|k| {
                match k {
                    Key::StarG(g) if pim_joined(k) && !is_link_local(g) => self
                        .rp_of(g)
                        .filter(|rp| f.is_ours(*rp) || internal(*rp))
                        .map(|_| entry(None, g)),
                    _ => None,
                }
            }));
        }
        out.into_iter().collect()
    }

    /// The RP of `g` (non-SSM groups only).
    fn rp_of(&self, g: IpAddr) -> Option<IpAddr> {
        if self.routing.is_ssm(g) {
            return None;
        }
        self.fams[family_of(g)].rp.rp_for(g).map(|r| r.0)
    }

    /// The Anycast-RP set (RFC 4610) we serve `g` with.
    fn anycast_set(&self, g: IpAddr) -> Option<AnycastRp> {
        let rp = self.rp_of(g).filter(|_| self.i_am_rp(g))?;
        self.routing.anycast(rp).cloned()
    }

    /// Whether a receiver of `(*,g)` is behind us: a PIM join or a member.
    fn has_star(&self, g: IpAddr, now: Instant) -> bool {
        let f = &self.fams[family_of(g)];
        !f.tree.links(Key::StarG(g)).is_empty() || !f.local_star(g, now).is_empty()
    }

    fn i_am_rp(&self, g: IpAddr) -> bool {
        self.rp_of(g)
            .is_some_and(|rp| self.fams[family_of(g)].is_ours(rp))
    }
}

/// `S,G` or `*,G`.
fn fmt_interest(e: &InterestEntry) -> String {
    format!(
        "{},{}",
        e.source.map_or_else(|| "*".to_string(), |s| s.to_string()),
        e.group
    )
}

fn free_vif(f: &Family) -> Option<VifId> {
    let used: BTreeSet<VifId> = f
        .links
        .values()
        .map(|l| l.vif)
        .chain(f.register_vif)
        .collect();
    (0..VifId::try_from(MAX_VIFS).unwrap_or(32)).find(|v| !used.contains(v))
}

#[path = "engine_pim.rs"]
mod pim_side;
#[path = "engine_view.rs"]
pub mod view;

#[cfg(test)]
#[path = "engine_tests.rs"]
mod tests;

pub use pim_side::encode_jp;

/// For `engine_pim.rs`: the J/P holdtime of a link.
fn jp_holdtime(cfg: &MulticastInterface) -> u16 {
    u16::try_from(jp_interval(cfg).as_secs() * 7 / 2).unwrap_or(u16::MAX)
}

/// SPT switch wanted at a last-hop router (4.2.1 `SwitchToSptDesired`).
fn spt_immediate(r: &MulticastRouting) -> bool {
    r.spt_threshold == SptThreshold::Immediate
}
