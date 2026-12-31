//! SR policies of the table (RFC 9256, #2059): which segment lists are valid,
//! which candidate path is active and what a coloured next hop is steered
//! onto. Pure: `Rib` gives the ILM set and the routes, and applies the result.
//!
//! The ILM entry of a label already says how this router reaches the segment
//! (swap, PHP pop or Adj-SID pop), so at the ingress the pushed stack is the
//! entry's out-stack, then the remaining segments, then the service label
//! (section 8.3).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr};

use nos_proto::schema::{
    valid_segment, SrPolicy, SrSegment, SrSegmentList, TableSegmentRouting, SR_LIST_MAX_SEGMENTS,
};
use nos_proto::srv6::usid_len;
use nos_proto::{
    share_weights, BgpSrPath, BgpSrSid, IlmRoute, NextHop, SrColor, SrListState, SrOnDemandState,
    SrPathState, SrPolicies, SrPolicyState,
};

/// Protocol-Origin of a configured candidate path (RFC 9256 section 2.3).
pub const ORIGIN_CONFIG: u8 = 30;
/// Of one received in BGP (RFC 9830).
pub const ORIGIN_BGP: u8 = 20;
/// Most segment lists a path received in BGP may have: the peer chooses how
/// many it sends, and a kernel nexthop group has a limit.
const MAX_BGP_LISTS: usize = 64;
/// Most hops of a binding SID: `AF_MPLS` has no weights, so they are repeated.
const MAX_BINDING_HOPS: usize = 32;

/// What is pushed toward one first hop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stack {
    /// MPLS labels, outermost first.
    Mpls(Vec<u32>),
    /// The list's `SRv6` entries; packed with the service SID by [`pack`].
    Srv6 { entries: Vec<Entry>, block: u8 },
}

/// One entry of an `SRv6` segment list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entry {
    /// A segment of its own.
    Sid(Ipv6Addr),
    /// A compressed SID, packed with its neighbours of the same block.
    Usid(Ipv6Addr),
}

/// One first hop of a candidate path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub gateway: IpAddr,
    pub interface_id: Option<u32>,
    /// Share of the traffic, reduced, 1 to 256.
    pub weight: u32,
    pub stack: Stack,
}

/// What rides on the policy.
#[derive(Debug, Clone, Copy, Default)]
pub struct Service<'a> {
    /// The service labels (VPN, labeled unicast), below the policy's stack.
    pub labels: &'a [u32],
    /// The `SRv6` service SID (RFC 9252).
    pub sid: Option<Ipv6Addr>,
    /// The traffic is IPv6.
    pub ipv6: bool,
}

impl Member {
    /// The kernel hop of `service` over this member; `None` when they do not
    /// combine (an `SRv6` service over MPLS, a label over `SRv6`).
    pub fn hop(&self, service: &Service<'_>) -> Option<NextHop> {
        let labels = match &self.stack {
            Stack::Mpls(stack) => {
                if service.sid.is_some() {
                    return None;
                }
                let mut l = stack.clone();
                l.extend(service.labels);
                // RFC 9256 section 4.1: unlabelled IPv6 over an IPv4 path.
                if service.ipv6 && service.labels.is_empty() && self.gateway.is_ipv4() {
                    l.push(2);
                }
                l
            }
            Stack::Srv6 { entries, block } => {
                if !service.labels.is_empty() {
                    return None;
                }
                let mut entries = entries.clone();
                if let Some(sid) = service.sid {
                    // It joins the last carrier when it shares the block.
                    let shared = matches!(entries.last(), Some(Entry::Usid(l))
                        if block_of(*l, *block) == block_of(sid, *block))
                        && usid_len(sid, *block) > 0;
                    entries.push(if shared {
                        Entry::Usid(sid)
                    } else {
                        Entry::Sid(sid)
                    });
                }
                nos_proto::srv6_labels(&pack(&entries, *block))
            }
        };
        Some(NextHop {
            gateway: self.gateway,
            interface_id: self.interface_id,
            labels,
            weight: (self.weight != 1).then_some(self.weight),
        })
    }
}

fn block_of(sid: Ipv6Addr, block: u8) -> u128 {
    u128::from(sid) >> (128 - u32::from(block))
}

/// The segments `entries` are sent as: consecutive uSIDs of one block share a
/// carrier (block, then up to `128 - block` bits of uSIDs, the rest zero), a
/// uSID of several 16-bit units (a uA) is never split, and a `Sid` stands
/// alone. The first segment is the IPv6 destination, the rest the SRH.
pub fn pack(entries: &[Entry], block: u8) -> Vec<Ipv6Addr> {
    let room = (128 - block) / 16;
    let mut out: Vec<Ipv6Addr> = Vec::new();
    // The open carrier's used units; `None`: the last segment is closed.
    let mut used: Option<u8> = None;
    for e in entries {
        match *e {
            Entry::Sid(s) => {
                out.push(s);
                used = None;
            }
            Entry::Usid(u) => {
                let n = usid_len(u, block);
                let tail = u128::from(u) << block >> block;
                if let (Some(at), Some(last)) = (used, out.last_mut())
                    && at + n <= room
                    && block_of(*last, block) == block_of(u, block)
                {
                    *last = Ipv6Addr::from(u128::from(*last) | (tail >> (16 * u32::from(at))));
                    used = Some(at + n);
                } else {
                    out.push(u);
                    used = Some(n);
                }
            }
        }
    }
    out
}

/// How a next hop with colours is reached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Steering {
    /// On the active candidate path of a policy.
    Policy {
        /// The policy, or `on-demand <colour>`.
        name: String,
        /// The active path.
        members: Vec<Member>,
        /// The members of the next valid paths, in order: the backup.
        next: Vec<Member>,
        /// `drop-upon-invalid`: the IGP path is no backup.
        drop: bool,
    },
    /// The policy is invalid and has `drop-upon-invalid`.
    Drop {
        /// The policy.
        name: String,
    },
}

impl Steering {
    pub fn name(&self) -> &str {
        match self {
            Self::Policy { name, .. } | Self::Drop { name } => name,
        }
    }
}

/// One evaluated segment list.
#[derive(Debug, Clone, PartialEq, Eq)]
struct List {
    name: String,
    weight: u32,
    members: Result<Vec<Member>, String>,
}

/// One evaluated candidate path. The four selection fields are RFC 9256
/// section 2.3 to 2.9; a configured path has fixed ones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Path {
    preference: u32,
    origin: u8,
    /// (AS number, node address).
    originator: (u32, IpAddr),
    discriminator: u32,
    /// The symbolic name of a BGP path.
    name: Option<String>,
    /// The binding SID of a BGP path.
    binding_sid: Option<u32>,
    algorithm: Option<u8>,
    lists: Vec<List>,
    /// The weighted hops of the valid lists, or why there is none.
    members: Result<Vec<Member>, String>,
}

/// Selection order of section 2.9, best first: higher preference, higher
/// Protocol-Origin, lower Originator, higher Discriminator.
fn better(a: &Path, b: &Path) -> std::cmp::Ordering {
    b.preference
        .cmp(&a.preference)
        .then(b.origin.cmp(&a.origin))
        .then(a.originator.cmp(&b.originator))
        .then(b.discriminator.cmp(&a.discriminator))
}

/// One evaluated policy; `paths` is in selection order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    name: String,
    color: u32,
    endpoint: IpAddr,
    binding_sid: Option<u32>,
    /// The binding SID is another source's label (section 6.2).
    clash: bool,
    drop: bool,
    paths: Vec<Path>,
}

impl Policy {
    /// Puts the paths in order; the binding SID is the configured one, else
    /// that of the active path (section 6.2).
    fn settle(&mut self) {
        self.paths.sort_by(better);
        if self.binding_sid.is_none() {
            self.binding_sid = self.active().and_then(|p| p.binding_sid);
        }
    }

    fn active(&self) -> Option<&Path> {
        self.paths.iter().find(|p| p.members.is_ok())
    }

    fn steering(&self) -> Option<Steering> {
        let mut valid = self.paths.iter().filter_map(|p| p.members.as_ref().ok());
        match valid.next() {
            Some(m) => Some(Steering::Policy {
                name: self.name.clone(),
                members: m.clone(),
                next: valid.flatten().cloned().collect(),
                drop: self.drop,
            }),
            None if self.drop => Some(Steering::Drop {
                name: self.name.clone(),
            }),
            None => None,
        }
    }

    /// The preference of the active path.
    pub fn active_preference(&self) -> Option<u32> {
        self.active().map(|p| p.preference)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn clash(&self) -> Option<u32> {
        self.binding_sid.filter(|_| self.clash)
    }
}

/// The table's policies as last evaluated.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policies {
    list: Vec<Policy>,
    /// Colour to algorithm, and the reachable SIDs of those algorithms.
    on_demand: BTreeMap<u32, u8>,
    sids: HashMap<(IpAddr, u8), Vec<Member>>,
}

/// The ILM set by label and by Prefix-SID.
struct Index<'a> {
    label: HashMap<u32, &'a IlmRoute>,
    sid: HashMap<(IpAddr, u8), &'a IlmRoute>,
}

impl<'a> Index<'a> {
    fn new(ilm: &'a [IlmRoute]) -> Self {
        let label = ilm.iter().map(|r| (r.label, r)).collect();
        let sid = ilm
            .iter()
            .filter_map(|r| {
                let s = r.sid.as_ref()?;
                let host = s.prefix.prefix_len() == s.prefix.max_prefix_len();
                host.then(|| ((s.prefix.addr(), s.algorithm), r))
            })
            .collect();
        Self { label, sid }
    }

    fn prefix(&self, addr: IpAddr, algorithm: u8) -> Result<&'a IlmRoute, String> {
        self.sid
            .get(&(addr, algorithm))
            .copied()
            .ok_or_else(|| format!("no Prefix-SID for {addr} algorithm {algorithm}"))
    }
}

/// How an `SRv6` SID is reached: the hops of the IPv6 route that covers it.
pub type Reach<'a> = &'a dyn Fn(Ipv6Addr) -> Option<Vec<NextHop>>;

impl Policies {
    /// Evaluates every policy of `cfg` and the candidate paths received in
    /// BGP over the table's ILM set (`ilm`, without the binding SIDs) and IPv6
    /// routes (`reach`). The paths of one (colour, endpoint) are one policy,
    /// whoever they come from (RFC 9256 section 2.9).
    // ponytail: every policy on every change; O(ILM + policies), rebuilt only
    // in a table that has policies.
    pub fn evaluate(
        cfg: &TableSegmentRouting,
        bgp: &[BgpSrPath],
        ilm: &[IlmRoute],
        reach: Reach<'_>,
    ) -> Self {
        if cfg.is_empty() && bgp.is_empty() {
            return Self::default();
        }
        let index = Index::new(ilm);
        let mut list: Vec<Policy> = cfg
            .policies
            .iter()
            .filter_map(|p| policy(p, cfg, &index, reach))
            .collect();
        let mut at: HashMap<(u32, IpAddr), usize> = list
            .iter()
            .enumerate()
            .map(|(i, p)| ((p.color, p.endpoint), i))
            .collect();
        for b in bgp {
            let i = *at.entry((b.color, b.endpoint)).or_insert_with(|| {
                list.push(Policy {
                    // A configured name has no space.
                    name: format!("bgp {} {}", b.color, b.endpoint),
                    color: b.color,
                    endpoint: b.endpoint,
                    binding_sid: None,
                    clash: false,
                    drop: false,
                    paths: Vec::new(),
                });
                list.len() - 1
            });
            list[i].drop |= b.drop_upon_invalid;
            list[i].paths.push(bgp_path(b, &index, reach));
        }
        list.iter_mut().for_each(Policy::settle);
        let on_demand: BTreeMap<u32, u8> = cfg
            .on_demand
            .iter()
            .map(|o| (o.color, o.algorithm))
            .collect();
        let sids = index
            .sid
            .iter()
            .filter(|((_, a), r)| !r.hops.is_empty() && on_demand.values().any(|x| x == a))
            .map(|(k, r)| (*k, weigh(vec![(1, first_hops(r, &[]))])))
            .collect();
        Self {
            list,
            on_demand,
            sids,
        }
    }

    pub fn list(&self) -> &[Policy] {
        &self.list
    }

    fn exact(&self, color: u32, endpoint: IpAddr) -> Option<&Policy> {
        self.list
            .iter()
            .find(|p| p.color == color && p.endpoint == endpoint)
    }

    /// What `colors` steer a next hop onto, the highest colour first
    /// (sections 8.4.1 and 8.8.2); `None`: the IGP path. `endpoints` are the
    /// addresses a policy may name: the next hop, and for an `SRv6` service
    /// the locator of its SID.
    pub fn steer(&self, endpoints: &[IpAddr], colors: &[SrColor]) -> Option<Steering> {
        let mut sorted = colors.to_vec();
        sorted.sort_unstable_by(|a, b| b.cmp(a));
        let hop = *endpoints.first()?;
        for c in sorted {
            // A configured policy wins over the on-demand one, valid or not
            // only when it drops: an invalid one is as if absent.
            for e in endpoints {
                if let Some(s) = self.exact(c.color, *e).and_then(Policy::steering) {
                    return Some(s);
                }
            }
            if let Some(m) = self
                .on_demand
                .get(&c.color)
                .and_then(|a| self.sids.get(&(hop, *a)))
            {
                return Some(Steering::Policy {
                    name: format!("on-demand {}", c.color),
                    members: m.clone(),
                    next: Vec::new(),
                    drop: false,
                });
            }
            if let Some(s) = self.color_only(c, hop) {
                return Some(s);
            }
        }
        None
    }

    /// The Color-Only steps (section 8.8.1): type 1 takes a null endpoint, of
    /// the family of the next hop first; type 2 then any endpoint. Type 3 is
    /// treated as 0. Only a valid policy counts here.
    fn color_only(&self, c: SrColor, hop: IpAddr) -> Option<Steering> {
        if !matches!(c.co, 1 | 2) {
            return None;
        }
        let pick = |any: bool| {
            self.list
                .iter()
                .filter(|p| p.color == c.color && p.endpoint.is_unspecified() != any)
                .filter(|p| p.active().is_some())
                .min_by_key(|p| (p.endpoint.is_ipv4() != hop.is_ipv4(), p.endpoint))
        };
        pick(false)
            .or_else(|| (c.co == 2).then(|| pick(true)).flatten())
            .and_then(Policy::steering)
    }

    /// Marks the binding SIDs that `taken` says are another source's labels,
    /// or that a policy before has (two BGP paths may ask for one label).
    pub fn mark_clashes(&mut self, taken: impl Fn(u32) -> bool) {
        let mut seen = HashSet::new();
        for p in &mut self.list {
            p.clash = p.binding_sid.is_some_and(|l| taken(l) || !seen.insert(l));
        }
    }

    /// The ILM entries of the binding SIDs of the valid policies. An invalid
    /// policy has none: `AF_MPLS` drops a label without an entry, which is
    /// also what `drop-upon-invalid` asks for.
    pub fn binding_sids(&self) -> Vec<IlmRoute> {
        self.list
            .iter()
            .filter(|p| !p.clash)
            .filter_map(|p| {
                let hops = binding_hops(p.active()?.members.as_ref().ok()?);
                (!hops.is_empty()).then_some(IlmRoute {
                    label: p.binding_sid?,
                    hops,
                    sid: None,
                })
            })
            .collect()
    }

    /// `show segment-routing policy`.
    pub fn show(&self, on_demand_hops: impl Fn(u32) -> Vec<IpAddr>) -> SrPolicies {
        SrPolicies {
            policies: self.list.iter().map(show_policy).collect(),
            on_demand: self
                .on_demand
                .iter()
                .map(|(&color, &algorithm)| SrOnDemandState {
                    color,
                    algorithm,
                    next_hops: on_demand_hops(color),
                })
                .collect(),
        }
    }
}

fn show_policy(p: &Policy) -> SrPolicyState {
    let active = p.paths.iter().position(|c| c.members.is_ok());
    SrPolicyState {
        name: p.name.clone(),
        color: p.color,
        endpoint: p.endpoint,
        up: active.is_some(),
        active_preference: p.active_preference(),
        binding_sid: p.binding_sid,
        binding_sid_conflict: p.clash,
        drop_upon_invalid: p.drop,
        candidate_paths: p
            .paths
            .iter()
            .enumerate()
            .map(|(i, c)| SrPathState {
                preference: c.preference,
                protocol_origin: c.origin,
                originator: (c.origin == ORIGIN_BGP).then(|| {
                    let (asn, node) = c.originator;
                    format!("{asn}/{node}/{}", c.discriminator)
                }),
                name: c.name.clone(),
                algorithm: c.algorithm,
                active: active == Some(i),
                valid: c.members.is_ok(),
                reason: match &c.members {
                    Err(e) => Some(e.clone()),
                    Ok(_) if active == Some(i) => None,
                    Ok(_) if p.active_preference() == Some(c.preference) => {
                        Some("another path of this preference is active".into())
                    }
                    Ok(_) => Some("a higher preference is active".into()),
                },
                next_hops: show_members(c.members.as_ref().map_or(&[][..], Vec::as_slice)),
                segment_lists: c
                    .lists
                    .iter()
                    .map(|l| SrListState {
                        name: l.name.clone(),
                        weight: l.weight,
                        valid: l.members.is_ok(),
                        reason: l.members.as_ref().err().cloned(),
                    })
                    .collect(),
            })
            .collect(),
    }
}

/// `<gateway> <labels or segments> weight <n>`, one per member.
fn show_members(members: &[Member]) -> Vec<String> {
    members
        .iter()
        .map(|m| {
            let stack = match &m.stack {
                Stack::Mpls(l) => l.iter().map(ToString::to_string).collect::<Vec<_>>(),
                Stack::Srv6 { entries, block } => pack(entries, *block)
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
            };
            let stack = if stack.is_empty() {
                "-".into()
            } else {
                stack.join("/")
            };
            format!("{} {stack} weight {}", m.gateway, m.weight)
        })
        .collect()
}

fn policy(
    p: &SrPolicy,
    cfg: &TableSegmentRouting,
    index: &Index<'_>,
    reach: Reach<'_>,
) -> Option<Policy> {
    // Commit refuses a policy without an endpoint.
    let endpoint = p.endpoint?;
    let paths: Vec<Path> = p
        .candidate_paths
        .iter()
        .map(|c| {
            let lists: Vec<List> = c
                .segment_lists
                .iter()
                .map(|w| List {
                    name: w.name.clone(),
                    weight: w.weight,
                    members: cfg
                        .segment_lists
                        .iter()
                        .find(|l| l.name == w.name)
                        .ok_or_else(|| "the segment list does not exist".to_string())
                        .and_then(|l| segment_list(l, w.weight, index, reach)),
                })
                .collect();
            let members = if let Some(a) = c.algorithm {
                index
                    .prefix(endpoint, a)
                    .and_then(first_segment)
                    .map(|r| weigh(vec![(1, first_hops(r, &[]))]))
            } else {
                of_lists(&lists)
            };
            Path {
                preference: c.preference,
                origin: ORIGIN_CONFIG,
                originator: (0, IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
                discriminator: 0,
                name: None,
                binding_sid: None,
                algorithm: c.algorithm,
                lists,
                members,
            }
        })
        .collect();
    Some(Policy {
        name: p.name.clone(),
        color: p.color,
        endpoint,
        binding_sid: p.binding_sid,
        clash: false,
        drop: p.drop_upon_invalid,
        paths,
    })
}

/// The members of the valid `lists` of a path.
fn of_lists(lists: &[List]) -> Result<Vec<Member>, String> {
    let valid: Vec<(u32, Vec<Member>)> = lists
        .iter()
        .filter_map(|l| Some((l.weight, l.members.clone().ok()?)))
        .collect();
    if valid.is_empty() {
        Err("no valid segment list".into())
    } else {
        Ok(weigh(valid))
    }
}

/// A candidate path received in BGP, its lists evaluated like configured ones.
fn bgp_path(b: &BgpSrPath, index: &Index<'_>, reach: Reach<'_>) -> Path {
    let too_many = b.segment_lists.len() > MAX_BGP_LISTS;
    let lists: Vec<List> = b
        .segment_lists
        .iter()
        .take(MAX_BGP_LISTS)
        .enumerate()
        .map(|(i, l)| List {
            name: format!("{}", i + 1),
            weight: l.weight,
            members: bgp_list(&l.segments)
                .and_then(|segments| segment_list(&segments, l.weight, index, reach)),
        })
        .collect();
    // The binding SID (section 6.2): a label already in use is not available.
    let bsid = b
        .binding_sid
        .filter(|l| *l >= 16 && !index.label.contains_key(l));
    let srv6 = lists.iter().filter_map(|l| l.members.as_ref().ok());
    let srv6 = srv6
        .flatten()
        .any(|m| matches!(m.stack, Stack::Srv6 { .. }));
    let members = if too_many {
        Err(format!("more than {MAX_BGP_LISTS} segment lists"))
    } else if b.binding_sid_only && (bsid.is_none() || srv6) {
        Err("its binding sid is not available".into())
    } else {
        of_lists(&lists)
    };
    Path {
        preference: b.preference,
        origin: ORIGIN_BGP,
        originator: (b.originator.0, b.originator.1.into()),
        discriminator: b.discriminator,
        name: b.name.clone(),
        binding_sid: bsid.filter(|_| !srv6),
        algorithm: None,
        lists,
        members,
    }
}

/// The segments of a list received in BGP, held to the rules of a configured
/// one.
// ponytail: an SRv6 SID is a segment of its own, never packed with its
// neighbours (the list says nothing of its block without a behaviour).
fn bgp_list(segments: &[nos_proto::BgpSrSegment]) -> Result<SrSegmentList, String> {
    if segments.len() > SR_LIST_MAX_SEGMENTS {
        return Err(format!("more than {SR_LIST_MAX_SEGMENTS} segments"));
    }
    let mut list = SrSegmentList::default();
    for (seq, s) in (1..).zip(segments) {
        let mut one = SrSegment {
            seq,
            ..SrSegment::default()
        };
        match s.sid {
            BgpSrSid::Label(l) => one.label = Some(l),
            BgpSrSid::Srv6(a) => one.sid = Some(a),
        }
        valid_segment(&one, 32).map_err(|e| format!("segment {seq}: {e}"))?;
        // The first segment is always resolved, which is the check asked for.
        if s.verify && seq > 1 {
            return Err(format!("segment {seq}: this router cannot verify the sid"));
        }
        list.segments.push(one);
    }
    if list.is_srv6() && list.segments.iter().any(|s| s.label.is_some()) {
        return Err("mixes SR-MPLS and SRv6 segments".into());
    }
    Ok(list)
}

/// The entry of a first segment: one of our own SIDs (a local pop) leads
/// nowhere.
fn first_segment(r: &IlmRoute) -> Result<&IlmRoute, String> {
    if r.hops.is_empty() {
        Err(format!("label {} is a SID of this router", r.label))
    } else {
        Ok(r)
    }
}

/// The hops of a first segment's entry, `rest` below its out-stack.
fn first_hops(r: &IlmRoute, rest: &[u32]) -> Vec<Member> {
    r.hops
        .iter()
        .map(|h| Member {
            gateway: h.gateway,
            interface_id: h.interface_id,
            weight: 1,
            stack: Stack::Mpls(h.labels.iter().chain(rest).copied().collect()),
        })
        .collect()
}

/// The first hops of one list, or why it is invalid (section 5.1).
fn segment_list(
    l: &SrSegmentList,
    weight: u32,
    index: &Index<'_>,
    reach: Reach<'_>,
) -> Result<Vec<Member>, String> {
    if weight == 0 {
        return Err("weight 0".into());
    }
    let segments = l.ordered();
    let Some((first, rest)) = segments.split_first() else {
        return Err("no segment".into());
    };
    if l.is_srv6() {
        return srv6_list(&segments, l.block_len(), reach);
    }
    let at = |s: &SrSegment, e: String| format!("segment {}: {e}", s.seq);
    let entry = lookup(first, index)
        .and_then(first_segment)
        .map_err(|e| at(first, e))?;
    // The SRGB of the router that pops the segment before: it reads the next.
    let mut srgb = entry.sid.as_ref().map(|s| s.srgb);
    let mut labels = Vec::with_capacity(rest.len());
    for s in rest {
        if let Some(l) = s.label {
            labels.push(l);
            srgb = None;
            continue;
        }
        let e = lookup(s, index).map_err(|e| at(s, e))?;
        let Some(sid) = &e.sid else {
            return Err(at(s, "no Prefix-SID".into()));
        };
        labels.push(match srgb {
            Some((base, size)) if sid.index < size => base + sid.index,
            Some(_) => {
                return Err(at(
                    s,
                    format!("index {} is outside the previous router's srgb", sid.index),
                ))
            }
            // ponytail: behind a raw label the block is unknown: ours is
            // used, right only when every router has the same SRGB.
            None => e.label,
        });
        srgb = Some(sid.srgb);
    }
    Ok(first_hops(entry, &labels))
}

fn lookup<'a>(s: &SrSegment, index: &Index<'a>) -> Result<&'a IlmRoute, String> {
    if let Some(p) = s.prefix {
        return index.prefix(p, s.algorithm.unwrap_or(0));
    }
    let l = s.label.unwrap_or(0);
    index
        .label
        .get(&l)
        .copied()
        .ok_or_else(|| format!("no mpls entry for label {l}"))
}

fn srv6_list(segments: &[&SrSegment], block: u8, reach: Reach<'_>) -> Result<Vec<Member>, String> {
    let entries: Vec<Entry> = segments
        .iter()
        .filter_map(|s| s.sid.map(Entry::Sid).or(s.usid.map(Entry::Usid)))
        .collect();
    let (Some(&(Entry::Sid(a) | Entry::Usid(a))), Some(s)) = (entries.first(), segments.first())
    else {
        return Err("no segment".into());
    };
    // ponytail: one hop per list, no ECMP: the kernel routes the outer packet
    // by its one main-table route to the first SID (`reach_sid`).
    let h = reach(a)
        .and_then(|h| h.into_iter().next())
        .ok_or_else(|| format!("segment {}: no route to {a}", s.seq))?;
    Ok(vec![Member {
        gateway: h.gateway,
        interface_id: h.interface_id,
        weight: 1,
        stack: Stack::Srv6 { entries, block },
    }])
}

/// The weighted members of the valid `lists`.
fn weigh(lists: Vec<(u32, Vec<Member>)>) -> Vec<Member> {
    let groups = lists
        .into_iter()
        .map(|(w, m)| (w, m.into_iter().map(|m| (1, m)).collect()))
        .collect();
    share_weights(groups)
        .into_iter()
        .map(|(weight, m)| Member { weight, ..m })
        .collect()
}

/// The hops of a binding SID: `AF_MPLS` takes no weight, so each hop is
/// repeated by its weight, at most 32 in all (rounded above that).
fn binding_hops(members: &[Member]) -> Vec<NextHop> {
    let plain = Service::default();
    let hops: Vec<(usize, NextHop)> = members
        .iter()
        .filter(|m| matches!(m.stack, Stack::Mpls(_)))
        .filter_map(|m| {
            let mut h = m.hop(&plain)?;
            h.weight = None;
            Some((usize::try_from(m.weight).unwrap_or(1).max(1), h))
        })
        .take(MAX_BINDING_HOPS)
        .collect();
    let total: usize = hops.iter().map(|(w, _)| w).sum();
    let mut counts: Vec<usize> = hops
        .iter()
        .map(|(w, _)| {
            if total > MAX_BINDING_HOPS {
                ((w * MAX_BINDING_HOPS + total / 2) / total).max(1)
            } else {
                *w
            }
        })
        .collect();
    while counts.iter().sum::<usize>() > MAX_BINDING_HOPS {
        if let Some(c) = counts.iter_mut().max() {
            *c -= 1;
        }
    }
    hops.into_iter()
        .zip(counts)
        .flat_map(|((_, h), n)| std::iter::repeat_n(h, n))
        .collect()
}

#[cfg(test)]
#[path = "sr_policy_tests.rs"]
mod tests;
