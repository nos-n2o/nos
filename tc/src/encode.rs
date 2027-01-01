//! The request side: typed filters and actions, encoded into one netlink
//! message. Pure; `socket.rs` sends what this builds.

use std::io;
use std::net::IpAddr;

#[allow(clippy::wildcard_imports, reason = "the uapi constant table")]
use crate::consts::*;

/// Which side of the device a filter lives on (a `clsact` hook).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hook {
    Ingress,
    Egress,
}

impl Hook {
    pub(crate) fn parent(self) -> u32 {
        match self {
            Self::Ingress => HOOK_INGRESS,
            Self::Egress => HOOK_EGRESS,
        }
    }
}

/// The filter's `protocol`: which frames reach it at all. A frame carrying a
/// VLAN tag reads as `802.1Q`, so `Ip`/`Ipv6`/`Llc802_2` see untagged frames
/// only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    All,
    Llc802_2,
    Ip,
    Ipv6,
    /// 802.1Q: tagged frames only, and the only protocol `vlan_id` accepts.
    Dot1Q,
    /// 802.1ad (S-tag, 0x88a8): the same rules as `Dot1Q`, for S-VLAN ids.
    Dot1Ad,
    /// MPLS unicast (0x8847), the only protocol `mpls_label` accepts (#2072).
    MplsUc,
}

impl Protocol {
    fn ethertype(self) -> u16 {
        match self {
            Self::All => ETH_P_ALL,
            Self::Llc802_2 => ETH_P_802_2,
            Self::Ip => ETH_P_IP,
            Self::Ipv6 => ETH_P_IPV6,
            Self::Dot1Q => ETH_P_8021Q,
            Self::Dot1Ad => ETH_P_8021AD,
            Self::MplsUc => ETH_P_MPLS_UC,
        }
    }

    /// `htons(ethertype)`, the low half of `tcm_info`.
    fn info(self) -> u32 {
        u32::from(u16::from_ne_bytes(self.ethertype().to_be_bytes()))
    }
}

/// `TCA_FLOWER_KEY_FLAGS` bits (`pkt_cls.h`), for [`FlowerKeys::flags`].
pub const FLAG_IS_FRAGMENT: u32 = 1;
pub const FLAG_FRAG_IS_FIRST: u32 = 2;

/// Flower match keys, all optional; none set is the match-all. The kernel
/// only honours an L4 key when `ip_proto` is set (ports: TCP or UDP), and
/// an ICMP key when `ip_proto` is ICMP for the filter's family.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FlowerKeys {
    /// Destination MAC and its mask (`None`: exact, no mask attribute).
    pub eth_dst: Option<([u8; 6], Option<[u8; 6]>)>,
    /// Source MAC and its mask, same shape as `eth_dst` (#1595).
    pub eth_src: Option<([u8; 6], Option<[u8; 6]>)>,
    /// A raw `EtherType`, only with `Protocol::All` (the `Ip`/`Ipv6`/VLAN
    /// protocols already send theirs). Host order, `>= 0x0600` (#1595).
    pub eth_type: Option<u16>,
    pub ip_proto: Option<u8>,
    /// `(address, prefix length)`; the family picks the attribute.
    pub src_ip: Option<(IpAddr, u8)>,
    pub dst_ip: Option<(IpAddr, u8)>,
    /// Inclusive `(min, max)`; `min == max` uses the exact TCP/UDP key (the
    /// kernel rejects a range whose min is not below its max).
    pub src_port: Option<(u16, u16)>,
    pub dst_port: Option<(u16, u16)>,
    /// `(flags, mask)`, the TCP header's flag bits.
    pub tcp_flags: Option<(u16, u16)>,
    /// ICMP (`Protocol::Ip`) or `ICMPv6` (`Protocol::Ipv6`) type and code.
    pub icmp_type: Option<u8>,
    pub icmp_code: Option<u8>,
    /// `(flags, mask)` of [`FLAG_IS_FRAGMENT`]/[`FLAG_FRAG_IS_FIRST`].
    pub flags: Option<(u32, u32)>,
    /// The DSCP (6 bits, `0..=63`) of an IPv4 TOS or IPv6 traffic class; the
    /// two ECN bits are never matched. Needs `Protocol::Ip`/`Ipv6`. Flower
    /// has no IPv6 flow-label key on Linux 7.2: that match is unsupported.
    pub ip_tos: Option<u8>,
    /// The IPv4 TTL or IPv6 hop limit, exact (mask `0xFF`). Needs
    /// `Protocol::Ip`/`Ipv6`.
    pub ip_ttl: Option<u8>,
    /// The VLAN id (`0..=4094`); needs `Protocol::Dot1Q`, which refuses L3/L4
    /// keys (`KEY_VLAN_ETH_TYPE` is not modelled).
    pub vlan_id: Option<u16>,
    /// The 802.1Q priority (`0..=7`, #1804); the same rules as `vlan_id`.
    pub vlan_prio: Option<u8>,
    /// The top label (`< 2^20`); needs `Protocol::MplsUc`, which refuses
    /// L3/L4 keys (#2072).
    pub mpls_label: Option<u32>,
    /// The tunnel's outer source (needs tunnel metadata on the device).
    pub enc_src_ip: Option<IpAddr>,
}

/// The classifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    Flower(FlowerKeys),
    /// `fw`: matches `skb->mark & mask == handle`.
    Fw {
        mask: u32,
    },
}

/// What an action does with the packet next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Ok,
    Shot,
    Pipe,
    /// `TC_ACT_UNSPEC`: the filter matched and counted, tc goes on to the
    /// next filter (iproute2's `continue`).
    Unspec,
    /// Continue at the head of chain `n` (`n < 2^28`).
    GotoChain(u32),
}

impl Verdict {
    fn code(self) -> i32 {
        match self {
            Self::Ok => TC_ACT_OK,
            Self::Shot => TC_ACT_SHOT,
            Self::Pipe => TC_ACT_PIPE,
            Self::Unspec => TC_ACT_UNSPEC,
            // Checked below 2^28 by `check`, so the cast keeps every bit.
            #[allow(clippy::cast_possible_wrap, reason = "kernel int, bit pattern")]
            Self::GotoChain(c) => (TC_ACT_GOTO_CHAIN | c) as i32,
        }
    }
}

/// What a [`ActionKind::Police`] rate and burst count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateUnit {
    /// `rate` bytes per second, `burst` bytes.
    Bytes,
    /// `rate` packets per second, `burst` packets.
    Packets,
}

/// The IP family a [`Pedit::Dscp`] rewrites; pair it with a filter of the
/// same [`Protocol`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeditFamily {
    Ip,
    Ipv6,
}

/// A packet rewrite (`act_pedit`, extended keys, `set`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pedit {
    /// Sets the DSCP (`value <= 63`) and keeps ECN (and, for IPv6, the
    /// version and flow label). The IPv4 form is followed by an `act_csum`
    /// action fixing the header checksum, so it takes two table entries.
    Dscp { value: u8, family: PeditFamily },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionKind {
    Gact(Verdict),
    /// Sets `skb->mark` under `mask`, then `verdict`.
    Skbedit {
        mark: u32,
        mask: u32,
        verdict: Verdict,
    },
    /// `skbedit priority` and `mark` under `mask` (`QoS` classification,
    /// #1804), then `verdict`.
    Classify {
        priority: u32,
        mark: u32,
        mask: u32,
        verdict: Verdict,
    },
    /// `act_sample`: hands one in `rate` packets, cut to `trunc` bytes (0:
    /// whole), to psample `group` with the action's cookie, then continues
    /// (`pipe`) to the next action.
    Sample {
        rate: u32,
        trunc: u32,
        group: u32,
    },
    /// `act_police`: packets within `rate`/`burst` continue (`pipe`), the
    /// excess is dropped. Neither may be 0 (a rate of 0 is `Gact(Shot)`).
    ///
    /// `index` 0 lets the kernel pick; a non-zero one names the action: a
    /// later filter naming the same index binds to it (one shared bucket;
    /// its parameters are ignored while the action lives, #2064).
    Police {
        rate: u64,
        burst: u32,
        unit: RateUnit,
        index: u32,
    },
    /// Storm control (#1778): within `rate`/`burst` the packet leaves the
    /// police (`continue`: the next action is skipped, the next filter runs
    /// when this filter ends in no verdict); over it the action goes on
    /// (`pipe`) to the next action, a `Gact(Shot)` with its own cookie that
    /// counts the drops. Same limits as `Police`.
    PoliceStorm {
        rate: u64,
        burst: u32,
        unit: RateUnit,
    },
    Pedit(Pedit),
    /// `act_mirred` egress mirror (`TCA_EGRESS_MIRROR`, verdict `pipe`, #1777):
    /// a copy goes to `ifindex` (non-zero), the packet carries on.
    Mirror {
        ifindex: u32,
    },
    /// `act_mirred` egress redirect to `ifindex` (non-zero), verdict
    /// `TC_ACT_STOLEN`.
    Mirred {
        ifindex: u32,
    },
}

/// One action; a non-empty `cookie` (at most 16 bytes) is read back by
/// [`crate::dump`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Action {
    pub kind: ActionKind,
    pub cookie: Vec<u8>,
}

impl Action {
    /// An action without a cookie.
    pub fn new(kind: ActionKind) -> Self {
        Self {
            kind,
            cookie: Vec::new(),
        }
    }
}

/// One filter. `chain == 0` sends no `TCA_CHAIN`; `replace` swaps an
/// existing `handle` at the same chain/prio in place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filter {
    pub ifindex: u32,
    pub hook: Hook,
    pub chain: u32,
    pub prio: u16,
    pub protocol: Protocol,
    pub handle: u32,
    pub kind: Kind,
    pub actions: Vec<Action>,
    pub replace: bool,
}

/// `parent` of a root qdisc.
pub const QDISC_ROOT: u32 = TC_H_ROOT;

/// `major:minor` as a tc handle.
pub const fn handle(major: u16, minor: u16) -> u32 {
    ((major as u32) << 16) | minor as u32
}

/// A queueing discipline (#1804).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QdiscKind {
    /// `ets`: `strict` strict bands, then one DWRR band per `quanta` entry
    /// (bytes per round); `priomap[skb->priority & 15]` is the band.
    Ets {
        strict: u8,
        quanta: Vec<u32>,
        priomap: [u8; 16],
    },
    /// `tbf`: `rate` in bytes per second, `burst` and queue `limit` in bytes.
    Tbf { rate: u64, burst: u32, limit: u32 },
    /// `fq_codel` (#2067): queue bound `limit` in packets, `CoDel` marks ECT
    /// packets (`ecn`), `ce_threshold_us` marks CE above that sojourn time.
    FqCodel {
        limit: u32,
        ecn: bool,
        ce_threshold_us: Option<u32>,
    },
}

/// One qdisc, created or replaced in place (`tc qdisc replace`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Qdisc {
    pub ifindex: u32,
    /// [`QDISC_ROOT`] or a class handle ([`handle`]).
    pub parent: u32,
    pub handle: u32,
    pub kind: QdiscKind,
}

/// What one request creates or removes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// The `clsact` qdisc (both hooks), exclusively: tolerate `EEXIST`.
    Clsact {
        ifindex: u32,
    },
    AddFilter(Filter),
    /// Creates or replaces a qdisc (#1804).
    AddQdisc(Qdisc),
    /// Removes the qdisc at `parent` (`handle` 0 matches any); `ENOENT` or
    /// `EINVAL` when it is the default one.
    DelQdisc {
        ifindex: u32,
        parent: u32,
        handle: u32,
    },
    /// Removes `handle` (or, with `handle == 0`, every filter) at `prio`.
    DelFilter {
        ifindex: u32,
        hook: Hook,
        chain: u32,
        prio: u16,
        protocol: Protocol,
        handle: u32,
    },
    /// `RTM_DELCHAIN`: every filter of the chain goes.
    FlushChain {
        ifindex: u32,
        hook: Hook,
        chain: u32,
    },
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

fn check_verdict(v: Verdict) -> io::Result<()> {
    match v {
        Verdict::GotoChain(c) if c > TC_ACT_EXT_VAL_MASK => Err(invalid("goto chain >= 2^28")),
        _ => Ok(()),
    }
}

fn check_port(port: Option<(u16, u16)>, proto: Option<u8>) -> io::Result<()> {
    match port {
        Some((lo, hi)) if lo > hi => Err(invalid("port range min above max")),
        Some((lo, hi)) if lo == hi && !matches!(proto, Some(IPPROTO_TCP | IPPROTO_UDP)) => {
            Err(invalid("an exact port needs ip_proto tcp or udp"))
        }
        _ => Ok(()),
    }
}

fn check_prefix(p: Option<(IpAddr, u8)>) -> io::Result<()> {
    match p {
        Some((IpAddr::V4(_), l)) if l > 32 => Err(invalid("ipv4 prefix over 32")),
        Some((IpAddr::V6(_), l)) if l > 128 => Err(invalid("ipv6 prefix over 128")),
        _ => Ok(()),
    }
}

/// Everything the kernel would reject with a less helpful error, refused
/// before encoding.
fn check(f: &Filter) -> io::Result<()> {
    for a in &f.actions {
        if a.cookie.len() > TC_COOKIE_MAX_SIZE {
            return Err(invalid("cookie over 16 bytes"));
        }
        match a.kind {
            ActionKind::Gact(v)
            | ActionKind::Skbedit { verdict: v, .. }
            | ActionKind::Classify { verdict: v, .. } => check_verdict(v)?,
            ActionKind::Mirred { ifindex: 0 } | ActionKind::Mirror { ifindex: 0 } => {
                return Err(invalid("mirred ifindex 0"))
            }
            ActionKind::Sample { .. } | ActionKind::Mirred { .. } | ActionKind::Mirror { .. } => {}
            ActionKind::Police { rate, burst, .. }
            | ActionKind::PoliceStorm { rate, burst, .. } => {
                if rate == 0 || burst == 0 {
                    return Err(invalid("police rate and burst must be above 0"));
                }
            }
            ActionKind::Pedit(Pedit::Dscp { value, .. }) => {
                if value > 63 {
                    return Err(invalid("dscp over 63"));
                }
            }
        }
    }
    if let Kind::Flower(k) = &f.kind {
        check_port(k.src_port, k.ip_proto)?;
        check_port(k.dst_port, k.ip_proto)?;
        check_prefix(k.src_ip)?;
        check_prefix(k.dst_ip)?;
        if k.ip_tos.is_some_and(|d| d > 63) {
            return Err(invalid("dscp over 63"));
        }
        if k.vlan_id.is_some_and(|v| v > 4094) {
            return Err(invalid("vlan id over 4094"));
        }
        if k.vlan_prio.is_some_and(|v| v > 7) {
            return Err(invalid("vlan priority over 7"));
        }
        if k.eth_type.is_some() && f.protocol != Protocol::All {
            return Err(invalid("eth_type needs Protocol::All"));
        }
        let tagged = matches!(f.protocol, Protocol::Dot1Q | Protocol::Dot1Ad);
        if (k.vlan_id.is_some() || k.vlan_prio.is_some()) && !tagged {
            return Err(invalid("a vlan key needs Protocol::Dot1Q or Dot1Ad"));
        }
        if k.mpls_label.is_some_and(|l| l >= 1 << 20) {
            return Err(invalid("mpls label over 2^20 - 1"));
        }
        if k.mpls_label.is_some() && f.protocol != Protocol::MplsUc {
            return Err(invalid("an mpls key needs Protocol::MplsUc"));
        }
        if (tagged || f.protocol == Protocol::MplsUc)
            && (k.ip_proto.is_some()
                || k.src_ip.is_some()
                || k.dst_ip.is_some()
                || k.src_port.is_some()
                || k.dst_port.is_some()
                || k.tcp_flags.is_some()
                || k.icmp_type.is_some()
                || k.icmp_code.is_some()
                || k.flags.is_some()
                || k.ip_tos.is_some()
                || k.ip_ttl.is_some())
        {
            return Err(invalid(
                "a VLAN or MPLS protocol with an L3/L4 key is not modelled",
            ));
        }
    }
    Ok(())
}

pub(crate) fn nla(out: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    let len = u16::try_from(4 + payload.len()).expect("a tc attribute is tiny");
    out.extend_from_slice(&len.to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(payload);
    out.resize(out.len().next_multiple_of(4), 0);
}

fn nested(out: &mut Vec<u8>, kind: u16, f: impl FnOnce(&mut Vec<u8>)) {
    let mut inner = Vec::new();
    f(&mut inner);
    nla(out, kind | NLA_F_NESTED, &inner);
}

pub(crate) fn cstr(s: &str) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    v
}

/// `struct tc_gen` (index, capab, action, refcnt, bindcnt).
fn tc_gen(action: i32) -> Vec<u8> {
    let mut v = vec![0u8; 8];
    v.extend_from_slice(&action.to_ne_bytes());
    v.extend_from_slice(&[0u8; 8]);
    v
}

/// `struct tc_police`: `limit`/`mtu` 0, the rate in bytes per second
/// (`~0` when it needs `TCA_POLICE_RATE64`), `burst` in 64 ns ticks.
fn tc_police(index: u32, exceed: i32, rate: u32, cell_log: u8, burst_ticks: u32) -> Vec<u8> {
    let mut v = Vec::with_capacity(56);
    v.extend_from_slice(&index.to_ne_bytes());
    v.extend_from_slice(&exceed.to_ne_bytes());
    v.extend_from_slice(&0u32.to_ne_bytes()); // limit
    v.extend_from_slice(&burst_ticks.to_ne_bytes());
    v.extend_from_slice(&0u32.to_ne_bytes()); // mtu
                                              // rate: cell_log, linklayer (ethernet), overhead, cell_align, mpu, rate
    v.extend_from_slice(&[cell_log, 1, 0, 0, 0, 0, 0, 0]);
    v.extend_from_slice(&rate.to_ne_bytes());
    v.resize(56, 0); // peakrate, refcnt, bindcnt, capab
    v
}

/// `count` units at `rate` units/s as `PSCHED_TICKS` (64 ns), as iproute2
/// computes a burst.
fn burst_ticks(count: u64, rate: u64) -> u32 {
    let ns = u128::from(count) * 1_000_000_000 / u128::from(rate);
    u32::try_from(ns >> 6).unwrap_or(u32::MAX)
}

/// The cell size shift of the rate table: 8 bytes per cell.
const POLICE_CELL_LOG: u8 = 3;

/// `TCA_POLICE_RATE`: 256 entries, the ticks to send `(i + 1) << cell_log`
/// bytes. The kernel only checks its presence and size (it computes its
/// own), but refuses a byte-rate police without it (`ENOMEM`).
fn rate_table(rate: u64) -> Vec<u8> {
    (1u64..=256)
        .flat_map(|cell| burst_ticks(cell << POLICE_CELL_LOG, rate).to_ne_bytes())
        .collect()
}

/// `exceed` is `tc_police.action`, `conform` is `TCA_POLICE_RESULT`.
fn police(
    p: &mut Vec<u8>,
    rate: u64,
    burst: u32,
    unit: RateUnit,
    index: u32,
    exceed: i32,
    conform: i32,
) {
    match unit {
        RateUnit::Bytes => {
            let small = u32::try_from(rate).ok();
            let tbf = tc_police(
                index,
                exceed,
                small.unwrap_or(u32::MAX),
                POLICE_CELL_LOG,
                burst_ticks(u64::from(burst), rate),
            );
            nla(p, TCA_POLICE_TBF, &tbf);
            nla(p, TCA_POLICE_RATE, &rate_table(rate));
            if small.is_none() {
                nla(p, TCA_POLICE_RATE64, &rate.to_ne_bytes());
            }
        }
        RateUnit::Packets => {
            // The kernel meters both modes against the one TBF burst.
            let ticks = burst_ticks(u64::from(burst), rate);
            nla(p, TCA_POLICE_TBF, &tc_police(index, exceed, 0, 0, ticks));
            nla(p, TCA_POLICE_PKTRATE64, &rate.to_ne_bytes());
            nla(p, TCA_POLICE_PKTBURST64, &u64::from(ticks).to_ne_bytes());
        }
    }
    nla(p, TCA_POLICE_RESULT, &conform.to_ne_bytes());
}

/// One `set` key on the first 32-bit word of the IP header: `(old & mask) ^
/// val`, both in packet byte order.
fn pedit(p: &mut Vec<u8>, value: u8, family: PeditFamily) {
    let (mask, val, htype) = match family {
        // byte 1 is the TOS: keep the ECN bits.
        PeditFamily::Ip => (
            [0xFF, 0x03, 0xFF, 0xFF],
            [0, value << 2, 0, 0],
            TCA_PEDIT_HDR_TYPE_IP4,
        ),
        // the traffic class is the low nibble of byte 0 and the high nibble
        // of byte 1; its DSCP is the top 6 of those 8 bits.
        PeditFamily::Ipv6 => (
            [0xF0, 0x3F, 0xFF, 0xFF],
            [value >> 2, (value & 3) << 6, 0, 0],
            TCA_PEDIT_HDR_TYPE_IP6,
        ),
    };
    // struct tc_pedit_sel: tc_gen, nkeys, flags, 2 pad; then one tc_pedit_key
    // (mask, val, off, at, offmask, shift).
    let mut sel = tc_gen(TC_ACT_PIPE);
    sel.extend_from_slice(&[1, 0, 0, 0]);
    sel.extend_from_slice(&mask);
    sel.extend_from_slice(&val);
    sel.extend_from_slice(&[0u8; 16]);
    nla(p, TCA_PEDIT_PARMS_EX, &sel);
    nested(p, TCA_PEDIT_KEYS_EX, |ks| {
        nested(ks, TCA_PEDIT_KEY_EX, |k| {
            nla(k, TCA_PEDIT_KEY_EX_HTYPE, &htype.to_ne_bytes());
            nla(k, TCA_PEDIT_KEY_EX_CMD, &TCA_PEDIT_CMD_SET.to_ne_bytes());
        });
    });
}

/// `act_csum` recomputing the IPv4 header checksum.
fn csum_ipv4(tab: &mut Vec<u8>, index: u16) {
    nested(tab, index, |act| {
        nla(act, TCA_ACT_KIND, &cstr("csum"));
        nested(act, TCA_ACT_OPTIONS, |p| {
            let mut v = tc_gen(TC_ACT_PIPE);
            v.extend_from_slice(&TCA_CSUM_UPDATE_FLAG_IPV4HDR.to_ne_bytes());
            nla(p, TCA_CSUM_PARMS, &v);
        });
    });
}

fn action(tab: &mut Vec<u8>, index: u16, a: &Action) {
    nested(tab, index, |act| {
        let name = match a.kind {
            ActionKind::Gact(_) => "gact",
            ActionKind::Skbedit { .. } | ActionKind::Classify { .. } => "skbedit",
            ActionKind::Sample { .. } => "sample",
            ActionKind::Police { .. } | ActionKind::PoliceStorm { .. } => "police",
            ActionKind::Pedit(_) => "pedit",
            ActionKind::Mirred { .. } | ActionKind::Mirror { .. } => "mirred",
        };
        nla(act, TCA_ACT_KIND, &cstr(name));
        nested(act, TCA_ACT_OPTIONS, |p| match a.kind {
            ActionKind::Gact(v) => nla(p, TCA_GACT_PARMS, &tc_gen(v.code())),
            ActionKind::Skbedit {
                mark,
                mask,
                verdict,
            } => {
                nla(p, TCA_SKBEDIT_PARMS, &tc_gen(verdict.code()));
                nla(p, TCA_SKBEDIT_MARK, &mark.to_ne_bytes());
                nla(p, TCA_SKBEDIT_MASK, &mask.to_ne_bytes());
            }
            ActionKind::Classify {
                priority,
                mark,
                mask,
                verdict,
            } => {
                nla(p, TCA_SKBEDIT_PARMS, &tc_gen(verdict.code()));
                nla(p, TCA_SKBEDIT_PRIORITY, &priority.to_ne_bytes());
                nla(p, TCA_SKBEDIT_MARK, &mark.to_ne_bytes());
                nla(p, TCA_SKBEDIT_MASK, &mask.to_ne_bytes());
            }
            ActionKind::Sample { rate, trunc, group } => {
                nla(p, TCA_SAMPLE_PARMS, &tc_gen(TC_ACT_PIPE));
                nla(p, TCA_SAMPLE_RATE, &rate.to_ne_bytes());
                nla(p, TCA_SAMPLE_TRUNC_SIZE, &trunc.to_ne_bytes());
                nla(p, TCA_SAMPLE_PSAMPLE_GROUP, &group.to_ne_bytes());
            }
            ActionKind::Police {
                rate,
                burst,
                unit,
                index,
            } => {
                police(p, rate, burst, unit, index, TC_ACT_SHOT, TC_ACT_PIPE);
            }
            ActionKind::PoliceStorm { rate, burst, unit } => {
                police(p, rate, burst, unit, 0, TC_ACT_PIPE, TC_ACT_UNSPEC);
            }
            ActionKind::Mirror { ifindex } => {
                let mut v = tc_gen(TC_ACT_PIPE);
                v.extend_from_slice(&TCA_EGRESS_MIRROR.to_ne_bytes());
                v.extend_from_slice(&ifindex.to_ne_bytes());
                nla(p, TCA_MIRRED_PARMS, &v);
            }
            ActionKind::Pedit(Pedit::Dscp { value, family }) => pedit(p, value, family),
            ActionKind::Mirred { ifindex } => {
                // struct tc_mirred: tc_gen, eaction, ifindex.
                let mut v = tc_gen(TC_ACT_STOLEN);
                v.extend_from_slice(&TCA_EGRESS_REDIR.to_ne_bytes());
                v.extend_from_slice(&ifindex.to_ne_bytes());
                nla(p, TCA_MIRRED_PARMS, &v);
            }
        });
        if !a.cookie.is_empty() {
            nla(act, TCA_ACT_COOKIE, &a.cookie);
        }
    });
}

/// `TCA_*_ACT`: the action table, numbered from 1.
fn actions(out: &mut Vec<u8>, kind: u16, acts: &[Action]) {
    if acts.is_empty() {
        return;
    }
    nested(out, kind, |tab| {
        let mut index = 0u16;
        for a in acts {
            index += 1;
            action(tab, index, a);
            if let ActionKind::Pedit(Pedit::Dscp {
                family: PeditFamily::Ip,
                ..
            }) = a.kind
            {
                index += 1;
                csum_ipv4(tab, index);
            }
        }
    });
}

/// Address and mask of a prefix, network order.
fn prefix(addr: IpAddr, len: u8) -> (Vec<u8>, Vec<u8>) {
    match addr {
        IpAddr::V4(a) => {
            let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
            (a.octets().to_vec(), mask.to_be_bytes().to_vec())
        }
        IpAddr::V6(a) => {
            let mask = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
            (a.octets().to_vec(), mask.to_be_bytes().to_vec())
        }
    }
}

/// `attrs`: IPv4 address, its mask, IPv6 address, its mask.
fn ip_key(o: &mut Vec<u8>, key: Option<(IpAddr, u8)>, attrs: [u16; 4]) {
    if let Some((addr, len)) = key {
        let (kind, mask) = if addr.is_ipv4() {
            (attrs[0], attrs[1])
        } else {
            (attrs[2], attrs[3])
        };
        let (a, m) = prefix(addr, len);
        nla(o, kind, &a);
        nla(o, mask, &m);
    }
}

/// `attrs`: exact TCP port, exact UDP port, range min, range max.
fn port_key(o: &mut Vec<u8>, key: Option<(u16, u16)>, proto: Option<u8>, attrs: [u16; 4]) {
    match key {
        Some((lo, hi)) if lo == hi => {
            let kind = if proto == Some(IPPROTO_TCP) {
                attrs[0]
            } else {
                attrs[1]
            };
            nla(o, kind, &lo.to_be_bytes());
        }
        Some((lo, hi)) => {
            nla(o, attrs[2], &lo.to_be_bytes());
            nla(o, attrs[3], &hi.to_be_bytes());
        }
        None => {}
    }
}

fn flower(o: &mut Vec<u8>, k: &FlowerKeys, protocol: Protocol) {
    if let Some((mac, mask)) = k.eth_dst {
        nla(o, TCA_FLOWER_KEY_ETH_DST, &mac);
        if let Some(m) = mask {
            nla(o, TCA_FLOWER_KEY_ETH_DST_MASK, &m);
        }
    }
    if let Some((mac, mask)) = k.eth_src {
        nla(o, TCA_FLOWER_KEY_ETH_SRC, &mac);
        if let Some(m) = mask {
            nla(o, TCA_FLOWER_KEY_ETH_SRC_MASK, &m);
        }
    }
    if let (Some(t), Protocol::All) = (k.eth_type, protocol) {
        nla(o, TCA_FLOWER_KEY_ETH_TYPE, &t.to_be_bytes());
    }
    // Flower reads its L3 keys only once `n_proto` is set, which comes from
    // this key, not from the filter's protocol (iproute2 sends both too).
    if matches!(
        protocol,
        Protocol::Ip | Protocol::Ipv6 | Protocol::Dot1Q | Protocol::Dot1Ad | Protocol::MplsUc
    ) {
        let ethertype = protocol.ethertype().to_be_bytes();
        nla(o, TCA_FLOWER_KEY_ETH_TYPE, &ethertype);
    }
    if let Some(v) = k.vlan_id {
        // host order (u16 in cls_flower, iproute2 addattr16); proven by tests/kernel.rs
        nla(o, TCA_FLOWER_KEY_VLAN_ID, &v.to_ne_bytes());
    }
    if let Some(p) = k.vlan_prio {
        nla(o, TCA_FLOWER_KEY_VLAN_PRIO, &[p]);
    }
    if let Some(l) = k.mpls_label {
        // host order (nla_get_u32 in cls_flower); proven by tests/kernel.rs
        nla(o, TCA_FLOWER_KEY_MPLS_LABEL, &l.to_ne_bytes());
    }
    if let Some(p) = k.ip_proto {
        nla(o, TCA_FLOWER_KEY_IP_PROTO, &[p]);
    }
    let src = [
        TCA_FLOWER_KEY_IPV4_SRC,
        TCA_FLOWER_KEY_IPV4_SRC_MASK,
        TCA_FLOWER_KEY_IPV6_SRC,
        TCA_FLOWER_KEY_IPV6_SRC_MASK,
    ];
    let dst = [
        TCA_FLOWER_KEY_IPV4_DST,
        TCA_FLOWER_KEY_IPV4_DST_MASK,
        TCA_FLOWER_KEY_IPV6_DST,
        TCA_FLOWER_KEY_IPV6_DST_MASK,
    ];
    ip_key(o, k.src_ip, src);
    ip_key(o, k.dst_ip, dst);
    let src = [
        TCA_FLOWER_KEY_TCP_SRC,
        TCA_FLOWER_KEY_UDP_SRC,
        TCA_FLOWER_KEY_PORT_SRC_MIN,
        TCA_FLOWER_KEY_PORT_SRC_MAX,
    ];
    let dst = [
        TCA_FLOWER_KEY_TCP_DST,
        TCA_FLOWER_KEY_UDP_DST,
        TCA_FLOWER_KEY_PORT_DST_MIN,
        TCA_FLOWER_KEY_PORT_DST_MAX,
    ];
    port_key(o, k.src_port, k.ip_proto, src);
    port_key(o, k.dst_port, k.ip_proto, dst);
    if let Some((flags, mask)) = k.tcp_flags {
        nla(o, TCA_FLOWER_KEY_TCP_FLAGS, &flags.to_be_bytes());
        nla(o, TCA_FLOWER_KEY_TCP_FLAGS_MASK, &mask.to_be_bytes());
    }
    let (ty, code) = if protocol == Protocol::Ipv6 {
        (TCA_FLOWER_KEY_ICMPV6_TYPE, TCA_FLOWER_KEY_ICMPV6_CODE)
    } else {
        (TCA_FLOWER_KEY_ICMPV4_TYPE, TCA_FLOWER_KEY_ICMPV4_CODE)
    };
    if let Some(t) = k.icmp_type {
        nla(o, ty, &[t]);
    }
    if let Some(c) = k.icmp_code {
        nla(o, code, &[c]);
    }
    if let Some((flags, mask)) = k.flags {
        nla(o, TCA_FLOWER_KEY_FLAGS, &flags.to_be_bytes());
        nla(o, TCA_FLOWER_KEY_FLAGS_MASK, &mask.to_be_bytes());
    }
    if let Some(dscp) = k.ip_tos {
        nla(o, TCA_FLOWER_KEY_IP_TOS, &[dscp << 2]);
        nla(o, TCA_FLOWER_KEY_IP_TOS_MASK, &[0xFC]);
    }
    if let Some(ttl) = k.ip_ttl {
        nla(o, TCA_FLOWER_KEY_IP_TTL, &[ttl]);
        nla(o, TCA_FLOWER_KEY_IP_TTL_MASK, &[0xFF]);
    }
    match k.enc_src_ip {
        Some(IpAddr::V4(a)) => nla(o, TCA_FLOWER_KEY_ENC_IPV4_SRC, &a.octets()),
        Some(IpAddr::V6(a)) => nla(o, TCA_FLOWER_KEY_ENC_IPV6_SRC, &a.octets()),
        None => {}
    }
}

fn chain(body: &mut Vec<u8>, chain: u32) {
    if chain != 0 {
        nla(body, TCA_CHAIN, &chain.to_ne_bytes());
    }
}

/// `nlmsghdr` (request + ack + `flags`) around a `tcmsg` and its attributes.
fn message(kind: u16, flags: u16, seq: u32, tcm: [u32; 4], attrs: &[u8]) -> Vec<u8> {
    let len = 16 + 20 + attrs.len();
    let mut out = Vec::with_capacity(len);
    out.extend_from_slice(&u32::try_from(len).unwrap().to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(&(NLM_F_REQUEST | flags).to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes());
    // tcmsg: family, pad, then ifindex, handle, parent, info.
    out.extend_from_slice(&[0u8; 4]);
    for w in tcm {
        out.extend_from_slice(&w.to_ne_bytes());
    }
    out.extend_from_slice(attrs);
    out
}

fn check_qdisc(q: &Qdisc) -> io::Result<()> {
    match &q.kind {
        QdiscKind::Ets {
            strict,
            quanta,
            priomap,
        } => {
            let bands = usize::from(*strict) + quanta.len();
            if bands == 0 || bands > 16 {
                return Err(invalid("ets needs 1 to 16 bands"));
            }
            if priomap.iter().any(|b| usize::from(*b) >= bands) {
                return Err(invalid("ets priomap names a band that does not exist"));
            }
            if quanta.contains(&0) {
                return Err(invalid("ets quantum 0"));
            }
        }
        QdiscKind::Tbf { rate, burst, .. } => {
            if *rate == 0 || *burst == 0 {
                return Err(invalid("tbf rate and burst must be above 0"));
            }
        }
        QdiscKind::FqCodel { limit: 0, .. } => return Err(invalid("fq_codel limit 0")),
        QdiscKind::FqCodel { .. } => {}
    }
    Ok(())
}

fn add_qdisc(q: &Qdisc, seq: u32) -> Vec<u8> {
    let mut body = Vec::new();
    match &q.kind {
        QdiscKind::Ets {
            strict,
            quanta,
            priomap,
        } => {
            nla(&mut body, TCA_KIND, &cstr("ets"));
            nested(&mut body, TCA_OPTIONS, |o| {
                nla(
                    o,
                    TCA_ETS_NBANDS,
                    &[*strict + u8::try_from(quanta.len()).unwrap_or(0)],
                );
                nla(o, TCA_ETS_NSTRICT, &[*strict]);
                if !quanta.is_empty() {
                    nested(o, TCA_ETS_QUANTA, |n| {
                        for q in quanta {
                            nla(n, TCA_ETS_QUANTA_BAND, &q.to_ne_bytes());
                        }
                    });
                }
                nested(o, TCA_ETS_PRIOMAP, |n| {
                    for b in priomap {
                        nla(n, TCA_ETS_PRIOMAP_BAND, &[*b]);
                    }
                });
            });
        }
        QdiscKind::Tbf { rate, burst, limit } => {
            nla(&mut body, TCA_KIND, &cstr("tbf"));
            nested(&mut body, TCA_OPTIONS, |o| {
                // struct tc_tbf_qopt: rate, peakrate (two tc_ratespec), limit, buffer, mtu.
                let mut v = vec![0u8; 36];
                v[1] = 1; // linklayer ethernet: no rate table
                let small = u32::try_from(*rate).unwrap_or(u32::MAX);
                v[8..12].copy_from_slice(&small.to_ne_bytes());
                v[24..28].copy_from_slice(&limit.to_ne_bytes());
                v[28..32].copy_from_slice(&burst_ticks(u64::from(*burst), *rate).to_ne_bytes());
                nla(o, TCA_TBF_PARMS, &v);
                nla(o, TCA_TBF_RATE64, &rate.to_ne_bytes());
                nla(o, TCA_TBF_BURST, &burst.to_ne_bytes());
            });
        }
        QdiscKind::FqCodel {
            limit,
            ecn,
            ce_threshold_us,
        } => {
            nla(&mut body, TCA_KIND, &cstr("fq_codel"));
            nested(&mut body, TCA_OPTIONS, |o| {
                nla(o, TCA_FQ_CODEL_LIMIT, &limit.to_ne_bytes());
                nla(o, TCA_FQ_CODEL_ECN, &u32::from(*ecn).to_ne_bytes());
                if let Some(us) = ce_threshold_us {
                    nla(o, TCA_FQ_CODEL_CE_THRESHOLD, &us.to_ne_bytes());
                }
            });
        }
    }
    message(
        RTM_NEWQDISC,
        NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
        [q.ifindex, q.handle, q.parent, 0],
        &body,
    )
}

fn add_filter(f: &Filter, seq: u32) -> Vec<u8> {
    let mut body = Vec::new();
    let flags = if f.replace {
        NLM_F_CREATE | NLM_F_REPLACE
    } else {
        NLM_F_CREATE
    };
    match &f.kind {
        Kind::Flower(k) => {
            nla(&mut body, TCA_KIND, &cstr("flower"));
            chain(&mut body, f.chain);
            nested(&mut body, TCA_OPTIONS, |o| {
                flower(o, k, f.protocol);
                actions(o, TCA_FLOWER_ACT, &f.actions);
            });
        }
        Kind::Fw { mask } => {
            nla(&mut body, TCA_KIND, &cstr("fw"));
            chain(&mut body, f.chain);
            nested(&mut body, TCA_OPTIONS, |o| {
                // The head's mask is fixed by its first filter, one per
                // priority.
                nla(o, TCA_FW_MASK, &mask.to_ne_bytes());
                actions(o, TCA_FW_ACT, &f.actions);
            });
        }
    }
    let info = (u32::from(f.prio) << 16) | f.protocol.info();
    message(
        RTM_NEWTFILTER,
        NLM_F_ACK | flags,
        seq,
        [f.ifindex, f.handle, f.hook.parent(), info],
        &body,
    )
}

/// The whole netlink message, `seq` chosen by the caller. Refuses (as
/// `InvalidInput`) a cookie over 16 bytes, a `goto chain` at or above 2^28,
/// an inverted port range, an exact port without `ip_proto` tcp/udp and an
/// over-long prefix.
pub fn encode(req: &Request, seq: u32) -> io::Result<Vec<u8>> {
    Ok(match req {
        Request::Clsact { ifindex } => {
            let mut body = Vec::new();
            nla(&mut body, TCA_KIND, &cstr("clsact"));
            message(
                RTM_NEWQDISC,
                NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
                seq,
                [*ifindex, 0xFFFF_0000, CLSACT, 0],
                &body,
            )
        }
        Request::AddFilter(f) => {
            check(f)?;
            add_filter(f, seq)
        }
        Request::AddQdisc(q) => {
            check_qdisc(q)?;
            add_qdisc(q, seq)
        }
        Request::DelQdisc {
            ifindex,
            parent,
            handle,
        } => message(
            RTM_DELQDISC,
            NLM_F_ACK,
            seq,
            [*ifindex, *handle, *parent, 0],
            &[],
        ),
        Request::DelFilter {
            ifindex,
            hook,
            chain: c,
            prio,
            protocol,
            handle,
        } => {
            let mut body = Vec::new();
            chain(&mut body, *c);
            let info = (u32::from(*prio) << 16) | protocol.info();
            message(
                RTM_DELTFILTER,
                NLM_F_ACK,
                seq,
                [*ifindex, *handle, hook.parent(), info],
                &body,
            )
        }
        Request::FlushChain {
            ifindex,
            hook,
            chain: c,
        } => {
            let mut body = Vec::new();
            nla(&mut body, TCA_CHAIN, &c.to_ne_bytes());
            message(
                RTM_DELCHAIN,
                NLM_F_ACK,
                seq,
                [*ifindex, 0, hook.parent(), 0],
                &body,
            )
        }
    })
}

/// `RTM_GETTFILTER` dump of every filter in `chain` at `hook`.
pub(crate) fn dump_request(ifindex: u32, hook: Hook, chain: u32, seq: u32) -> Vec<u8> {
    let mut body = Vec::new();
    nla(&mut body, TCA_CHAIN, &chain.to_ne_bytes());
    message(
        RTM_GETTFILTER,
        NLM_F_DUMP,
        seq,
        [ifindex, 0, hook.parent(), 0],
        &body,
    )
}

/// `RTM_GETQDISC` dump of every qdisc of the device.
pub(crate) fn qdisc_dump_request(ifindex: u32, seq: u32) -> Vec<u8> {
    message(RTM_GETQDISC, NLM_F_DUMP, seq, [ifindex, 0, 0, 0], &[])
}

/// `RTM_GETTCLASS` dump of every class of the device.
pub(crate) fn class_dump_request(ifindex: u32, seq: u32) -> Vec<u8> {
    message(RTM_GETTCLASS, NLM_F_DUMP, seq, [ifindex, 0, 0, 0], &[])
}

#[cfg(test)]
#[path = "encode_tests.rs"]
mod tests;
