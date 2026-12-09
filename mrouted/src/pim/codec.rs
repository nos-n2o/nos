//! Every PIM message, encoded and decoded (RFC 7761 4.9, RFC 5059 4.1/4.2).
//!
//! The caller strips the IP header. IPv4 messages carry the checksum, and
//! this module computes and checks it. For IPv6 the kernel does the
//! checksum (`IPV6_CHECKSUM`), so this module writes 0 and does not check.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;

/// The PIM version this module speaks (4.9).
pub const PIM_VERSION: u8 = 2;

const T_HELLO: u8 = 0;
const T_REGISTER: u8 = 1;
const T_REGISTER_STOP: u8 = 2;
const T_JOIN_PRUNE: u8 = 3;
const T_BOOTSTRAP: u8 = 4;
const T_ASSERT: u8 = 5;
const T_CRP_ADV: u8 = 8;

const OPT_HOLDTIME: u16 = 1;
const OPT_LAN_PRUNE_DELAY: u16 = 2;
const OPT_DR_PRIORITY: u16 = 19;
const OPT_GENERATION_ID: u16 = 20;
const OPT_ADDRESS_LIST: u16 = 24;

/// One Encoded-Source address with its flags (4.9.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedSource {
    /// The source address.
    pub addr: IpAddr,
    /// The mask length (32 or 128 for one source).
    pub mask_len: u8,
    /// The S (sparse) bit.
    pub sparse: bool,
    /// The W (wildcard) bit: the entry is (*,G).
    pub wildcard: bool,
    /// The R (RPT) bit: the entry is about the RP tree.
    pub rpt: bool,
}

/// One group of a Join/Prune message (4.9.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JpGroup {
    /// The group address.
    pub group: IpAddr,
    /// The group mask length (32 or 128 for one group).
    pub mask_len: u8,
    /// The joined sources.
    pub joins: Vec<EncodedSource>,
    /// The pruned sources.
    pub prunes: Vec<EncodedSource>,
}

/// A Join/Prune message (4.9.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinPrune {
    /// The upstream neighbor the message is for.
    pub upstream: IpAddr,
    /// The holdtime of the join and prune state, in seconds.
    pub holdtime: u16,
    /// The groups.
    pub groups: Vec<JpGroup>,
}

/// The LAN Prune Delay Hello option (4.9.2, option 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LanPruneDelay {
    /// The T bit: the sender can disable join suppression.
    pub t_bit: bool,
    /// The propagation delay, in milliseconds (15 bits).
    pub propagation_delay_ms: u16,
    /// The override interval, in milliseconds.
    pub override_interval_ms: u16,
}

/// A Hello message (4.9.2). The decoder skips unknown options.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hello {
    /// Option 1: the neighbor holdtime, in seconds.
    pub holdtime: Option<u16>,
    /// Option 19: the DR priority.
    pub dr_priority: Option<u32>,
    /// Option 20: the generation ID.
    pub generation_id: Option<u32>,
    /// Option 2: the LAN Prune Delay.
    pub lan_prune_delay: Option<LanPruneDelay>,
    /// Option 24: the secondary addresses of the sender.
    pub secondary: Vec<IpAddr>,
}

/// A Register message (4.9.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Register {
    /// The B (border) bit.
    pub border: bool,
    /// The N (null-register) bit.
    pub null: bool,
    /// The inner IP packet.
    pub inner: Vec<u8>,
}

/// A Register-Stop message (4.9.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterStop {
    /// The group address.
    pub group: IpAddr,
    /// The source address. The unspecified address means any source.
    pub source: IpAddr,
}

/// An Assert message (4.9.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Assert {
    /// The group address.
    pub group: IpAddr,
    /// The source address (unspecified for a (*,G) assert).
    pub source: IpAddr,
    /// The R (RPT) bit.
    pub rpt: bool,
    /// The metric preference (31 bits).
    pub metric_preference: u32,
    /// The route metric.
    pub metric: u32,
}

/// One RP of a Bootstrap group range (RFC 5059 4.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BsrRp {
    /// The RP address.
    pub rp: IpAddr,
    /// The RP holdtime, in seconds.
    pub holdtime: u16,
    /// The RP priority (lower is better).
    pub priority: u8,
}

/// One group range of a Bootstrap message (RFC 5059 4.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BsrGroup {
    /// The group range.
    pub range: IpNet,
    /// The total RP count for the range, over all fragments.
    pub rp_count: u8,
    /// The RPs in this fragment.
    pub rps: Vec<BsrRp>,
}

/// A Bootstrap message fragment (RFC 5059 4.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bootstrap {
    /// The fragment tag, the same in every fragment of one message.
    pub fragment_tag: u16,
    /// The hash mask length for the RP hash (4.7.2).
    pub hash_mask_len: u8,
    /// The BSR priority (higher is better).
    pub priority: u8,
    /// The BSR address.
    pub bsr: IpAddr,
    /// The group ranges.
    pub groups: Vec<BsrGroup>,
    /// The N (No-Forward) bit (RFC 5059 3.2).
    pub no_forward: bool,
}

/// A Candidate-RP-Advertisement message (RFC 5059 4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidateRpAdv {
    /// The RP priority (lower is better).
    pub priority: u8,
    /// The holdtime, in seconds. 0 removes the RP.
    pub holdtime: u16,
    /// The candidate RP address.
    pub rp: IpAddr,
    /// The group ranges. Empty means every multicast group.
    pub groups: Vec<IpNet>,
}

/// Every PIM message this module knows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PimMessage {
    /// Type 0.
    Hello(Hello),
    /// Type 1.
    Register(Register),
    /// Type 2.
    RegisterStop(RegisterStop),
    /// Type 3.
    JoinPrune(JoinPrune),
    /// Type 4.
    Bootstrap(Bootstrap),
    /// Type 5.
    Assert(Assert),
    /// Type 8.
    CandidateRpAdv(CandidateRpAdv),
}

/// Why a message did not decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeError {
    /// The message ends too early.
    Truncated,
    /// The PIM version is not 2.
    BadVersion(u8),
    /// The IPv4 checksum is wrong.
    BadChecksum,
    /// The message type is not known.
    UnknownType(u8),
    /// The address family is not known or does not match the socket.
    BadAddressFamily(u8),
    /// A field has a value that is not permitted.
    Invalid(&'static str),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated => f.write_str("truncated PIM message"),
            Self::BadVersion(v) => write!(f, "bad PIM version {v}"),
            Self::BadChecksum => f.write_str("bad PIM checksum"),
            Self::UnknownType(t) => write!(f, "unknown PIM message type {t}"),
            Self::BadAddressFamily(a) => write!(f, "bad address family {a}"),
            Self::Invalid(why) => write!(f, "invalid PIM message: {why}"),
        }
    }
}

impl std::error::Error for DecodeError {}

/// The Internet checksum (RFC 1071) of `data`.
fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for pair in data.chunks(2) {
        let hi = u32::from(pair[0]) << 8;
        let lo = pair.get(1).map_or(0, |b| u32::from(*b));
        sum += hi | lo;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    // The loop leaves `sum` in 16 bits.
    !u16::try_from(sum).unwrap_or(0xffff)
}

/// A bounds-checked reader. No method panics.
struct Rd<'a> {
    b: &'a [u8],
}

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        if self.b.len() < n {
            return Err(DecodeError::Truncated);
        }
        let (head, tail) = self.b.split_at(n);
        self.b = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, DecodeError> {
        let s = self.take(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }

    fn u32(&mut self) -> Result<u32, DecodeError> {
        let s = self.take(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }

    /// The address after its family and encoding type (4.9.1).
    fn addr_body(&mut self, family: u8, enc: u8, ipv6: bool) -> Result<IpAddr, DecodeError> {
        if family != if ipv6 { 2 } else { 1 } {
            return Err(DecodeError::BadAddressFamily(family));
        }
        if enc != 0 {
            return Err(DecodeError::Invalid("encoding type"));
        }
        Ok(if ipv6 {
            let mut o = [0u8; 16];
            o.copy_from_slice(self.take(16)?);
            IpAddr::V6(Ipv6Addr::from(o))
        } else {
            let mut o = [0u8; 4];
            o.copy_from_slice(self.take(4)?);
            IpAddr::V4(Ipv4Addr::from(o))
        })
    }

    /// Encoded-Unicast (4.9.1).
    fn unicast(&mut self, ipv6: bool) -> Result<IpAddr, DecodeError> {
        let (family, enc) = (self.u8()?, self.u8()?);
        self.addr_body(family, enc, ipv6)
    }

    /// Encoded-Group: the Z/B flags are ignored.
    fn group(&mut self, ipv6: bool) -> Result<(IpAddr, u8), DecodeError> {
        let (family, enc) = (self.u8()?, self.u8()?);
        let _flags = self.u8()?;
        let mask_len = self.u8()?;
        let addr = self.addr_body(family, enc, ipv6)?;
        check_mask(mask_len, ipv6)?;
        Ok((addr, mask_len))
    }

    fn source(&mut self, ipv6: bool) -> Result<EncodedSource, DecodeError> {
        let (family, enc) = (self.u8()?, self.u8()?);
        let flags = self.u8()?;
        let mask_len = self.u8()?;
        let addr = self.addr_body(family, enc, ipv6)?;
        check_mask(mask_len, ipv6)?;
        Ok(EncodedSource {
            addr,
            mask_len,
            sparse: flags & 4 != 0,
            wildcard: flags & 2 != 0,
            rpt: flags & 1 != 0,
        })
    }
}

fn max_len(ipv6: bool) -> u8 {
    if ipv6 {
        128
    } else {
        32
    }
}

fn check_mask(mask_len: u8, ipv6: bool) -> Result<(), DecodeError> {
    if mask_len > max_len(ipv6) {
        return Err(DecodeError::Invalid("mask length"));
    }
    Ok(())
}

/// Decodes one PIM message. `msg` starts at the PIM header; `ipv6` is the
/// family of the socket it came from (4.9).
///
/// # Errors
///
/// A [`DecodeError`] for a message that is truncated, has a bad version,
/// checksum, type or address family, or a field out of range.
pub fn decode(msg: &[u8], ipv6: bool) -> Result<PimMessage, DecodeError> {
    let mut r = Rd { b: msg };
    let first = r.u8()?;
    let flags = r.u8()?;
    let _checksum = r.u16()?;
    let version = first >> 4;
    let kind = first & 0x0f;
    if version != PIM_VERSION {
        return Err(DecodeError::BadVersion(version));
    }
    if !ipv6 {
        verify_checksum(msg, kind)?;
    }
    match kind {
        T_HELLO => decode_hello(&mut r, ipv6).map(PimMessage::Hello),
        T_REGISTER => decode_register(&mut r).map(PimMessage::Register),
        T_REGISTER_STOP => Ok(PimMessage::RegisterStop(RegisterStop {
            group: r.group(ipv6)?.0,
            source: r.unicast(ipv6)?,
        })),
        T_JOIN_PRUNE => decode_join_prune(&mut r, ipv6).map(PimMessage::JoinPrune),
        T_BOOTSTRAP => decode_bootstrap(&mut r, ipv6, flags & 0x80 != 0).map(PimMessage::Bootstrap),
        T_ASSERT => decode_assert(&mut r, ipv6).map(PimMessage::Assert),
        T_CRP_ADV => decode_crp_adv(&mut r, ipv6).map(PimMessage::CandidateRpAdv),
        other => Err(DecodeError::UnknownType(other)),
    }
}

/// 4.9: the checksum covers the whole message, except a Register, where it
/// covers the first 8 bytes. A Register summed over the whole message is
/// accepted too (4.9.3 permits it for old routers).
fn verify_checksum(msg: &[u8], kind: u8) -> Result<(), DecodeError> {
    if checksum(msg) == 0 {
        return Ok(());
    }
    if kind == T_REGISTER && msg.len() >= 8 && checksum(&msg[..8]) == 0 {
        return Ok(());
    }
    Err(DecodeError::BadChecksum)
}

fn decode_hello(r: &mut Rd<'_>, ipv6: bool) -> Result<Hello, DecodeError> {
    let mut h = Hello::default();
    while !r.b.is_empty() {
        let kind = r.u16()?;
        let len = usize::from(r.u16()?);
        let mut v = Rd { b: r.take(len)? };
        let need = |n: usize| {
            if len == n {
                Ok(())
            } else {
                Err(DecodeError::Invalid("hello option length"))
            }
        };
        match kind {
            OPT_HOLDTIME => {
                need(2)?;
                h.holdtime = Some(v.u16()?);
            }
            OPT_LAN_PRUNE_DELAY => {
                need(4)?;
                let delay = v.u16()?;
                h.lan_prune_delay = Some(LanPruneDelay {
                    t_bit: delay & 0x8000 != 0,
                    propagation_delay_ms: delay & 0x7fff,
                    override_interval_ms: v.u16()?,
                });
            }
            OPT_DR_PRIORITY => {
                need(4)?;
                h.dr_priority = Some(v.u32()?);
            }
            OPT_GENERATION_ID => {
                need(4)?;
                h.generation_id = Some(v.u32()?);
            }
            OPT_ADDRESS_LIST => {
                while !v.b.is_empty() {
                    h.secondary.push(v.unicast(ipv6)?);
                }
            }
            _ => {}
        }
    }
    Ok(h)
}

fn decode_register(r: &mut Rd<'_>) -> Result<Register, DecodeError> {
    let bits = r.u32()?;
    Ok(Register {
        border: bits & 0x8000_0000 != 0,
        null: bits & 0x4000_0000 != 0,
        inner: r.b.to_vec(),
    })
}

fn decode_join_prune(r: &mut Rd<'_>, ipv6: bool) -> Result<JoinPrune, DecodeError> {
    let upstream = r.unicast(ipv6)?;
    let _reserved = r.u8()?;
    let count = r.u8()?;
    let holdtime = r.u16()?;
    let mut groups = Vec::new();
    for _ in 0..count {
        let (group, mask_len) = r.group(ipv6)?;
        let n_join = r.u16()?;
        let n_prune = r.u16()?;
        let joins = (0..n_join)
            .map(|_| r.source(ipv6))
            .collect::<Result<_, _>>()?;
        let prunes = (0..n_prune)
            .map(|_| r.source(ipv6))
            .collect::<Result<_, _>>()?;
        groups.push(JpGroup {
            group,
            mask_len,
            joins,
            prunes,
        });
    }
    Ok(JoinPrune {
        upstream,
        holdtime,
        groups,
    })
}

fn decode_bootstrap(
    r: &mut Rd<'_>,
    ipv6: bool,
    no_forward: bool,
) -> Result<Bootstrap, DecodeError> {
    let fragment_tag = r.u16()?;
    let hash_mask_len = r.u8()?;
    check_mask(hash_mask_len, ipv6)?;
    let priority = r.u8()?;
    let bsr = r.unicast(ipv6)?;
    let mut groups = Vec::new();
    while !r.b.is_empty() {
        let range = net(r.group(ipv6)?)?;
        let rp_count = r.u8()?;
        let frag_count = r.u8()?;
        let _reserved = r.u16()?;
        let mut rps = Vec::new();
        for _ in 0..frag_count {
            let rp = r.unicast(ipv6)?;
            let holdtime = r.u16()?;
            let priority = r.u8()?;
            let _reserved = r.u8()?;
            rps.push(BsrRp {
                rp,
                holdtime,
                priority,
            });
        }
        groups.push(BsrGroup {
            range,
            rp_count,
            rps,
        });
    }
    Ok(Bootstrap {
        fragment_tag,
        hash_mask_len,
        priority,
        bsr,
        groups,
        no_forward,
    })
}

fn net((addr, len): (IpAddr, u8)) -> Result<IpNet, DecodeError> {
    // `group()` checked the mask length, so this cannot fail.
    IpNet::new(addr, len).map_err(|_| DecodeError::Invalid("mask length"))
}

fn decode_assert(r: &mut Rd<'_>, ipv6: bool) -> Result<Assert, DecodeError> {
    let group = r.group(ipv6)?.0;
    let source = r.unicast(ipv6)?;
    let pref = r.u32()?;
    Ok(Assert {
        group,
        source,
        rpt: pref & 0x8000_0000 != 0,
        metric_preference: pref & 0x7fff_ffff,
        metric: r.u32()?,
    })
}

fn decode_crp_adv(r: &mut Rd<'_>, ipv6: bool) -> Result<CandidateRpAdv, DecodeError> {
    let count = r.u8()?;
    let priority = r.u8()?;
    let holdtime = r.u16()?;
    let rp = r.unicast(ipv6)?;
    let groups = (0..count)
        .map(|_| net(r.group(ipv6)?))
        .collect::<Result<_, _>>()?;
    Ok(CandidateRpAdv {
        priority,
        holdtime,
        rp,
        groups,
    })
}

/// A writer for the encoded addresses of 4.9.1.
struct Wr(Vec<u8>);

impl Wr {
    fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }

    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }

    fn raw_addr(&mut self, a: IpAddr) {
        match a {
            IpAddr::V4(v4) => self.0.extend_from_slice(&v4.octets()),
            IpAddr::V6(v6) => self.0.extend_from_slice(&v6.octets()),
        }
    }

    fn family(a: IpAddr) -> u8 {
        if a.is_ipv4() {
            1
        } else {
            2
        }
    }

    fn unicast(&mut self, a: IpAddr) {
        self.0.extend_from_slice(&[Self::family(a), 0]);
        self.raw_addr(a);
    }

    fn group(&mut self, a: IpAddr, mask_len: u8) {
        self.0.extend_from_slice(&[Self::family(a), 0, 0, mask_len]);
        self.raw_addr(a);
    }

    fn source(&mut self, s: &EncodedSource) {
        let flags = u8::from(s.sparse) << 2 | u8::from(s.wildcard) << 1 | u8::from(s.rpt);
        self.0
            .extend_from_slice(&[Self::family(s.addr), 0, flags, s.mask_len]);
        self.raw_addr(s.addr);
    }

    fn option(&mut self, kind: u16, value: &[u8]) {
        self.u16(kind);
        // Option values here are at most a few hundred bytes.
        self.u16(u16::try_from(value.len()).unwrap_or(u16::MAX));
        self.0.extend_from_slice(value);
    }
}

/// Encodes one PIM message (4.9). For IPv4 the checksum is filled in (for
/// a Register, over the first 8 bytes only). For IPv6 it is left 0: the
/// kernel fills it.
#[must_use]
pub fn encode(m: &PimMessage, ipv6: bool) -> Vec<u8> {
    let (kind, flags) = match m {
        PimMessage::Hello(_) => (T_HELLO, 0),
        PimMessage::Register(_) => (T_REGISTER, 0),
        PimMessage::RegisterStop(_) => (T_REGISTER_STOP, 0),
        PimMessage::JoinPrune(_) => (T_JOIN_PRUNE, 0),
        PimMessage::Bootstrap(b) => (T_BOOTSTRAP, if b.no_forward { 0x80 } else { 0 }),
        PimMessage::Assert(_) => (T_ASSERT, 0),
        PimMessage::CandidateRpAdv(_) => (T_CRP_ADV, 0),
    };
    let mut w = Wr(vec![PIM_VERSION << 4 | kind, flags, 0, 0]);
    match m {
        PimMessage::Hello(h) => encode_hello(&mut w, h),
        PimMessage::Register(reg) => {
            w.u32(u32::from(reg.border) << 31 | u32::from(reg.null) << 30);
            w.0.extend_from_slice(&reg.inner);
        }
        PimMessage::RegisterStop(rs) => {
            w.group(rs.group, max_len(rs.group.is_ipv6()));
            w.unicast(rs.source);
        }
        PimMessage::JoinPrune(jp) => encode_join_prune(&mut w, jp),
        PimMessage::Bootstrap(b) => encode_bootstrap(&mut w, b),
        PimMessage::Assert(a) => {
            w.group(a.group, max_len(a.group.is_ipv6()));
            w.unicast(a.source);
            w.u32(u32::from(a.rpt) << 31 | a.metric_preference & 0x7fff_ffff);
            w.u32(a.metric);
        }
        PimMessage::CandidateRpAdv(c) => {
            w.0.push(u8::try_from(c.groups.len()).unwrap_or(u8::MAX));
            w.0.push(c.priority);
            w.u16(c.holdtime);
            w.unicast(c.rp);
            for g in c.groups.iter().take(usize::from(u8::MAX)) {
                w.group(g.network(), g.prefix_len());
            }
        }
    }
    let mut out = w.0;
    if !ipv6 {
        let end = if kind == T_REGISTER { 8 } else { out.len() };
        let sum = checksum(&out[..end]);
        out[2..4].copy_from_slice(&sum.to_be_bytes());
    }
    out
}

fn encode_hello(w: &mut Wr, h: &Hello) {
    if let Some(t) = h.holdtime {
        w.option(OPT_HOLDTIME, &t.to_be_bytes());
    }
    if let Some(d) = h.lan_prune_delay {
        let first = u16::from(d.t_bit) << 15 | d.propagation_delay_ms & 0x7fff;
        let mut v = first.to_be_bytes().to_vec();
        v.extend_from_slice(&d.override_interval_ms.to_be_bytes());
        w.option(OPT_LAN_PRUNE_DELAY, &v);
    }
    if let Some(p) = h.dr_priority {
        w.option(OPT_DR_PRIORITY, &p.to_be_bytes());
    }
    if let Some(g) = h.generation_id {
        w.option(OPT_GENERATION_ID, &g.to_be_bytes());
    }
    if !h.secondary.is_empty() {
        let mut list = Wr(Vec::new());
        for a in &h.secondary {
            list.unicast(*a);
        }
        w.option(OPT_ADDRESS_LIST, &list.0);
    }
}

fn encode_join_prune(w: &mut Wr, jp: &JoinPrune) {
    w.unicast(jp.upstream);
    w.0.push(0);
    // ponytail: at most 255 groups per message; the caller splits larger sets.
    w.0.push(u8::try_from(jp.groups.len()).unwrap_or(u8::MAX));
    w.u16(jp.holdtime);
    for g in jp.groups.iter().take(usize::from(u8::MAX)) {
        w.group(g.group, g.mask_len);
        w.u16(u16::try_from(g.joins.len()).unwrap_or(u16::MAX));
        w.u16(u16::try_from(g.prunes.len()).unwrap_or(u16::MAX));
        for s in g.joins.iter().chain(&g.prunes) {
            w.source(s);
        }
    }
}

fn encode_bootstrap(w: &mut Wr, b: &Bootstrap) {
    w.u16(b.fragment_tag);
    w.0.extend_from_slice(&[b.hash_mask_len, b.priority]);
    w.unicast(b.bsr);
    for g in &b.groups {
        w.group(g.range.network(), g.range.prefix_len());
        let frag = u8::try_from(g.rps.len()).unwrap_or(u8::MAX);
        w.0.extend_from_slice(&[g.rp_count, frag, 0, 0]);
        for rp in g.rps.iter().take(usize::from(frag)) {
            w.unicast(rp.rp);
            w.u16(rp.holdtime);
            w.0.extend_from_slice(&[rp.priority, 0]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn src(a: &str, mask_len: u8) -> EncodedSource {
        EncodedSource {
            addr: v4(a),
            mask_len,
            sparse: true,
            wildcard: false,
            rpt: true,
        }
    }

    fn samples4() -> Vec<PimMessage> {
        vec![
            PimMessage::Hello(Hello {
                holdtime: Some(105),
                dr_priority: Some(7),
                generation_id: Some(0xdead_beef),
                lan_prune_delay: Some(LanPruneDelay {
                    t_bit: true,
                    propagation_delay_ms: 500,
                    override_interval_ms: 2500,
                }),
                secondary: vec![v4("10.0.0.2"), v4("10.0.1.2")],
            }),
            PimMessage::Hello(Hello::default()),
            PimMessage::Register(Register {
                border: true,
                null: false,
                inner: vec![0x45, 0, 0, 20, 1, 2, 3],
            }),
            PimMessage::Register(Register {
                border: false,
                null: true,
                inner: vec![],
            }),
            PimMessage::RegisterStop(RegisterStop {
                group: v4("239.1.1.1"),
                source: v4("0.0.0.0"),
            }),
            PimMessage::JoinPrune(JoinPrune {
                upstream: v4("10.0.0.1"),
                holdtime: 210,
                groups: vec![
                    JpGroup {
                        group: v4("239.1.1.1"),
                        mask_len: 32,
                        joins: vec![EncodedSource {
                            wildcard: true,
                            ..src("10.9.9.9", 32)
                        }],
                        prunes: vec![src("10.1.1.1", 32)],
                    },
                    JpGroup {
                        group: v4("239.2.0.0"),
                        mask_len: 16,
                        joins: vec![],
                        prunes: vec![],
                    },
                ],
            }),
            PimMessage::Bootstrap(Bootstrap {
                fragment_tag: 0x1234,
                hash_mask_len: 30,
                priority: 64,
                bsr: v4("10.0.0.9"),
                groups: vec![
                    BsrGroup {
                        range: "224.0.0.0/4".parse().unwrap(),
                        rp_count: 2,
                        rps: vec![BsrRp {
                            rp: v4("10.0.0.5"),
                            holdtime: 150,
                            priority: 1,
                        }],
                    },
                    BsrGroup {
                        range: "239.0.0.0/8".parse().unwrap(),
                        rp_count: 0,
                        rps: vec![],
                    },
                ],
                no_forward: true,
            }),
            PimMessage::Assert(Assert {
                group: v4("239.1.1.1"),
                source: v4("10.1.1.1"),
                rpt: true,
                metric_preference: 110,
                metric: 20,
            }),
            PimMessage::CandidateRpAdv(CandidateRpAdv {
                priority: 3,
                holdtime: 150,
                rp: v4("10.0.0.5"),
                groups: vec!["239.0.0.0/8".parse().unwrap()],
            }),
        ]
    }

    fn samples6() -> Vec<PimMessage> {
        let a = |s: &str| -> IpAddr { s.parse().unwrap() };
        vec![
            PimMessage::Hello(Hello {
                holdtime: Some(0xffff),
                secondary: vec![a("2001:db8::2")],
                ..Hello::default()
            }),
            PimMessage::JoinPrune(JoinPrune {
                upstream: a("fe80::1"),
                holdtime: 210,
                groups: vec![JpGroup {
                    group: a("ff3e::1"),
                    mask_len: 128,
                    joins: vec![EncodedSource {
                        addr: a("2001:db8::9"),
                        mask_len: 128,
                        sparse: true,
                        wildcard: false,
                        rpt: false,
                    }],
                    prunes: vec![],
                }],
            }),
            PimMessage::Bootstrap(Bootstrap {
                fragment_tag: 1,
                hash_mask_len: 126,
                priority: 1,
                bsr: a("2001:db8::9"),
                groups: vec![BsrGroup {
                    range: "ff00::/8".parse().unwrap(),
                    rp_count: 1,
                    rps: vec![BsrRp {
                        rp: a("2001:db8::5"),
                        holdtime: 150,
                        priority: 0,
                    }],
                }],
                no_forward: false,
            }),
            PimMessage::RegisterStop(RegisterStop {
                group: a("ff3e::1"),
                source: a("::"),
            }),
            PimMessage::Assert(Assert {
                group: a("ff3e::1"),
                source: a("2001:db8::9"),
                rpt: false,
                metric_preference: 1,
                metric: 2,
            }),
            PimMessage::CandidateRpAdv(CandidateRpAdv {
                priority: 0,
                holdtime: 0,
                rp: a("2001:db8::5"),
                groups: vec![],
            }),
        ]
    }

    #[test]
    fn round_trip_every_message() {
        for m in samples4() {
            let bytes = encode(&m, false);
            assert_eq!(decode(&bytes, false), Ok(m.clone()), "{m:?}");
        }
        for m in samples6() {
            let bytes = encode(&m, true);
            assert_eq!(
                &bytes[2..4],
                &[0, 0],
                "IPv6 leaves the checksum to the kernel"
            );
            assert_eq!(decode(&bytes, true), Ok(m.clone()), "{m:?}");
        }
    }

    #[test]
    fn every_prefix_decodes_without_panic() {
        for (ms, ipv6) in [(samples4(), false), (samples6(), true)] {
            for m in ms {
                let bytes = encode(&m, ipv6);
                for i in 0..bytes.len() {
                    let _ = decode(&bytes[..i], ipv6);
                }
            }
        }
        assert_eq!(decode(&[], false), Err(DecodeError::Truncated));
    }

    #[test]
    fn truncated_messages() {
        // IPv6: no checksum, so the truncation itself is the error.
        for m in samples6() {
            let bytes = encode(&m, true);
            let cut = &bytes[..bytes.len() - 1];
            assert_eq!(decode(cut, true), Err(DecodeError::Truncated), "{m:?}");
        }
        assert_eq!(
            decode(&[0x21, 0, 0, 0, 0], true),
            Err(DecodeError::Truncated)
        );
    }

    #[test]
    fn checksums() {
        let reg = PimMessage::Register(Register {
            border: false,
            null: false,
            inner: vec![1, 2, 3, 4, 5],
        });
        let mut bytes = encode(&reg, false);
        // Only the header is covered: the payload can change.
        bytes[9] ^= 0xff;
        assert!(decode(&bytes, false).is_ok());
        // A Register summed over the whole message is accepted too.
        let bytes = with_sum(bytes);
        assert!(decode(&bytes, false).is_ok());
        let mut bad = bytes;
        bad[4] ^= 0x80;
        assert_eq!(decode(&bad, false), Err(DecodeError::BadChecksum));
        // A short Register cannot have a header checksum.
        assert_eq!(
            decode(&[0x21, 0, 0, 1], false),
            Err(DecodeError::BadChecksum)
        );
        let mut hello = encode(&samples4()[0], false);
        hello[5] ^= 1;
        assert_eq!(decode(&hello, false), Err(DecodeError::BadChecksum));
        // An odd length sums the last byte as the high half of a word.
        assert_eq!(checksum(&[0x01]), !0x0100);
        // The carry folds back in.
        assert_eq!(checksum(&[0xff, 0xff, 0x00, 0x02]), !0x0002);
    }

    fn with_sum(mut b: Vec<u8>) -> Vec<u8> {
        b[2..4].copy_from_slice(&[0, 0]);
        let sum = checksum(&b);
        b[2..4].copy_from_slice(&sum.to_be_bytes());
        b
    }

    #[test]
    fn header_errors() {
        assert_eq!(
            decode(&with_sum(vec![0x10, 0, 0, 0]), false),
            Err(DecodeError::BadVersion(1))
        );
        assert_eq!(
            decode(&with_sum(vec![0x26, 0, 0, 0]), false),
            Err(DecodeError::UnknownType(6))
        );
    }

    #[test]
    fn address_errors() {
        let rs = PimMessage::RegisterStop(RegisterStop {
            group: v4("239.1.1.1"),
            source: v4("10.1.1.1"),
        });
        let bytes = encode(&rs, false);
        assert_eq!(decode(&bytes, true), Err(DecodeError::BadAddressFamily(1)));
        let mut b = bytes.clone();
        b[5] = 1; // encoding type
        assert_eq!(
            decode(&with_sum(b), false),
            Err(DecodeError::Invalid("encoding type"))
        );
        let mut b = bytes.clone();
        b[7] = 33; // group mask length
        assert_eq!(
            decode(&with_sum(b), false),
            Err(DecodeError::Invalid("mask length"))
        );
        let mut b = bytes;
        b[12] = 2; // unicast family
        assert_eq!(
            decode(&with_sum(b), false),
            Err(DecodeError::BadAddressFamily(2))
        );
        // An Encoded-Source with a bad mask length.
        let mut b = encode(&samples4()[5], false);
        b[29] = 40;
        assert_eq!(
            decode(&with_sum(b), false),
            Err(DecodeError::Invalid("mask length"))
        );
        // A Bootstrap hash mask length out of range.
        let mut b = encode(&samples4()[6], false);
        b[6] = 33;
        assert_eq!(
            decode(&with_sum(b), false),
            Err(DecodeError::Invalid("mask length"))
        );
    }

    #[test]
    fn hello_options() {
        // Unknown option 99 is skipped; option 24 can be empty.
        let b = with_sum(vec![
            0x20, 0, 0, 0, 0, 99, 0, 1, 7, 0, 24, 0, 0, 0, 1, 0, 2, 0, 9,
        ]);
        let want = Hello {
            holdtime: Some(9),
            ..Hello::default()
        };
        assert_eq!(decode(&b, false), Ok(PimMessage::Hello(want)));
        for kind in [1u8, 2, 19, 20] {
            let b = with_sum(vec![0x20, 0, 0, 0, 0, kind, 0, 1, 7]);
            assert_eq!(
                decode(&b, false),
                Err(DecodeError::Invalid("hello option length"))
            );
        }
        // An option longer than the message.
        let b = with_sum(vec![0x20, 0, 0, 0, 0, 1, 0, 9, 7]);
        assert_eq!(decode(&b, false), Err(DecodeError::Truncated));
    }

    #[test]
    fn errors_display() {
        let all = [
            DecodeError::Truncated,
            DecodeError::BadVersion(3),
            DecodeError::BadChecksum,
            DecodeError::UnknownType(9),
            DecodeError::BadAddressFamily(5),
            DecodeError::Invalid("x"),
        ];
        let text: Vec<String> = all.iter().map(ToString::to_string).collect();
        assert_eq!(
            text,
            [
                "truncated PIM message",
                "bad PIM version 3",
                "bad PIM checksum",
                "unknown PIM message type 9",
                "bad address family 5",
                "invalid PIM message: x",
            ]
        );
    }
}
