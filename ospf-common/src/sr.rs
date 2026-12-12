//! Segment routing pieces `nos-ospfd` (RFC 8665) and `nos-ospfv3d` (RFC 8666)
//! share (#1815): the Router Information SR TLVs, the RFC 9350 flexible
//! algorithm definition and its pruning rule, the RFC 8920 ASLA, the
//! Prefix-SID/Adj-SID sub-TLVs (the two RFCs differ in sub-TLV type numbers
//! and in the octet order of the fixed fields: see `Dialect`) and the
//! per-next-hop label rules. Pure bytes and rules; no NOS dependencies.

use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;

/// One TLV: type, length, value zero-padded to 4 octets.
pub fn put_tlv(buf: &mut Vec<u8>, tlv_type: u16, value: &[u8]) {
    buf.extend_from_slice(&tlv_type.to_be_bytes());
    buf.extend_from_slice(&u16::try_from(value.len()).unwrap_or(u16::MAX).to_be_bytes());
    buf.extend_from_slice(value);
    buf.resize(buf.len().next_multiple_of(4), 0);
}

/// Splits a TLV run into `(type, value)`; `None` when a TLV overruns it.
#[must_use]
pub fn tlvs(mut data: &[u8]) -> Option<Vec<(u16, &[u8])>> {
    let mut out = Vec::new();
    while data.len() >= 4 {
        let t = u16::from_be_bytes([data[0], data[1]]);
        let len = usize::from(u16::from_be_bytes([data[2], data[3]]));
        out.push((t, data.get(4..4 + len)?));
        data = data.get(4 + len.next_multiple_of(4)..).unwrap_or_default();
    }
    Some(out)
}

/// A big-endian `u32` from exactly four octets.
#[must_use]
pub fn u32_at(v: &[u8]) -> Option<u32> {
    <[u8; 4]>::try_from(v).ok().map(u32::from_be_bytes)
}

fn addr4(v: &[u8]) -> Option<Ipv4Addr> {
    <[u8; 4]>::try_from(v).ok().map(Ipv4Addr::from)
}

/// RFC 8665 §3.1/§3.2: the SR-Algorithm and SID/Label Range TLVs of the RI LSA
/// (the same in RFC 8666 §4: the RI LSA is shared).
pub const TLV_RI_SR_ALGORITHM: u16 = 8;
pub const TLV_RI_SID_LABEL_RANGE: u16 = 9;
/// RFC 8665 §2.1 sub-TLV of the SID/Label Range TLV: a label (length 3) or SID.
pub const SUB_SID_LABEL: u16 = 1;
/// The only base algorithm: SPF.
pub const SR_ALGO_SPF: u8 = 0;
/// RFC 8665 §5 / RFC 8666 §6 Prefix-SID flags: NP (no PHP), E (explicit
/// null), V (value is a label), L (local).
pub const PREFIX_SID_FLAG_NP: u8 = 0x40;
pub const PREFIX_SID_FLAG_E: u8 = 0x10;
const PREFIX_FLAG_V: u8 = 0x08;
const PREFIX_FLAG_L: u8 = 0x04;
/// Adj-SID flags: B (backup), V, L.
pub const ADJ_SID_FLAG_B: u8 = 0x80;
const ADJ_FLAG_V: u8 = 0x40;
const ADJ_FLAG_L: u8 = 0x20;
/// Explicit null labels (RFC 3032): IPv4 0, IPv6 2.
pub const EXPLICIT_NULL_V4: u32 = 0;
pub const EXPLICIT_NULL_V6: u32 = 2;

/// Where the two RFCs differ: the sub-TLV type numbers and the order of the
/// fixed octets after the flags (v2: reserved, MT-ID, algorithm/weight; v3:
/// algorithm/weight, then two reserved).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Dialect {
    pub prefix_sid: u16,
    pub adj_sid: u16,
    pub lan_adj_sid: u16,
    /// The ASLA sub-TLV (RFC 8920 §5).
    pub asla: u16,
    v3: bool,
}

/// RFC 8665 / RFC 7684 `OSPFv2`.
pub const V2: Dialect = Dialect {
    prefix_sid: 2,
    adj_sid: 2,
    lan_adj_sid: 3,
    asla: 10,
    v3: false,
};
/// RFC 8666 `OSPFv3`.
pub const V3: Dialect = Dialect {
    prefix_sid: 4,
    adj_sid: 5,
    lan_adj_sid: 6,
    asla: 11,
    v3: true,
};

/// A router's SR capability from its RI LSA: the algorithms, the SRGB ranges
/// `(first label, size)` and the RFC 9350 FADs (the first valid one per
/// algorithm).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RouterInfoSr {
    pub algorithms: Vec<u8>,
    pub srgb: Vec<(u32, u32)>,
    pub fads: Vec<Fad>,
}

/// Appends the SR-Algorithm (SPF, then `algos`), SID/Label Range and one FAD
/// TLV per entry of `fads` to an RI LSA body.
pub fn encode_sr_tlvs(buf: &mut Vec<u8>, srgb: (u32, u32), algos: &[u8], fads: &[Fad]) {
    let (start, range) = srgb;
    let mut a = vec![SR_ALGO_SPF];
    a.extend_from_slice(algos);
    put_tlv(buf, TLV_RI_SR_ALGORITHM, &a);
    let r = range.to_be_bytes();
    let mut v = vec![r[1], r[2], r[3], 0];
    put_tlv(&mut v, SUB_SID_LABEL, &start.to_be_bytes()[1..]);
    put_tlv(buf, TLV_RI_SID_LABEL_RANGE, &v);
    for f in fads {
        put_tlv(buf, TLV_RI_FAD, &encode_fad(f));
    }
}

/// The SR TLVs of an RI LSA body; `None` for a malformed body or one without
/// an SR-Algorithm TLV. Ranges with a SID (not label) base, and a malformed
/// one, are skipped.
#[must_use]
pub fn decode_sr_tlvs(body: &[u8]) -> Option<RouterInfoSr> {
    let mut sr = RouterInfoSr::default();
    let mut seen = false;
    for (t, v) in tlvs(body)? {
        if t == TLV_RI_FAD {
            // The first valid FAD of an algorithm counts (RFC 9350 §5.2).
            if let Some(f) = decode_fad(v)
                && !sr.fads.iter().any(|o| o.algorithm == f.algorithm)
            {
                sr.fads.push(f);
            }
        } else if t == TLV_RI_SR_ALGORITHM {
            seen = true;
            sr.algorithms.extend_from_slice(v);
        } else if t == TLV_RI_SID_LABEL_RANGE && v.len() >= 4 {
            let size = u32::from_be_bytes([0, v[0], v[1], v[2]]);
            for (st, sv) in tlvs(&v[4..]).unwrap_or_default() {
                if st == SUB_SID_LABEL && sv.len() == 3 {
                    let first = u32::from_be_bytes([0, sv[0], sv[1], sv[2]]) & 0xF_FFFF;
                    sr.srgb.push((first, size));
                }
            }
        }
    }
    seen.then_some(sr)
}

/// RFC 9350 §5.1: the Flexible Algorithm Definition TLV of the RI LSA, and its
/// sub-TLVs (Exclude, Include-Any and Include-All Admin Group in RFC 7308's
/// word format, Flags, Exclude SRLG).
pub const TLV_RI_FAD: u16 = 16;
pub const SUB_FAD_EXCLUDE_AG: u16 = 1;
pub const SUB_FAD_INCLUDE_ANY_AG: u16 = 2;
pub const SUB_FAD_INCLUDE_ALL_AG: u16 = 3;
pub const SUB_FAD_FLAGS: u16 = 4;
pub const SUB_FAD_EXCLUDE_SRLG: u16 = 5;
/// RFC 9350 §5.1 Flags: the M bit (bit 0, most significant) asks for the
/// algorithm's own prefix metrics (FAPM), not built.
pub const FAD_FLAG_M: u8 = 0x80;
/// RFC 9350 §5.1 Metric-Type values.
pub const FAD_METRIC_IGP: u8 = 0;
pub const FAD_METRIC_DELAY: u8 = 1;
pub const FAD_METRIC_TE: u8 = 2;

/// A Flexible Algorithm Definition. The admin group lists are RFC 7308 words
/// (bit 0 is the least significant bit of the first word).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Fad {
    pub algorithm: u8,
    pub metric_type: u8,
    pub calc_type: u8,
    pub priority: u8,
    pub exclude: Vec<u32>,
    pub include_any: Vec<u32>,
    pub include_all: Vec<u32>,
    /// The Flags sub-TLV octets, empty when absent.
    pub flags: Vec<u8>,
    /// An Exclude SRLG sub-TLV was present (not built).
    pub srlg: bool,
}

impl Fad {
    /// True when this router's rules cover the definition: calc-type SPF, a
    /// known metric type, no M flag and no SRLG exclusion (RFC 9350 §5.3: a
    /// router that does not support a FAD does not take part in the algorithm).
    #[must_use]
    pub fn supported(&self) -> bool {
        self.calc_type == 0
            && self.metric_type <= FAD_METRIC_TE
            && !self.srlg
            && self.flags.first().is_none_or(|f| f & FAD_FLAG_M == 0)
    }
}

/// The RFC 7308 words of the admin group `bits` (0 to 31 here: one word); empty
/// for no bit.
#[must_use]
pub fn groups_to_words(bits: &[u32]) -> Vec<u32> {
    let w = bits
        .iter()
        .fold(0u32, |w, b| w | 1u32.checked_shl(*b).unwrap_or(0));
    if w == 0 {
        Vec::new()
    } else {
        vec![w]
    }
}

/// The bit numbers set in RFC 7308 `words`.
#[must_use]
pub fn words_to_groups(words: &[u32]) -> Vec<u32> {
    (0u32..)
        .zip(words)
        .flat_map(|(i, w)| {
            (0..32)
                .filter(move |b| w >> b & 1 == 1)
                .map(move |b| i * 32 + b)
        })
        .collect()
}

fn words_bytes(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_be_bytes()).collect()
}

fn bytes_words(v: &[u8]) -> Option<Vec<u32>> {
    (!v.is_empty() && v.len().is_multiple_of(4)).then(|| v.chunks(4).filter_map(u32_at).collect())
}

/// The value of one FAD TLV (without its TLV header).
#[must_use]
pub fn encode_fad(f: &Fad) -> Vec<u8> {
    let mut v = vec![f.algorithm, f.metric_type, f.calc_type, f.priority];
    for (t, words) in [
        (SUB_FAD_EXCLUDE_AG, &f.exclude),
        (SUB_FAD_INCLUDE_ANY_AG, &f.include_any),
        (SUB_FAD_INCLUDE_ALL_AG, &f.include_all),
    ] {
        if !words.is_empty() {
            put_tlv(&mut v, t, &words_bytes(words));
        }
    }
    if !f.flags.is_empty() {
        put_tlv(&mut v, SUB_FAD_FLAGS, &f.flags);
    }
    v
}

/// One FAD TLV's value. `None` when malformed, the algorithm is outside
/// 128 to 255, or a sub-TLV repeats (RFC 9350 §5.2: the TLV is then ignored).
#[must_use]
pub fn decode_fad(v: &[u8]) -> Option<Fad> {
    let [algorithm, metric_type, calc_type, priority, rest @ ..] = v else {
        return None;
    };
    if *algorithm < 128 {
        return None;
    }
    let mut f = Fad {
        algorithm: *algorithm,
        metric_type: *metric_type,
        calc_type: *calc_type,
        priority: *priority,
        ..Fad::default()
    };
    let mut seen = Vec::new();
    for (t, sv) in tlvs(rest)? {
        if seen.contains(&t) {
            return None;
        }
        seen.push(t);
        match t {
            SUB_FAD_EXCLUDE_AG => f.exclude = bytes_words(sv)?,
            SUB_FAD_INCLUDE_ANY_AG => f.include_any = bytes_words(sv)?,
            SUB_FAD_INCLUDE_ALL_AG => f.include_all = bytes_words(sv)?,
            SUB_FAD_FLAGS => f.flags = sv.to_vec(),
            SUB_FAD_EXCLUDE_SRLG => f.srlg = true,
            _ => {}
        }
    }
    Some(f)
}

/// The link attribute sub-sub-TLVs of RFC 8920 §6 the ASLA carries; the SABM
/// bit for the flexible algorithm application is bit 3 (X, RFC 9350 §12).
pub const SUBSUB_MIN_MAX_DELAY: u16 = 13;
pub const SUBSUB_ADMIN_GROUP: u16 = 19;
pub const SUBSUB_EXT_ADMIN_GROUP: u16 = 20;
pub const SUBSUB_TE_METRIC: u16 = 22;
pub const SABM_FLEX_ALGO: u8 = 0x10;

/// The link attributes a flexible algorithm reads (RFC 9350 §12): the
/// extended admin group (RFC 7308 words), the TE metric and the minimum
/// unidirectional link delay (24 bits, microseconds, RFC 7471).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LinkAttrs {
    pub admin_groups: Vec<u32>,
    pub te_metric: Option<u32>,
    pub delay: Option<u32>,
}

impl LinkAttrs {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.admin_groups.is_empty() && self.te_metric.is_none() && self.delay.is_none()
    }
}

/// An ASLA sub-TLV for the flexible algorithm application carrying `a`.
#[must_use]
pub fn encode_asla(d: Dialect, a: &LinkAttrs) -> Vec<u8> {
    let mut v = vec![4, 0, 0, 0, SABM_FLEX_ALGO, 0, 0, 0];
    if !a.admin_groups.is_empty() {
        put_tlv(
            &mut v,
            SUBSUB_EXT_ADMIN_GROUP,
            &words_bytes(&a.admin_groups),
        );
    }
    if let Some(m) = a.te_metric {
        put_tlv(&mut v, SUBSUB_TE_METRIC, &m.to_be_bytes());
    }
    if let Some(dl) = a.delay {
        let dl = dl.min(0x00ff_ffff).to_be_bytes();
        put_tlv(
            &mut v,
            SUBSUB_MIN_MAX_DELAY,
            &[0, dl[1], dl[2], dl[3], 0, dl[1], dl[2], dl[3]],
        );
    }
    let mut buf = Vec::new();
    put_tlv(&mut buf, d.asla, &v);
    buf
}

/// The attributes of every well-formed ASLA sub-TLV with the flexible
/// algorithm bit in a link's sub-TLV run, merged (the first of each attribute
/// wins). The Administrative Group word (RFC 3630) stands in for the
/// extended one when that is absent (RFC 9350 §12: both accepted).
#[must_use]
pub fn decode_aslas(d: Dialect, sub_tlvs: &[u8]) -> LinkAttrs {
    let mut out = LinkAttrs::default();
    let mut legacy = None;
    for (t, v) in tlvs(sub_tlvs).unwrap_or_default() {
        if t != d.asla || v.len() < 4 {
            continue;
        }
        let (sabm, udabm) = (usize::from(v[0]), usize::from(v[1]));
        if ![0, 4, 8].contains(&sabm) || ![0, 4, 8].contains(&udabm) {
            continue;
        }
        let Some(mask) = v.get(4..4 + sabm) else {
            continue;
        };
        if mask.first().is_none_or(|b| b & SABM_FLEX_ALGO == 0) {
            continue;
        }
        let Some(attrs) = v.get(4 + sabm + udabm..) else {
            continue;
        };
        for (st, sv) in tlvs(attrs).unwrap_or_default() {
            match st {
                SUBSUB_EXT_ADMIN_GROUP if out.admin_groups.is_empty() => {
                    out.admin_groups = bytes_words(sv).unwrap_or_default();
                }
                SUBSUB_ADMIN_GROUP if sv.len() == 4 => legacy = u32_at(sv),
                SUBSUB_TE_METRIC if sv.len() == 4 && out.te_metric.is_none() => {
                    out.te_metric = u32_at(sv);
                }
                // RFC 7471 §4.2: A bit, 7 reserved, 24-bit min; reserved, max.
                SUBSUB_MIN_MAX_DELAY if sv.len() == 8 && sv[0] & 0x80 == 0 => {
                    out.delay
                        .get_or_insert(u32::from_be_bytes([0, sv[1], sv[2], sv[3]]));
                }
                _ => {}
            }
        }
    }
    if out.admin_groups.is_empty() {
        out.admin_groups = legacy.map_or_else(Vec::new, |w| vec![w]);
    }
    out
}

/// One Prefix-SID: `value` is an index into the SRGB, or a label when
/// `absolute` (V and L flags).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrefixSid {
    pub flags: u8,
    pub algorithm: u8,
    pub value: u32,
    pub absolute: bool,
}

/// The Prefix-SID sub-TLV for `index` (V and L clear) of SR-Algorithm
/// `algorithm` (RFC 9350 §7), NP set by `no_php` and E by `explicit_null`;
/// several of these concatenate into one prefix entry.
#[must_use]
pub fn encode_prefix_sid(
    d: Dialect,
    algorithm: u8,
    index: u32,
    no_php: bool,
    explicit_null: bool,
) -> Vec<u8> {
    let mut flags = 0;
    if no_php {
        flags |= PREFIX_SID_FLAG_NP;
    }
    if explicit_null {
        flags |= PREFIX_SID_FLAG_E;
    }
    encode_prefix_sid_raw(d, algorithm, flags, index)
}

/// A Prefix-SID sub-TLV with explicit `flags` (an ABR/ASBR copy).
#[must_use]
pub fn encode_prefix_sid_raw(d: Dialect, algorithm: u8, flags: u8, index: u32) -> Vec<u8> {
    // v2 (#1805): Flags, Reserved, MT-ID (0), Algorithm. v3: Flags,
    // Algorithm, Reserved (2).
    let mut v = if d.v3 {
        vec![flags, algorithm, 0, 0]
    } else {
        vec![flags, 0, 0, algorithm]
    };
    v.extend_from_slice(&index.to_be_bytes());
    let mut buf = Vec::new();
    put_tlv(&mut buf, d.prefix_sid, &v);
    buf
}

/// Every well-formed Prefix-SID of a prefix entry's sub-TLV run, of any
/// algorithm (RFC 9350 §7).
#[must_use]
pub fn decode_prefix_sids(d: Dialect, sub_tlvs: &[u8]) -> Vec<PrefixSid> {
    let Some(all) = tlvs(sub_tlvs) else {
        return Vec::new();
    };
    all.into_iter()
        .filter_map(|(t, v)| {
            if t != d.prefix_sid || v.len() < 7 {
                return None;
            }
            let absolute = v[0] & PREFIX_FLAG_V != 0 && v[0] & PREFIX_FLAG_L != 0;
            let value = if absolute {
                u32::from_be_bytes([0, v[4], v[5], v[6]]) & 0xF_FFFF
            } else {
                u32_at(v.get(4..8)?)?
            };
            Some(PrefixSid {
                flags: v[0],
                algorithm: if d.v3 { v[1] } else { v[3] },
                value,
                absolute,
            })
        })
        .collect()
}

/// One Adj-SID or LAN Adj-SID; `neighbor` is the LAN form's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdjSid {
    pub flags: u8,
    pub weight: u8,
    pub neighbor: Option<Ipv4Addr>,
    pub value: u32,
    pub absolute: bool,
}

/// An Adj-SID (`neighbor` None) or LAN Adj-SID sub-TLV carrying `label` (V and
/// L set, 3 octets).
#[must_use]
pub fn encode_adj_sid(
    d: Dialect,
    label: u32,
    weight: u8,
    backup: bool,
    neighbor: Option<Ipv4Addr>,
) -> Vec<u8> {
    let flags = ADJ_FLAG_V | ADJ_FLAG_L | if backup { ADJ_SID_FLAG_B } else { 0 };
    let mut v = if d.v3 {
        vec![flags, weight, 0, 0]
    } else {
        vec![flags, 0, 0, weight]
    };
    if let Some(n) = neighbor {
        v.extend_from_slice(&n.octets());
    }
    v.extend_from_slice(&label.to_be_bytes()[1..]);
    let mut buf = Vec::new();
    let t = if neighbor.is_some() {
        d.lan_adj_sid
    } else {
        d.adj_sid
    };
    put_tlv(&mut buf, t, &v);
    buf
}

/// Every well-formed Adj-SID and LAN Adj-SID in a link's sub-TLV run; a
/// malformed one is skipped.
#[must_use]
pub fn decode_adj_sids(d: Dialect, sub_tlvs: &[u8]) -> Vec<AdjSid> {
    let mut out = Vec::new();
    for (t, v) in tlvs(sub_tlvs).unwrap_or_default() {
        let lan = t == d.lan_adj_sid;
        if (t != d.adj_sid && !lan) || v.len() < 4 {
            continue;
        }
        let (neighbor, rest) = if lan {
            match v.get(4..8).and_then(addr4) {
                Some(n) => (Some(n), &v[8..]),
                None => continue,
            }
        } else {
            (None, &v[4..])
        };
        let absolute = v[0] & ADJ_FLAG_V != 0 && v[0] & ADJ_FLAG_L != 0;
        let value = match (absolute, rest.len()) {
            (true, 3) => u32::from_be_bytes([0, rest[0], rest[1], rest[2]]) & 0xF_FFFF,
            (false, 4) => u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]),
            _ => continue,
        };
        out.push(AdjSid {
            flags: v[0],
            weight: if d.v3 { v[1] } else { v[3] },
            neighbor,
            value,
            absolute,
        });
    }
    out
}

/// The label a packet for `sid` carries toward a router with SRGB `srgb`
/// `(base, size)`; `None` when it has none or the index is outside it.
#[must_use]
pub fn label_in(srgb: Option<(u32, u32)>, sid: &PrefixSid) -> Option<u32> {
    if sid.absolute {
        return Some(sid.value);
    }
    let (base, size) = srgb?;
    (sid.value < size).then(|| base + sid.value)
}

/// The label stack toward next hop `n` for a Prefix-SID of `owner` (RFC 8660
/// §2.4): the swap label `via_n` (the SID in `n`'s SRGB) unless `n` is the
/// owner and PHP applies (empty stack), which NP turns into a kept label and
/// E into `null_label`. `None` when `n` has no usable SRGB.
#[must_use]
pub fn hop_stack(
    n_is_owner: bool,
    flags: u8,
    via_n: Option<u32>,
    null_label: u32,
) -> Option<Vec<u32>> {
    if !n_is_owner || flags & PREFIX_SID_FLAG_NP != 0 {
        via_n.map(|l| vec![l])
    } else if flags & PREFIX_SID_FLAG_E != 0 {
        Some(vec![null_label])
    } else {
        Some(Vec::new())
    }
}

/// The router whose FAD wins for `algo` (RFC 9350 §5.3): among the routers
/// that advertise the algorithm, the highest priority, ties to the highest
/// router id; supported or not.
#[must_use]
#[allow(clippy::implicit_hasher, reason = "daemons key plain std maps")]
pub fn select_fad_any(
    algorithms: &HashMap<Ipv4Addr, Vec<u8>>,
    fads: &HashMap<Ipv4Addr, Vec<Fad>>,
    algo: u8,
) -> Option<Ipv4Addr> {
    fads.iter()
        .filter(|(r, _)| algorithms.get(r).is_some_and(|a| a.contains(&algo)))
        .filter_map(|(r, f)| Some((f.iter().find(|f| f.algorithm == algo)?.priority, *r)))
        .max()
        .map(|(_, r)| r)
}

/// The FAD the area uses for `algo`. `Err` is the reason this router cannot
/// take part: no definition, or one this router does not build.
#[allow(clippy::implicit_hasher, reason = "daemons key plain std maps")]
pub fn select_fad(
    algorithms: &HashMap<Ipv4Addr, Vec<u8>>,
    fads: &HashMap<Ipv4Addr, Vec<Fad>>,
    algo: u8,
) -> Result<(Ipv4Addr, Fad), &'static str> {
    let router = select_fad_any(algorithms, fads, algo).ok_or("no-fad")?;
    let fad = fads[&router]
        .iter()
        .find(|f| f.algorithm == algo)
        .cloned()
        .ok_or("no-fad")?;
    if fad.supported() {
        Ok((router, fad))
    } else {
        Err("unsupported-fad")
    }
}

/// RFC 9350 §13 for one link end: Exclude, Include-Any, Include-All admin
/// groups (word-wise, RFC 7308) over the link's extended admin group.
#[must_use]
pub fn fad_admits(fad: &Fad, attrs: &LinkAttrs) -> bool {
    let ag = &attrs.admin_groups;
    let word = |i: usize| ag.get(i).copied().unwrap_or(0);
    let any = |m: &[u32]| m.iter().enumerate().any(|(i, w)| word(i) & w != 0);
    if any(&fad.exclude) {
        return false;
    }
    if !fad.include_any.is_empty() && !any(&fad.include_any) {
        return false;
    }
    fad.include_all
        .iter()
        .enumerate()
        .all(|(i, w)| word(i) & w == *w)
}

/// The link metric a FAD minimises (RFC 9350 §5.1): the OSPF cost, the delay
/// or the TE metric; `None` when the link has no value for it.
#[must_use]
pub fn fad_metric(fad: &Fad, igp: u32, attrs: &LinkAttrs) -> Option<u32> {
    match fad.metric_type {
        FAD_METRIC_DELAY => attrs.delay,
        FAD_METRIC_TE => attrs.te_metric,
        _ => Some(igp),
    }
}

/// The local ILM keyed by incoming label: an empty entry (pop, then an IP
/// lookup) per `own` SID of this router and, per route `(sid, hops)`, the
/// route's hops under the SID's label. `srgb` is this router's own block.
/// `ponytail:` no explicit-null egress entries (labels 0/2); ceiling: a
/// neighbour that pushes explicit null toward our SID.
pub fn build_ilm<H>(
    srgb: Option<(u32, u32)>,
    own: &[PrefixSid],
    routes: impl IntoIterator<Item = (PrefixSid, Vec<H>)>,
) -> BTreeMap<u32, Vec<H>> {
    let mut ilm: BTreeMap<u32, Vec<H>> = BTreeMap::new();
    for sid in own {
        if let Some(label) = label_in(srgb, sid) {
            ilm.insert(label, Vec::new());
        }
    }
    for (sid, hops) in routes {
        if hops.is_empty() {
            continue;
        }
        let Some(label) = label_in(srgb, &sid) else {
            continue;
        };
        ilm.entry(label).or_default().extend(hops);
    }
    ilm
}

/// First dynamic Adj-SID label: above the default SRGB (16000-23999, so a
/// label never doubles as a Prefix-SID) and the VPN labels (from 1000).
pub const ADJ_SID_BASE: u32 = 24000;
/// The highest label `nos-ribd` accepts (RFC 3032).
pub const MAX_LABEL: u32 = 1_048_574;

/// Labels handed out per adjacency key, so an adjacency that flaps keeps its
/// label. `ponytail:` never freed; ceiling: one label per neighbour ever
/// seen, 1M total.
#[derive(Debug)]
pub struct AdjLabels<K: Ord>(BTreeMap<K, u32>);

impl<K: Ord> Default for AdjLabels<K> {
    fn default() -> Self {
        AdjLabels(BTreeMap::new())
    }
}

impl<K: Ord> AdjLabels<K> {
    /// `None` once the label space is exhausted.
    pub fn label(&mut self, key: K) -> Option<u32> {
        let next = ADJ_SID_BASE + u32::try_from(self.0.len()).ok()?;
        if !self.0.contains_key(&key) && next > MAX_LABEL {
            return None;
        }
        Some(*self.0.entry(key).or_insert(next))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dialects_differ_in_type_and_fixed_octets() {
        let v2 = encode_prefix_sid(V2, 0, 7, true, false);
        let v3 = encode_prefix_sid(V3, 128, 7, true, false);
        assert_eq!(v2, [0, 2, 0, 8, 0x40, 0, 0, 0, 0, 0, 0, 7]);
        assert_eq!(v3, [0, 4, 0, 8, 0x40, 128, 0, 0, 0, 0, 0, 7]);
        assert_eq!(decode_prefix_sids(V3, &v3)[0].algorithm, 128);
        assert_eq!(decode_prefix_sids(V2, &v3), vec![]);
        let a = encode_adj_sid(V3, 24001, 5, false, Some(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(a[..2], [0, 6]);
        assert_eq!(a[5], 5);
        let d = &decode_adj_sids(V3, &a)[0];
        assert_eq!(
            (d.weight, d.value, d.neighbor),
            (5, 24001, Some(Ipv4Addr::new(1, 1, 1, 1)))
        );
        let b = encode_adj_sid(V3, 24002, 0, true, None);
        assert_eq!(b[..2], [0, 5]);
        assert_eq!(
            decode_adj_sids(V3, &b)[0].flags & ADJ_SID_FLAG_B,
            ADJ_SID_FLAG_B
        );
        let l = LinkAttrs {
            admin_groups: vec![3],
            te_metric: Some(9),
            delay: Some(5),
        };
        assert_eq!(encode_asla(V3, &l)[..2], [0, 11]);
        assert_eq!(decode_aslas(V3, &encode_asla(V3, &l)), l);
        assert!(decode_aslas(V2, &encode_asla(V3, &l)).is_empty());
    }

    #[test]
    fn ri_sr_tlvs_round_trip_and_truncations_are_safe() {
        let fad = Fad {
            algorithm: 130,
            priority: 7,
            exclude: vec![2],
            ..Fad::default()
        };
        let mut b = Vec::new();
        encode_sr_tlvs(&mut b, (16000, 8000), &[130], std::slice::from_ref(&fad));
        let sr = decode_sr_tlvs(&b).unwrap();
        assert_eq!(sr.algorithms, [0, 130]);
        assert_eq!(sr.srgb, [(16000, 8000)]);
        assert_eq!(sr.fads, [fad]);
        for n in 0..b.len() {
            let _ = decode_sr_tlvs(&b[..n]);
        }
        assert!(decode_sr_tlvs(&[]).is_none());
    }

    #[test]
    fn stack_rule_and_ilm() {
        assert_eq!(hop_stack(false, 0, Some(16005), 2), Some(vec![16005]));
        assert_eq!(hop_stack(false, 0, None, 2), None);
        assert_eq!(hop_stack(true, 0, Some(1), 2), Some(vec![]));
        assert_eq!(
            hop_stack(true, PREFIX_SID_FLAG_NP, Some(1), 2),
            Some(vec![1])
        );
        assert_eq!(
            hop_stack(true, PREFIX_SID_FLAG_NP | PREFIX_SID_FLAG_E, None, 2),
            None
        );
        assert_eq!(hop_stack(true, PREFIX_SID_FLAG_E, None, 2), Some(vec![2]));
        let own = PrefixSid {
            flags: 0,
            algorithm: 0,
            value: 1,
            absolute: false,
        };
        let far = PrefixSid { value: 9, ..own };
        let ilm = build_ilm(
            Some((16000, 100)),
            &[own],
            [
                (far, vec!["h"]),
                (PrefixSid { value: 500, ..own }, vec!["x"]),
                (own, vec![]),
            ],
        );
        assert_eq!(ilm.len(), 2);
        assert_eq!(ilm[&16001], Vec::<&str>::new());
        assert_eq!(ilm[&16009], ["h"]);
    }

    #[test]
    fn fad_rules() {
        let fad = Fad {
            algorithm: 128,
            metric_type: FAD_METRIC_TE,
            exclude: vec![0b10],
            include_all: vec![0b1],
            ..Fad::default()
        };
        let at = |g: u32, te| LinkAttrs {
            admin_groups: vec![g],
            te_metric: te,
            delay: None,
        };
        assert!(fad_admits(&fad, &at(0b1, None)));
        assert!(!fad_admits(&fad, &at(0b11, None)));
        assert!(!fad_admits(&fad, &at(0, None)));
        assert_eq!(fad_metric(&fad, 10, &at(1, Some(4))), Some(4));
        assert_eq!(fad_metric(&fad, 10, &at(1, None)), None);
        let algos = HashMap::from([
            (Ipv4Addr::new(1, 1, 1, 1), vec![0, 128]),
            (Ipv4Addr::new(2, 2, 2, 2), vec![0, 128]),
        ]);
        let mut hi = fad.clone();
        hi.priority = 200;
        let fads = HashMap::from([
            (Ipv4Addr::new(1, 1, 1, 1), vec![hi.clone()]),
            (Ipv4Addr::new(2, 2, 2, 2), vec![fad]),
        ]);
        assert_eq!(
            select_fad(&algos, &fads, 128),
            Ok((Ipv4Addr::new(1, 1, 1, 1), hi))
        );
        assert_eq!(select_fad(&algos, &fads, 129), Err("no-fad"));
    }

    #[test]
    fn adj_labels_are_stable_and_bounded() {
        let mut l = AdjLabels::default();
        assert_eq!(l.label(5u8), Some(ADJ_SID_BASE));
        assert_eq!(l.label(6), Some(ADJ_SID_BASE + 1));
        assert_eq!(l.label(5), Some(ADJ_SID_BASE));
    }
}
