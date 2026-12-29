//! Outbound Route Filtering, address prefix type (RFC 5291, RFC 5292, #2063):
//! the capability, the ORF part of a ROUTE-REFRESH message, and the
//! per-session filter built from what a peer sent. Pure: bytes in, entries
//! out. The peer is untrusted: a malformed block is a value (`entries: None`),
//! never a panic or a session reset, and a list is capped at [`MAX_ENTRIES`].

use std::collections::{BTreeMap, HashMap};

use bytes::Bytes;
use ipnet::IpNet;

/// Capability code (RFC 5291 section 5).
pub const CAP_ORF: u8 = 3;
/// ORF type of the address prefix filter (RFC 5292 section 3).
pub const TYPE_PREFIX: u8 = 64;
/// Capability Send/Receive: willing to receive ORF entries from the peer.
pub const RECEIVE: u8 = 1;
/// Capability Send/Receive: would like to send ORF entries to the peer.
pub const SEND: u8 = 2;
/// When-to-refresh: apply the filter now (RFC 5291 section 4).
pub const IMMEDIATE: u8 = 1;
/// When-to-refresh: store it, apply at a later plain refresh.
pub const DEFER: u8 = 2;
/// Entries held per peer and family. Above it the list is dropped.
pub const MAX_ENTRIES: usize = 10_000;
/// How long a family's first dump waits for the peer's first ORF.
pub const FIRST_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// The ORF capability of one AFI/SAFI: `(ORF type, Send/Receive)` tuples.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrfCap {
    pub afi: u16,
    pub safi: u8,
    pub types: Vec<(u8, u8)>,
}

impl OrfCap {
    /// The Send/Receive value announced for the prefix type, 0 when absent.
    pub fn prefix_mode(&self) -> u8 {
        self.types
            .iter()
            .filter(|(t, _)| *t == TYPE_PREFIX)
            .fold(0, |m, (_, sr)| m | (sr & 3))
    }
}

/// Decodes one capability value; `None` for a length that fits no tuple list.
pub fn decode_cap(v: &[u8]) -> Option<OrfCap> {
    let [a, b, _res, safi, n, rest @ ..] = v else {
        return None;
    };
    if rest.len() != usize::from(*n) * 2 {
        return None;
    }
    Some(OrfCap {
        afi: u16::from_be_bytes([*a, *b]),
        safi: *safi,
        types: rest
            .as_chunks::<2>()
            .0
            .iter()
            .map(|t| (t[0], t[1]))
            .collect(),
    })
}

pub fn encode_cap(c: &OrfCap, out: &mut Vec<u8>) {
    out.extend_from_slice(&c.afi.to_be_bytes());
    out.push(0);
    out.push(c.safi);
    out.push(u8::try_from(c.types.len()).unwrap_or(u8::MAX));
    for (t, sr) in c.types.iter().take(usize::from(u8::MAX)) {
        out.push(*t);
        out.push(*sr);
    }
}

/// One address prefix ORF entry (RFC 5292 section 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrefixOrf {
    pub seq: u32,
    pub permit: bool,
    /// 0 = unspecified.
    pub minlen: u8,
    /// 0 = unspecified.
    pub maxlen: u8,
    pub prefix: IpNet,
}

impl PrefixOrf {
    /// RFC 5292 section 4 Table 1: `p` is covered by the entry's prefix and
    /// its length is within the bounds.
    pub fn matches(&self, p: IpNet) -> bool {
        let len = p.prefix_len();
        if len < self.prefix.prefix_len() || !self.prefix.contains(&p.network()) {
            return false;
        }
        match (self.minlen, self.maxlen) {
            (0, 0) => len == self.prefix.prefix_len(),
            (min, 0) => len >= min,
            (0, max) => len <= max,
            (min, max) => (min..=max).contains(&len),
        }
    }
}

/// What an ORF entry does (RFC 5291 section 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrfEntry {
    Add(PrefixOrf),
    Remove(PrefixOrf),
    RemoveAll,
}

/// One `<ORF type, length, entries>` block of a refresh. `entries` is `None`
/// when the block does not decode (RFC 5291 section 6: the whole list of
/// that type goes), and also for a type this speaker does not know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrfBlock {
    pub orf_type: u8,
    pub entries: Option<Vec<OrfEntry>>,
}

/// A ROUTE-REFRESH message carrying ORF entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrfRefresh {
    pub afi: u16,
    pub safi: u8,
    pub when: u8,
    pub blocks: Vec<OrfBlock>,
}

const ACTION_ADD: u8 = 0;
const ACTION_REMOVE: u8 = 1;
const ACTION_REMOVE_ALL: u8 = 2;
const ACTION_REMOVE_ALL_FRR: u8 = 3;

/// The longest prefix of the family `afi` names.
fn max_bits(afi: u16) -> Option<u8> {
    match afi {
        1 => Some(32),
        2 => Some(128),
        _ => None,
    }
}

/// Decodes the entries of one prefix block, `None` for any malformation:
/// an unknown action or reserved bits, a truncated entry, a prefix longer than
/// the family allows, or bounds that break `0 <= Length < Minlen <= Maxlen`.
fn decode_entries(afi: u16, mut data: &[u8]) -> Option<Vec<OrfEntry>> {
    let max = max_bits(afi)?;
    let mut out = Vec::new();
    while let Some((&first, rest)) = data.split_first() {
        let (action, deny, reserved) = (first >> 6, first & 0x20 != 0, first & 0x1f);
        if reserved != 0 {
            return None;
        }
        // FRR 10.7.1 writes REMOVE-ALL as Action 3 (0xC0, seen on the wire),
        // where RFC 5291 section 4 has 2 (0x80); either empties the list, which
        // is also what an unrecognized value does (section 6). FRR's constant
        // for REMOVE is 0x80, the RFC's REMOVE-ALL; 10.7.1 never sends REMOVE,
        // so nothing breaks today.
        if action == ACTION_REMOVE_ALL || action == ACTION_REMOVE_ALL_FRR {
            out.push(OrfEntry::RemoveAll);
            data = rest;
            continue;
        }
        let [s0, s1, s2, s3, minlen, maxlen, plen, tail @ ..] = rest else {
            return None;
        };
        let nbytes = usize::from(*plen).div_ceil(8);
        if *plen > max || tail.len() < nbytes || *maxlen > max {
            return None;
        }
        // RFC 5292 wants Length < Minlen <= Maxlen, a 0 being "unspecified".
        // A Minlen at or under Length is tolerated (FRR may send one): it
        // matches the same routes. Minlen above Maxlen cannot match anything.
        if *minlen != 0 && *maxlen != 0 && minlen > maxlen {
            return None;
        }
        let prefix = net_from(afi, &tail[..nbytes], *plen)?;
        let e = PrefixOrf {
            seq: u32::from_be_bytes([*s0, *s1, *s2, *s3]),
            permit: !deny,
            minlen: *minlen,
            maxlen: *maxlen,
            prefix,
        };
        out.push(match action {
            ACTION_ADD => OrfEntry::Add(e),
            ACTION_REMOVE => OrfEntry::Remove(e),
            _ => return None,
        });
        data = &tail[nbytes..];
    }
    Some(out)
}

/// The truncated `prefix` of `bits` bits as a network (trailing bits are
/// irrelevant, RFC 5292 section 3).
fn net_from(afi: u16, bytes: &[u8], bits: u8) -> Option<IpNet> {
    let net = if afi == 1 {
        let mut b = [0u8; 4];
        b[..bytes.len()].copy_from_slice(bytes);
        IpNet::V4(ipnet::Ipv4Net::new(b.into(), bits).ok()?)
    } else {
        let mut b = [0u8; 16];
        b[..bytes.len()].copy_from_slice(bytes);
        IpNet::V6(ipnet::Ipv6Net::new(b.into(), bits).ok()?)
    };
    Some(net.trunc())
}

/// Decodes the body of a ROUTE-REFRESH longer than four octets: `AFI(2)
/// subtype(1) SAFI(1) when(1)` then blocks. `None` when even the head is not
/// an ORF refresh (the caller resets as for any bad refresh). A block whose
/// length overruns the message ends the walk and counts as malformed.
pub fn decode_refresh(body: &[u8]) -> Option<OrfRefresh> {
    let (head, mut rest) = body.split_at_checked(5)?;
    let (afi, subtype, safi, when) = (
        u16::from_be_bytes([head[0], head[1]]),
        head[2],
        head[3],
        head[4],
    );
    // RFC 7313 subtypes 1 and 2 bracket a refresh and never carry ORFs.
    if subtype != 0 {
        return None;
    }
    let mut blocks = Vec::new();
    while let [t, l0, l1, tail @ ..] = rest {
        let len = usize::from(u16::from_be_bytes([*l0, *l1]));
        let Some((block, after)) = tail.split_at_checked(len) else {
            blocks.push(OrfBlock {
                orf_type: *t,
                entries: None,
            });
            break;
        };
        blocks.push(OrfBlock {
            orf_type: *t,
            entries: (*t == TYPE_PREFIX)
                .then(|| decode_entries(afi, block))
                .flatten(),
        });
        rest = after;
    }
    Some(OrfRefresh {
        afi,
        safi,
        when,
        blocks,
    })
}

pub fn encode_refresh(r: &OrfRefresh) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&r.afi.to_be_bytes());
    out.push(0);
    out.push(r.safi);
    out.push(r.when);
    for b in &r.blocks {
        let mut body = Vec::new();
        for e in b.entries.iter().flatten() {
            match e {
                OrfEntry::RemoveAll => body.push(ACTION_REMOVE_ALL << 6),
                OrfEntry::Add(p) | OrfEntry::Remove(p) => {
                    let action = if matches!(e, OrfEntry::Add(_)) {
                        ACTION_ADD
                    } else {
                        ACTION_REMOVE
                    };
                    body.push(action << 6 | u8::from(!p.permit) << 5);
                    body.extend_from_slice(&p.seq.to_be_bytes());
                    body.push(p.minlen);
                    body.push(p.maxlen);
                    body.push(p.prefix.prefix_len());
                    let octets = match p.prefix.network() {
                        std::net::IpAddr::V4(a) => a.octets().to_vec(),
                        std::net::IpAddr::V6(a) => a.octets().to_vec(),
                    };
                    body.extend_from_slice(
                        &octets[..usize::from(p.prefix.prefix_len()).div_ceil(8)],
                    );
                }
            }
        }
        out.push(b.orf_type);
        out.extend_from_slice(&u16::try_from(body.len()).unwrap_or(u16::MAX).to_be_bytes());
        out.extend_from_slice(&body);
    }
    out
}

/// The entries a peer sent for one family, by sequence number: what ORF
/// refreshes edit. Cheap to change; [`OrfFilter`] answers lookups.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OrfList {
    entries: BTreeMap<u32, PrefixOrf>,
}

impl OrfList {
    /// The same answer as [`OrfFilter::permits`] by scanning every entry: the
    /// reference of the tests.
    #[cfg(test)]
    fn permits_linear(&self, p: IpNet) -> bool {
        if self.entries.is_empty() {
            return true;
        }
        self.entries
            .values()
            .find(|e| e.matches(p))
            .is_some_and(|e| e.permit)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Applies `entries`; `None` (a malformed block) clears the list
    /// (RFC 5291 section 6). Returns whether the entry cap tripped: the list
    /// is then cleared as well.
    pub fn apply(&mut self, entries: Option<&[OrfEntry]>) -> bool {
        let Some(entries) = entries else {
            self.entries.clear();
            return false;
        };
        for e in entries {
            match e {
                OrfEntry::RemoveAll => self.entries.clear(),
                // A REMOVE of an entry not held is ignored (RFC 5291 section 6).
                OrfEntry::Remove(p) => {
                    self.entries.remove(&p.seq);
                }
                OrfEntry::Add(p) => {
                    self.entries.insert(p.seq, *p);
                    if self.entries.len() > MAX_ENTRIES {
                        self.entries.clear();
                        return true;
                    }
                }
            }
        }
        false
    }
}

/// An [`OrfList`] built for lookups, once when it comes into force: the cost
/// of `permits` depends on the prefix lengths of the list, never on how many
/// entries share a prefix (a lookup runs for every prefix of the Loc-RIB,
/// twice per commit, under the RIB lock, and the peer chooses the entries).
///
/// An entry decides the routes of one length interval below its prefix
/// (`PrefixOrf::lengths`); per entry prefix a table maps each route length to
/// the lowest sequence among the entries covering it, so equal bounds, equal
/// prefixes and 10,000 entries on `0.0.0.0/0` cost one slot each.
#[derive(Debug, Clone, Default)]
pub struct OrfFilter {
    list: OrfList,
    /// Entry prefix to the lowest deciding sequence per route length
    /// (`NONE` where no entry decides).
    index: HashMap<IpNet, Box<[u64]>>,
    /// The distinct prefix lengths of the entries, ascending.
    lens: Vec<u8>,
}

/// No entry decides this length. Wider than a sequence number: each `u32`,
/// 4294967295 too, is a sequence that a peer can send.
const NONE: u64 = u64::MAX;

impl PrefixOrf {
    /// The route lengths this entry matches, `None` when no route can
    /// (RFC 5292 section 4 Table 1, as [`PrefixOrf::matches`] reads it).
    fn lengths(&self) -> Option<std::ops::RangeInclusive<u8>> {
        let (l, top) = (self.prefix.prefix_len(), self.prefix.max_prefix_len());
        let (lo, hi) = match (self.minlen, self.maxlen) {
            (0, 0) => (l, l),
            (min, 0) => (l.max(min), top),
            (0, max) => (l, max),
            (min, max) => (l.max(min), max),
        };
        (lo <= hi.min(top)).then_some(lo..=hi.min(top))
    }
}

impl OrfFilter {
    pub fn new(list: OrfList) -> Self {
        let mut index: HashMap<IpNet, Box<[u64]>> = HashMap::new();
        for e in list.entries.values() {
            let Some(span) = e.lengths() else { continue };
            let slots = index
                .entry(e.prefix.trunc())
                .or_insert_with(|| vec![NONE; usize::from(e.prefix.max_prefix_len()) + 1].into());
            // Entries come in ascending sequence: the first to fill a slot wins.
            for n in span {
                let slot = &mut slots[usize::from(n)];
                *slot = (*slot).min(u64::from(e.seq));
            }
        }
        let mut lens: Vec<u8> = index.keys().map(IpNet::prefix_len).collect();
        lens.sort_unstable();
        lens.dedup();
        Self { list, index, lens }
    }

    /// The entries behind the filter.
    pub fn list(&self) -> &OrfList {
        &self.list
    }

    /// RFC 5292 section 4: the matching entry with the smallest sequence
    /// decides; no match in a non-empty list is a deny. An empty list (no
    /// ORF) permits everything.
    pub fn permits(&self, p: IpNet) -> bool {
        if self.list.is_empty() {
            return true;
        }
        let n = usize::from(p.prefix_len());
        let mut best = NONE;
        // An entry covers `p` only if its length is at most `p`'s and its
        // network is `p` cut to that length.
        for &len in self.lens.iter().take_while(|l| usize::from(**l) <= n) {
            let Ok(net) = IpNet::new(p.addr(), len) else {
                continue;
            };
            if let Some(slots) = self.index.get(&net.trunc()) {
                best = best.min(slots[n]);
            }
        }
        u32::try_from(best)
            .ok()
            .and_then(|seq| self.list.entries.get(&seq))
            .is_some_and(|e| e.permit)
    }
}

/// A `PrefixList` entry as an ORF entry of sequence `seq` (RFC 5292 bounds:
/// a min equal to the prefix length is "unspecified").
pub fn from_prefix_list(seq: u32, cidr: IpNet, range: Option<(u8, u8)>) -> PrefixOrf {
    let plen = cidr.prefix_len();
    let (minlen, maxlen) = match range {
        None => (0, 0),
        Some((min, max)) => (if min > plen { min } else { 0 }, max),
    };
    PrefixOrf {
        seq,
        permit: true,
        minlen,
        maxlen,
        prefix: cidr,
    }
}

/// The longest BGP message of a session (RFC 4271, RFC 8654 when negotiated).
pub const fn max_message(extended: bool) -> usize {
    if extended {
        65535
    } else {
        4096
    }
}

/// Octets of an ORF refresh besides its entries: header (19), `AFI SAFI
/// when` (5) and one `type length` pair (3).
const REFRESH_FIXED: usize = 19 + 5 + 3;

/// Octets one entry takes on the wire.
fn wire_len(e: &PrefixOrf) -> usize {
    1 + 4 + 1 + 1 + 1 + usize::from(e.prefix.prefix_len()).div_ceil(8)
}

/// The messages that put `entries` in place of an earlier list, for the
/// family `afi` (an IPv4 list goes out as AFI 1, IPv6 as AFI 2): `REMOVE-ALL`
/// in a message of its own (FRR stops reading a block at a `REMOVE-ALL` and
/// sends its own the same way), then the entries, as many messages as a
/// message of `max_message` octets needs. Every one but the last is DEFER, the
/// last IMMEDIATE: the filter comes into force once the list is whole. A
/// family with no entry gets one deny-all entry, so the peer still sends
/// nothing it was not asked for.
pub fn refreshes_for(afi: u16, entries: &[PrefixOrf], max_message: usize) -> Vec<OrfRefresh> {
    let mut mine: Vec<PrefixOrf> = entries
        .iter()
        .copied()
        .filter(|e| match e.prefix {
            IpNet::V4(_) => afi == 1,
            IpNet::V6(_) => afi == 2,
        })
        .collect();
    if mine.is_empty() {
        let all: IpNet = if afi == 1 {
            "0.0.0.0/0".parse().expect("v4 default")
        } else {
            "::/0".parse().expect("v6 default")
        };
        mine.push(PrefixOrf {
            seq: 1,
            permit: false,
            minlen: 0,
            maxlen: max_bits(afi).unwrap_or(0),
            prefix: all,
        });
    }
    let msg = |when, block: Vec<OrfEntry>| OrfRefresh {
        afi,
        safi: 1,
        when,
        blocks: vec![OrfBlock {
            orf_type: TYPE_PREFIX,
            entries: Some(block),
        }],
    };
    let budget = max_message
        .saturating_sub(REFRESH_FIXED)
        .min(usize::from(u16::MAX));
    let mut out = vec![msg(DEFER, vec![OrfEntry::RemoveAll])];
    let mut block = Vec::new();
    let mut used = 0;
    for e in mine {
        let n = wire_len(&e);
        if used + n > budget && !block.is_empty() {
            out.push(msg(DEFER, std::mem::take(&mut block)));
            used = 0;
        }
        used += n;
        block.push(OrfEntry::Add(e));
    }
    out.push(msg(IMMEDIATE, block));
    out
}

/// The raw bytes of a ROUTE-REFRESH, kept for the log of a message that does
/// not parse.
pub fn raw(b: &[u8]) -> Bytes {
    Bytes::copy_from_slice(&b[..b.len().min(64)])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn permits(l: &OrfList, p: IpNet) -> bool {
        OrfFilter::new(l.clone()).permits(p)
    }

    fn entry(seq: u32, permit: bool, p: &str, min: u8, max: u8) -> PrefixOrf {
        PrefixOrf {
            seq,
            permit,
            minlen: min,
            maxlen: max,
            prefix: net(p),
        }
    }

    #[test]
    fn capability_round_trip_and_bad_length() {
        let c = OrfCap {
            afi: 1,
            safi: 1,
            types: vec![(TYPE_PREFIX, 3), (128, 1)],
        };
        let mut b = Vec::new();
        encode_cap(&c, &mut b);
        assert_eq!(b, [0, 1, 0, 1, 2, 64, 3, 128, 1]);
        assert_eq!(decode_cap(&b), Some(c.clone()));
        assert_eq!(c.prefix_mode(), 3);
        assert_eq!(decode_cap(&b[..8]), None, "tuple list cut short");
        assert_eq!(decode_cap(&[0, 1]), None);
    }

    #[test]
    fn match_follows_table_1_of_rfc_5292() {
        let exact = entry(1, true, "10.0.0.0/8", 0, 0);
        assert!(exact.matches(net("10.0.0.0/8")));
        assert!(!exact.matches(net("10.1.0.0/16")));
        let ge = entry(1, true, "10.0.0.0/8", 16, 0);
        assert!(ge.matches(net("10.1.0.0/16")) && !ge.matches(net("10.0.0.0/8")));
        let le = entry(1, true, "10.0.0.0/8", 0, 24);
        assert!(le.matches(net("10.0.0.0/8")) && le.matches(net("10.1.2.0/24")));
        assert!(!le.matches(net("10.1.2.4/30")));
        let both = entry(1, true, "10.0.0.0/8", 16, 24);
        assert!(both.matches(net("10.1.0.0/16")) && !both.matches(net("10.0.0.0/8")));
        assert!(!exact.matches(net("11.0.0.0/8")), "outside the prefix");
    }

    /// 4294967295 is an ordinary sequence, not "no entry decides" (#2062).
    #[test]
    fn the_highest_sequence_does_not_permit_every_other_prefix() {
        let mut l = OrfList::default();
        l.apply(Some(&[OrfEntry::Add(entry(
            u32::MAX,
            true,
            "10.0.0.0/8",
            0,
            0,
        ))]));
        let f = OrfFilter::new(l);
        assert!(f.permits(net("10.0.0.0/8")));
        assert!(!f.permits(net("192.0.2.0/24")));
    }

    #[test]
    fn first_match_by_sequence_and_implicit_deny() {
        let mut l = OrfList::default();
        assert!(permits(&l, net("1.0.0.0/8")), "no ORF permits all");
        l.apply(Some(&[
            OrfEntry::Add(entry(20, true, "10.0.0.0/8", 0, 32)),
            OrfEntry::Add(entry(10, false, "10.1.0.0/16", 0, 32)),
        ]));
        assert!(!permits(&l, net("10.1.2.0/24")), "seq 10 matches first");
        assert!(permits(&l, net("10.2.0.0/16")));
        assert!(!permits(&l, net("192.0.2.0/24")), "no match is a deny");
    }

    /// The filter answers as the scan of every entry, for IPv4 and IPv6, with
    /// many entries on a few prefixes (the shape a hostile peer sends) and
    /// with every bound shape, replaced and removed.
    #[test]
    fn the_filter_agrees_with_the_linear_scan() {
        let mut state = 0x2545_f491u32;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state
        };
        for v6 in [false, true] {
            let top: u8 = if v6 { 128 } else { 32 };
            let mk = |addr: u128, len: u8| -> IpNet {
                if v6 {
                    IpNet::V6(ipnet::Ipv6Net::new(std::net::Ipv6Addr::from(addr), len).unwrap())
                } else {
                    IpNet::V4(
                        ipnet::Ipv4Net::new(std::net::Ipv4Addr::from((addr >> 96) as u32), len)
                            .unwrap(),
                    )
                }
                .trunc()
            };
            // A few bases, so that many entries share one prefix.
            let bases: Vec<(u128, u8)> = (0..6)
                .map(|_| {
                    let a = (u128::from(next()) << 96) | (u128::from(next()) << 64);
                    (a, [0u8, 8, 16, 24, 24, top][(next() % 6) as usize].min(top))
                })
                .collect();
            let mut adds = Vec::new();
            for i in 0..900u32 {
                let (a, len) = bases[(next() % 6) as usize];
                let at = |n: u32| u8::try_from(n % (u32::from(top) + 1)).unwrap();
                let (min, max) = match next() % 5 {
                    0 => (0, 0),
                    1 => (0, at(next()).max(len)),
                    2 => (at(next()).max(len + 1).min(top), 0),
                    3 => {
                        let m = at(next()).max(len + 1).min(top);
                        (m, m.max(at(next())))
                    }
                    _ => (0, top),
                };
                adds.push(OrfEntry::Add(PrefixOrf {
                    // Some sequence numbers repeat: the later entry replaces.
                    seq: next() % 600 + i % 3,
                    permit: next() % 3 != 0,
                    minlen: min,
                    maxlen: max,
                    prefix: mk(a, len),
                }));
            }
            let mut l = OrfList::default();
            l.apply(Some(&adds));
            let removals: Vec<OrfEntry> = adds
                .iter()
                .step_by(5)
                .map(|e| match e {
                    OrfEntry::Add(p) => OrfEntry::Remove(*p),
                    _ => unreachable!(),
                })
                .collect();
            for round in 0..3 {
                let f = OrfFilter::new(l.clone());
                for _ in 0..5000 {
                    let (a, _) = bases[(next() % 6) as usize];
                    let flip = if next() % 2 == 0 {
                        0
                    } else {
                        u128::from(next()) << 80
                    };
                    let p = mk(a ^ flip, at_len(&mut next, top));
                    assert_eq!(
                        f.permits(p),
                        l.permits_linear(p),
                        "v6={v6} round {round}: {p}"
                    );
                }
                l.apply(Some(&removals));
            }
            assert!(l.len() < 900);
        }
    }

    fn at_len(next: &mut impl FnMut() -> u32, top: u8) -> u8 {
        u8::try_from(next() % (u32::from(top) + 1)).unwrap()
    }

    /// The worst input for a per-prefix scan: 10,000 entries on one prefix
    /// that never match. Building the filter and a lookup stay bounded.
    #[test]
    fn ten_thousand_entries_on_one_prefix_cost_one_slot_each() {
        let mut l = OrfList::default();
        let adds: Vec<OrfEntry> = (0..10_000u32)
            .map(|i| OrfEntry::Add(entry(i + 1, true, "0.0.0.0/0", 32, 32)))
            .collect();
        l.apply(Some(&adds));
        let t = std::time::Instant::now();
        let f = OrfFilter::new(l);
        let mut denied = 0;
        for i in 0..100_000u32 {
            let p = net(&format!("10.{}.{}.0/24", (i >> 8) & 255, i & 255));
            denied += usize::from(!f.permits(p));
        }
        assert_eq!(denied, 100_000);
        assert!(
            f.permits(net("1.2.3.4/32")),
            "a /32 is the one length they match"
        );
        assert!(
            t.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            t.elapsed()
        );
    }

    #[test]
    fn remove_remove_all_and_malformed() {
        let mut l = OrfList::default();
        let e = entry(5, true, "10.0.0.0/8", 0, 0);
        l.apply(Some(&[
            OrfEntry::Add(e),
            OrfEntry::Remove(entry(9, true, "1.0.0.0/8", 0, 0)),
        ]));
        assert_eq!(l.len(), 1, "REMOVE of an unknown entry is ignored");
        l.apply(Some(&[OrfEntry::Remove(e)]));
        assert!(l.is_empty());
        l.apply(Some(&[OrfEntry::Add(e), OrfEntry::RemoveAll]));
        assert!(l.is_empty());
        l.apply(Some(&[OrfEntry::Add(e)]));
        assert!(!l.apply(None));
        assert!(l.is_empty(), "a malformed block removes the list");
    }

    #[test]
    fn the_entry_cap_drops_the_list() {
        let mut l = OrfList::default();
        let adds: Vec<OrfEntry> = (0..=u32::try_from(MAX_ENTRIES).unwrap())
            .map(|i| OrfEntry::Add(entry(i, true, "10.0.0.0/8", 0, 0)))
            .collect();
        assert!(l.apply(Some(&adds)));
        assert!(l.is_empty());
    }

    #[test]
    fn refresh_round_trip() {
        let r = OrfRefresh {
            afi: 1,
            safi: 1,
            when: IMMEDIATE,
            blocks: vec![OrfBlock {
                orf_type: TYPE_PREFIX,
                entries: Some(vec![
                    OrfEntry::RemoveAll,
                    OrfEntry::Add(entry(1, true, "10.0.0.0/8", 16, 24)),
                    OrfEntry::Add(entry(2, false, "192.0.2.0/24", 0, 0)),
                    OrfEntry::Remove(entry(3, true, "172.16.0.0/12", 0, 32)),
                ]),
            }],
        };
        let b = encode_refresh(&r);
        assert_eq!(decode_refresh(&b), Some(r));
        let v6 = OrfRefresh {
            afi: 2,
            safi: 1,
            when: DEFER,
            blocks: vec![OrfBlock {
                orf_type: TYPE_PREFIX,
                entries: Some(vec![OrfEntry::Add(entry(1, true, "2001:db8::/32", 0, 48))]),
            }],
        };
        assert_eq!(decode_refresh(&encode_refresh(&v6)), Some(v6));
    }

    #[test]
    fn golden_bytes_of_an_add_entry() {
        let r = OrfRefresh {
            afi: 1,
            safi: 1,
            when: IMMEDIATE,
            blocks: vec![OrfBlock {
                orf_type: TYPE_PREFIX,
                entries: Some(vec![OrfEntry::Add(entry(5, true, "10.0.0.0/8", 0, 24))]),
            }],
        };
        assert_eq!(
            encode_refresh(&r),
            [0, 1, 0, 1, 1, 64, 0, 9, 0, 0, 0, 0, 5, 0, 24, 8, 10]
        );
    }

    #[test]
    fn untrusted_input_is_a_value_not_a_panic() {
        // Subtype != 0, or too short for the head: not an ORF refresh.
        assert_eq!(decode_refresh(&[0, 1, 1, 1, 1]), None);
        assert_eq!(decode_refresh(&[0, 1, 0, 1]), None);
        // A block longer than the message.
        let r = decode_refresh(&[0, 1, 0, 1, 1, 64, 0xff, 0xff, 1]).unwrap();
        assert_eq!(r.blocks[0].entries, None);
        // Reserved bits, a long prefix, bad bounds, a short entry, unknown type.
        for body in [
            vec![0x01],
            vec![0, 0, 0, 0, 1, 0, 0, 33, 1, 2, 3, 4, 5],
            vec![0, 0, 0, 0, 1, 20, 10, 8, 10],
            vec![0, 0, 0, 0, 1, 0],
        ] {
            assert_eq!(decode_entries(1, &body), None, "{body:?}");
        }
        let unknown = decode_refresh(&[0, 1, 0, 1, 1, 200, 0, 1, 0]).unwrap();
        assert_eq!(unknown.blocks[0].entries, None);
        // Every truncation of a good message decodes to something or None.
        let good =
            encode_refresh(&refreshes_for(1, &[entry(1, true, "10.0.0.0/8", 16, 24)], 4096)[1]);
        for n in 0..good.len() {
            let _ = decode_refresh(&good[..n]);
        }
    }

    #[test]
    fn frr_writes_remove_all_as_action_3() {
        assert_eq!(decode_entries(1, &[0xC0]), Some(vec![OrfEntry::RemoveAll]));
        assert_eq!(decode_entries(1, &[0x80]), Some(vec![OrfEntry::RemoveAll]));
    }

    #[test]
    fn prefix_list_entries_map_to_orf_bounds() {
        let e = from_prefix_list(1, net("10.0.0.0/8"), Some((8, 24)));
        assert_eq!(
            (e.minlen, e.maxlen),
            (0, 24),
            "min == length is unspecified"
        );
        let e = from_prefix_list(2, net("10.0.0.0/8"), Some((16, 24)));
        assert_eq!((e.minlen, e.maxlen), (16, 24));
        assert_eq!(from_prefix_list(3, net("10.0.0.0/8"), None).maxlen, 0);
    }

    #[test]
    fn the_sent_list_is_remove_all_then_entries_per_family() {
        let list = [
            from_prefix_list(1, net("10.0.0.0/8"), None),
            from_prefix_list(2, net("2001:db8::/32"), None),
        ];
        let v4 = refreshes_for(1, &list, 4096);
        assert_eq!(v4.len(), 2);
        assert_eq!(
            (v4[0].when, v4[0].blocks[0].entries.clone()),
            (DEFER, Some(vec![OrfEntry::RemoveAll]))
        );
        assert_eq!(
            (v4[1].when, v4[1].blocks[0].entries.as_ref().unwrap().len()),
            (IMMEDIATE, 1)
        );
        let none = &refreshes_for(1, &list[1..], 4096)[1];
        let e = none.blocks[0].entries.as_ref().unwrap();
        assert!(matches!(e[0], OrfEntry::Add(p) if !p.permit && p.maxlen == 32));
        // Both directions of the family check hold.
        assert_eq!(decode_refresh(&encode_refresh(none)), Some(none.clone()));
    }

    /// A list bigger than one message (about 370 IPv4 /24 entries in 4096
    /// octets) goes out in as many as it needs, DEFER but the last: every
    /// frame encodes within the session limit and the receiver ends with
    /// exactly the source list.
    #[test]
    fn a_long_list_is_split_to_the_message_limit_and_arrives_whole() {
        use crate::message::{BgpCodec, BgpMessage};
        use tokio_util::codec::{Decoder, Encoder};
        let v4: Vec<PrefixOrf> = (0..1200u32)
            .map(|i| from_prefix_list(i + 1, net(&format!("10.{}.{}.0/24", i >> 8, i & 255)), None))
            .collect();
        let v6: Vec<PrefixOrf> = (0..1200u32)
            .map(|i| from_prefix_list(i + 1, net(&format!("2001:db8:{i:x}::/48")), Some((48, 64))))
            .collect();
        for (afi, src) in [(1u16, &v4), (2, &v6)] {
            for extended in [false, true] {
                let mut codec = BgpCodec {
                    extended,
                    orf_afis: [(afi, 1u8)].into_iter().collect(),
                    ..BgpCodec::default()
                };
                let msgs = refreshes_for(afi, src, max_message(extended));
                assert!(msgs.len() > 2 || extended, "{afi}: split for 4096");
                let (last, rest) = msgs.split_last().unwrap();
                assert_eq!(last.when, IMMEDIATE);
                assert!(rest.iter().all(|m| m.when == DEFER));
                let mut got = OrfList::default();
                for m in &msgs {
                    let mut buf = bytes::BytesMut::new();
                    codec
                        .encode(BgpMessage::OrfRefresh(m.clone()), &mut buf)
                        .expect("every message fits the limit");
                    assert!(buf.len() <= max_message(extended));
                    let Some(BgpMessage::OrfRefresh(r)) = codec.decode(&mut buf).unwrap() else {
                        panic!("an ORF refresh");
                    };
                    assert_eq!(&r, m);
                    for b in &r.blocks {
                        got.apply(b.entries.as_deref());
                    }
                }
                let mut want = OrfList::default();
                want.apply(Some(
                    &src.iter().copied().map(OrfEntry::Add).collect::<Vec<_>>(),
                ));
                assert_eq!(got, want, "{afi} extended={extended}");
                assert_eq!(got.len(), 1200);
            }
        }
    }
}
