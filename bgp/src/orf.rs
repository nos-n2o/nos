//! Outbound Route Filtering, address prefix type (RFC 5291, RFC 5292, #2063):
//! the capability, the ORF part of a ROUTE-REFRESH message, and the
//! per-session filter built from what a peer sent. Pure: bytes in, entries
//! out. The peer is untrusted: a malformed block is a value (`entries: None`),
//! never a panic or a session reset, and a list is capped at [`MAX_ENTRIES`].

use std::collections::BTreeMap;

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
        // FRR (and Cisco before it) write REMOVE-ALL as Action 3 (0xC0), where
        // RFC 5291 section 4 has 2 (0x80); either empties the list, which is
        // also what an unrecognized value does (section 6).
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

/// The filter a peer sent for one family: entries by sequence number.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OrfList {
    entries: BTreeMap<u32, PrefixOrf>,
}

impl OrfList {
    /// RFC 5292 section 4: the matching entry with the smallest sequence
    /// decides; no match in a non-empty list is a deny. An empty list (no
    /// ORF) permits everything.
    pub fn permits(&self, p: IpNet) -> bool {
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

/// The two messages that put `entries` in place of an earlier list, for the
/// family `afi`: `REMOVE-ALL` (DEFER, nothing in force yet), then the entries
/// (IMMEDIATE). Two messages, not one block: FRR stops reading a block at a
/// `REMOVE-ALL` and sends its own the same way.
pub fn refreshes_for(afi: u16, entries: &[PrefixOrf]) -> [OrfRefresh; 2] {
    let clear = OrfRefresh {
        afi,
        safi: 1,
        when: DEFER,
        blocks: vec![OrfBlock {
            orf_type: TYPE_PREFIX,
            entries: Some(vec![OrfEntry::RemoveAll]),
        }],
    };
    [clear, refresh_for(afi, entries)]
}

/// The refresh that adds `list`'s entries of the family `afi` (an IPv4 list
/// goes out as AFI 1, IPv6 as AFI 2). A family with no entry gets one
/// deny-all entry, so the peer still sends nothing it was not asked for.
pub fn refresh_for(afi: u16, entries: &[PrefixOrf]) -> OrfRefresh {
    let mine: Vec<PrefixOrf> = entries
        .iter()
        .copied()
        .filter(|e| match e.prefix {
            IpNet::V4(_) => afi == 1,
            IpNet::V6(_) => afi == 2,
        })
        .collect();
    let mut block = Vec::new();
    if mine.is_empty() {
        let all: IpNet = if afi == 1 {
            "0.0.0.0/0".parse().expect("v4 default")
        } else {
            "::/0".parse().expect("v6 default")
        };
        block.push(OrfEntry::Add(PrefixOrf {
            seq: 1,
            permit: false,
            minlen: 0,
            maxlen: max_bits(afi).unwrap_or(0),
            prefix: all,
        }));
    } else {
        block.extend(mine.into_iter().map(OrfEntry::Add));
    }
    OrfRefresh {
        afi,
        safi: 1,
        when: IMMEDIATE,
        blocks: vec![OrfBlock {
            orf_type: TYPE_PREFIX,
            entries: Some(block),
        }],
    }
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

    #[test]
    fn first_match_by_sequence_and_implicit_deny() {
        let mut l = OrfList::default();
        assert!(l.permits(net("1.0.0.0/8")), "no ORF permits all");
        l.apply(Some(&[
            OrfEntry::Add(entry(20, true, "10.0.0.0/8", 0, 32)),
            OrfEntry::Add(entry(10, false, "10.1.0.0/16", 0, 32)),
        ]));
        assert!(!l.permits(net("10.1.2.0/24")), "seq 10 matches first");
        assert!(l.permits(net("10.2.0.0/16")));
        assert!(!l.permits(net("192.0.2.0/24")), "no match is a deny");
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
        let good = encode_refresh(&refresh_for(1, &[entry(1, true, "10.0.0.0/8", 16, 24)]));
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
        let [clear, _] = refreshes_for(1, &[]);
        assert_eq!(
            (clear.when, clear.blocks[0].entries.clone()),
            (DEFER, Some(vec![OrfEntry::RemoveAll]))
        );
        let list = [
            from_prefix_list(1, net("10.0.0.0/8"), None),
            from_prefix_list(2, net("2001:db8::/32"), None),
        ];
        let v4 = refresh_for(1, &list);
        assert_eq!(v4.blocks[0].entries.as_ref().unwrap().len(), 1);
        let none = refresh_for(1, &list[1..]);
        let e = none.blocks[0].entries.as_ref().unwrap();
        assert!(matches!(e[0], OrfEntry::Add(p) if !p.permit && p.maxlen == 32));
        // Both directions of the family check hold.
        assert_eq!(decode_refresh(&encode_refresh(&none)), Some(none));
    }
}
