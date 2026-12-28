//! `SRv6` `seg6local` route encapsulation (`LWTUNNEL_ENCAP_SEG6_LOCAL`, RFC
//! 8986 endpoint behaviors) as the attribute list of `RTA_ENCAP`. Pure: the
//! caller wraps each `(kind, value)` pair in its netlink attribute type
//! (`netlink-packet-route` has no `seg6local` variant). Values from
//! `linux/seg6_local.h`.

use std::net::Ipv6Addr;

/// `RTA_ENCAP_TYPE` value of `seg6local`.
pub const LWTUNNEL_ENCAP_SEG6_LOCAL: u16 = 7;
/// `seg6_iptunnel` mode `encap.red` (H.Encaps.Red, RFC 8986 section 5.2).
pub const SEG6_IPTUN_MODE_ENCAP_RED: u32 = 3;

const SEG6_LOCAL_ACTION: u16 = 1;
const SEG6_LOCAL_NH6: u16 = 5;
const SEG6_LOCAL_OIF: u16 = 7;
const SEG6_LOCAL_VRFTABLE: u16 = 9;
const SEG6_LOCAL_FLAVORS: u16 = 11;
/// Attributes of `SEG6_LOCAL_FLAVORS`.
const FLV_OPERATION: u16 = 1;
const FLV_LCBLOCK_BITS: u16 = 2;
const FLV_LCNODE_FN_BITS: u16 = 3;
/// `SEG6_LOCAL_FLV_OP_NEXT_CSID`, as a bit of the operation mask.
const OP_NEXT_CSID: u32 = 1 << 4;
const NLA_F_NESTED: u16 = 0x8000;
const NLA_TYPE_MASK: u16 = 0x3fff;

const ACTION_END: u32 = 1;
const ACTION_END_X: u32 = 2;
const ACTION_END_DT46: u32 = 16;

/// The NEXT-C-SID flavor (RFC 9800, uSID): each multiple of 8, 128 at most
/// together. Needs Linux 6.1 on `End` and 6.6 on `End.X`; an older kernel
/// ignores it without an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NextCsid {
    /// Bits of the locator block, which stay in place.
    pub block: u8,
    /// Bits of the node and function, which one shift consumes.
    pub node_fn: u8,
}

/// One endpoint behavior of a local SID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalAction {
    /// `End`: advance to the next segment.
    End {
        /// The flavor of a uN.
        csid: Option<NextCsid>,
    },
    /// `End.X`: advance and forward to the IPv6 neighbour.
    EndX {
        /// The neighbour.
        nh6: Ipv6Addr,
        /// The link (0: none), which a link-local neighbour needs. Used from
        /// Linux 6.17 on, ignored before.
        oif: u32,
        /// The flavor of a uA.
        csid: Option<NextCsid>,
    },
    /// `End.DT46`: decapsulate and look the inner packet up in a VRF table
    /// (the VRF needs `net.vrf.strict_mode=1`).
    EndDt46 {
        /// The VRF's kernel table id.
        table: u32,
    },
}

/// The `SEG6_IPTUNNEL_SRH` value (`struct seg6_iptunnel_encap`) of
/// `encap.red` over `segments`, in travel order: the mode, then an SRH that
/// lists them last first. The kernel takes the first segment as the outer
/// destination and sends the others in the SRH (none for one segment).
pub(crate) fn encap_red(segments: &[Ipv6Addr]) -> Vec<u8> {
    let n = u8::try_from(segments.len()).unwrap_or(u8::MAX);
    let last = n.saturating_sub(1);
    let mut v = SEG6_IPTUN_MODE_ENCAP_RED.to_ne_bytes().to_vec();
    // nexthdr (the kernel's), hdrlen in 8 octets, routing type 4, segments
    // left, last entry, flags, tag.
    v.extend([0, n.saturating_mul(2), 4, last, last, 0, 0, 0]);
    v.extend(segments.iter().rev().flat_map(Ipv6Addr::octets));
    v
}

/// The segments of a dumped `encap_red` value, in travel order; `None` for
/// another mode or a truncated one.
pub(crate) fn parse_encap_red(v: &[u8]) -> Option<Vec<Ipv6Addr>> {
    let (mode, rest) = v.split_first_chunk::<4>()?;
    if u32::from_ne_bytes(*mode) != SEG6_IPTUN_MODE_ENCAP_RED {
        return None;
    }
    let (chunks, []) = rest.get(8..)?.as_chunks::<16>() else {
        return None;
    };
    Some(chunks.iter().rev().map(|c| Ipv6Addr::from(*c)).collect())
}

/// Appends one netlink attribute, padded to 4 bytes.
fn put(out: &mut Vec<u8>, kind: u16, value: &[u8]) {
    let len = u16::try_from(4 + value.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&len.to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(value);
    out.resize(out.len().next_multiple_of(4), 0);
}

fn flavors(c: NextCsid) -> (u16, Vec<u8>) {
    let mut v = Vec::new();
    put(&mut v, FLV_OPERATION, &OP_NEXT_CSID.to_ne_bytes());
    put(&mut v, FLV_LCBLOCK_BITS, &[c.block]);
    put(&mut v, FLV_LCNODE_FN_BITS, &[c.node_fn]);
    (SEG6_LOCAL_FLAVORS | NLA_F_NESTED, v)
}

/// The NEXT-C-SID flavor of a dumped `SEG6_LOCAL_FLAVORS` value.
fn parse_flavors(mut b: &[u8]) -> Option<NextCsid> {
    let (mut op, mut block, mut node_fn) = (0, None, None);
    while let Some((head, rest)) = b.split_first_chunk::<4>() {
        let len = usize::from(u16::from_ne_bytes([head[0], head[1]])).checked_sub(4)?;
        let v = rest.get(..len)?;
        match u16::from_ne_bytes([head[2], head[3]]) & NLA_TYPE_MASK {
            FLV_OPERATION => op = u32::from_ne_bytes(v.try_into().ok()?),
            FLV_LCBLOCK_BITS => block = v.first().copied(),
            FLV_LCNODE_FN_BITS => node_fn = v.first().copied(),
            _ => {}
        }
        b = rest.get(len.next_multiple_of(4)..).unwrap_or_default();
    }
    (op & OP_NEXT_CSID != 0)
        .then(|| {
            Some(NextCsid {
                block: block?,
                node_fn: node_fn?,
            })
        })
        .flatten()
}

/// The `RTA_ENCAP` attributes `(kind, value)` of `action`.
#[must_use]
pub fn local_attrs(action: LocalAction) -> Vec<(u16, Vec<u8>)> {
    let act = |a: u32| (SEG6_LOCAL_ACTION, a.to_ne_bytes().to_vec());
    match action {
        LocalAction::End { csid } => {
            let mut v = vec![act(ACTION_END)];
            v.extend(csid.map(flavors));
            v
        }
        LocalAction::EndX { nh6, oif, csid } => {
            let mut v = vec![act(ACTION_END_X), (SEG6_LOCAL_NH6, nh6.octets().to_vec())];
            if oif != 0 {
                v.push((SEG6_LOCAL_OIF, oif.to_ne_bytes().to_vec()));
            }
            v.extend(csid.map(flavors));
            v
        }
        LocalAction::EndDt46 { table } => vec![
            act(ACTION_END_DT46),
            (SEG6_LOCAL_VRFTABLE, table.to_ne_bytes().to_vec()),
        ],
    }
}

/// The payload of `RTA_ENCAP` for `action`: `local_attrs` as netlink
/// attributes (length, type, value, padded to 4 bytes).
#[must_use]
pub fn local_encap(action: LocalAction) -> Vec<u8> {
    let mut out = Vec::new();
    for (kind, value) in local_attrs(action) {
        put(&mut out, kind, &value);
    }
    out
}

/// The action of a dumped `seg6local` attribute list, `None` for one we do
/// not install. Without the flavor the caller asked for, the kernel is too
/// old for it.
#[must_use]
pub fn parse_local(attrs: &[(u16, Vec<u8>)]) -> Option<LocalAction> {
    let get = |k| {
        attrs
            .iter()
            .find(|(t, _)| t & NLA_TYPE_MASK == k)
            .map(|(_, v)| v.as_slice())
    };
    let u32_of = |v: &[u8]| v.try_into().ok().map(u32::from_ne_bytes);
    let csid = get(SEG6_LOCAL_FLAVORS).and_then(parse_flavors);
    match u32_of(get(SEG6_LOCAL_ACTION)?)? {
        ACTION_END => Some(LocalAction::End { csid }),
        ACTION_END_X => {
            let o: [u8; 16] = get(SEG6_LOCAL_NH6)?.try_into().ok()?;
            Some(LocalAction::EndX {
                nh6: o.into(),
                oif: get(SEG6_LOCAL_OIF).and_then(u32_of).unwrap_or(0),
                csid,
            })
        }
        ACTION_END_DT46 => Some(LocalAction::EndDt46 {
            table: u32_of(get(SEG6_LOCAL_VRFTABLE)?)?,
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attrs_carry_the_kernel_action_numbers() {
        assert_eq!(
            local_attrs(LocalAction::End { csid: None }),
            vec![(1, 1u32.to_ne_bytes().to_vec())]
        );
        let a = local_attrs(LocalAction::EndDt46 { table: 101 });
        assert_eq!(a[0], (1, 16u32.to_ne_bytes().to_vec()));
        assert_eq!(a[1], (9, 101u32.to_ne_bytes().to_vec()));
        let nh6: Ipv6Addr = "fe80::1".parse().unwrap();
        let a = local_attrs(LocalAction::EndX {
            nh6,
            oif: 0,
            csid: None,
        });
        assert_eq!(a[0].1, 2u32.to_ne_bytes().to_vec());
        assert_eq!(a[1], (5, nh6.octets().to_vec()));
        assert_eq!(a.len(), 2);
    }

    #[test]
    fn encap_red_lists_the_segments_last_first() {
        let s: Vec<Ipv6Addr> = ["fc00:0:1::", "fc00:0:2::", "fc00:0:3::"]
            .map(|s| s.parse().unwrap())
            .to_vec();
        let v = encap_red(&s);
        assert_eq!(v.len(), 4 + 8 + 48);
        assert_eq!(v[..4], 3u32.to_ne_bytes());
        // hdrlen 6 (3 segments of 16 octets), type 4, left 2, last entry 2.
        assert_eq!(v[4..12], [0, 6, 4, 2, 2, 0, 0, 0]);
        assert_eq!(v[12..28], s[2].octets());
        assert_eq!(v[44..60], s[0].octets());
        assert_eq!(parse_encap_red(&v), Some(s.clone()));
        assert_eq!(encap_red(&s[..1])[4..12], [0, 2, 4, 0, 0, 0, 0, 0]);
        // Truncated, or `encap` (mode 1).
        assert_eq!(parse_encap_red(&v[..20]), None);
        assert_eq!(parse_encap_red(&v[..3]), None);
        assert_eq!(parse_encap_red(&[1, 0, 0, 0, 0, 0, 0, 0]), None);
    }

    #[test]
    fn a_ua_has_the_link_and_the_nested_flavor() {
        let a = local_attrs(LocalAction::EndX {
            nh6: "fe80::1".parse().unwrap(),
            oif: 3,
            csid: Some(NextCsid {
                block: 32,
                node_fn: 32,
            }),
        });
        assert_eq!(a[2], (7, 3u32.to_ne_bytes().to_vec()));
        assert_eq!(a[3].0, 0x800B);
        let attr = |len: u16, kind: u16, v: [u8; 4]| {
            [&len.to_ne_bytes()[..], &kind.to_ne_bytes(), &v].concat()
        };
        assert_eq!(
            a[3].1,
            [
                attr(8, 1, (1u32 << 4).to_ne_bytes()),
                attr(5, 2, [32, 0, 0, 0]),
                attr(5, 3, [32, 0, 0, 0]),
            ]
            .concat()
        );
    }

    #[test]
    fn encap_is_padded_attributes() {
        let b = local_encap(LocalAction::EndDt46 { table: 5 });
        // action: len 8, type 1; vrftable: len 8, type 9
        assert_eq!(b.len(), 16);
        assert_eq!(&b[..4], &[8, 0, 1, 0]);
        assert_eq!(&b[8..12], &[8, 0, 9, 0]);
        assert_eq!(b[4..8], 16u32.to_ne_bytes());
    }

    #[test]
    fn parse_is_the_inverse_of_attrs() {
        let csid = Some(NextCsid {
            block: 48,
            node_fn: 16,
        });
        for a in [
            LocalAction::End { csid: None },
            LocalAction::End { csid },
            LocalAction::EndX {
                nh6: "2001:db8::2".parse().unwrap(),
                oif: 0,
                csid: None,
            },
            LocalAction::EndX {
                nh6: "fe80::2".parse().unwrap(),
                oif: 9,
                csid,
            },
            LocalAction::EndDt46 { table: 7 },
        ] {
            assert_eq!(parse_local(&local_attrs(a)), Some(a));
        }
        assert_eq!(parse_local(&[]), None);
        assert_eq!(parse_local(&[(1, 14u32.to_ne_bytes().to_vec())]), None);
        assert_eq!(parse_local(&[(1, vec![1])]), None);
        // Another flavor (PSP), a truncated one: no NEXT-C-SID.
        let end = (1, 1u32.to_ne_bytes().to_vec());
        for flavor in [vec![], vec![8, 0, 1, 0, 2, 0, 0, 0], vec![9, 0, 1, 0, 16]] {
            assert_eq!(
                parse_local(&[end.clone(), (11, flavor)]),
                Some(LocalAction::End { csid: None })
            );
        }
    }
}
