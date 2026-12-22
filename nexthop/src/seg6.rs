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
const SEG6_LOCAL_VRFTABLE: u16 = 9;

const ACTION_END: u32 = 1;
const ACTION_END_X: u32 = 2;
const ACTION_END_DT46: u32 = 16;

/// One endpoint behavior of a local SID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalAction {
    /// `End`: advance to the next segment.
    End,
    /// `End.X`: advance and forward to the IPv6 neighbour.
    EndX {
        /// The neighbour; the route's `RTA_OIF` names the link.
        nh6: Ipv6Addr,
    },
    /// `End.DT46`: decapsulate and look the inner packet up in a VRF table
    /// (the VRF needs `net.vrf.strict_mode=1`).
    EndDt46 {
        /// The VRF's kernel table id.
        table: u32,
    },
}

/// The `RTA_ENCAP` attributes `(kind, value)` of `action`.
#[must_use]
pub fn local_attrs(action: LocalAction) -> Vec<(u16, Vec<u8>)> {
    let act = |a: u32| (SEG6_LOCAL_ACTION, a.to_ne_bytes().to_vec());
    match action {
        LocalAction::End => vec![act(ACTION_END)],
        LocalAction::EndX { nh6 } => {
            vec![act(ACTION_END_X), (SEG6_LOCAL_NH6, nh6.octets().to_vec())]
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
        let len = u16::try_from(4 + value.len()).unwrap_or(u16::MAX);
        out.extend_from_slice(&len.to_ne_bytes());
        out.extend_from_slice(&kind.to_ne_bytes());
        out.extend_from_slice(&value);
        out.resize(out.len().next_multiple_of(4), 0);
    }
    out
}

/// The action of a dumped `seg6local` attribute list, `None` for one we do
/// not install.
#[must_use]
pub fn parse_local(attrs: &[(u16, Vec<u8>)]) -> Option<LocalAction> {
    let get = |k| {
        attrs
            .iter()
            .find(|(t, _)| *t == k)
            .map(|(_, v)| v.as_slice())
    };
    let u32_of = |v: &[u8]| v.try_into().ok().map(u32::from_ne_bytes);
    match u32_of(get(SEG6_LOCAL_ACTION)?)? {
        ACTION_END => Some(LocalAction::End),
        ACTION_END_X => {
            let o: [u8; 16] = get(SEG6_LOCAL_NH6)?.try_into().ok()?;
            Some(LocalAction::EndX { nh6: o.into() })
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
            local_attrs(LocalAction::End),
            vec![(1, 1u32.to_ne_bytes().to_vec())]
        );
        let a = local_attrs(LocalAction::EndDt46 { table: 101 });
        assert_eq!(a[0], (1, 16u32.to_ne_bytes().to_vec()));
        assert_eq!(a[1], (9, 101u32.to_ne_bytes().to_vec()));
        let nh6: Ipv6Addr = "fe80::1".parse().unwrap();
        let a = local_attrs(LocalAction::EndX { nh6 });
        assert_eq!(a[0].1, 2u32.to_ne_bytes().to_vec());
        assert_eq!(a[1], (5, nh6.octets().to_vec()));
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
        for a in [
            LocalAction::End,
            LocalAction::EndX {
                nh6: "2001:db8::2".parse().unwrap(),
            },
            LocalAction::EndDt46 { table: 7 },
        ] {
            assert_eq!(parse_local(&local_attrs(a)), Some(a));
        }
        assert_eq!(parse_local(&[]), None);
        assert_eq!(parse_local(&[(1, 14u32.to_ne_bytes().to_vec())]), None);
        assert_eq!(parse_local(&[(1, vec![1])]), None);
    }
}
