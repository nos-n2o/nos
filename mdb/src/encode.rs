//! The request bytes. Pure: no I/O.

use std::net::IpAddr;

use crate::consts::*;

/// `RTM_GETMDB` dump of the bridge `ifindex` (`0` = every bridge; the kernel
/// of today ignores the index, so [`crate::dump`] also filters).
pub(crate) fn dump_request(ifindex: u32, seq: u32) -> Vec<u8> {
    let mut m = Vec::with_capacity(24);
    m.extend_from_slice(&24u32.to_ne_bytes());
    m.extend_from_slice(&RTM_GETMDB.to_ne_bytes());
    m.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    m.extend_from_slice(&seq.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    // struct br_port_msg { u8 family; u32 ifindex }
    m.extend_from_slice(&[AF_BRIDGE, 0, 0, 0]);
    m.extend_from_slice(&ifindex.to_ne_bytes());
    m
}

fn put_attr(m: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    m.extend_from_slice(
        &u16::try_from(4 + payload.len())
            .unwrap_or(u16::MAX)
            .to_ne_bytes(),
    );
    m.extend_from_slice(&kind.to_ne_bytes());
    m.extend_from_slice(payload);
    m.resize(m.len().next_multiple_of(4), 0);
}

fn octets(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}

/// `RTM_NEWMDB` (`add`, create-or-replace) or `RTM_DELMDB` of one remote of a
/// VXLAN device's MDB: the entry `(source, group)` of `vxlan_ifindex` sent to
/// the VTEP `dst` with VNI `vni`. Permanent: the kernel's VXLAN MDB has no
/// timers.
pub(crate) fn vxlan_request(
    add: bool,
    vxlan_ifindex: u32,
    source: Option<IpAddr>,
    group: IpAddr,
    dst: IpAddr,
    vni: u32,
    seq: u32,
) -> Vec<u8> {
    let mut m = vec![0; 16];
    // struct br_port_msg { u8 family; u32 ifindex }
    m.extend_from_slice(&[AF_BRIDGE, 0, 0, 0]);
    m.extend_from_slice(&vxlan_ifindex.to_ne_bytes());
    // struct br_mdb_entry
    let mut e = Vec::with_capacity(ENTRY_LEN);
    e.extend_from_slice(&vxlan_ifindex.to_ne_bytes());
    e.extend_from_slice(&[MDB_PERMANENT, 0, 0, 0]);
    let mut addr = [0u8; 16];
    let g = octets(group);
    addr[..g.len()].copy_from_slice(&g);
    e.extend_from_slice(&addr);
    let proto = if group.is_ipv4() {
        ETH_P_IP
    } else {
        ETH_P_IPV6
    };
    e.extend_from_slice(&proto.to_be_bytes());
    e.extend_from_slice(&[0, 0]);
    put_attr(&mut m, MDBA_SET_ENTRY, &e);
    let mut a = Vec::new();
    if let Some(s) = source {
        put_attr(&mut a, MDBE_ATTR_SOURCE, &octets(s));
    }
    put_attr(&mut a, MDBE_ATTR_DST, &octets(dst));
    put_attr(&mut a, MDBE_ATTR_SRC_VNI, &vni.to_ne_bytes());
    put_attr(&mut m, MDBA_SET_ENTRY_ATTRS | NLA_F_NESTED, &a);
    let (kind, flags) = if add {
        (
            RTM_NEWMDB,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        )
    } else {
        (RTM_DELMDB, NLM_F_REQUEST | NLM_F_ACK)
    };
    let len = u32::try_from(m.len()).unwrap_or(u32::MAX);
    m[0..4].copy_from_slice(&len.to_ne_bytes());
    m[4..6].copy_from_slice(&kind.to_ne_bytes());
    m[6..8].copy_from_slice(&flags.to_ne_bytes());
    m[8..12].copy_from_slice(&seq.to_ne_bytes());
    m
}

/// `RTM_NEWMDB` (`add`, create-or-replace) or `RTM_DELMDB` of a permanent
/// port entry of the bridge `bridge_ifindex`: `(source, group)` goes to
/// `port_ifindex` (an EVPN Type-7 membership synced from another PE, #1580).
pub(crate) fn port_request(
    add: bool,
    bridge_ifindex: u32,
    port_ifindex: u32,
    source: Option<IpAddr>,
    group: IpAddr,
    seq: u32,
) -> Vec<u8> {
    let mut m = vec![0; 16];
    m.extend_from_slice(&[AF_BRIDGE, 0, 0, 0]);
    m.extend_from_slice(&bridge_ifindex.to_ne_bytes());
    let mut e = Vec::with_capacity(ENTRY_LEN);
    e.extend_from_slice(&port_ifindex.to_ne_bytes());
    e.extend_from_slice(&[MDB_PERMANENT, 0, 0, 0]);
    let mut addr = [0u8; 16];
    let g = octets(group);
    addr[..g.len()].copy_from_slice(&g);
    e.extend_from_slice(&addr);
    let proto = if group.is_ipv4() {
        ETH_P_IP
    } else {
        ETH_P_IPV6
    };
    e.extend_from_slice(&proto.to_be_bytes());
    e.extend_from_slice(&[0, 0]);
    put_attr(&mut m, MDBA_SET_ENTRY, &e);
    if let Some(s) = source {
        let mut a = Vec::new();
        put_attr(&mut a, MDBE_ATTR_SOURCE, &octets(s));
        put_attr(&mut m, MDBA_SET_ENTRY_ATTRS | NLA_F_NESTED, &a);
    }
    let (kind, flags) = if add {
        (
            RTM_NEWMDB,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        )
    } else {
        (RTM_DELMDB, NLM_F_REQUEST | NLM_F_ACK)
    };
    let len = u32::try_from(m.len()).unwrap_or(u32::MAX);
    m[0..4].copy_from_slice(&len.to_ne_bytes());
    m[4..6].copy_from_slice(&kind.to_ne_bytes());
    m[6..8].copy_from_slice(&flags.to_ne_bytes());
    m[8..12].copy_from_slice(&seq.to_ne_bytes());
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_bytes() {
        let m = dump_request(5, 1);
        assert_eq!(m.len(), 24);
        assert_eq!(u32::from_ne_bytes(m[0..4].try_into().unwrap()), 24);
        assert_eq!(u16::from_ne_bytes([m[4], m[5]]), 86);
        assert_eq!(u16::from_ne_bytes([m[6], m[7]]), 0x301);
        assert_eq!(m[16], 7);
        assert_eq!(u32::from_ne_bytes(m[20..24].try_into().unwrap()), 5);
    }

    #[test]
    fn vxlan_add_bytes() {
        let m = vxlan_request(
            true,
            9,
            None,
            "239.1.1.1".parse().unwrap(),
            "192.0.2.2".parse().unwrap(),
            10,
            7,
        );
        let n = |o: usize| u32::from_ne_bytes(m[o..o + 4].try_into().unwrap());
        assert_eq!(n(0) as usize, m.len());
        assert_eq!(u16::from_ne_bytes([m[4], m[5]]), 84);
        assert_eq!(u16::from_ne_bytes([m[6], m[7]]), 0x505);
        assert_eq!(n(8), 7);
        assert_eq!((m[16], n(20)), (7, 9));
        // MDBA_SET_ENTRY: 4 + 28 bytes
        assert_eq!(u16::from_ne_bytes([m[24], m[25]]), 32);
        assert_eq!(u16::from_ne_bytes([m[26], m[27]]), 1);
        assert_eq!((n(28), m[32]), (9, 1));
        assert_eq!(&m[36..40], &[239, 1, 1, 1]);
        assert_eq!(&m[52..54], &[0x08, 0x00]);
        // nested attrs: DST (8) + SRC_VNI (8)
        assert_eq!(u16::from_ne_bytes([m[56], m[57]]), 20);
        assert_eq!(u16::from_ne_bytes([m[58], m[59]]), 0x8002);
        assert_eq!(u16::from_ne_bytes([m[60], m[61]]), 8);
        assert_eq!(u16::from_ne_bytes([m[62], m[63]]), 5);
        assert_eq!(&m[64..68], &[192, 0, 2, 2]);
        assert_eq!(u16::from_ne_bytes([m[70], m[71]]), 9);
        assert_eq!(n(72), 10);
        assert_eq!(m.len(), 76);
    }

    #[test]
    fn port_entry_bytes() {
        let m = port_request(true, 3, 9, None, "239.1.1.1".parse().unwrap(), 2);
        let n = |o: usize| u32::from_ne_bytes(m[o..o + 4].try_into().unwrap());
        assert_eq!((n(0) as usize, m.len()), (m.len(), 56));
        assert_eq!(u16::from_ne_bytes([m[4], m[5]]), 84);
        assert_eq!((m[16], n(20)), (7, 3));
        assert_eq!((n(28), m[32]), (9, 1));
        assert_eq!(&m[36..40], &[239, 1, 1, 1]);
        let d = port_request(
            false,
            3,
            9,
            Some("10.0.0.1".parse().unwrap()),
            "232.1.1.1".parse().unwrap(),
            2,
        );
        assert_eq!(u16::from_ne_bytes([d[4], d[5]]), 85);
        // MDBA_SET_ENTRY_ATTRS (nested) holding MDBE_ATTR_SOURCE
        assert_eq!(u16::from_ne_bytes([d[56], d[57]]), 12);
        assert_eq!(u16::from_ne_bytes([d[58], d[59]]), 0x8002);
        assert_eq!(u16::from_ne_bytes([d[62], d[63]]), 1);
        assert_eq!(&d[64..68], &[10, 0, 0, 1]);
    }

    #[test]
    fn vxlan_del_v6_source_bytes() {
        let m = vxlan_request(
            false,
            9,
            Some("2001:db8::1".parse().unwrap()),
            "ff3e::1".parse().unwrap(),
            "2001:db8::2".parse().unwrap(),
            10,
            1,
        );
        assert_eq!(u16::from_ne_bytes([m[4], m[5]]), 85);
        assert_eq!(u16::from_ne_bytes([m[6], m[7]]), 5);
        assert_eq!(&m[52..54], &[0x86, 0xdd]);
        // SOURCE (20) + DST (20) + SRC_VNI (8) under a 4-byte header
        assert_eq!(u16::from_ne_bytes([m[56], m[57]]), 52);
        assert_eq!(u16::from_ne_bytes([m[62], m[63]]), 1);
        assert_eq!(
            &m[64..80],
            &"2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets()
        );
    }
}
