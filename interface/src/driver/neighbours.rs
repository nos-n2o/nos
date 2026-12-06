//! Kernel neighbour (ARP / ND) dump rows and their mapping to the wire types
//! (#1737). The dump itself is `LinuxInterfaceDriver::neighbours`.

use std::collections::HashMap;
use std::net::IpAddr;

use nos_proto::{NeighbourEntry, NeighbourOrigin, NeighbourState};

/// One kernel neighbour entry before the routing table is attached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawNeighbour {
    pub address: IpAddr,
    pub mac: Option<String>,
    pub interface: String,
    pub state: NeighbourState,
    pub origin: NeighbourOrigin,
}

/// `aa:bb:cc:dd:ee:ff`, or `None` for a link-layer address that is not 6 bytes.
pub fn mac_text(b: &[u8]) -> Option<String> {
    (b.len() == 6).then(|| {
        b.iter()
            .map(|x| format!("{x:02x}"))
            .collect::<Vec<_>>()
            .join(":")
    })
}

/// Origin from the kernel's flags: `NTF_EXT_LEARNED` is `nos-fdbd`'s mark,
/// a permanent entry is static.
pub fn origin(permanent: bool, ext_learned: bool) -> NeighbourOrigin {
    if ext_learned {
        NeighbourOrigin::Evpn
    } else if permanent {
        NeighbourOrigin::Static
    } else {
        NeighbourOrigin::Dynamic
    }
}

/// Filters and sorts the dump into the reply rows: `tables` maps a kernel
/// interface name to its routing table. Returns `(rows, truncated)`.
#[allow(clippy::implicit_hasher, reason = "one internal caller")]
pub fn select(
    raw: Vec<RawNeighbour>,
    tables: &HashMap<String, String>,
    routing_table: Option<&str>,
    interface: Option<&str>,
) -> (Vec<NeighbourEntry>, bool) {
    let mut rows: Vec<NeighbourEntry> = raw
        .into_iter()
        .filter(|n| interface.is_none_or(|i| n.interface == i))
        .map(|n| NeighbourEntry {
            routing_table: tables.get(&n.interface).cloned(),
            address: n.address,
            mac: n.mac,
            interface: n.interface,
            state: n.state,
            origin: n.origin,
        })
        .filter(|e| routing_table.is_none_or(|t| e.routing_table.as_deref() == Some(t)))
        .collect();
    rows.sort_by(|a, b| (&a.interface, a.address).cmp(&(&b.interface, b.address)));
    let truncated = rows.len() > nos_proto::DUMP_MAX_ROWS;
    rows.truncate(nos_proto::DUMP_MAX_ROWS);
    (rows, truncated)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(a: &str, ifname: &str) -> RawNeighbour {
        RawNeighbour {
            address: a.parse().unwrap(),
            mac: mac_text(&[2, 0, 0, 0, 0, 1]),
            interface: ifname.into(),
            state: NeighbourState::Reachable,
            origin: NeighbourOrigin::Dynamic,
        }
    }

    #[test]
    fn mac_and_origin() {
        assert_eq!(
            mac_text(&[0xde, 0xad, 0, 0, 0, 1]).unwrap(),
            "de:ad:00:00:00:01"
        );
        assert_eq!(mac_text(&[1, 2]), None);
        assert_eq!(origin(false, false), NeighbourOrigin::Dynamic);
        assert_eq!(origin(true, false), NeighbourOrigin::Static);
        assert_eq!(origin(true, true), NeighbourOrigin::Evpn);
    }

    #[test]
    fn select_filters_by_table_and_interface_and_sorts() {
        let tables = HashMap::from([("eth0".to_string(), "vrf1".to_string())]);
        let all = vec![
            raw("10.0.0.9", "eth1"),
            raw("10.0.0.2", "eth0"),
            raw("10.0.0.1", "eth0"),
        ];
        let (rows, t) = select(all.clone(), &tables, None, None);
        assert!(!t);
        let addrs: Vec<_> = rows.iter().map(|r| r.address.to_string()).collect();
        assert_eq!(addrs, ["10.0.0.1", "10.0.0.2", "10.0.0.9"]);
        assert_eq!(rows[0].routing_table.as_deref(), Some("vrf1"));
        assert_eq!(select(all.clone(), &tables, Some("vrf1"), None).0.len(), 2);
        assert_eq!(select(all.clone(), &tables, Some("nope"), None).0.len(), 0);
        assert_eq!(select(all, &tables, None, Some("eth1")).0.len(), 1);
    }

    #[test]
    fn select_truncates() {
        let many = (0..=nos_proto::DUMP_MAX_ROWS)
            .map(|i| {
                raw(
                    &format!("10.{}.{}.{}", i >> 16, (i >> 8) & 255, i & 255),
                    "eth0",
                )
            })
            .collect();
        let (rows, t) = select(many, &HashMap::new(), None, None);
        assert!(t);
        assert_eq!(rows.len(), nos_proto::DUMP_MAX_ROWS);
    }
}
