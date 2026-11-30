//! Bridge MDB read (#1577): what `InterfaceDriver::mdb` returns, and the pure
//! step that turns it into the `MdbView` a `GetMdb` reply carries. The dump
//! itself is `nos-mdb`'s (hand-encoded `RTM_GETMDB`); this module never
//! touches the kernel.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use nos_mdb::{Dump, GroupMode};
use nos_proto::interface::MDB_MAX_GROUPS;
use nos_proto::{MdbGroup, MdbMode, MdbPort, MdbView};

/// One bridge's kernel MDB plus the device names of its ifindexes.
#[derive(Debug, Clone, Default)]
pub struct MdbSnapshot {
    /// ifindex of the bridge the dump was taken for.
    pub bridge_index: u32,
    pub dump: Dump,
    /// ifindex to kernel device name (ports and the bridge).
    pub names: HashMap<u32, String>,
}

fn port_name(s: &MdbSnapshot, bridge: &str, index: u32) -> String {
    if index == s.bridge_index {
        return format!("{bridge} (host)");
    }
    s.names
        .get(&index)
        .cloned()
        .unwrap_or_else(|| format!("if{index}"))
}

/// The view of `domain` (bridge `bridge`) from `s`. Sorted by group then
/// VLAN, ports by name; an `(S,G)` row only adds a source the `(*,G)` row of
/// the same port lacks. More than `MDB_MAX_GROUPS` groups set `truncated`.
pub fn view(domain: &str, bridge: &str, snooping: bool, s: &MdbSnapshot) -> MdbView {
    let mut groups: BTreeMap<(IpAddr, u16), BTreeMap<String, MdbPort>> = BTreeMap::new();
    // (*,G) rows first, so an (S,G) row only completes a source list.
    let (star, sg): (Vec<_>, Vec<_>) = s.dump.entries.iter().partition(|e| e.source.is_none());
    for e in star {
        let sources = e.sources.iter().map(|x| x.addr).collect();
        let name = port_name(s, bridge, e.port);
        groups.entry((e.group, e.vid)).or_default().insert(
            name.clone(),
            MdbPort {
                port: name,
                permanent: e.permanent,
                mode: e.mode.map(|m| match m {
                    GroupMode::Include => MdbMode::Include,
                    GroupMode::Exclude => MdbMode::Exclude,
                }),
                sources,
                expires_secs: (!e.permanent).then(|| e.timer.unwrap_or(0) / 100),
            },
        );
    }
    for e in sg {
        let (Some(src), Some(p)) = (
            e.source,
            groups
                .get_mut(&(e.group, e.vid))
                .and_then(|g| g.get_mut(&port_name(s, bridge, e.port))),
        ) else {
            continue;
        };
        if !p.sources.contains(&src) {
            p.sources.push(src);
        }
    }
    let truncated = groups.len() > MDB_MAX_GROUPS;
    let groups = groups
        .into_iter()
        .take(MDB_MAX_GROUPS)
        .map(|((group, vid), ports)| MdbGroup {
            group,
            vid: (vid != 0).then_some(vid),
            ports: ports.into_values().collect(),
        })
        .collect();
    let mut router_ports: Vec<String> = s
        .dump
        .routers
        .iter()
        .map(|r| port_name(s, bridge, r.port))
        .collect();
    router_ports.sort();
    MdbView {
        domain: domain.to_string(),
        bridge: Some(bridge.to_string()),
        snooping,
        router_ports,
        groups,
        truncated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_mdb::{PortEntry, RouterPort, Source};

    fn row(group: &str, port: u32) -> PortEntry {
        PortEntry {
            bridge: 3,
            group: group.parse().unwrap(),
            vid: 0,
            port,
            permanent: false,
            mode: None,
            timer: Some(25997),
            source: None,
            sources: vec![],
        }
    }

    fn snap(entries: Vec<PortEntry>) -> MdbSnapshot {
        MdbSnapshot {
            bridge_index: 3,
            dump: Dump {
                entries,
                routers: vec![RouterPort {
                    bridge: 3,
                    port: 5,
                    permanent: true,
                }],
                skipped_l2: 0,
            },
            names: HashMap::from([(3, "br1".into()), (5, "eth1".into()), (7, "eth2".into())]),
        }
    }

    #[test]
    fn groups_ports_router_and_host() {
        let mut v3 = row("239.1.1.3", 5);
        v3.mode = Some(GroupMode::Include);
        v3.vid = 10;
        v3.sources = vec![Source {
            addr: "10.0.0.1".parse().unwrap(),
            timer: None,
        }];
        let mut sg = row("239.1.1.3", 5);
        sg.vid = 10;
        sg.source = Some("10.0.0.2".parse().unwrap());
        let mut perm = row("239.1.1.1", 7);
        perm.permanent = true;
        let s = snap(vec![
            v3,
            sg,
            row("239.1.1.1", 5),
            perm,
            row("ff02::6a", 3),
            row("239.9.9.9", 99),
        ]);
        let v = view("bd1", "br1", true, &s);
        assert_eq!(v.router_ports, ["eth1"]);
        assert!(!v.truncated);
        let g: Vec<_> = v.groups.iter().map(|g| g.group.to_string()).collect();
        assert_eq!(g, ["239.1.1.1", "239.1.1.3", "239.9.9.9", "ff02::6a"]);
        let g1 = &v.groups[0];
        assert_eq!(g1.vid, None);
        assert_eq!(g1.ports[0].port, "eth1");
        assert_eq!(g1.ports[0].expires_secs, Some(259));
        assert!(g1.ports[1].permanent && g1.ports[1].expires_secs.is_none());
        let g3 = &v.groups[1];
        assert_eq!(g3.vid, Some(10));
        assert_eq!(g3.ports[0].mode, Some(MdbMode::Include));
        assert_eq!(g3.ports[0].sources.len(), 2);
        assert_eq!(v.groups[2].ports[0].port, "if99");
        assert_eq!(v.groups[3].ports[0].port, "br1 (host)");
    }

    #[test]
    fn truncates() {
        let entries = (0..=MDB_MAX_GROUPS)
            .map(|i| {
                let n = u32::try_from(i).unwrap();
                row(
                    &format!("239.{}.{}.{}", n >> 16, (n >> 8) & 255, n & 255),
                    5,
                )
            })
            .collect();
        let v = view("bd1", "br1", true, &snap(entries));
        assert!(v.truncated);
        assert_eq!(v.groups.len(), MDB_MAX_GROUPS);
    }
}
