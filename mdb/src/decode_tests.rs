use super::*;
use proptest::prelude::*;

/// A real 7.x kernel dump (bridge ifindex 3, ports v0 = 5 and w0 = 7;
/// `IGMPv3`/`MLDv2` snooping, VLAN 1): `bridge -d mdb show` listed
/// `239.1.1.1` on both ports (exclude), `239.1.1.3` on v0 (include,
/// sources 10.0.0.1 and 10.0.0.2), `ff3e::1` on w0 (exclude, source
/// `2001:db8::1`), `ff02::6a` joined by the bridge itself, and v0 as a
/// permanent router port.
fn fixture() -> Vec<u8> {
    let h = include_str!("../tests/dump.hex").trim();
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
        .collect()
}

fn parsed(only: u32) -> Dump {
    let mut d = Dump::default();
    assert!(!dump_part(&fixture(), only, &mut d).unwrap());
    d
}

fn rows<'a>(d: &'a Dump, group: &str) -> Vec<&'a PortEntry> {
    let g: IpAddr = group.parse().unwrap();
    d.entries
        .iter()
        .filter(|e| e.group == g && e.source.is_none())
        .collect()
}

#[test]
fn golden_groups() {
    let d = parsed(3);
    let g1 = rows(&d, "239.1.1.1");
    assert_eq!(g1.len(), 2);
    assert!(g1
        .iter()
        .all(|e| e.vid == 1 && e.mode == Some(GroupMode::Exclude) && !e.permanent));
    let mut ports: Vec<u32> = g1.iter().map(|e| e.port).collect();
    ports.sort_unstable();
    assert_eq!(ports, [5, 7]);

    let g3 = rows(&d, "239.1.1.3");
    assert_eq!(g3.len(), 1);
    assert_eq!((g3[0].port, g3[0].mode), (5, Some(GroupMode::Include)));
    let srcs: Vec<_> = g3[0]
        .sources
        .iter()
        .map(|s| (s.addr.to_string(), s.timer))
        .collect();
    assert_eq!(
        srcs,
        [
            ("10.0.0.2".to_string(), Some(0x658d)),
            ("10.0.0.1".to_string(), Some(0x658d))
        ]
    );

    let v6 = rows(&d, "ff3e::1");
    assert_eq!(v6.len(), 1);
    assert_eq!(v6[0].port, 7);
    assert_eq!(v6[0].sources[0].addr.to_string(), "2001:db8::1");

    // Host-joined: the port is the bridge's own ifindex.
    assert_eq!(rows(&d, "ff02::6a")[0].port, 3);
}

#[test]
fn golden_source_rows_and_router() {
    let d = parsed(3);
    let s: Vec<_> = d.entries.iter().filter_map(|e| e.source).collect();
    assert!(s.contains(&"10.0.0.1".parse::<IpAddr>().unwrap()));
    assert_eq!(
        d.routers,
        [RouterPort {
            bridge: 3,
            port: 5,
            permanent: true
        }]
    );
    assert_eq!(d.skipped_l2, 0);
}

#[test]
fn other_bridge_is_filtered() {
    let d = parsed(99);
    assert!(d.entries.is_empty() && d.routers.is_empty());
    assert_ne!(parsed(0).entries.len(), 0);
}

fn nla(out: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    out.extend_from_slice(&u16::try_from(4 + payload.len()).unwrap().to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(payload);
    out.resize(out.len().next_multiple_of(4), 0);
}

fn msg(kind: u16, body: &[u8]) -> Vec<u8> {
    let mut m = u32::try_from(16 + body.len())
        .unwrap()
        .to_ne_bytes()
        .to_vec();
    m.extend_from_slice(&kind.to_ne_bytes());
    m.extend_from_slice(&[0; 10]);
    m.extend_from_slice(body);
    m
}

#[test]
fn l2_entry_is_counted_and_skipped() {
    let mut info = vec![0u8; ENTRY_LEN];
    info[..4].copy_from_slice(&5u32.to_ne_bytes());
    let (mut grp, mut entry, mut mdb) = (vec![], vec![], vec![]);
    nla(&mut grp, 1, &info);
    nla(&mut entry, 1, &grp);
    nla(&mut mdb, 1, &entry);
    let mut body = vec![0, 0, 0, 0, 3, 0, 0, 0];
    body.extend(mdb);
    let mut d = Dump::default();
    dump_part(&msg(RTM_NEWMDB, &body), 0, &mut d).unwrap();
    assert_eq!(d.skipped_l2, 1);
    assert_eq!(d.entries.len(), 0);
}

#[test]
fn done_error_and_garbage() {
    let mut d = Dump::default();
    assert!(dump_part(&msg(NLMSG_DONE, &[0; 4]), 0, &mut d).unwrap());
    let err = msg(NLMSG_ERROR, &(-95i32).to_ne_bytes());
    assert_eq!(
        dump_part(&err, 0, &mut d).unwrap_err().raw_os_error(),
        Some(95)
    );
    assert!(dump_part(&msg(NLMSG_ERROR, &[]), 0, &mut d).is_err());
    assert!(dump_part(&msg(RTM_NEWMDB, &[0; 4]), 0, &mut d).is_err());
    let mut lying = msg(RTM_NEWMDB, &[0; 8]);
    lying[0] = 200;
    assert!(dump_part(&lying, 0, &mut d).is_err());
    // An unknown message type is skipped.
    assert!(!dump_part(&msg(77, &[0; 8]), 0, &mut d).unwrap());
}

proptest! {
    /// Never a panic, whatever the kernel (or a corrupted buffer) says.
    #[test]
    fn truncation_and_flips_never_panic(cut in 0usize..812, at in 0usize..812, v in any::<u8>()) {
        let mut b = fixture();
        b[at] = v;
        b.truncate(cut.max(1));
        let _ = dump_part(&b, 0, &mut Dump::default());
    }
}
