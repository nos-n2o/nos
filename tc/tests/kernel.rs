//! Against the real kernel: needs `CAP_NET_ADMIN` in the current netns, and
//! `ip`/`tc` (the independent oracle) to set up and read back, so run it in a
//! throwaway one: `unshare -Urn cargo test -p nos-tc --test kernel -- --ignored`.
#![allow(
    clippy::disallowed_types,
    reason = "test code: `ip`/`tc` are the independent oracle for the netlink encoder (#228)"
)]

use std::fmt::Write;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::process::Command;

use nos_tc::{
    dump, psample, send, Action, ActionKind, Filter, FlowerKeys, Hook, Kind, Pedit, PeditFamily,
    Protocol, RateUnit, Request, Sample, SampleSocket, Verdict, FLAG_IS_FRAGMENT,
};

const EEXIST: i32 = 17;
const ENOENT: i32 = 2;
const EINVAL: i32 = 22;

fn run(args: &[&str]) -> String {
    let o = Command::new(args[0]).args(&args[1..]).output().unwrap();
    assert!(
        o.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8_lossy(&o.stdout).into_owned()
}

/// `3: vx5: <...`
fn idx(name: &str) -> u32 {
    run(&["ip", "-o", "link", "show", name])
        .split(':')
        .next()
        .unwrap()
        .parse()
        .unwrap()
}

fn gact(v: Verdict) -> Vec<Action> {
    vec![Action::new(ActionKind::Gact(v))]
}

fn add(
    ifindex: u32,
    chain: u32,
    prio: u16,
    protocol: Protocol,
    keys: FlowerKeys,
    actions: Vec<Action>,
) {
    send(
        &Request::AddFilter(Filter {
            ifindex,
            hook: Hook::Ingress,
            chain,
            prio,
            protocol,
            handle: 1,
            kind: Kind::Flower(keys),
            actions,
            replace: false,
        }),
        &[],
    )
    .unwrap();
}

/// The raw reply to a hand-built dump request of `chain` at ingress, every
/// received buffer concatenated: the source of `decode_tests.rs`'s fixture.
fn hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, x| {
        write!(s, "{x:02x}").unwrap();
        s
    })
}

fn raw_dump(ifindex: u32, chain: u32) -> Vec<u8> {
    use netlink_sys::{protocols::NETLINK_ROUTE, Socket, SocketAddr};
    let mut req = Vec::new();
    for w in [
        44u32,
        0x2E | (0x301 << 16),
        1,
        0,
        0,
        ifindex,
        0,
        0xFFFF_FFF2,
        0,
    ] {
        req.extend_from_slice(&w.to_ne_bytes());
    }
    req.extend_from_slice(&8u16.to_ne_bytes());
    req.extend_from_slice(&11u16.to_ne_bytes());
    req.extend_from_slice(&chain.to_ne_bytes());
    let mut s = Socket::new(NETLINK_ROUTE).unwrap();
    s.bind_auto().unwrap();
    s.connect(&SocketAddr::new(0, 0)).unwrap();
    s.send(&req, 0).unwrap();
    let mut all = Vec::new();
    loop {
        let mut buf = Vec::with_capacity(1 << 16);
        s.recv(&mut buf, 0).unwrap();
        all.extend_from_slice(&buf);
        // The last message of the buffer is NLMSG_DONE (type 3) at the end.
        if buf.len() >= 20 && buf[buf.len() - 20 + 4] == 3 {
            return all;
        }
    }
}

/// `nos-fdbd`'s local-bias shapes: `flower enc_src_ip` + `skbedit`, `fw` +
/// `gact drop`, per-priority delete.
#[test]
#[ignore = "talks to the kernel; needs CAP_NET_ADMIN"]
fn fdb_local_bias_filters_round_trip() {
    run(&["ip", "link", "set", "lo", "up"]);
    run(&[
        "ip",
        "link",
        "add",
        "vx5",
        "type",
        "vxlan",
        "id",
        "5",
        "dstport",
        "4789",
        "local",
        "10.0.0.1",
        "nolearning",
    ]);
    run(&["ip", "link", "add", "d0", "type", "dummy"]);
    let (vx, d0) = (idx("vx5"), idx("d0"));
    for i in [vx, d0] {
        send(&Request::Clsact { ifindex: i }, &[]).unwrap();
        assert!(
            send(&Request::Clsact { ifindex: i }, &[]).is_err(),
            "exclusive"
        );
        send(&Request::Clsact { ifindex: i }, &[EEXIST]).unwrap();
    }
    let mcast = [1, 0, 0, 0, 0, 0];
    let mark = |handle, src: Option<&str>, bits: u32, prio| {
        Request::AddFilter(Filter {
            ifindex: vx,
            hook: Hook::Ingress,
            chain: 0,
            prio,
            protocol: Protocol::All,
            handle,
            kind: Kind::Flower(FlowerKeys {
                eth_dst: Some((mcast, Some(mcast))),
                enc_src_ip: src.map(|s| s.parse().unwrap()),
                ..FlowerKeys::default()
            }),
            actions: vec![Action::new(ActionKind::Skbedit {
                mark: 0xE500_0000 | bits,
                mask: 0xFF00_FFFF,
                verdict: Verdict::Pipe,
            })],
            replace: false,
        })
    };
    send(&mark(1, Some("10.0.0.2"), 0b11, 1), &[]).unwrap();
    send(&mark(2, Some("fd00::2"), 0b01, 1), &[]).unwrap();
    // The same handle again replaces.
    send(&mark(2, Some("fd00::3"), 0b01, 1), &[]).unwrap();
    send(&mark(1, None, 0, 2), &[]).unwrap();
    let shown = run(&["tc", "filter", "show", "dev", "vx5", "ingress"]);
    for want in [
        "enc_src_ip 10.0.0.2",
        "enc_src_ip fd00::3",
        "mark 3841982467/0xff00ffff",
        "mark 3841982464/0xff00ffff",
    ] {
        assert!(shown.contains(want), "{want} in {shown}");
    }
    assert!(!shown.contains("fd00::2"), "{shown}");
    let drop = |prio, bits: u32| {
        Request::AddFilter(Filter {
            ifindex: d0,
            hook: Hook::Egress,
            chain: 0,
            prio,
            protocol: Protocol::All,
            handle: 0xE500_0000 | bits,
            kind: Kind::Fw {
                mask: 0xFF00_0000 | bits,
            },
            actions: gact(Verdict::Shot),
            replace: false,
        })
    };
    send(&drop(1, 2), &[]).unwrap();
    send(&drop(1, 2), &[]).unwrap();
    send(&drop(2, 0), &[]).unwrap();
    let shown = run(&["tc", "filter", "show", "dev", "d0", "egress"]);
    assert!(
        shown.contains("handle 0xe5000002") && shown.contains("handle 0xe5000000"),
        "{shown}"
    );
    assert!(shown.contains("action drop"), "{shown}");
    let rows = dump(d0, Hook::Egress, 0).unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(rows.iter().all(|r| r.action == "gact"), "{rows:?}");
    // Deleting a priority removes all its filters; again is ENOENT.
    let del = |hook, ifindex, prio, handle| Request::DelFilter {
        ifindex,
        hook,
        chain: 0,
        prio,
        protocol: Protocol::All,
        handle,
    };
    send(&del(Hook::Egress, d0, 2, 0), &[]).unwrap();
    assert!(send(&del(Hook::Egress, d0, 2, 0), &[]).is_err());
    send(&del(Hook::Egress, d0, 2, 0), &[ENOENT, EINVAL]).unwrap();
    send(&del(Hook::Ingress, vx, 1, 2), &[]).unwrap();
    let shown = run(&["tc", "filter", "show", "dev", "vx5", "ingress"]);
    assert!(
        !shown.contains("fd00::3") && shown.contains("10.0.0.2"),
        "{shown}"
    );
}

/// ACL shapes (#541): a chain of flower filters behind a keyless `goto
/// chain` entry, swapped in place, counted, flushed; foreign filters on
/// chain 0 survive.
#[test]
#[ignore = "talks to the kernel; needs CAP_NET_ADMIN"]
#[allow(clippy::too_many_lines, reason = "one linear kernel scenario")]
fn acl_chains_swap_count_and_flush() {
    run(&["ip", "link", "set", "lo", "up"]);
    run(&[
        "ip",
        "link",
        "add",
        "v0",
        "address",
        "02:00:00:00:00:01",
        "type",
        "veth",
        "peer",
        "name",
        "v1",
        "address",
        "02:00:00:00:00:02",
    ]);
    run(&["ip", "link", "set", "v0", "up"]);
    run(&["ip", "link", "set", "v1", "up"]);
    run(&["ip", "addr", "add", "192.0.2.1/24", "dev", "v0"]);
    run(&[
        "ip",
        "neigh",
        "add",
        "192.0.2.9",
        "lladdr",
        "02:00:00:00:00:02",
        "dev",
        "v0",
        "nud",
        "permanent",
    ]);
    let v1 = idx("v1");
    send(&Request::Clsact { ifindex: v1 }, &[EEXIST]).unwrap();
    // Foreign owners (nos-fdbd/nos-interfaced) at priorities 1 and 2.
    for prio in [1, 2] {
        let keys = FlowerKeys {
            eth_dst: Some(([1, 0x80, 0xc2, 0, 0, 0], None)),
            ..FlowerKeys::default()
        };
        add(v1, 0, prio, Protocol::Llc802_2, keys, gact(Verdict::Shot));
    }

    let net = |a, b, c, d, len| Some((IpAddr::V4(Ipv4Addr::new(a, b, c, d)), len));
    let cookie = |n: u32| Action {
        kind: ActionKind::Gact(Verdict::Pipe),
        cookie: n.to_be_bytes().to_vec(),
    };
    let tcp = |keys| FlowerKeys {
        ip_proto: Some(6),
        ..keys
    };
    let none = FlowerKeys::default;
    // First alone, so the captured dump below is one filter long.
    let udp = FlowerKeys {
        dst_ip: net(192, 0, 2, 9, 32),
        ip_proto: Some(17),
        dst_port: Some((5000, 5000)),
        ..none()
    };
    add(
        v1,
        1000,
        7,
        Protocol::Ip,
        udp,
        vec![cookie(7), Action::new(ActionKind::Gact(Verdict::Shot))],
    );

    // The entry: a keyless flower (not matchall) on chain 0, replaced in place.
    let entry = |chain, replace| {
        Request::AddFilter(Filter {
            ifindex: v1,
            hook: Hook::Ingress,
            chain: 0,
            prio: 100,
            protocol: Protocol::All,
            handle: 1,
            kind: Kind::Flower(none()),
            actions: gact(Verdict::GotoChain(chain)),
            replace,
        })
    };
    send(&entry(1000, false), &[]).unwrap();
    let shown = run(&["tc", "filter", "show", "dev", "v1", "ingress", "chain", "0"]);
    assert!(shown.contains("goto chain 1000"), "{shown}");

    let to = std::net::SocketAddr::from(([192, 0, 2, 9], 5000));
    let sock = UdpSocket::bind("192.0.2.1:0").unwrap();
    for _ in 0..3 {
        sock.send_to(b"acl", to).unwrap();
    }
    std::thread::sleep(std::time::Duration::from_millis(200));
    if std::env::var_os("NOS_TC_CAPTURE").is_some() {
        println!("DUMP_REPLY {}", hex(&raw_dump(v1, 1000)));
    }

    add(
        v1,
        1000,
        1,
        Protocol::Ip,
        tcp(FlowerKeys {
            src_ip: net(10, 1, 0, 0, 16),
            dst_port: Some((1024, 2048)),
            ..none()
        }),
        vec![cookie(1)],
    );
    add(
        v1,
        1000,
        2,
        Protocol::Ip,
        tcp(FlowerKeys {
            tcp_flags: Some((0x10, 0x10)),
            ..none()
        }),
        vec![cookie(2)],
    );
    add(
        v1,
        1000,
        3,
        Protocol::Ip,
        FlowerKeys {
            ip_proto: Some(1),
            icmp_type: Some(8),
            icmp_code: Some(0),
            ..none()
        },
        vec![cookie(3)],
    );
    add(
        v1,
        1000,
        4,
        Protocol::Ip,
        FlowerKeys {
            flags: Some((FLAG_IS_FRAGMENT, FLAG_IS_FRAGMENT)),
            ..none()
        },
        vec![cookie(4)],
    );
    let v6 = FlowerKeys {
        dst_ip: Some(("2001:db8::".parse().unwrap(), 32)),
        ip_proto: Some(17),
        dst_port: Some((53, 53)),
        ..none()
    };
    add(v1, 1000, 5, Protocol::Ipv6, v6, vec![cookie(5)]);
    add(
        v1,
        1000,
        6,
        Protocol::Ipv6,
        FlowerKeys {
            ip_proto: Some(58),
            icmp_type: Some(128),
            ..none()
        },
        vec![cookie(6)],
    );
    let shown = run(&[
        "tc", "filter", "show", "dev", "v1", "ingress", "chain", "1000",
    ]);
    for want in [
        "src_ip 10.1.0.0/16",
        "dst_port 1024-2048",
        "tcp_flags 0x10/10",
        "icmp_type 8",
        "ip_flags frag",
        "dst_ip 2001:db8::/32",
        "dst_port 53",
        "icmp_type 128",
        "cookie 00000007",
    ] {
        assert!(shown.contains(want), "{want} in {shown}");
    }

    let rows = dump(v1, Hook::Ingress, 1000).unwrap();
    assert_eq!(rows.len(), 8, "one row per action: {rows:?}");
    let hit: Vec<_> = rows.iter().filter(|r| r.prio == 7).collect();
    assert_eq!(hit.len(), 2, "{rows:?}");
    assert_eq!(hit[0].cookie, 7u32.to_be_bytes());
    assert_eq!(
        (hit[0].chain, hit[0].handle, hit[0].packets),
        (1000, 1, 3),
        "{hit:?}"
    );
    assert!(hit[0].bytes >= 3 * 31, "{hit:?}");
    assert!(hit[1].cookie.is_empty() && hit[1].action == "gact");
    assert!(
        rows.iter().filter(|r| r.prio < 7).all(|r| r.packets == 0),
        "{rows:?}"
    );
    let head = dump(v1, Hook::Ingress, 0).unwrap();
    // The entry also sees the veth's own IPv6 autoconf traffic.
    assert_eq!(
        head.iter().map(|r| r.prio).collect::<Vec<_>>(),
        [1, 2, 100],
        "{head:?}"
    );
    assert!(head[2].packets >= 3, "{head:?}");
    assert!(
        dump(v1, Hook::Ingress, 4242).unwrap().is_empty(),
        "no such chain"
    );
    assert!(dump(v1, Hook::Egress, 0).unwrap().is_empty(), "egress");

    add(v1, 1001, 1, Protocol::Ip, none(), vec![cookie(9)]);
    send(&entry(1001, true), &[]).unwrap();
    let shown = run(&["tc", "filter", "show", "dev", "v1", "ingress", "chain", "0"]);
    assert!(
        shown.contains("goto chain 1001") && !shown.contains("goto chain 1000"),
        "{shown}"
    );
    assert_eq!(
        shown.matches("pref 100 ").count(),
        2,
        "head + one filter: {shown}"
    );

    send(
        &Request::FlushChain {
            ifindex: v1,
            hook: Hook::Ingress,
            chain: 1000,
        },
        &[],
    )
    .unwrap();
    let left = run(&[
        "tc", "filter", "show", "dev", "v1", "ingress", "chain", "1000",
    ]);
    assert!(left.trim().is_empty(), "flushed: {left}");
    assert!(dump(v1, Hook::Ingress, 1000).unwrap().is_empty(), "flushed");
    let kept = run(&["tc", "filter", "show", "dev", "v1", "ingress"]);
    for want in [
        "pref 1 flower",
        "pref 2 flower",
        "goto chain 1001",
        "chain 1001",
    ] {
        assert!(kept.contains(want), "{want} in {kept}");
    }
    assert!(send(
        &Request::FlushChain {
            ifindex: v1,
            hook: Hook::Ingress,
            chain: 1000
        },
        &[]
    )
    .is_err());
    send(
        &Request::FlushChain {
            ifindex: v1,
            hook: Hook::Ingress,
            chain: 1000,
        },
        &[ENOENT, EINVAL],
    )
    .unwrap();
}

/// The raw reply to a `CTRL_CMD_GETFAMILY` of `psample`: the source of
/// `genl_tests.rs`'s fixture.
fn raw_family() -> Vec<u8> {
    use netlink_sys::{protocols::NETLINK_GENERIC, Socket, SocketAddr};
    let mut req = Vec::new();
    req.extend_from_slice(&32u32.to_ne_bytes());
    req.extend_from_slice(&16u16.to_ne_bytes());
    req.extend_from_slice(&1u16.to_ne_bytes());
    req.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0, 3, 1, 0, 0]);
    req.extend_from_slice(&12u16.to_ne_bytes());
    req.extend_from_slice(&2u16.to_ne_bytes());
    req.extend_from_slice(b"psample\0");
    let mut s = Socket::new(NETLINK_GENERIC).unwrap();
    s.bind_auto().unwrap();
    s.connect(&SocketAddr::new(0, 0)).unwrap();
    s.send(&req, 0).unwrap();
    let mut buf = Vec::with_capacity(1 << 16);
    s.recv(&mut buf, 0).unwrap();
    buf
}

/// `act_sample` (#544): what psample reports for an egress and an ingress
/// sample, whose action cookie names the filter.
#[test]
#[ignore = "talks to the kernel; needs CAP_NET_ADMIN"]
fn psample_reports_the_device_direction_and_cookie() {
    const GROUP: u32 = 0x4e_4f53;
    run(&["ip", "link", "set", "lo", "up"]);
    run(&[
        "ip",
        "link",
        "add",
        "s0",
        "address",
        "02:00:00:00:01:01",
        "type",
        "veth",
        "peer",
        "name",
        "s1",
        "address",
        "02:00:00:00:01:02",
    ]);
    run(&["ip", "link", "set", "s0", "up"]);
    run(&["ip", "link", "set", "s1", "up"]);
    run(&["ip", "addr", "add", "198.51.100.1/24", "dev", "s0"]);
    run(&[
        "ip",
        "neigh",
        "add",
        "198.51.100.9",
        "lladdr",
        "02:00:00:00:01:02",
        "dev",
        "s0",
        "nud",
        "permanent",
    ]);
    let (s0, s1) = (idx("s0"), idx("s1"));
    let udp = FlowerKeys {
        ip_proto: Some(17),
        dst_port: Some((6000, 6000)),
        ..FlowerKeys::default()
    };
    for (ifindex, hook, cookie) in [(s0, Hook::Egress, 1u32), (s1, Hook::Ingress, 2)] {
        send(&Request::Clsact { ifindex }, &[EEXIST]).unwrap();
        let sample = Action {
            kind: ActionKind::Sample {
                rate: 1,
                trunc: 128,
                group: GROUP,
            },
            cookie: cookie.to_be_bytes().to_vec(),
        };
        let f = Filter {
            ifindex,
            hook,
            chain: 0,
            prio: 1,
            protocol: Protocol::Ip,
            handle: 1,
            kind: Kind::Flower(udp.clone()),
            actions: vec![sample, Action::new(ActionKind::Gact(Verdict::Ok))],
            replace: false,
        };
        send(&Request::AddFilter(f), &[]).unwrap();
    }
    let shown = run(&["tc", "filter", "show", "dev", "s1", "ingress"]);
    assert!(
        shown.contains("sample rate 1/1 group 5132115 trunc_size 128"),
        "{shown}"
    );

    let p = psample().unwrap();
    println!("PSAMPLE {p:?}");
    let capture = std::env::var_os("NOS_TC_CAPTURE").is_some().then(|| {
        println!("FAMILY_REPLY {}", hex(&raw_family()));
        let mut s = netlink_sys::Socket::new(netlink_sys::protocols::NETLINK_GENERIC).unwrap();
        s.bind_auto().unwrap();
        s.add_membership(p.group).unwrap();
        s
    });
    let mut socket = SampleSocket::open(&p).unwrap();
    let (tx, rx) = std::sync::mpsc::channel::<Sample>();
    std::thread::spawn(move || loop {
        for s in socket.recv().unwrap() {
            let _ = tx.send(s);
        }
    });
    let sock = UdpSocket::bind("198.51.100.1:0").unwrap();
    sock.send_to(b"psample", ("198.51.100.9", 6000)).unwrap();
    let mut got: Vec<Sample> = (0..2)
        .map(|_| rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap())
        .collect();
    got.sort_by_key(|s| s.cookie.clone());
    for s in &got {
        println!("SAMPLE {s:?} DATA {}", hex(&s.data));
    }
    if let Some(c) = capture {
        let mut buf = Vec::with_capacity(1 << 16);
        c.recv(&mut buf, 0).unwrap();
        println!("SAMPLE_MSG {}", hex(&buf));
    }
    let (eg, ing) = (&got[0], &got[1]);
    assert!(p.user_cookie, "{p:?}");
    assert_eq!(
        eg.cookie.as_deref(),
        Some(&1u32.to_be_bytes()[..]),
        "{eg:?}"
    );
    assert_eq!(
        ing.cookie.as_deref(),
        Some(&2u32.to_be_bytes()[..]),
        "{ing:?}"
    );
    assert!(got.iter().all(|s| s.group == GROUP));
    assert_eq!(eg.out_ifindex, s0, "egress: out = the device");
    assert_eq!(
        (ing.in_ifindex, ing.out_ifindex),
        (s1, 0),
        "ingress: in = the device, no out"
    );
    for s in &got {
        // From the Ethernet header: destination MAC, then IPv4's ethertype.
        assert_eq!(&s.data[..6], &[2, 0, 0, 0, 1, 2], "{s:?}");
        assert_eq!(&s.data[12..14], &[8, 0], "{s:?}");
        assert_eq!(s.data.len(), 14 + 20 + 8 + 7, "{s:?}");
    }
}

/// The IPv4 / IPv6 destination `pair(.., n)` resolves to its `b` end.
fn dst4(n: u8) -> String {
    format!("198.51.{n}.9")
}

fn dst6(n: u8) -> String {
    format!("fd00:51:{n}::9")
}

/// A veth pair `a`/`b`, `a` holding `198.51.n.1/24` and `fd00:51:n::1/64`
/// with permanent neighbours for `dst4(n)` / `dst6(n)` resolving to `b`, so
/// a packet sent to either arrives on `b`'s ingress (nobody owns the
/// destination there). One subnet per test: they share a netns. Returns
/// `(a, b)` ifindexes, clsact on both.
fn pair(a: &str, b: &str, n: u8) -> (u32, u32) {
    let mac = n;
    let ma = format!("02:00:00:00:{mac:02x}:01");
    let mb = format!("02:00:00:00:{mac:02x}:02");
    run(&[
        "ip", "link", "add", a, "address", &ma, "type", "veth", "peer", "name", b, "address", &mb,
    ]);
    for d in [a, b] {
        run(&["ip", "link", "set", d, "up"]);
    }
    run(&["ip", "addr", "add", &format!("198.51.{n}.1/24"), "dev", a]);
    run(&[
        "ip",
        "-6",
        "addr",
        "add",
        &format!("fd00:51:{n}::1/64"),
        "dev",
        a,
        "nodad",
    ]);
    for (ip, fam) in [(dst4(n), "-4"), (dst6(n), "-6")] {
        run(&[
            "ip",
            fam,
            "neigh",
            "add",
            &ip,
            "lladdr",
            &mb,
            "dev",
            a,
            "nud",
            "permanent",
        ]);
    }
    let ids = (idx(a), idx(b));
    for i in [ids.0, ids.1] {
        send(&Request::Clsact { ifindex: i }, &[EEXIST]).unwrap();
    }
    ids
}

/// One UDP packet to `dst`:`port` with TOS byte `tos`, from `python3` (the
/// independent sender; std has no `IP_TOS`/`IPV6_TCLASS`).
fn udp(dst: &str, port: u16, tos: u8) {
    udp_burst(dst, port, tos, 1);
}

/// `n` back-to-back packets from one `python3` process.
fn udp_burst(dst: &str, port: u16, tos: u8, n: u32) {
    let v6 = dst.contains(':');
    let (family, level, opt) = if v6 {
        ("AF_INET6", "IPPROTO_IPV6", "IPV6_TCLASS")
    } else {
        ("AF_INET", "IPPROTO_IP", "IP_TOS")
    };
    let script = format!(
        "import socket\n\
         s=socket.socket(socket.{family},socket.SOCK_DGRAM)\n\
         s.setsockopt(socket.{level},socket.{opt},{tos})\n\
         for i in range({n}): s.sendto(b'x'*64,('{dst}',{port}))",
    );
    run(&["python3", "-c", &script]);
}

fn udp_dport(port: u16) -> FlowerKeys {
    FlowerKeys {
        ip_proto: Some(17),
        dst_port: Some((port, port)),
        ..FlowerKeys::default()
    }
}

fn pkts(ifindex: u32, chain: u32, prio: u16, handle: u32) -> u64 {
    dump(ifindex, Hook::Ingress, chain)
        .unwrap()
        .iter()
        .filter(|s| s.prio == prio && s.handle == handle)
        .map(|s| s.packets)
        .sum()
}

fn add_h(ifindex: u32, chain: u32, prio: u16, handle: u32, keys: FlowerKeys, v: Verdict) {
    send(
        &Request::AddFilter(Filter {
            ifindex,
            hook: Hook::Ingress,
            chain,
            prio,
            protocol: Protocol::Ip,
            handle,
            kind: Kind::Flower(keys),
            actions: gact(v),
            replace: false,
        }),
        &[],
    )
    .unwrap();
}

/// The spike behind part B's decision A (#563): what tc does after a miss
/// inside a `goto chain` target, and whether an `Unspec` filter falls
/// through to the next filter of its chain. Prints the answers.
#[test]
#[ignore = "talks to the kernel; needs CAP_NET_ADMIN"]
fn spike_goto_chain_miss_and_unspec_fall_through() {
    let (_, b) = pair("g0", "g1", 10);
    let d = dst4(10);
    // (1) chain 0 prio 10 jumps to chain 100, which only holds a filter that
    // misses; chain 0 prio 20 would match the same packet.
    add_h(b, 0, 10, 1, udp_dport(7000), Verdict::GotoChain(100));
    add_h(b, 0, 20, 1, udp_dport(7000), Verdict::Ok);
    add_h(b, 100, 1, 1, udp_dport(9999), Verdict::Ok);
    udp(&d, 7000, 0);
    let fallback = pkts(b, 0, 20, 1);
    assert_eq!(pkts(b, 0, 10, 1), 1, "the goto filter saw the packet");
    println!("SPIKE1 chain-0 prio 20 after a miss in the goto target: {fallback} packet(s)");
    // (2) the target chain holds an Unspec filter, then an Ok one.
    add_h(b, 100, 2, 1, udp_dport(7000), Verdict::Unspec);
    add_h(b, 100, 3, 1, udp_dport(7000), Verdict::Ok);
    udp(&d, 7000, 0);
    let (unspec, next) = (pkts(b, 100, 2, 1), pkts(b, 100, 3, 1));
    println!("SPIKE2 unspec filter {unspec}, next filter of the chain {next}");
    assert_eq!(
        fallback, 0,
        "a goto-chain miss does not fall back to chain 0"
    );
    assert_eq!(
        (unspec, next),
        (1, 1),
        "Unspec falls through inside the chain"
    );
}

fn show(dev: &str, hook: &str) -> String {
    run(&["tc", "-d", "filter", "show", "dev", dev, hook])
}

fn add_on(
    ifindex: u32,
    hook: Hook,
    protocol: Protocol,
    prio: u16,
    keys: FlowerKeys,
    acts: Vec<Action>,
) {
    send(
        &Request::AddFilter(Filter {
            ifindex,
            hook,
            chain: 0,
            prio,
            protocol,
            handle: 1,
            kind: Kind::Flower(keys),
            actions: acts,
            replace: false,
        }),
        &[],
    )
    .unwrap();
}

/// `Ip: ... InHdrErrors ...` of this netns: IPv4 packets dropped for a bad
/// header (checksum included).
fn ip_hdr_errors() -> u64 {
    let snmp = std::fs::read_to_string("/proc/net/snmp").unwrap();
    let mut lines = snmp.lines().filter(|l| l.starts_with("Ip:"));
    let names: Vec<_> = lines.next().unwrap().split_whitespace().collect();
    let vals: Vec<_> = lines.next().unwrap().split_whitespace().collect();
    let at = names.iter().position(|n| *n == "InHdrErrors").unwrap();
    vals[at].parse().unwrap()
}

fn police(rate: u64, burst: u32, unit: RateUnit) -> Action {
    Action::new(ActionKind::Police {
        rate,
        burst,
        unit,
        index: 0,
    })
}

fn police_idx(rate: u64, burst: u32, index: u32) -> Action {
    Action::new(ActionKind::Police {
        rate,
        burst,
        unit: RateUnit::Bytes,
        index,
    })
}

/// #2064: two filters naming one police index share one bucket (the second
/// binds with its own, different parameters ignored), the dump reads the
/// index back, and a row counts every matched packet of both filters.
#[test]
#[ignore = "talks to the kernel; needs CAP_NET_ADMIN"]
fn a_police_index_is_shared_and_read_back() {
    let (_, b) = pair("i0", "i1", 70);
    let pipe = || Action::new(ActionKind::Gact(Verdict::Pipe));
    add(
        b,
        0,
        1,
        Protocol::Ip,
        udp_dport(7200),
        vec![police_idx(125_000, 200, 0x8000_0007), pipe()],
    );
    add(
        b,
        0,
        2,
        Protocol::Ip,
        udp_dport(7201),
        vec![police_idx(999_000, 99_999, 0x8000_0007), pipe()],
    );
    let shown = show("i1", "ingress");
    assert!(shown.contains("police 0x80000007"), "{shown}");
    assert!(
        shown.contains("ref 2 bind 2"),
        "one action, two filters: {shown}"
    );
    udp_burst(&dst4(70), 7200, 0, 6);
    udp_burst(&dst4(70), 7201, 0, 4);
    let rows = dump(b, Hook::Ingress, 0).unwrap();
    let police: Vec<_> = rows.iter().filter(|r| r.action == "police").collect();
    assert_eq!(police.len(), 2, "{rows:?}");
    assert!(police.iter().all(|r| r.index == 0x8000_0007), "{rows:?}");
    assert!(
        police.iter().all(|r| r.packets == 10),
        "shared counters: {rows:?}"
    );
    // One bucket: the 200-byte burst of the first filter limits both.
    let conform: u64 = rows
        .iter()
        .filter(|r| r.action == "gact")
        .map(|r| r.packets)
        .sum();
    assert!(conform < 10, "{conform}");
    // Deleting both filters frees the action: a new bucket takes new parameters.
    for prio in [1, 2] {
        send(
            &Request::DelFilter {
                ifindex: b,
                hook: Hook::Ingress,
                chain: 0,
                prio,
                protocol: Protocol::Ip,
                handle: 0,
            },
            &[],
        )
        .unwrap();
    }
    std::thread::sleep(std::time::Duration::from_millis(500));
    add(
        b,
        0,
        1,
        Protocol::Ip,
        udp_dport(7200),
        vec![police_idx(250_000, 400, 0x8000_0007), pipe()],
    );
    assert!(show("i1", "ingress").contains("rate 2Mbit burst 400b"));
}

/// #2067: `fq_codel` under a shaped class (`tbf` -> `ets` -> `tbf` ->
/// `fq_codel`) and under an unshaped `ets` band; `ce_threshold` marks ECT
/// packets that waited, and the qdisc dump reads the mark back.
#[test]
#[ignore = "talks to the kernel; needs CAP_NET_ADMIN"]
fn fq_codel_leaves_mark_ce_and_dump_their_xstats() {
    use nos_tc::{dump_qdiscs, handle, Qdisc, QdiscKind, QDISC_ROOT};
    let (a, _) = pair("f0", "f1", 71);
    let qd = |parent, h, kind| {
        send(
            &Request::AddQdisc(Qdisc {
                ifindex: a,
                parent,
                handle: h,
                kind,
            }),
            &[],
        )
        .unwrap_or_else(|e| panic!("qdisc {h:#x} under {parent:#x}: {e}"));
    };
    let fq = |limit, ce| QdiscKind::FqCodel {
        limit,
        ecn: true,
        ce_threshold_us: ce,
    };
    qd(
        QDISC_ROOT,
        handle(1, 0),
        QdiscKind::Tbf {
            rate: 125_000,
            burst: 3_000,
            limit: 100_000,
        },
    );
    qd(
        handle(1, 0),
        handle(2, 0),
        QdiscKind::Ets {
            strict: 0,
            quanta: vec![1500, 1500],
            priomap: [0; 16],
        },
    );
    // Band 0: shaped class, `fq_codel` under the class `tbf`.
    qd(
        handle(2, 1),
        handle(0x10, 0),
        QdiscKind::Tbf {
            rate: 125_000,
            burst: 3_000,
            limit: 100_000,
        },
    );
    qd(handle(0x10, 1), handle(0x20, 0), fq(100, Some(10)));
    // Band 1: unshaped, `fq_codel` straight under the band, replaced in place.
    qd(handle(2, 2), handle(0x21, 0), fq(200, None));
    qd(handle(2, 2), handle(0x21, 0), fq(200, None));
    let shown = run(&["tc", "-d", "qdisc", "show", "dev", "f0"]);
    println!("FQ_CODEL {shown}");
    assert!(shown.contains("limit 100p"), "{shown}");
    assert!(shown.contains("limit 200p"), "{shown}");
    assert!(shown.contains("ce_threshold 9us"), "{shown}");
    // ECT(0) packets, all in band 0 (priority 0).
    udp_burst(&dst4(71), 7300, 2, 60);
    std::thread::sleep(std::time::Duration::from_millis(1500));
    let q = dump_qdiscs(a).unwrap();
    println!("QDISCS {q:?}");
    let leaf = |h| {
        q.iter()
            .find(|x| x.handle == h && x.kind == "fq_codel")
            .unwrap()
    };
    // Another device with a qdisc of the same handle: the kernel dumps every
    // device without strict checking, the reader keeps only the asked one.
    let (g, _) = pair("g0", "g1", 72);
    send(
        &Request::AddQdisc(Qdisc {
            ifindex: g,
            parent: QDISC_ROOT,
            handle: handle(0x20, 0),
            kind: fq(50, None),
        }),
        &[],
    )
    .unwrap();
    assert_eq!(
        dump_qdiscs(a)
            .unwrap()
            .iter()
            .filter(|x| x.handle == handle(0x20, 0))
            .count(),
        1,
        "only this device's qdiscs"
    );
    assert!(leaf(handle(0x20, 0)).ce_mark > 0, "{q:?}");
    assert_eq!(leaf(handle(0x21, 0)).ce_mark, 0, "{q:?}");
    assert!(q.iter().any(|x| x.kind == "tbf" && x.ce_mark == 0));
    // Without the threshold or ECT nothing marks.
    assert!(
        send(
            &Request::AddQdisc(Qdisc {
                ifindex: a,
                parent: handle(2, 2),
                handle: handle(0x21, 0),
                kind: fq(0, None),
            }),
            &[],
        )
        .is_err(),
        "limit 0 refused before the kernel"
    );
}

/// `act_police` in bytes: the kernel reads back the rate and burst it was
/// given, and the excess is dropped (later actions see conforming packets
/// only).
#[test]
#[ignore = "talks to the kernel; needs CAP_NET_ADMIN"]
fn police_bytes_reads_back_and_drops_the_excess() {
    let (_, b) = pair("p0", "p1", 20);
    let acts = vec![
        police(125_000, 200, RateUnit::Bytes),
        Action::new(ActionKind::Gact(Verdict::Pipe)),
    ];
    add(b, 0, 1, Protocol::Ip, udp_dport(7100), acts);
    let shown = show("p1", "ingress");
    println!("POLICE_BYTES {shown}");
    assert!(shown.contains("police 0x"), "{shown}");
    assert!(shown.contains("rate 1Mbit burst 200b"), "{shown}");
    assert!(shown.contains("action drop/pipe"), "{shown}");
    udp_burst(&dst4(20), 7100, 0, 10);
    let rows = dump(b, Hook::Ingress, 0).unwrap();
    let count = |kind: &str| rows.iter().find(|r| r.action == kind).map(|r| r.packets);
    assert_eq!(count("police"), Some(10), "{rows:?}");
    let conform = count("gact").unwrap();
    assert!((1..10).contains(&conform), "{conform} conforming of 10");
}

/// A rate above 2^32 bytes/s takes `TCA_POLICE_RATE64`.
#[test]
#[ignore = "talks to the kernel; needs CAP_NET_ADMIN"]
fn police_rate64_reads_back() {
    let (_, b) = pair("q0", "q1", 21);
    add(
        b,
        0,
        1,
        Protocol::Ip,
        udp_dport(7101),
        vec![police(10_000_000_000, 1_000_000, RateUnit::Bytes)],
    );
    let shown = show("q1", "ingress");
    println!("POLICE_RATE64 {shown}");
    assert!(shown.contains("rate 80Gbit"), "{shown}");
}

/// Packet-rate policing: 7.2 accepts `PKTRATE64`/`PKTBURST64`.
#[test]
#[ignore = "talks to the kernel; needs CAP_NET_ADMIN"]
fn police_packets_reads_back_and_drops_the_excess() {
    let (_, b) = pair("r0", "r1", 22);
    let acts = vec![
        police(100, 5, RateUnit::Packets),
        Action::new(ActionKind::Gact(Verdict::Pipe)),
    ];
    add(b, 0, 1, Protocol::Ip, udp_dport(7102), acts);
    let shown = show("r1", "ingress");
    println!("POLICE_PKTS {shown}");
    assert!(shown.contains("pkts_rate 100 pkts_burst 5"), "{shown}");
    // The packet bucket starts empty and fills with elapsed time.
    std::thread::sleep(std::time::Duration::from_millis(200));
    udp_burst(&dst4(22), 7102, 0, 8);
    let rows = dump(b, Hook::Ingress, 0).unwrap();
    let conform = rows.iter().find(|r| r.action == "gact").unwrap().packets;
    assert!((1..8).contains(&conform), "{conform} conforming of 8");
}

/// The tos key matches the DSCP only (ECN ignored), for v4 and v6.
#[test]
#[ignore = "talks to the kernel; needs CAP_NET_ADMIN"]
fn ip_tos_key_matches_the_dscp_not_the_ecn() {
    let (_, b) = pair("t0", "t1", 23);
    for (proto, dst, prio) in [(Protocol::Ip, dst4(23), 1), (Protocol::Ipv6, dst6(23), 2)] {
        let keys = FlowerKeys {
            ip_tos: Some(46),
            ..udp_dport(7103)
        };
        add(b, 0, prio, proto, keys, gact(Verdict::Pipe));
        udp(&dst, 7103, 46 << 2);
        udp(&dst, 7103, 46 << 2 | 2); // ECT(0)
        udp(&dst, 7103, 10 << 2);
        assert_eq!(pkts(b, 0, prio, 1), 2, "{proto:?}: both DSCP-46 packets");
    }
    let shown = show("t1", "ingress");
    println!("IP_TOS {shown}");
    assert!(shown.contains("ip_tos 184/0xfc"), "{shown}");
}

/// The ttl key installs and reads back exact (v4 TTL and v6 hop limit).
#[test]
#[ignore = "talks to the kernel; needs CAP_NET_ADMIN"]
fn ip_ttl_key_reads_back_exact() {
    let (_, b) = pair("l0", "l1", 30);
    for (proto, prio) in [(Protocol::Ip, 1), (Protocol::Ipv6, 2)] {
        let keys = FlowerKeys {
            ip_ttl: Some(64),
            ..udp_dport(7105)
        };
        add(b, 0, prio, proto, keys, gact(Verdict::Pipe));
    }
    let shown = show("l1", "ingress");
    println!("IP_TTL {shown}");
    assert!(shown.contains("ip_ttl 64/ff"), "{shown}");
}

/// `Pedit::Dscp` on egress rewrites real packets: the peer's ingress key
/// sees the new DSCP, ECN survives, and (IPv4) the header checksum still
/// verifies.
#[test]
#[ignore = "talks to the kernel; needs CAP_NET_ADMIN"]
fn pedit_dscp_rewrites_v4_and_v6_packets() {
    let (a, b) = pair("e0", "e1", 24);
    let before = ip_hdr_errors();
    for (proto, dst, family, prio) in [
        (Protocol::Ip, dst4(24), PeditFamily::Ip, 1),
        (Protocol::Ipv6, dst6(24), PeditFamily::Ipv6, 2),
    ] {
        let rewrite = Action::new(ActionKind::Pedit(Pedit::Dscp { value: 46, family }));
        add_on(a, Hook::Egress, proto, prio, udp_dport(7104), vec![rewrite]);
        let keys = FlowerKeys {
            ip_tos: Some(46),
            ..udp_dport(7104)
        };
        add(b, 0, prio, proto, keys, gact(Verdict::Pipe));
        // DSCP 0 with ECT(0) in, DSCP 46 out; matching ignores the ECN.
        udp(&dst, 7104, 2);
        assert_eq!(pkts(b, 0, prio, 1), 1, "{proto:?} rewritten to dscp 46");
    }
    let shown = show("e0", "egress");
    println!("PEDIT {shown}");
    assert!(shown.contains("pedit") && shown.contains("csum"), "{shown}");
    assert_eq!(ip_hdr_errors(), before, "IPv4 header checksum still valid");
}

/// `Dot1Q` + `vlan_id` + `mirred` (#955): the kernel reads the vlan key (byte
/// order!), redirects a tagged frame to another device and counts it.
#[test]
#[ignore = "talks to the kernel; needs CAP_NET_ADMIN"]
fn dot1q_vlan_id_mirred_redirect_reads_back_and_counts() {
    let (_, b) = pair("m0", "m1", 25);
    run(&["ip", "link", "add", "mt", "type", "dummy"]);
    run(&["ip", "link", "set", "mt", "up"]);
    let mt = idx("mt");
    run(&[
        "ip", "link", "add", "link", "m0", "name", "m0.10", "type", "vlan", "id", "10",
    ]);
    run(&["ip", "link", "set", "m0.10", "up"]);
    run(&["ip", "addr", "add", "203.0.113.1/24", "dev", "m0.10"]);
    run(&[
        "ip",
        "neigh",
        "add",
        "203.0.113.9",
        "lladdr",
        "02:00:00:00:19:02",
        "dev",
        "m0.10",
        "nud",
        "permanent",
    ]);
    let keys = FlowerKeys {
        vlan_id: Some(10),
        ..FlowerKeys::default()
    };
    add(
        b,
        0,
        3,
        Protocol::Dot1Q,
        keys,
        vec![Action::new(ActionKind::Mirred { ifindex: mt })],
    );
    let shown = show("m1", "ingress");
    println!("MIRRED {shown}");
    assert!(shown.contains("vlan_id 10"), "{shown}");
    assert!(shown.contains("802.1Q"), "{shown}");
    assert!(
        shown.contains("mirred (Egress Redirect to device mt)"),
        "{shown}"
    );

    let sock = UdpSocket::bind("203.0.113.1:0").unwrap();
    sock.send_to(b"tagged", ("203.0.113.9", 7200)).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(200));
    // At least ours: the vlan device may add its own tagged IPv6 ND frame.
    assert!(
        pkts(b, 0, 3, 1) >= 1,
        "the tagged frame matched and redirected"
    );
    if std::env::var_os("NOS_TC_CAPTURE").is_some() {
        println!("MIRRED_DUMP_REPLY {}", hex(&raw_dump(b, 0)));
    }
}

/// `eth_src` (masked) and a raw `eth_type` under `protocol all` (#1595).
#[test]
#[ignore = "talks to the kernel; needs CAP_NET_ADMIN"]
fn eth_src_and_ethertype_under_protocol_all_read_back() {
    let (_, b) = pair("n0", "n1", 27);
    let keys = FlowerKeys {
        eth_src: Some((
            [0xaa, 0xbb, 0xcc, 0, 0, 0],
            Some([0xff, 0xff, 0xff, 0, 0, 0]),
        )),
        eth_type: Some(0x88cc),
        ..FlowerKeys::default()
    };
    add(
        b,
        0,
        3,
        Protocol::All,
        keys,
        vec![Action::new(ActionKind::Gact(Verdict::Shot))],
    );
    let shown = show("n1", "ingress");
    assert!(shown.contains("src_mac aa:bb:cc:00:00:00/24"), "{shown}");
    assert!(shown.contains("eth_type 88cc"), "{shown}");
}

/// `Dot1Ad` + `vlan_id` (#895): the kernel accepts the S-tag ethertype with a vlan key.
#[test]
#[ignore = "talks to the kernel; needs CAP_NET_ADMIN"]
fn dot1ad_vlan_id_reads_back() {
    let (_, b) = pair("n0", "n1", 26);
    let keys = FlowerKeys {
        vlan_id: Some(10),
        ..FlowerKeys::default()
    };
    add(
        b,
        0,
        3,
        Protocol::Dot1Ad,
        keys,
        vec![Action::new(ActionKind::Gact(Verdict::Shot))],
    );
    let shown = show("n1", "ingress");
    assert!(shown.contains("vlan_id 10"), "{shown}");
    assert!(shown.contains("802.1ad"), "{shown}");
}

/// The filters `nos-fdbd` puts on a VXLAN device's ingress and egress (#1753):
/// all IGMP (`ip_proto 2`) and MLD queries (`ip_proto 58`, `ICMPv6` type 130)
/// are dropped, each at its own priority (one protocol per priority). Reads
/// back through `tc`; a replace of the same handle swaps in place.
#[test]
#[ignore = "talks to the kernel; needs CAP_NET_ADMIN"]
fn igmp_and_mld_query_drops_read_back() {
    let (_, b) = pair("q0", "q1", 40);
    for _ in 0..2 {
        for (hook, prio, proto, keys) in [
            (Hook::Ingress, 1, Protocol::Ip, query_keys(true)),
            (Hook::Ingress, 2, Protocol::Ipv6, query_keys(false)),
            (Hook::Egress, 1, Protocol::Ip, query_keys(true)),
            (Hook::Egress, 2, Protocol::Ipv6, query_keys(false)),
        ] {
            send(
                &Request::AddFilter(Filter {
                    ifindex: b,
                    hook,
                    chain: 0,
                    prio,
                    protocol: proto,
                    handle: 1,
                    kind: Kind::Flower(keys),
                    actions: gact(Verdict::Shot),
                    replace: true,
                }),
                &[],
            )
            .unwrap();
        }
    }
    for name in ["ingress", "egress"] {
        let shown = show("q1", name);
        println!("QUERY_DROPS {name} {shown}");
        assert!(shown.contains("ip_proto 0x02"), "{shown}");
        assert!(shown.contains("ip_proto icmpv6"), "{shown}");
        assert!(shown.contains("icmp_type 130"), "{shown}");
        assert_eq!(shown.matches("drop").count(), 2, "{shown}");
    }
    // Deleting a priority takes the protocol it was added with.
    for (hook, name) in [(Hook::Ingress, "ingress"), (Hook::Egress, "egress")] {
        for (prio, proto) in [(1, Protocol::Ip), (2, Protocol::Ipv6)] {
            send(
                &Request::DelFilter {
                    ifindex: b,
                    hook,
                    chain: 0,
                    prio,
                    protocol: proto,
                    handle: 0,
                },
                &[],
            )
            .unwrap();
        }
        assert!(!show("q1", name).contains("flower"), "{name}: left over");
    }
}

fn query_keys(igmp: bool) -> FlowerKeys {
    if igmp {
        FlowerKeys {
            ip_proto: Some(2),
            ..FlowerKeys::default()
        }
    } else {
        FlowerKeys {
            ip_proto: Some(58),
            icmp_type: Some(130),
            ..FlowerKeys::default()
        }
    }
}

/// Storm police (`exceed pipe`, `conform continue`) then a `gact drop`, and an
/// egress mirror (#1777, #1778): the kernel reads both back.
#[test]
#[ignore = "talks to the kernel; needs CAP_NET_ADMIN"]
fn storm_police_and_mirror_read_back() {
    let (_, b) = pair("s0", "s1", 40);
    let acts = vec![
        Action::new(ActionKind::PoliceStorm {
            rate: 100,
            burst: 10,
            unit: RateUnit::Packets,
        }),
        Action::new(ActionKind::Gact(Verdict::Shot)),
    ];
    add(b, 0, 5, Protocol::All, FlowerKeys::default(), acts);
    let shown = show("s1", "ingress");
    println!("STORM {shown}");
    assert!(shown.contains("pkts_rate 100"), "{shown}");
    assert!(shown.contains("pipe/continue"), "{shown}");
    add(
        b,
        0,
        4,
        Protocol::All,
        FlowerKeys::default(),
        vec![
            Action::new(ActionKind::Mirror { ifindex: b }),
            Action::new(ActionKind::Gact(Verdict::Unspec)),
        ],
    );
    let shown = show("s1", "ingress");
    assert!(shown.contains("Egress Mirror to device"), "{shown}");
}

/// Egress `QoS` (#1804): `tbf` root with an `ets` child, a `tbf` under an ets
/// class, the classify action and the egress `fw` DSCP remark. Read back with
/// `tc` and the class dump.
#[test]
#[ignore = "talks to the kernel; needs CAP_NET_ADMIN"]
fn qos_qdiscs_classify_and_remark_read_back() {
    use nos_tc::{dump_classes, handle, Qdisc, QdiscKind, QDISC_ROOT};
    let (a, b) = pair("q0", "q1", 60);
    send(&Request::Clsact { ifindex: a }, &[EEXIST]).unwrap();
    send(&Request::Clsact { ifindex: b }, &[EEXIST]).unwrap();
    let qd = |parent, h, kind| {
        send(
            &Request::AddQdisc(Qdisc {
                ifindex: a,
                parent,
                handle: h,
                kind,
            }),
            &[],
        )
        .unwrap();
    };
    // 8 bands: band = 7 - class; two strict (classes 7, 6), six DWRR.
    let mut priomap = [0u8; 16];
    for (p, slot) in priomap.iter_mut().enumerate().take(8) {
        *slot = 7 - u8::try_from(p).unwrap();
    }
    let ets = QdiscKind::Ets {
        strict: 2,
        quanta: vec![3000; 6],
        priomap,
    };
    qd(
        QDISC_ROOT,
        handle(1, 0),
        QdiscKind::Tbf {
            rate: 12_500_000,
            burst: 20_000,
            limit: 100_000,
        },
    );
    qd(handle(1, 0), handle(2, 0), ets.clone());
    // Replacing the ets in place keeps it a child of the tbf.
    qd(handle(1, 0), handle(2, 0), ets);
    qd(
        handle(2, 3),
        handle(0x10, 0),
        QdiscKind::Tbf {
            rate: 1_250_000,
            burst: 10_000,
            limit: 50_000,
        },
    );
    let shown = run(&["tc", "-d", "qdisc", "show", "dev", "q0"]);
    println!("QDISC {shown}");
    for want in [
        "qdisc tbf 1:",
        "qdisc ets 2:",
        "bands 8 strict 2",
        "qdisc tbf 10:",
    ] {
        assert!(shown.contains(want), "{want} in {shown}");
    }
    let classes = dump_classes(a).unwrap();
    println!("CLASSES {classes:?}");
    let ets_classes: Vec<_> = classes.iter().filter(|c| c.kind == "ets").collect();
    assert_eq!(ets_classes.len(), 8, "{classes:?}");
    assert!(ets_classes.iter().any(|c| c.handle == handle(2, 3)));

    // Ingress classifier on the peer: priority and mark byte 3.
    add_on(
        b,
        Hook::Ingress,
        Protocol::All,
        9,
        FlowerKeys {
            eth_type: Some(0x0800),
            ..FlowerKeys::default()
        },
        vec![
            Action::new(ActionKind::Classify {
                priority: 5,
                mark: 6 << 24,
                mask: 0xFF00_0000,
                verdict: Verdict::Pipe,
            }),
            Action::new(ActionKind::Gact(Verdict::Unspec)),
        ],
    );
    let shown = show("q1", "ingress");
    println!("CLASSIFY {shown}");
    assert!(shown.contains("priority :5"), "{shown}");
    assert!(shown.contains("mark 100663296/0xff000000"), "{shown}");
    // The DSCP remark: egress `fw` on the mark byte, then pedit.
    send(
        &Request::AddFilter(Filter {
            ifindex: a,
            hook: Hook::Egress,
            chain: 0,
            prio: 9,
            protocol: Protocol::Ip,
            handle: 6 << 24,
            kind: Kind::Fw { mask: 0xFF00_0000 },
            actions: vec![Action::new(ActionKind::Pedit(Pedit::Dscp {
                value: 10,
                family: PeditFamily::Ip,
            }))],
            replace: false,
        }),
        &[],
    )
    .unwrap();
    let shown = show("q0", "egress");
    println!("REMARK {shown}");
    assert!(shown.contains("handle 0x6000000"), "{shown}");
    send(
        &Request::DelQdisc {
            ifindex: a,
            parent: handle(2, 3),
            handle: 0,
        },
        &[],
    )
    .unwrap();
    send(
        &Request::DelQdisc {
            ifindex: a,
            parent: QDISC_ROOT,
            handle: 0,
        },
        &[],
    )
    .unwrap();
    let shown = run(&["tc", "qdisc", "show", "dev", "q0"]);
    assert!(!shown.contains("ets"), "{shown}");
}

/// The label guard of `nos-ribd` (#2072): `mpls_uc` + `mpls_label` accepts
/// the given labels, a keyless `mpls_uc` filter drops the others, and IP
/// traffic meets neither.
#[test]
#[ignore = "talks to the kernel; needs CAP_NET_ADMIN"]
fn mpls_label_guard_reads_back_and_counts() {
    let (a, b) = pair("mg0", "mg1", 41);
    let label = |l| FlowerKeys {
        mpls_label: Some(l),
        ..FlowerKeys::default()
    };
    add(
        b,
        0,
        98,
        Protocol::MplsUc,
        label(100_001),
        gact(Verdict::Ok),
    );
    add(
        b,
        0,
        99,
        Protocol::MplsUc,
        FlowerKeys::default(),
        gact(Verdict::Shot),
    );
    let shown = show("mg1", "ingress");
    assert!(shown.contains("mpls_label 100001"), "{shown}");
    assert!(shown.contains("mpls_uc"), "{shown}");
    // One frame per label, straight out of `a`: MPLS header (label, S, TTL).
    let script = "import socket\n\
         s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW)\n\
         s.bind(('mg0',0))\n\
         for l in (100001,100002,100002):\n \
         s.send(bytes.fromhex('020000002902020000002901'+'8847')+((l<<12)|0x100|64).to_bytes(4,'big')+bytes(50))";
    run(&["python3", "-c", script]);
    udp(&dst4(41), 7300, 0);
    assert_eq!((pkts(b, 0, 98, 1), pkts(b, 0, 99, 1)), (1, 2));
    assert_ne!(a, b);
}
