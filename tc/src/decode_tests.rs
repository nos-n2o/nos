use super::*;

fn nla(out: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    out.extend_from_slice(&u16::try_from(4 + payload.len()).unwrap().to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(payload);
    out.resize(out.len().next_multiple_of(4), 0);
}

fn msg(kind: u16, body: &[u8]) -> Vec<u8> {
    let mut m = Vec::new();
    m.extend_from_slice(&u32::try_from(16 + body.len()).unwrap().to_ne_bytes());
    m.extend_from_slice(&kind.to_ne_bytes());
    m.extend_from_slice(&[0; 10]);
    m.extend_from_slice(body);
    m
}

fn error(errno: i32) -> Vec<u8> {
    let mut body = errno.to_ne_bytes().to_vec();
    body.extend_from_slice(&[0; 16]);
    msg(NLMSG_ERROR, &body)
}

/// A filter entry: tcmsg plus the given top-level attributes.
fn entry(handle: u32, prio: u16, attrs: &[u8]) -> Vec<u8> {
    let mut body = vec![0; 8];
    body.extend_from_slice(&handle.to_ne_bytes());
    body.extend_from_slice(&HOOK_INGRESS.to_ne_bytes());
    body.extend_from_slice(&(u32::from(prio) << 16).to_ne_bytes());
    body.extend_from_slice(attrs);
    msg(RTM_NEWTFILTER, &body)
}

/// A real kernel (7.2) reply to a dump of chain 1000 holding one filter (prio
/// 7, handle 1, `flower ... dst_port 5000`) with two actions: `gact pipe`
/// with cookie `00000007`, then `gact drop`, after 3 UDP packets of 93 bytes
/// in all. The priority's head entry first, `NLMSG_DONE` last. Regenerate
/// with `NOS_TC_CAPTURE=1 unshare -Urn cargo test -p nos-tc --test kernel --
/// --ignored --nocapture` (the `DUMP_REPLY` line).
const DUMP_REPLY: &str = "380000002c000200010000003a140d00000000000300000000000000f2ffffff080007000b000100666c6f776572000008000b00e8030000c00100002c000200010000003a140d00000000000300000001000000f2ffffff080007000b000100666c6f776572000008000b00e8030000880102000600080008000000050009001100000008000c00c000020908000d00ffffffff060015001388000006002600ffff00000800160008000000080056000000000044010300a400010009000100676163740000000044000400140001005d0000000000000003000000000000001400070000000000000000000000000000000000180003000000000000000000000000000000000000000000080006000000000708000a0000000000400002001800020006000000000000000300000001000000010000002400010014000000000000001400000000000000000000000000000014000000000000009c00020009000100676163740000000044000400140001005d000000000000000300000000000000140007000000000000000000000000000000000018000300000000000000000003000000000000000000000008000a0000000000400002001800020007000000000000000200000001000000010000002400010014000000000000001400000000000000000000000000000014000000000000001400000003000200010000003a140d0000000000";

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
#[cfg(target_endian = "little")]
fn a_captured_kernel_dump_decodes_into_one_row_per_action() {
    let mut out = Vec::new();
    assert!(dump_part(&unhex(DUMP_REPLY), &mut out).unwrap());
    let row = |cookie: Vec<u8>| FilterStats {
        chain: 1000,
        prio: 7,
        handle: 1,
        action: "gact".into(),
        cookie,
        packets: 3,
        bytes: 93,
        index: 0,
    };
    assert_eq!(out, [row(vec![0, 0, 0, 7]), row(vec![])]);
}

#[test]
fn acks_report_the_errno_unless_tolerated() {
    assert!(ack(&error(0), &[]).is_ok());
    assert!(ack(&error(-17), &[17]).is_ok());
    assert_eq!(ack(&error(-2), &[17]).unwrap_err().raw_os_error(), Some(2));
    assert_eq!(
        ack(&msg(RTM_NEWTFILTER, &[0; 4]), &[]).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    assert!(ack(&[0; 8], &[]).is_err());
}

#[test]
fn a_dump_ends_at_done_and_fails_on_an_error() {
    let mut out = Vec::new();
    assert!(dump_part(&msg(NLMSG_DONE, &[0; 4]), &mut out).unwrap());
    assert!(!dump_part(&[], &mut out).unwrap());
    assert!(!dump_part(&error(0), &mut out).unwrap());
    assert_eq!(
        dump_part(&error(-19), &mut out).unwrap_err().raw_os_error(),
        Some(19)
    );
    // Another message type is skipped.
    assert!(!dump_part(&msg(RTM_NEWQDISC, &[0; 20]), &mut out).unwrap());
    assert_eq!(out, Vec::new());
}

#[test]
fn truncated_messages_and_attributes_are_errors() {
    let mut out = Vec::new();
    let mut m = msg(NLMSG_DONE, &[0; 4]);
    m.truncate(18);
    assert!(dump_part(&m, &mut out).is_err(), "length past the buffer");
    let mut m = msg(NLMSG_DONE, &[0; 4]);
    m[0] = 8;
    assert!(dump_part(&m, &mut out).is_err(), "length under a header");
    assert!(dump_part(&msg(RTM_NEWTFILTER, &[0; 8]), &mut out).is_err());
    assert!(dump_part(&error(0)[..18], &mut out).is_err());
    let mut attrs = Vec::new();
    nla(&mut attrs, TCA_KIND, b"flower\0");
    attrs[0] = 40;
    assert!(dump_part(&entry(1, 1, &attrs), &mut out).is_err());
    let mut attrs = Vec::new();
    nla(&mut attrs, TCA_KIND, b"flower\0");
    attrs[0] = 2;
    assert!(dump_part(&entry(1, 1, &attrs), &mut out).is_err());
    assert!(errno_of(&[0; 4]).is_err());
}

/// `(kind, cookie, stats)` of one action.
type Act<'a> = (&'a str, &'a [u8], Option<&'a [u8]>);

/// An action table holding `actions`.
fn table(actions: &[Act]) -> Vec<u8> {
    let mut tab = Vec::new();
    for (i, (kind, cookie, stats)) in (1u16..).zip(actions) {
        let mut act = Vec::new();
        let mut name = kind.as_bytes().to_vec();
        name.push(0);
        nla(&mut act, TCA_ACT_KIND, &name);
        nla(&mut act, 99, &[1, 2, 3]);
        if !cookie.is_empty() {
            nla(&mut act, TCA_ACT_COOKIE, cookie);
        }
        if let Some(s) = stats {
            nla(&mut act, TCA_ACT_STATS | NLA_F_NESTED, s);
        }
        nla(&mut tab, i | NLA_F_NESTED, &act);
    }
    tab
}

fn basic(bytes: u64, packets: u32) -> Vec<u8> {
    let mut b = bytes.to_ne_bytes().to_vec();
    b.extend_from_slice(&packets.to_ne_bytes());
    b.extend_from_slice(&[0; 4]);
    b
}

#[test]
fn unknown_kinds_heads_and_missing_tables_yield_nothing() {
    let mut out = Vec::new();
    let mut a = Vec::new();
    nla(&mut a, TCA_KIND, b"u32\0");
    dump_part(&entry(1, 1, &a), &mut out).unwrap();
    let mut a = Vec::new();
    nla(&mut a, TCA_KIND, b"flower\0");
    dump_part(&entry(0, 1, &a), &mut out).unwrap();
    let mut opts = Vec::new();
    nla(&mut opts, TCA_FLOWER_KEY_ETH_TYPE, &[8, 0]);
    nla(&mut a, TCA_OPTIONS | NLA_F_NESTED, &opts);
    dump_part(&entry(1, 1, &a), &mut out).unwrap();
    assert_eq!(out, Vec::new());
}

#[test]
fn fw_actions_without_stats_count_zero_and_short_stats_are_errors() {
    let mut opts = Vec::new();
    nla(&mut opts, TCA_FW_MASK, &[0; 4]);
    nla(
        &mut opts,
        TCA_FW_ACT | NLA_F_NESTED,
        &table(&[("gact", &[], None)]),
    );
    let mut a = Vec::new();
    nla(&mut a, TCA_KIND, b"fw\0");
    nla(&mut a, TCA_OPTIONS | NLA_F_NESTED, &opts);
    let mut out = Vec::new();
    dump_part(&entry(7, 2, &a), &mut out).unwrap();
    assert_eq!(
        out,
        [FilterStats {
            chain: 0,
            prio: 2,
            handle: 7,
            action: "gact".into(),
            ..FilterStats::default()
        }]
    );

    let mut stats = Vec::new();
    nla(&mut stats, TCA_STATS_BASIC, &[0; 8]);
    let mut opts = Vec::new();
    nla(
        &mut opts,
        TCA_FW_ACT,
        &table(&[("gact", &[], Some(&stats))]),
    );
    let mut a = Vec::new();
    nla(&mut a, TCA_KIND, b"fw\0");
    nla(&mut a, TCA_OPTIONS, &opts);
    assert!(dump_part(&entry(7, 2, &a), &mut out).is_err());
}

#[test]
fn flower_rows_are_one_per_action_with_cookie_and_counters() {
    let mut s1 = Vec::new();
    nla(&mut s1, TCA_STATS_BASIC, &basic(1500, 3));
    let mut s2 = Vec::new();
    nla(&mut s2, TCA_STATS_BASIC, &basic(9, u32::MAX));
    nla(&mut s2, TCA_STATS_PKT64, &(1u64 << 33).to_ne_bytes());
    let mut opts = Vec::new();
    nla(&mut opts, TCA_FLOWER_KEY_ETH_TYPE, &[8, 0]);
    let tab = table(&[
        ("sample", &[0, 0, 0, 7], Some(&s1)),
        ("gact", &[], Some(&s2)),
    ]);
    nla(&mut opts, TCA_FLOWER_ACT | NLA_F_NESTED, &tab);
    let mut a = Vec::new();
    nla(&mut a, TCA_KIND, b"flower\0");
    nla(&mut a, TCA_CHAIN, &1000u32.to_ne_bytes());
    nla(&mut a, TCA_OPTIONS | NLA_F_NESTED, &opts);
    let mut buf = entry(4, 3, &a);
    buf.extend(msg(NLMSG_DONE, &[0; 4]));
    let mut out = Vec::new();
    assert!(dump_part(&buf, &mut out).unwrap());
    let row = |action: &str, cookie: Vec<u8>, packets, bytes| FilterStats {
        chain: 1000,
        prio: 3,
        handle: 4,
        action: action.into(),
        cookie,
        packets,
        bytes,
        index: 0,
    };
    assert_eq!(
        out,
        [
            row("sample", vec![0, 0, 0, 7], 3, 1500),
            row("gact", vec![], 1 << 33, 9)
        ]
    );
}

/// A real kernel (7.2) reply to a dump of chain 0 holding one filter (prio 3,
/// handle 1, `flower protocol 802.1Q vlan_id 10`) with one `mirred egress
/// redirect` action that has seen traffic. Regenerate with `NOS_TC_CAPTURE=1`
/// (the `MIRRED_DUMP_REPLY` line of `dot1q_vlan_id_mirred_redirect_...`).
const MIRRED_DUMP_REPLY: &str = "380000002c0002000100000065662500000000000300000000000000f2ffffff810003000b000100666c6f776572000008000b0000000000fc0000002c0002000100000065662500000000000300000001000000f2ffffff810003000b000100666c6f776572000008000b0000000000c4000200060017000a00000008001600080000000800560000000000a8000300a40001000b0001006d6972726564000044000400140001006e000000000000000200000000000000140007000000000000000000000000000000000018000300000000000000000000000000000000000000000008000a00000000004800020020000200010000000000000004000000010000000100000001000000050000002400010014000000000000001400000000000000000000000000000014000000000000001400000003000200010000006566250000000000";

#[test]
#[cfg(target_endian = "little")]
fn a_captured_mirred_dump_decodes_into_one_row() {
    let mut out = Vec::new();
    assert!(dump_part(&unhex(MIRRED_DUMP_REPLY), &mut out).unwrap());
    assert_eq!(
        out,
        [FilterStats {
            chain: 0,
            prio: 3,
            handle: 1,
            action: "mirred".into(),
            cookie: vec![],
            packets: 2,
            bytes: 110,
            index: 0,
        }]
    );
}

fn attr(kind: u16, payload: &[u8]) -> Vec<u8> {
    let mut v = u16::try_from(4 + payload.len())
        .unwrap()
        .to_ne_bytes()
        .to_vec();
    v.extend_from_slice(&kind.to_ne_bytes());
    v.extend_from_slice(payload);
    v.resize(v.len().next_multiple_of(4), 0);
    v
}

/// A built `RTM_NEWTCLASS` message (#1804): handle 2:3 of an `ets`, counters
/// and queue stats, then `NLMSG_DONE`.
#[test]
fn a_class_message_decodes_its_counters() {
    let mut basic = 9000u64.to_ne_bytes().to_vec();
    basic.extend_from_slice(&6u32.to_ne_bytes());
    let mut queue = Vec::new();
    for w in [1u32, 300, 4, 0, 7] {
        queue.extend_from_slice(&w.to_ne_bytes());
    }
    let mut stats = attr(TCA_STATS_BASIC, &basic);
    stats.extend(attr(TCA_STATS_QUEUE, &queue));
    let mut body = attr(TCA_KIND, b"ets\0");
    body.extend(attr(TCA_STATS2 | NLA_F_NESTED, &stats));
    let mut msg = Vec::new();
    msg.extend_from_slice(&u32::try_from(36 + body.len()).unwrap().to_ne_bytes());
    msg.extend_from_slice(&RTM_NEWTCLASS.to_ne_bytes());
    msg.extend_from_slice(&[0u8; 10]);
    msg.extend_from_slice(&[0u8; 4]);
    for w in [9u32, 0x0002_0003, 0xFFFF_FFFF, 0] {
        msg.extend_from_slice(&w.to_ne_bytes());
    }
    msg.extend(body);
    let mut done = vec![0u8; 16];
    done[0] = 16;
    done[4..6].copy_from_slice(&NLMSG_DONE.to_ne_bytes());
    msg.extend(done);
    let mut out = Vec::new();
    assert!(class_part(&msg, &mut out).unwrap());
    assert_eq!(
        out,
        [ClassStats {
            handle: 0x0002_0003,
            parent: 0xFFFF_FFFF,
            kind: "ets".into(),
            packets: 6,
            bytes: 9000,
            drops: 4,
            overlimits: 7,
            backlog: 300,
        }]
    );
}

/// An error message in a class dump is returned as its errno, a message of
/// another type is skipped, and a truncated one is refused.
#[test]
fn a_class_dump_reports_an_error_and_skips_other_messages() {
    let msg = |kind: u16, errno: i32| {
        let mut m = vec![0u8; 20];
        m[0] = 20;
        m[4..6].copy_from_slice(&kind.to_ne_bytes());
        m[16..20].copy_from_slice(&errno.to_ne_bytes());
        m
    };
    let mut out = Vec::new();
    let err = class_part(&msg(NLMSG_ERROR, -1), &mut out).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(1));
    // An ack (errno 0) and a message of another type: nothing, not done.
    let mut two = msg(NLMSG_ERROR, 0);
    two.extend(msg(RTM_NEWTFILTER, 0));
    assert!(!class_part(&two, &mut out).unwrap());
    assert_eq!(out.len(), 0);
    let mut cut = msg(NLMSG_DONE, 0);
    cut[0] = 60;
    assert!(class_part(&cut, &mut out).is_err());
}

/// A police action's index is the first word of `TCA_POLICE_TBF` (#2064); other
/// actions and a police without options report 0.
#[test]
fn a_police_row_carries_its_kernel_index() {
    let mut act = Vec::new();
    nla(&mut act, TCA_ACT_KIND, b"police\0");
    let mut popts = Vec::new();
    nla(
        &mut popts,
        TCA_POLICE_TBF,
        &[&10u32.to_ne_bytes()[..], &[0; 52]].concat(),
    );
    nla(&mut act, TCA_ACT_OPTIONS | NLA_F_NESTED, &popts);
    let mut tab = Vec::new();
    nla(&mut tab, 1 | NLA_F_NESTED, &act);
    let mut bare = Vec::new();
    nla(&mut bare, TCA_ACT_KIND, b"police\0");
    nla(&mut tab, 2 | NLA_F_NESTED, &bare);
    let mut opts = Vec::new();
    nla(&mut opts, TCA_FLOWER_ACT | NLA_F_NESTED, &tab);
    let mut a = Vec::new();
    nla(&mut a, TCA_KIND, b"flower\0");
    nla(&mut a, TCA_OPTIONS | NLA_F_NESTED, &opts);
    let mut out = Vec::new();
    dump_part(&entry(1, 1, &a), &mut out).unwrap();
    assert_eq!(out.iter().map(|r| r.index).collect::<Vec<_>>(), [10, 0]);
}

fn qdisc_msg_on(
    ifindex: u32,
    handle: u32,
    parent: u32,
    kind: &[u8],
    app: Option<&[u8]>,
) -> Vec<u8> {
    let mut body = attr(TCA_KIND, kind);
    if let Some(app) = app {
        body.extend(attr(TCA_STATS2 | NLA_F_NESTED, &attr(TCA_STATS_APP, app)));
    }
    let mut b = vec![0u8; 4];
    b.extend_from_slice(&ifindex.to_ne_bytes());
    b.extend_from_slice(&handle.to_ne_bytes());
    b.extend_from_slice(&parent.to_ne_bytes());
    b.extend_from_slice(&0u32.to_ne_bytes());
    b.extend(body);
    msg(RTM_NEWQDISC, &b)
}

fn qdisc_msg(handle: u32, parent: u32, kind: &[u8], app: Option<&[u8]>) -> Vec<u8> {
    qdisc_msg_on(4, handle, parent, kind, app)
}

/// `tc_fq_codel_xstats` (#2067): the type word, then the nine `u32` counters;
/// `ecn_mark` is word 3 and `ce_mark` word 7.
fn xstats(ty: u32, ecn: u32, ce: u32) -> Vec<u8> {
    let w = [ty, 0, 0, ecn, 0, 0, 0, ce, 0, 0];
    w.iter().flat_map(|x| x.to_ne_bytes()).collect()
}

#[test]
fn a_qdisc_dump_reads_the_fq_codel_marks_only() {
    let mut buf = qdisc_msg(0x20_0000, 0x1_0001, b"fq_codel\0", Some(&xstats(0, 5, 9)));
    buf.extend(qdisc_msg(0x10_0000, 0xFFFF_FFFF, b"tbf\0", None));
    buf.extend(qdisc_msg(
        0x30_0000,
        1,
        b"fq_codel\0",
        Some(&xstats(1, 7, 7)),
    ));
    buf.extend(qdisc_msg(0x40_0000, 1, b"fq_codel\0", Some(&[0; 8])));
    buf.extend(error(0));
    buf.extend(msg(RTM_NEWTFILTER, &[0; 4]));
    buf.extend(msg(NLMSG_DONE, &[0; 4]));
    let mut out = Vec::new();
    assert!(qdisc_part(&buf, 4, &mut out).unwrap());
    let marks: Vec<_> = out
        .iter()
        .map(|q| (q.kind.as_str(), q.ecn_mark, q.ce_mark))
        .collect();
    assert_eq!(
        marks,
        [
            ("fq_codel", 5, 9),
            ("tbf", 0, 0),
            ("fq_codel", 0, 0),
            ("fq_codel", 0, 0)
        ]
    );
    assert_eq!((out[0].handle, out[0].parent), (0x20_0000, 0x1_0001));
    assert!(qdisc_part(&error(-1), 4, &mut out).is_err());
    assert!(qdisc_part(&msg(RTM_NEWQDISC, &[0; 4]), 4, &mut out).is_err());
    let mut cut = msg(NLMSG_DONE, &[0; 4]);
    cut[0] = 60;
    assert!(qdisc_part(&cut, 4, &mut out).is_err());
}

/// The kernel dumps every device when the request is not strict: another
/// device's qdisc with the same handle (two interfaces of one profile) must
/// not be read as ours (#2067, found by the CI `drivers` group).
#[test]
fn a_qdisc_dump_keeps_only_the_asked_device() {
    let mut buf = qdisc_msg_on(
        5,
        0x24_0000,
        0x14_0001,
        b"fq_codel\0",
        Some(&xstats(0, 0, 0)),
    );
    buf.extend(qdisc_msg_on(
        4,
        0x24_0000,
        0x14_0001,
        b"fq_codel\0",
        Some(&xstats(0, 6, 54)),
    ));
    buf.extend(msg(NLMSG_DONE, &[0; 4]));
    let mut out = Vec::new();
    assert!(qdisc_part(&buf, 4, &mut out).unwrap());
    assert_eq!(out.len(), 1);
    assert_eq!((out[0].ecn_mark, out[0].ce_mark), (6, 54));
}
