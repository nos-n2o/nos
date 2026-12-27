//! The reply side: acks and `RTM_GETTFILTER` dump messages. Pure;
//! `socket.rs` feeds it what it receives.

use std::io;

#[allow(clippy::wildcard_imports, reason = "the uapi constant table")]
use crate::consts::*;

/// One action's counters in a dumped filter: a filter with two actions
/// yields two rows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FilterStats {
    pub chain: u32,
    pub prio: u16,
    pub handle: u32,
    /// The action's kind (`gact`, `skbedit`, ...).
    pub action: String,
    /// Empty when the action has none.
    pub cookie: Vec<u8>,
    pub packets: u64,
    pub bytes: u64,
    /// A `police` action's kernel index, shared by every filter bound to it
    /// (see `ActionKind::Police.index`); 0 for other actions.
    pub index: u32,
}

/// One qdisc with the `fq_codel` marks of its xstats (#2067).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QdiscStats {
    pub handle: u32,
    pub parent: u32,
    /// The qdisc kind (`fq_codel`, `tbf`, ...).
    pub kind: String,
    /// `fq_codel` only: packets `CoDel` marked CE; 0 for any other kind.
    pub ecn_mark: u64,
    /// `fq_codel` only: packets marked by `ce_threshold`.
    pub ce_mark: u64,
}

/// One qdisc class and its counters (`RTM_NEWTCLASS`, #1804).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClassStats {
    pub handle: u32,
    pub parent: u32,
    /// The qdisc kind (`ets`).
    pub kind: String,
    pub packets: u64,
    pub bytes: u64,
    pub drops: u64,
    pub overlimits: u64,
    pub backlog: u64,
}

pub(crate) fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

pub(crate) fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_ne_bytes([b[at], b[at + 1]])
}

pub(crate) fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes(b[at..at + 4].try_into().unwrap())
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_ne_bytes(b[at..at + 8].try_into().unwrap())
}

/// The `(type, payload)` attributes of a block, one level deep, flags
/// stripped.
pub(crate) fn attrs(b: &[u8]) -> io::Result<Vec<(u16, &[u8])>> {
    let mut v = Vec::new();
    let mut at = 0;
    while at + 4 <= b.len() {
        let len = usize::from(u16_at(b, at));
        if len < 4 || at + len > b.len() {
            return Err(bad("truncated netlink attribute"));
        }
        v.push((u16_at(b, at + 2) & NLA_TYPE_MASK, &b[at + 4..at + len]));
        at += len.next_multiple_of(4);
    }
    Ok(v)
}

pub(crate) fn find<'a>(attrs: &[(u16, &'a [u8])], kind: u16) -> Option<&'a [u8]> {
    attrs.iter().find(|(k, _)| *k == kind).map(|(_, v)| *v)
}

pub(crate) fn errno_of(msg: &[u8]) -> io::Result<i32> {
    if msg.len() < 20 {
        return Err(bad("short netlink error"));
    }
    #[allow(clippy::cast_possible_wrap, reason = "kernel int, bit pattern")]
    Ok(u32_at(msg, 16) as i32)
}

/// The acknowledgement of one request. `tolerate` are errnos (positive)
/// that count as success.
pub(crate) fn ack(reply: &[u8], tolerate: &[i32]) -> io::Result<()> {
    if reply.len() < 20 || u16_at(reply, 4) != NLMSG_ERROR {
        return Err(bad("not a netlink ack"));
    }
    let errno = errno_of(reply)?;
    if errno == 0 || tolerate.contains(&-errno) {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(-errno))
    }
}

/// Counters of one action (`TCA_ACT_STATS`): `TCA_STATS_PKT64` overrides the
/// 32-bit `gnet_stats_basic.packets` when the kernel sends it.
fn stats(b: &[u8]) -> io::Result<(u64, u64)> {
    let a = attrs(b)?;
    let (mut packets, mut bytes) = (0, 0);
    if let Some(basic) = find(&a, TCA_STATS_BASIC) {
        if basic.len() < 12 {
            return Err(bad("short gnet_stats_basic"));
        }
        bytes = u64_at(basic, 0);
        packets = u64::from(u32_at(basic, 8));
    }
    if let Some(p) = find(&a, TCA_STATS_PKT64).filter(|p| p.len() >= 8) {
        packets = u64_at(p, 0);
    }
    Ok((packets, bytes))
}

/// The kernel index of a `police` action: `tc_police.index`, the first word
/// of `TCA_POLICE_TBF` (a filter dump has no `TCA_ACT_INDEX`). 0 for any other
/// action.
fn police_index(act: &[(u16, &[u8])], kind: &str) -> u32 {
    if kind != "police" {
        return 0;
    }
    find(act, TCA_ACT_OPTIONS)
        .and_then(|o| attrs(o).ok())
        .and_then(|o| {
            find(&o, TCA_POLICE_TBF)
                .filter(|t| t.len() >= 4)
                .map(|t| u32_at(t, 0))
        })
        .unwrap_or(0)
}

/// One `RTM_NEWTFILTER` dump entry (header included) into one row per
/// action. A priority's head entry has no options and yields nothing.
fn filter(msg: &[u8], out: &mut Vec<FilterStats>) -> io::Result<()> {
    if msg.len() < 36 {
        return Err(bad("short tcmsg"));
    }
    let handle = u32_at(msg, 24);
    let prio = u16::try_from(u32_at(msg, 32) >> 16).unwrap();
    let top = attrs(&msg[36..])?;
    let chain = find(&top, TCA_CHAIN)
        .filter(|c| c.len() >= 4)
        .map_or(0, |c| u32_at(c, 0));
    let act_attr = match find(&top, TCA_KIND) {
        Some(b"flower\0") => TCA_FLOWER_ACT,
        Some(b"fw\0") => TCA_FW_ACT,
        _ => return Ok(()),
    };
    let Some(opts) = find(&top, TCA_OPTIONS) else {
        return Ok(());
    };
    let Some(table) = find(&attrs(opts)?, act_attr) else {
        return Ok(());
    };
    for (_, act) in attrs(table)? {
        let a = attrs(act)?;
        let action = find(&a, TCA_ACT_KIND)
            .map_or_default(|k| String::from_utf8_lossy(k).trim_end_matches('\0').to_owned());
        let (packets, bytes) = find(&a, TCA_ACT_STATS).map_or(Ok((0, 0)), stats)?;
        let index = police_index(&a, &action);
        out.push(FilterStats {
            chain,
            prio,
            handle,
            action,
            index,
            cookie: find(&a, TCA_ACT_COOKIE).unwrap_or_default().to_vec(),
            packets,
            bytes,
        });
    }
    Ok(())
}

/// One received buffer of a dump (any number of messages) into `out`.
/// `true` once `NLMSG_DONE` is seen; an error message is returned as such.
pub(crate) fn dump_part(buf: &[u8], out: &mut Vec<FilterStats>) -> io::Result<bool> {
    let mut at = 0;
    while at + 16 <= buf.len() {
        let len = usize::try_from(u32_at(buf, at)).unwrap();
        if len < 16 || at + len > buf.len() {
            return Err(bad("truncated netlink message"));
        }
        let msg = &buf[at..at + len];
        match u16_at(msg, 4) {
            NLMSG_DONE => return Ok(true),
            NLMSG_ERROR => {
                let errno = errno_of(msg)?;
                if errno != 0 {
                    return Err(io::Error::from_raw_os_error(-errno));
                }
            }
            RTM_NEWTFILTER => filter(msg, out)?,
            _ => {}
        }
        at += len.next_multiple_of(4);
    }
    Ok(false)
}

/// One `RTM_NEWTCLASS` message (header included).
fn class(msg: &[u8]) -> io::Result<ClassStats> {
    if msg.len() < 36 {
        return Err(bad("short tcmsg"));
    }
    let top = attrs(&msg[36..])?;
    let mut c = ClassStats {
        handle: u32_at(msg, 24),
        parent: u32_at(msg, 28),
        kind: find(&top, TCA_KIND)
            .map_or_default(|k| String::from_utf8_lossy(k).trim_end_matches('\0').to_owned()),
        ..ClassStats::default()
    };
    if let Some(s) = find(&top, TCA_STATS2) {
        let (packets, bytes) = stats(s)?;
        c.packets = packets;
        c.bytes = bytes;
        if let Some(q) = find(&attrs(s)?, TCA_STATS_QUEUE).filter(|q| q.len() >= 20) {
            // gnet_stats_queue: qlen, backlog, drops, requeues, overlimits.
            c.backlog = u64::from(u32_at(q, 4));
            c.drops = u64::from(u32_at(q, 8));
            c.overlimits = u64::from(u32_at(q, 16));
        }
    }
    Ok(c)
}

/// One received buffer of a class dump into `out`; `true` at `NLMSG_DONE`.
pub(crate) fn class_part(buf: &[u8], out: &mut Vec<ClassStats>) -> io::Result<bool> {
    let mut at = 0;
    while at + 16 <= buf.len() {
        let len = usize::try_from(u32_at(buf, at)).unwrap();
        if len < 16 || at + len > buf.len() {
            return Err(bad("truncated netlink message"));
        }
        let msg = &buf[at..at + len];
        match u16_at(msg, 4) {
            NLMSG_DONE => return Ok(true),
            NLMSG_ERROR => {
                let errno = errno_of(msg)?;
                if errno != 0 {
                    return Err(io::Error::from_raw_os_error(-errno));
                }
            }
            RTM_NEWTCLASS => out.push(class(msg)?),
            _ => {}
        }
        at += len.next_multiple_of(4);
    }
    Ok(false)
}

/// One `RTM_NEWQDISC` message (header included). Only `fq_codel` has xstats
/// to read: `TCA_STATS_APP` inside `TCA_STATS2` is `tc_fq_codel_xstats`, a
/// `u32` type (0 = qdisc) then `maxpacket`, `drop_overlimit`, `ecn_mark`,
/// `new_flow_count`, `new_flows_len`, `old_flows_len`, `ce_mark`, ...
fn qdisc(msg: &[u8]) -> io::Result<QdiscStats> {
    if msg.len() < 36 {
        return Err(bad("short tcmsg"));
    }
    let top = attrs(&msg[36..])?;
    let mut q = QdiscStats {
        handle: u32_at(msg, 24),
        parent: u32_at(msg, 28),
        kind: find(&top, TCA_KIND)
            .map_or_default(|k| String::from_utf8_lossy(k).trim_end_matches('\0').to_owned()),
        ..QdiscStats::default()
    };
    if let Some(app) = find(&top, TCA_STATS2)
        .map(attrs)
        .transpose()?
        .and_then(|a| find(&a, TCA_STATS_APP))
        .filter(|x| x.len() >= 32 && u32_at(x, 0) == TCA_FQ_CODEL_XSTATS_QDISC)
    {
        q.ecn_mark = u64::from(u32_at(app, 12));
        q.ce_mark = u64::from(u32_at(app, 28));
    }
    Ok(q)
}

/// One received buffer of a qdisc dump into `out`; `true` at `NLMSG_DONE`.
/// Only the qdiscs of `ifindex`: without strict checking the kernel ignores
/// the request's `tcm_ifindex` and dumps every device of the namespace, and
/// two devices of one profile hold the same handles.
pub(crate) fn qdisc_part(buf: &[u8], ifindex: u32, out: &mut Vec<QdiscStats>) -> io::Result<bool> {
    let mut at = 0;
    while at + 16 <= buf.len() {
        let len = usize::try_from(u32_at(buf, at)).unwrap();
        if len < 16 || at + len > buf.len() {
            return Err(bad("truncated netlink message"));
        }
        let msg = &buf[at..at + len];
        match u16_at(msg, 4) {
            NLMSG_DONE => return Ok(true),
            NLMSG_ERROR => {
                let errno = errno_of(msg)?;
                if errno != 0 {
                    return Err(io::Error::from_raw_os_error(-errno));
                }
            }
            // A short message is `qdisc`'s error; any other device is skipped.
            RTM_NEWQDISC => {
                if msg.len() < 24 || u32_at(msg, 20) == ifindex {
                    out.push(qdisc(msg)?);
                }
            }
            _ => {}
        }
        at += len.next_multiple_of(4);
    }
    Ok(false)
}

#[cfg(test)]
#[path = "decode_tests.rs"]
mod tests;
