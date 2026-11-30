//! Parsing dump replies. Pure: no I/O. Every length is checked, unknown
//! attributes are ignored, a short or inconsistent buffer is an
//! `InvalidData` error, never a panic.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::consts::*;

/// `MCAST_INCLUDE` / `MCAST_EXCLUDE` of a port's group (`IGMPv3` / `MLDv2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupMode {
    Include,
    Exclude,
}

/// One source of a group on a port, with its timer in centiseconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub addr: IpAddr,
    pub timer: Option<u32>,
}

/// One (group, port) row of the MDB.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortEntry {
    /// ifindex of the bridge the row belongs to.
    pub bridge: u32,
    pub group: IpAddr,
    /// `0` = no VLAN.
    pub vid: u16,
    /// ifindex of the port (the bridge itself for a host-joined group).
    pub port: u32,
    pub permanent: bool,
    /// Only reported by the kernel for `IGMPv3` / `MLDv2` snooping.
    pub mode: Option<GroupMode>,
    /// Membership timer in centiseconds (`USER_HZ`); `None` when absent.
    pub timer: Option<u32>,
    /// `Some` for an `(S,G)` row (the kernel lists every source of a `(*,G)`
    /// row also as such a row).
    pub source: Option<IpAddr>,
    /// The `(*,G)` row's source list.
    pub sources: Vec<Source>,
}

/// A bridge port that is a multicast router port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouterPort {
    pub bridge: u32,
    pub port: u32,
    pub permanent: bool,
}

/// What a dump carries.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Dump {
    pub entries: Vec<PortEntry>,
    pub routers: Vec<RouterPort>,
    /// L2 (MAC) groups, not shown.
    pub skipped_l2: usize,
}

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_owned())
}

/// The attributes of `buf` as `(type without flags, payload)`.
fn attrs(mut buf: &[u8]) -> io::Result<Vec<(u16, &[u8])>> {
    let mut out = Vec::new();
    while buf.len() >= 4 {
        let len = usize::from(u16::from_ne_bytes([buf[0], buf[1]]));
        let kind = u16::from_ne_bytes([buf[2], buf[3]]) & 0x3fff;
        if len < 4 || len > buf.len() {
            return Err(bad("truncated attribute"));
        }
        out.push((kind, &buf[4..len]));
        buf = &buf[len.next_multiple_of(4).min(buf.len())..];
    }
    Ok(out)
}

fn u32_of(p: &[u8]) -> Option<u32> {
    Some(u32::from_ne_bytes(p.get(..4)?.try_into().ok()?))
}

fn ip_of(p: &[u8]) -> Option<IpAddr> {
    match p.len() {
        4 => Some(Ipv4Addr::from(<[u8; 4]>::try_from(p).ok()?).into()),
        16 => Some(Ipv6Addr::from(<[u8; 16]>::try_from(p).ok()?).into()),
        _ => None,
    }
}

/// One `MDBA_MDB_ENTRY_INFO`; `None` for a row that is not an IP group.
fn entry(bridge: u32, p: &[u8], out: &mut Dump) -> io::Result<()> {
    if p.len() < ENTRY_LEN {
        return Err(bad("short br_mdb_entry"));
    }
    let port = u32_of(p).ok_or_else(|| bad("short br_mdb_entry"))?;
    let proto = u16::from_be_bytes([p[24], p[25]]);
    let group = match proto {
        ETH_P_IP => IpAddr::from(<[u8; 4]>::try_from(&p[8..12]).unwrap()),
        ETH_P_IPV6 => IpAddr::from(<[u8; 16]>::try_from(&p[8..24]).unwrap()),
        _ => {
            out.skipped_l2 += 1;
            return Ok(());
        }
    };
    let mut e = PortEntry {
        bridge,
        group,
        vid: u16::from_ne_bytes([p[6], p[7]]),
        port,
        permanent: p[4] == MDB_PERMANENT,
        mode: None,
        timer: None,
        source: None,
        sources: Vec::new(),
    };
    for (kind, v) in attrs(&p[ENTRY_LEN..])? {
        match kind {
            MDBA_MDB_EATTR_TIMER => e.timer = u32_of(v),
            MDBA_MDB_EATTR_GROUP_MODE => {
                e.mode = v.first().map(|m| {
                    if *m == MCAST_INCLUDE {
                        GroupMode::Include
                    } else {
                        GroupMode::Exclude
                    }
                });
            }
            MDBA_MDB_EATTR_SOURCE => e.source = ip_of(v),
            MDBA_MDB_EATTR_SRC_LIST => {
                for (k, s) in attrs(v)? {
                    if k != MDBA_MDB_SRCLIST_ENTRY {
                        continue;
                    }
                    let (mut addr, mut timer) = (None, None);
                    for (k, x) in attrs(s)? {
                        match k {
                            MDBA_MDB_SRCATTR_ADDRESS => addr = ip_of(x),
                            MDBA_MDB_SRCATTR_TIMER => timer = u32_of(x),
                            _ => {}
                        }
                    }
                    if let Some(addr) = addr {
                        e.sources.push(Source { addr, timer });
                    }
                }
            }
            _ => {}
        }
    }
    out.entries.push(e);
    Ok(())
}

fn message(bridge: u32, body: &[u8], out: &mut Dump) -> io::Result<()> {
    for (kind, p) in attrs(body)? {
        match kind {
            MDBA_MDB => {
                for (k, group) in attrs(p)? {
                    if k != MDBA_MDB_ENTRY {
                        continue;
                    }
                    for (k, info) in attrs(group)? {
                        if k == MDBA_MDB_ENTRY_INFO {
                            entry(bridge, info, out)?;
                        }
                    }
                }
            }
            MDBA_ROUTER => {
                for (k, r) in attrs(p)? {
                    // u32 ifindex, then nested attributes.
                    let (Some(port), true) = (u32_of(r), k == MDBA_ROUTER_PORT) else {
                        continue;
                    };
                    let permanent = attrs(&r[4..])?.iter().any(|(k, v)| {
                        *k == MDBA_ROUTER_PATTR_TYPE && v.first() == Some(&MDB_RTR_TYPE_PERM)
                    });
                    out.routers.push(RouterPort {
                        bridge,
                        port,
                        permanent,
                    });
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Adds the rows of one received buffer that belong to bridge `only`
/// (`0` = all); `true` once `NLMSG_DONE` ended the dump.
pub(crate) fn dump_part(mut buf: &[u8], only: u32, out: &mut Dump) -> io::Result<bool> {
    while buf.len() >= 16 {
        let len = u32::from_ne_bytes(buf[0..4].try_into().unwrap()) as usize;
        let kind = u16::from_ne_bytes([buf[4], buf[5]]);
        if len < 16 || len > buf.len() {
            return Err(bad("truncated netlink message"));
        }
        match kind {
            NLMSG_DONE => return Ok(true),
            NLMSG_ERROR => {
                let e = buf
                    .get(16..20)
                    .map(|b| i32::from_ne_bytes(b.try_into().unwrap()))
                    .ok_or_else(|| bad("short error message"))?;
                if e != 0 {
                    return Err(io::Error::from_raw_os_error(-e));
                }
            }
            RTM_NEWMDB | RTM_GETMDB => {
                // struct br_port_msg { u8 family; u8 pad[3]; u32 ifindex }
                let body = &buf[16..len];
                if body.len() < 8 {
                    return Err(bad("short br_port_msg"));
                }
                let bridge = u32_of(&body[4..]).unwrap();
                if only == 0 || bridge == only {
                    message(bridge, &body[8..], out)?;
                }
            }
            _ => {}
        }
        buf = &buf[len.next_multiple_of(4).min(buf.len())..];
    }
    Ok(false)
}

#[cfg(test)]
#[path = "decode_tests.rs"]
mod tests;
