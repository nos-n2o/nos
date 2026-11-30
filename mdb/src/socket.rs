//! The only I/O: one `NETLINK_ROUTE` socket per call. Blocking, so run it on
//! `spawn_blocking`.

use std::io;
use std::net::IpAddr;

use netlink_sys::{protocols::NETLINK_ROUTE, Socket, SocketAddr};

use crate::consts::{NLMSG_ERROR, RTNLGRP_MDB};

use crate::decode::{self, Dump};
use crate::encode;

/// Every group and router port of the bridge `bridge_ifindex`.
pub fn dump(bridge_ifindex: u32) -> io::Result<Dump> {
    let mut socket = Socket::new(NETLINK_ROUTE)?;
    socket.bind_auto()?;
    socket.connect(&SocketAddr::new(0, 0))?;
    socket.send(&encode::dump_request(bridge_ifindex, 1), 0)?;
    let mut out = Dump::default();
    let mut buf = Vec::with_capacity(1 << 16);
    loop {
        buf.clear();
        socket.recv(&mut buf, 0)?;
        if decode::dump_part(&buf, bridge_ifindex, &mut out)? {
            return Ok(out);
        }
    }
}

/// Adds (replacing) one remote of a VXLAN device's MDB: `(source, group)` of
/// `vxlan_ifindex` goes to the VTEP `dst` with VNI `vni` (Linux >= 6.5; an
/// older kernel answers `EOPNOTSUPP`). Blocking.
pub fn vxlan_add(
    vxlan_ifindex: u32,
    source: Option<IpAddr>,
    group: IpAddr,
    dst: IpAddr,
    vni: u32,
) -> io::Result<()> {
    request(&encode::vxlan_request(
        true,
        vxlan_ifindex,
        source,
        group,
        dst,
        vni,
        1,
    ))
}

/// Removes what [`vxlan_add`] wrote; `ENOENT` is an error the caller may ignore.
pub fn vxlan_del(
    vxlan_ifindex: u32,
    source: Option<IpAddr>,
    group: IpAddr,
    dst: IpAddr,
    vni: u32,
) -> io::Result<()> {
    request(&encode::vxlan_request(
        false,
        vxlan_ifindex,
        source,
        group,
        dst,
        vni,
        1,
    ))
}

/// Adds (replacing) a permanent port entry: `(source, group)` of the bridge
/// `bridge_ifindex` goes to its port `port_ifindex`. Blocking.
pub fn port_add(
    bridge_ifindex: u32,
    port_ifindex: u32,
    source: Option<IpAddr>,
    group: IpAddr,
) -> io::Result<()> {
    request(&encode::port_request(
        true,
        bridge_ifindex,
        port_ifindex,
        source,
        group,
        1,
    ))
}

/// Removes what [`port_add`] wrote; `ENOENT` is an error the caller may ignore.
pub fn port_del(
    bridge_ifindex: u32,
    port_ifindex: u32,
    source: Option<IpAddr>,
    group: IpAddr,
) -> io::Result<()> {
    request(&encode::port_request(
        false,
        bridge_ifindex,
        port_ifindex,
        source,
        group,
        1,
    ))
}

/// Sends one request and returns the kernel's ACK as an `io::Result`.
fn request(msg: &[u8]) -> io::Result<()> {
    let mut socket = Socket::new(NETLINK_ROUTE)?;
    socket.bind_auto()?;
    socket.connect(&SocketAddr::new(0, 0))?;
    socket.send(msg, 0)?;
    let mut buf = Vec::with_capacity(1 << 12);
    socket.recv(&mut buf, 0)?;
    ack(&buf)
}

/// The errno of an `NLMSG_ERROR` reply (`0` is the ACK).
fn ack(buf: &[u8]) -> io::Result<()> {
    let bad = || io::Error::new(io::ErrorKind::InvalidData, "short netlink reply");
    if buf.len() < 20 || u16::from_ne_bytes([buf[4], buf[5]]) != NLMSG_ERROR {
        return Err(bad());
    }
    match i32::from_ne_bytes([buf[16], buf[17], buf[18], buf[19]]) {
        0 => Ok(()),
        e => Err(io::Error::from_raw_os_error(-e)),
    }
}

/// Calls `on_change` for every MDB change notification (`RTNLGRP_MDB`) until
/// it returns `false`. Blocks: run it on its own thread. The notification's
/// content is not parsed: callers re-[`dump`].
pub fn watch(mut on_change: impl FnMut() -> bool) -> io::Result<()> {
    let mut socket = Socket::new(NETLINK_ROUTE)?;
    socket.bind_auto()?;
    socket.add_membership(RTNLGRP_MDB)?;
    let mut buf = Vec::with_capacity(1 << 14);
    loop {
        buf.clear();
        socket.recv(&mut buf, 0)?;
        if !on_change() {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ack_carries_the_errno() {
        let mut m = vec![0u8; 20];
        m[4..6].copy_from_slice(&2u16.to_ne_bytes());
        assert!(ack(&m).is_ok());
        m[16..20].copy_from_slice(&(-95i32).to_ne_bytes());
        assert_eq!(ack(&m).unwrap_err().raw_os_error(), Some(95));
        assert!(ack(&m[..8]).is_err());
    }

    /// Unprivileged: a bridge that does not exist has no groups.
    #[test]
    fn dump_of_no_bridge_is_empty() {
        let d = dump(u32::MAX).unwrap();
        assert!(d.entries.is_empty() && d.routers.is_empty());
    }
}
