//! The only I/O: one `NETLINK_ROUTE` socket per call. Blocking, so run it on
//! `spawn_blocking`.

use std::io;

use netlink_sys::{protocols::NETLINK_ROUTE, Socket, SocketAddr};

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

#[cfg(test)]
mod tests {
    use super::*;

    /// Unprivileged: a bridge that does not exist has no groups.
    #[test]
    fn dump_of_no_bridge_is_empty() {
        let d = dump(u32::MAX).unwrap();
        assert!(d.entries.is_empty() && d.routers.is_empty());
    }
}
