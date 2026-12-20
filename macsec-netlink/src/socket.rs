//! The only I/O: one `NETLINK_GENERIC` socket per call. Blocking.

use std::io;

use netlink_sys::{protocols::NETLINK_GENERIC, Socket, SocketAddr};

use crate::decode::{self, Secy};
use crate::encode::{
    self, CMD_ADD_RXSC, CMD_DEL_RXSA, CMD_DEL_RXSC, CMD_DEL_TXSA, CMD_UPD_RXSA, CMD_UPD_TXSA,
};
use crate::SaSpec;

fn open() -> io::Result<Socket> {
    let mut socket = Socket::new(NETLINK_GENERIC)?;
    socket.bind_auto()?;
    socket.connect(&SocketAddr::new(0, 0))?;
    Ok(socket)
}

/// A resolved `macsec` family; each command opens its own socket.
#[derive(Debug, Clone, Copy)]
pub struct Macsec {
    family: u16,
}

impl Macsec {
    /// Resolves the family; `ENOENT` while the kernel module is not loaded.
    pub fn open() -> io::Result<Self> {
        let socket = open()?;
        socket.send(&encode::family_request(1), 0)?;
        let mut reply = Vec::with_capacity(4096);
        socket.recv(&mut reply, 0)?;
        Ok(Self {
            family: decode::family_id(&reply)?,
        })
    }

    fn run(msg: &[u8]) -> io::Result<()> {
        let socket = open()?;
        socket.send(msg, 0)?;
        let mut reply = Vec::with_capacity(4096);
        socket.recv(&mut reply, 0)?;
        decode::ack(&reply)
    }

    /// Adds a receive channel for the peer `sci`.
    pub fn add_rx_sc(&self, ifindex: u32, sci: [u8; 8]) -> io::Result<()> {
        Self::run(&encode::rx_sc(CMD_ADD_RXSC, self.family, ifindex, sci, 1))
    }

    /// Deletes a receive channel and its associations.
    pub fn del_rx_sc(&self, ifindex: u32, sci: [u8; 8]) -> io::Result<()> {
        Self::run(&encode::rx_sc(CMD_DEL_RXSC, self.family, ifindex, sci, 1))
    }

    /// Adds a transmit association.
    pub fn add_tx_sa(&self, ifindex: u32, sa: &SaSpec) -> io::Result<()> {
        Self::run(&encode::add_tx_sa(self.family, ifindex, sa, 1))
    }

    /// Activates or deactivates a transmit association.
    pub fn upd_tx_sa(&self, ifindex: u32, an: u8, active: bool) -> io::Result<()> {
        Self::run(&encode::sa_cmd(
            CMD_UPD_TXSA,
            self.family,
            ifindex,
            None,
            an,
            Some(active),
            1,
        ))
    }

    /// Deletes a transmit association.
    pub fn del_tx_sa(&self, ifindex: u32, an: u8) -> io::Result<()> {
        Self::run(&encode::sa_cmd(
            CMD_DEL_TXSA,
            self.family,
            ifindex,
            None,
            an,
            None,
            1,
        ))
    }

    /// Adds a receive association under `sci`.
    pub fn add_rx_sa(&self, ifindex: u32, sci: [u8; 8], sa: &SaSpec) -> io::Result<()> {
        Self::run(&encode::add_rx_sa(self.family, ifindex, sci, sa, 1))
    }

    /// Activates or deactivates a receive association.
    pub fn upd_rx_sa(&self, ifindex: u32, sci: [u8; 8], an: u8, active: bool) -> io::Result<()> {
        Self::run(&encode::sa_cmd(
            CMD_UPD_RXSA,
            self.family,
            ifindex,
            Some(sci),
            an,
            Some(active),
            1,
        ))
    }

    /// Deletes a receive association.
    pub fn del_rx_sa(&self, ifindex: u32, sci: [u8; 8], an: u8) -> io::Result<()> {
        Self::run(&encode::sa_cmd(
            CMD_DEL_RXSA,
            self.family,
            ifindex,
            Some(sci),
            an,
            None,
            1,
        ))
    }

    /// Every MACsec device with its channels, associations and counters.
    pub fn dump(&self) -> io::Result<Vec<Secy>> {
        let socket = open()?;
        socket.send(&encode::dump_request(self.family, 1), 0)?;
        let mut out = Vec::new();
        let mut buf = Vec::with_capacity(1 << 16);
        loop {
            buf.clear();
            socket.recv(&mut buf, 0)?;
            if decode::dump_part(&buf, &mut out)? {
                return Ok(out);
            }
        }
    }
}
