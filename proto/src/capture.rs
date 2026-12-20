//! Packet capture (#1775): the structured filter of `monitor traffic` and
//! `GET /v1/capture`, and the one parser from its text form. The daemon never
//! parses untrusted text: `nos-probed` receives `CaptureTerm`s and compiles
//! them to classic BPF.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// Terms one filter may hold (joined by `and`).
pub const MAX_TERMS: usize = 8;

/// Which end of a packet a term looks at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Dir {
    /// Source or destination.
    Any,
    /// Source only.
    Src,
    /// Destination only.
    Dst,
}

/// The IP protocol of a `proto` term.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CaptureProto {
    /// TCP (6).
    Tcp,
    /// UDP (17).
    Udp,
    /// ICMP over IPv4 (1).
    Icmp,
    /// `ICMPv6` (58).
    Icmp6,
    /// OSPF (89).
    Ospf,
    /// Any other protocol number.
    Other(u8),
}

impl CaptureProto {
    /// The IP protocol number (the IPv6 next header).
    #[must_use]
    pub fn number(self) -> u8 {
        match self {
            Self::Tcp => 6,
            Self::Udp => 17,
            Self::Icmp => 1,
            Self::Icmp6 => 58,
            Self::Ospf => 89,
            Self::Other(n) => n,
        }
    }
}

/// One condition; a filter is the `and` of its terms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CaptureTerm {
    /// An IP address.
    Host {
        /// Which end.
        dir: Dir,
        /// The address.
        addr: IpAddr,
    },
    /// An IP prefix.
    Net {
        /// Which end.
        dir: Dir,
        /// The prefix address.
        addr: IpAddr,
        /// The prefix length.
        len: u8,
    },
    /// A TCP or UDP port.
    Port {
        /// Which end.
        dir: Dir,
        /// The port.
        port: u16,
    },
    /// An IP protocol.
    Proto(CaptureProto),
    /// An 802.1Q VLAN id (1 to 4094).
    Vlan(u16),
    /// A MAC address.
    Ether {
        /// Which end.
        dir: Dir,
        /// The address.
        mac: [u8; 6],
    },
}

/// One capture session, as `monitor traffic` and `GET /v1/capture` ask for it.
/// `None` takes the daemon's default; the daemon checks every value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureSpec {
    /// The `Interface` to capture on (a subinterface too).
    pub interface: String,
    /// Empty: every packet.
    pub filter: Vec<CaptureTerm>,
    /// Stop after this many packets.
    pub count: Option<u32>,
    /// Stop after this many seconds.
    pub duration_s: Option<u32>,
    /// Bytes kept per packet (the snap length).
    pub size: Option<u32>,
}

fn word<'a>(it: &mut impl Iterator<Item = &'a str>, what: &str) -> Result<&'a str, String> {
    it.next().ok_or_else(|| format!("{what} is missing"))
}

fn term<'a>(
    first: &'a str,
    it: &mut std::iter::Peekable<impl Iterator<Item = &'a str>>,
) -> Result<CaptureTerm, String> {
    let (dir, kw) = match first {
        "src" => (Dir::Src, word(it, "the word after src")?),
        "dst" => (Dir::Dst, word(it, "the word after dst")?),
        k => (Dir::Any, k),
    };
    let dirless = |what: &str| {
        if dir == Dir::Any {
            Ok(())
        } else {
            Err(format!("{what} takes no src or dst"))
        }
    };
    Ok(match kw {
        "host" => {
            let v = word(it, "host address")?;
            CaptureTerm::Host {
                dir,
                addr: v.parse().map_err(|_| format!("{v} is not an IP address"))?,
            }
        }
        "net" => {
            let v = word(it, "net prefix")?;
            let (a, l) = v.split_once('/').ok_or("net needs addr/len")?;
            let addr: IpAddr = a.parse().map_err(|_| format!("{a} is not an IP address"))?;
            let len: u8 = l.parse().map_err(|_| format!("{l} is not a length"))?;
            if len > if addr.is_ipv4() { 32 } else { 128 } {
                return Err(format!("prefix length {len} is too long"));
            }
            CaptureTerm::Net { dir, addr, len }
        }
        "port" => {
            let v = word(it, "port")?;
            CaptureTerm::Port {
                dir,
                port: v.parse().map_err(|_| format!("{v} is not a port"))?,
            }
        }
        "ether" => {
            let v = word(it, "MAC address")?;
            let mac = crate::evpn_id::parse_mac_any(&v.to_ascii_lowercase())
                .ok_or_else(|| format!("{v} is not a MAC address"))?;
            CaptureTerm::Ether { dir, mac }
        }
        "proto" => {
            dirless("proto")?;
            let v = word(it, "protocol")?;
            CaptureTerm::Proto(match v {
                "tcp" => CaptureProto::Tcp,
                "udp" => CaptureProto::Udp,
                "icmp" => CaptureProto::Icmp,
                "icmp6" => CaptureProto::Icmp6,
                "ospf" => CaptureProto::Ospf,
                n => CaptureProto::Other(n.parse().map_err(|_| format!("{n} is not a protocol"))?),
            })
        }
        "vlan" => {
            dirless("vlan")?;
            let v = word(it, "VLAN id")?;
            let id: u16 = v.parse().map_err(|_| format!("{v} is not a VLAN id"))?;
            if !(1..=4094).contains(&id) {
                return Err(format!("VLAN id {id} is outside 1..=4094"));
            }
            CaptureTerm::Vlan(id)
        }
        k => return Err(format!("unknown filter word {k}")),
    })
}

/// Parses `host A and port 179 and proto tcp`: terms of `[src|dst] host|net|port|ether
/// <value>`, `proto <name|n>` and `vlan <id>`, joined by `and`. An empty text
/// is no filter.
pub fn parse_filter(text: &str) -> Result<Vec<CaptureTerm>, String> {
    let mut it = text.split_whitespace().peekable();
    let mut out = Vec::new();
    while let Some(first) = it.next() {
        if out.len() == MAX_TERMS {
            return Err(format!("a filter has at most {MAX_TERMS} terms"));
        }
        out.push(term(first, &mut it)?);
        match it.next() {
            None => {}
            Some("and") if it.peek().is_some() => {}
            Some("and") => return Err("and needs a term after it".into()),
            Some(w) => return Err(format!("expected and, found {w}")),
        }
    }
    Ok(out)
}

/// The pcapng file header: a section header and one Ethernet interface
/// description (microsecond timestamps), little-endian.
#[must_use]
pub fn pcapng_header(snaplen: u32) -> Vec<u8> {
    let mut b = Vec::with_capacity(48);
    b.extend_from_slice(&0x0A0D_0D0Au32.to_le_bytes());
    b.extend_from_slice(&28u32.to_le_bytes());
    b.extend_from_slice(&0x1A2B_3C4Du32.to_le_bytes());
    b.extend_from_slice(&[1, 0, 0, 0]); // version 1.0
    b.extend_from_slice(&(-1i64).to_le_bytes()); // section length unknown
    b.extend_from_slice(&28u32.to_le_bytes());
    b.extend_from_slice(&1u32.to_le_bytes()); // IDB
    b.extend_from_slice(&20u32.to_le_bytes());
    b.extend_from_slice(&[1, 0, 0, 0]); // LINKTYPE_ETHERNET
    b.extend_from_slice(&snaplen.to_le_bytes());
    b.extend_from_slice(&20u32.to_le_bytes());
    b
}

/// One pcapng Enhanced Packet Block.
#[must_use]
pub fn pcapng_packet(ts_us: u64, orig_len: u32, data: &[u8]) -> Vec<u8> {
    let pad = (4 - data.len() % 4) % 4;
    let total = u32::try_from(32 + data.len() + pad).unwrap_or(u32::MAX);
    let mut b = Vec::with_capacity(total as usize);
    b.extend_from_slice(&6u32.to_le_bytes());
    b.extend_from_slice(&total.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes()); // interface 0
    b.extend_from_slice(&u32::try_from(ts_us >> 32).unwrap_or(0).to_le_bytes());
    b.extend_from_slice(
        &u32::try_from(ts_us & 0xffff_ffff)
            .unwrap_or(0)
            .to_le_bytes(),
    );
    b.extend_from_slice(&u32::try_from(data.len()).unwrap_or(0).to_le_bytes());
    b.extend_from_slice(&orig_len.to_le_bytes());
    b.extend_from_slice(data);
    b.resize(b.len() + pad, 0);
    b.extend_from_slice(&total.to_le_bytes());
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_every_term() {
        let f = parse_filter(
            "src host 192.0.2.1 and dst net 2001:db8::/32 and port 179 and proto tcp \
             and vlan 10 and ether AA:bb:cc:dd:ee:ff and proto 47",
        )
        .unwrap();
        assert_eq!(f.len(), 7);
        assert_eq!(
            f[0],
            CaptureTerm::Host {
                dir: Dir::Src,
                addr: "192.0.2.1".parse().unwrap()
            }
        );
        assert_eq!(f[3], CaptureTerm::Proto(CaptureProto::Tcp));
        assert_eq!(
            f[5],
            CaptureTerm::Ether {
                dir: Dir::Any,
                mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]
            }
        );
        assert_eq!(f[6], CaptureTerm::Proto(CaptureProto::Other(47)));
        assert_eq!(CaptureProto::Ospf.number(), 89);
        assert_eq!(CaptureProto::Icmp6.number(), 58);
        assert_eq!(parse_filter("  ").unwrap(), vec![]);
    }

    #[test]
    fn refuses_what_it_cannot_read() {
        for bad in [
            "host",
            "host nope",
            "net 10.0.0.0",
            "net 10.0.0.0/33",
            "net ::/129",
            "port 70000",
            "port 80 port 81",
            "vlan 0",
            "vlan 4095",
            "src vlan 5",
            "src proto tcp",
            "proto nope",
            "ether 1:2",
            "tcp",
            "src",
            "host 1.1.1.1 and",
        ] {
            assert!(parse_filter(bad).is_err(), "{bad}");
        }
        let many = ["port 1"; MAX_TERMS + 1].join(" and ");
        assert!(parse_filter(&many).is_err());
    }

    #[test]
    fn spec_round_trips_postcard() {
        let spec = CaptureSpec {
            interface: "eth1".into(),
            filter: parse_filter("port 179").unwrap(),
            count: Some(5),
            duration_s: None,
            size: Some(96),
        };
        let bytes = postcard::to_allocvec(&spec).unwrap();
        assert_eq!(postcard::from_bytes::<CaptureSpec>(&bytes).unwrap(), spec);
    }

    #[test]
    fn pcapng_blocks_are_aligned_and_sized() {
        let h = pcapng_header(96);
        assert_eq!(h.len(), 48);
        assert_eq!(&h[..4], &[0x0A, 0x0D, 0x0D, 0x0A]);
        let p = pcapng_packet(0x1_0000_0002, 61, &[1, 2, 3, 4, 5]);
        assert_eq!(p.len(), 40);
        assert_eq!(p.len() % 4, 0);
        assert_eq!(u32::from_le_bytes(p[4..8].try_into().unwrap()), 40);
        assert_eq!(u32::from_le_bytes(p[12..16].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(p[16..20].try_into().unwrap()), 2);
        assert_eq!(u32::from_le_bytes(p[20..24].try_into().unwrap()), 5);
        assert_eq!(u32::from_le_bytes(p[24..28].try_into().unwrap()), 61);
    }
}
