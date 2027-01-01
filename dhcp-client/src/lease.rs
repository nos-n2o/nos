//! What a server gave, checked: the DHCP server is not trusted. A lease that
//! breaks a rule here is refused as a whole; a route that does is left out.
//! Pure, the clock is an argument.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use nos_dhcp::v4::{classless_routes, Reply};
use nos_dhcp::v6_client::{Ia, Message};
use nos_proto::DhcpLeaseAddress;

/// A lifetime without an end (RFC 2131 s3.3, RFC 8415 s7.7).
pub const INFINITE: u32 = u32::MAX;
/// Shortest lifetime accepted, seconds: a shorter one is an attack or an error,
/// and would make the client send without a pause.
pub const MIN_LIFETIME: u32 = 10;
/// Shortest T1 accepted, seconds; below it T1 and T2 come from the lifetime.
pub const MIN_T1: u32 = 5;
/// Shortest and longest v4 prefix accepted.
pub const PREFIX_LEN: std::ops::RangeInclusive<u8> = 8..=32;
/// Most routes taken from option 121.
pub const MAX_ROUTES: usize = 64;
/// Most DNS and NTP servers kept of each.
pub const MAX_SERVERS: usize = 8;

/// Who gave the lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerId {
    /// Option 54.
    V4(Ipv4Addr),
    /// The DUID.
    V6(Vec<u8>),
}

impl std::fmt::Display for ServerId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServerId::V4(a) => a.fmt(f),
            ServerId::V6(d) => d.iter().try_for_each(|b| write!(f, "{b:02x}")),
        }
    }
}

/// A lease in use. Every instant is `None` for "never".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    /// The address with its prefix length (128 for v6: the on-link prefix comes
    /// from Router Advertisements).
    pub address: IpNet,
    /// `None`: held from before a restart and not confirmed yet, so its routes
    /// and servers are not known.
    pub server: Option<ServerId>,
    /// When the address must go.
    pub valid_until: Option<Instant>,
    /// When the address is deprecated.
    pub preferred_until: Option<Instant>,
    /// T1.
    pub renew_at: Option<Instant>,
    /// T2.
    pub rebind_at: Option<Instant>,
    /// Option 121, or the default route of option 3.
    pub routes: Vec<(Ipv4Net, Ipv4Addr)>,
    /// Routes of the lease that were left out.
    pub routes_refused: usize,
    /// DNS servers.
    pub dns: Vec<IpAddr>,
    /// NTP servers.
    pub ntp: Vec<IpAddr>,
}

fn after(now: Instant, secs: u32) -> Option<Instant> {
    (secs != INFINITE).then(|| now + Duration::from_secs(u64::from(secs)))
}

/// Whole seconds from `now` to `at`: 0 when past, `INFINITE` for "never".
pub fn secs_until(now: Instant, at: Option<Instant>) -> u32 {
    at.map_or(INFINITE, |t| {
        let s = t.saturating_duration_since(now).as_secs();
        u32::try_from(s).unwrap_or(INFINITE).min(INFINITE - 1)
    })
}

impl Lease {
    /// An address that outlived the last client process: what is left of its
    /// lifetimes is all that is known.
    pub fn held(a: &DhcpLeaseAddress, now: Instant) -> Self {
        Self {
            address: a.address,
            server: None,
            valid_until: after(now, a.valid_secs),
            preferred_until: after(now, a.preferred_secs),
            renew_at: None,
            rebind_at: None,
            routes: Vec::new(),
            routes_refused: 0,
            dns: Vec::new(),
            ntp: Vec::new(),
        }
    }

    /// The address as `nos-interfaced` takes it.
    pub fn to_wire(&self, now: Instant) -> DhcpLeaseAddress {
        DhcpLeaseAddress {
            address: self.address,
            valid_secs: secs_until(now, self.valid_until),
            preferred_secs: secs_until(now, self.preferred_until),
        }
    }
}

/// T1 and T2 as the server gave them when they are in order and not too
/// short, else 50 % and `t2_percent` of `life`.
fn timers(life: u32, t1: Option<u32>, t2: Option<u32>, t2_percent: u64) -> (u32, u32) {
    if let (Some(t1), Some(t2)) = (t1, t2)
        && (MIN_T1..=t2).contains(&t1)
        && t2 <= life
    {
        return (t1, t2);
    }
    if life == INFINITE {
        return (INFINITE, INFINITE);
    }
    let part = |p: u64| u32::try_from(u64::from(life) * p / 100).unwrap_or(life);
    (part(50), part(t2_percent))
}

/// A v4 address a host may have or talk to.
pub fn unicast4(a: Ipv4Addr) -> bool {
    let [o, ..] = a.octets();
    !(o == 0 || o >= 224 || a.is_loopback() || a.is_link_local())
}

/// A global or unique-local v6 address. `::/16` holds only special addresses
/// (unspecified, loopback, v4-mapped).
pub fn unicast6(a: Ipv6Addr) -> bool {
    nos_dhcp::v6::is_global(&a) && a.segments()[0] != 0
}

/// The prefix length of a contiguous mask.
fn prefix_len(mask: Ipv4Addr) -> Option<u8> {
    let bits = u32::from(mask);
    (bits.leading_ones() + bits.trailing_zeros() == 32)
        .then(|| u8::try_from(bits.leading_ones()).ok())
        .flatten()
}

/// Checks an OFFER or an ACK.
pub fn from_v4(r: &Reply, now: Instant) -> Result<Lease, &'static str> {
    let server = r
        .server_id
        .filter(|s| unicast4(*s))
        .ok_or("no usable server id")?;
    let len = r
        .subnet_mask
        .and_then(prefix_len)
        .filter(|l| PREFIX_LEN.contains(l))
        .ok_or("no usable subnet mask")?;
    let net = Ipv4Net::new(r.yiaddr, len).map_err(|_| "no usable subnet mask")?;
    let edge = len < 31 && (r.yiaddr == net.network() || r.yiaddr == net.broadcast());
    if !unicast4(r.yiaddr) || edge {
        return Err("the address is not a host address");
    }
    let life = r.lease_secs.ok_or("no lease time")?;
    if life < MIN_LIFETIME {
        return Err("the lease time is too short");
    }
    let (t1, t2) = timers(life, r.renew_secs, r.rebind_secs, 87);
    let (routes, routes_refused) = routes(r, net)?;
    let servers = |v: &[Ipv4Addr]| -> Vec<IpAddr> {
        let ok = v.iter().filter(|a| unicast4(**a));
        ok.take(MAX_SERVERS).map(|a| IpAddr::V4(*a)).collect()
    };
    Ok(Lease {
        address: net.into(),
        server: Some(ServerId::V4(server)),
        valid_until: after(now, life),
        preferred_until: after(now, life),
        renew_at: after(now, t1),
        rebind_at: after(now, t2),
        routes,
        routes_refused,
        dns: servers(&r.dns),
        ntp: servers(&r.ntp),
    })
}

/// The routes of the lease and how many were left out. With option 121 the
/// routers of option 3 are ignored (RFC 3442). A router must be another host on
/// the subnet of the lease.
fn routes(r: &Reply, net: Ipv4Net) -> Result<(Vec<(Ipv4Net, Ipv4Addr)>, usize), &'static str> {
    let wanted = match &r.classless {
        Some(raw) => classless_routes(raw).ok_or("option 121 is malformed")?,
        None => {
            let first = r.routers.first();
            first
                .map(|g| (Ipv4Addr::UNSPECIFIED, 0, *g))
                .into_iter()
                .collect()
        }
    };
    let mut out: Vec<(Ipv4Net, Ipv4Addr)> = Vec::new();
    let all = wanted.len();
    for (dst, len, router) in wanted {
        let Ok(dst) = Ipv4Net::new(dst, len) else {
            continue;
        };
        let dst_ok = len == 0 || (len >= *PREFIX_LEN.start() && unicast4(dst.addr()));
        let router_ok = unicast4(router) && net.contains(&router) && router != net.addr();
        let new = !out.iter().any(|(p, _)| *p == dst);
        if dst_ok && router_ok && new && out.len() < MAX_ROUTES {
            out.push((dst, router));
        }
    }
    let refused = all - out.len();
    Ok((out, refused))
}

/// Checks the association of an Advertise or a Reply: the first usable
/// address of it.
pub fn from_v6(m: &Message, ia: &Ia, now: Instant) -> Result<Lease, &'static str> {
    let server = m.server_id.clone().ok_or("no server id")?;
    if ia.t1 > ia.t2 && ia.t2 != 0 {
        return Err("T1 is after T2");
    }
    let a = ia
        .addresses
        .iter()
        .find(|a| unicast6(a.address) && a.valid >= MIN_LIFETIME && a.preferred <= a.valid)
        .ok_or("no usable address")?;
    let base = if a.preferred < MIN_LIFETIME {
        a.valid
    } else {
        a.preferred
    };
    let (t1, t2) = timers(base, Some(ia.t1), Some(ia.t2), 80);
    let servers = |v: &[Ipv6Addr]| -> Vec<IpAddr> {
        let ok = v.iter().filter(|a| unicast6(**a));
        ok.take(MAX_SERVERS).map(|a| IpAddr::V6(*a)).collect()
    };
    Ok(Lease {
        address: Ipv6Net::from(a.address).into(),
        server: Some(ServerId::V6(server)),
        valid_until: after(now, a.valid),
        preferred_until: after(now, a.preferred),
        renew_at: after(now, t1),
        rebind_at: after(now, t2),
        routes: Vec::new(),
        routes_refused: 0,
        dns: servers(&m.dns),
        ntp: servers(&m.ntp),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_dhcp::v4::encode_classless;
    use nos_dhcp::v6_client::IaAddr;

    fn ip(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    fn reply() -> Reply {
        Reply {
            yiaddr: ip("10.0.0.50"),
            server_id: Some(ip("10.0.0.1")),
            subnet_mask: Some(ip("255.255.255.0")),
            routers: vec![ip("10.0.0.1"), ip("10.0.0.2")],
            lease_secs: Some(100),
            ..Reply::default()
        }
    }

    fn secs(now: Instant, at: Option<Instant>) -> u32 {
        secs_until(now, at)
    }

    #[test]
    fn t1_and_t2_come_from_the_server_when_they_make_sense() {
        let now = Instant::now();
        for (life, t1, t2, want) in [
            (100, None, None, (50, 87)),
            (100, Some(20), Some(40), (20, 40)),
            (100, Some(20), None, (50, 87)),
            (100, Some(60), Some(40), (50, 87)),
            (100, Some(20), Some(101), (50, 87)),
            (100, Some(0), Some(0), (50, 87)),
            (100, Some(MIN_T1 - 1), Some(40), (50, 87)),
            (INFINITE, None, None, (INFINITE, INFINITE)),
            (INFINITE, Some(20), Some(40), (20, 40)),
        ] {
            let r = Reply {
                lease_secs: Some(life),
                renew_secs: t1,
                rebind_secs: t2,
                ..reply()
            };
            let l = from_v4(&r, now).unwrap();
            let got = (secs(now, l.renew_at), secs(now, l.rebind_at));
            assert_eq!(got, want, "{life} {t1:?} {t2:?}");
            assert_eq!(secs(now, l.valid_until), life);
        }
    }

    #[test]
    fn a_hostile_v4_lease_is_refused() {
        let now = Instant::now();
        type Set = fn(&mut Reply);
        let bad: [(&str, Set); 17] = [
            ("unspecified", |r| r.yiaddr = ip("0.0.0.0")),
            ("this network", |r| r.yiaddr = ip("0.1.2.3")),
            ("loopback", |r| r.yiaddr = ip("127.0.0.5")),
            ("multicast", |r| r.yiaddr = ip("224.0.0.5")),
            ("reserved", |r| r.yiaddr = ip("250.0.0.5")),
            ("broadcast", |r| r.yiaddr = ip("255.255.255.255")),
            ("link-local", |r| r.yiaddr = ip("169.254.1.1")),
            ("subnet address", |r| r.yiaddr = ip("10.0.0.0")),
            ("subnet broadcast", |r| r.yiaddr = ip("10.0.0.255")),
            ("no mask", |r| r.subnet_mask = None),
            ("mask 0", |r| r.subnet_mask = Some(ip("0.0.0.0"))),
            ("mask /7", |r| r.subnet_mask = Some(ip("254.0.0.0"))),
            ("mask with a hole", |r| {
                r.subnet_mask = Some(ip("255.0.255.0"));
            }),
            ("no time", |r| r.lease_secs = None),
            ("zero time", |r| r.lease_secs = Some(0)),
            ("no server", |r| r.server_id = None),
            ("bad option 121", |r| r.classless = Some(vec![33])),
        ];
        assert!(from_v4(&reply(), now).is_ok());
        for (name, set) in bad {
            let mut r = reply();
            set(&mut r);
            assert!(from_v4(&r, now).is_err(), "{name}");
        }
        for mask in ["255.0.0.0", "255.255.255.254", "255.255.255.255"] {
            let r = Reply {
                subnet_mask: Some(ip(mask)),
                ..reply()
            };
            assert!(from_v4(&r, now).is_ok(), "{mask}");
        }
    }

    #[test]
    fn option_121_replaces_option_3_and_bad_routes_are_left_out() {
        let now = Instant::now();
        let l = from_v4(&reply(), now).unwrap();
        let default: Ipv4Net = "0.0.0.0/0".parse().unwrap();
        assert_eq!(l.routes, vec![(default, ip("10.0.0.1"))]);
        // A router outside the subnet, or the leased address itself.
        for g in ["192.168.0.1", "10.0.0.50", "0.0.0.0"] {
            let r = Reply {
                routers: vec![ip(g)],
                ..reply()
            };
            let l = from_v4(&r, now).unwrap();
            assert_eq!((l.routes.len(), l.routes_refused), (0, 1), "{g}");
        }
        let any = ip("0.0.0.0");
        let r = Reply {
            classless: Some(encode_classless(&[
                (ip("192.0.2.0"), 24, ip("10.0.0.2")),
                (ip("192.0.2.0"), 24, ip("10.0.0.3")), // again
                (ip("198.51.100.0"), 24, any),         // on-link
                (ip("198.51.100.0"), 24, ip("172.16.0.1")), // not on the link
                (ip("127.0.0.0"), 8, ip("10.0.0.2")),
                (ip("224.0.0.0"), 8, ip("10.0.0.2")),
                (ip("128.0.0.0"), 1, ip("10.0.0.2")),
            ])),
            ..reply()
        };
        let l = from_v4(&r, now).unwrap();
        assert_eq!(
            l.routes,
            vec![("192.0.2.0/24".parse().unwrap(), ip("10.0.0.2"))]
        );
        assert_eq!(l.routes_refused, 6);
        // The number of routes is bounded.
        let many: Vec<_> = (0..=MAX_ROUTES)
            .map(|i| {
                let i = u8::try_from(i).unwrap();
                (Ipv4Addr::new(192, 0, i, 0), 24, ip("10.0.0.2"))
            })
            .collect();
        let r = Reply {
            classless: Some(encode_classless(&many)),
            ..reply()
        };
        let l = from_v4(&r, now).unwrap();
        assert_eq!((l.routes.len(), l.routes_refused), (MAX_ROUTES, 1));
    }

    #[test]
    fn servers_are_filtered_and_bounded() {
        let mut dns = vec![ip("0.0.0.0"), ip("127.0.0.1")];
        dns.extend((1..20).map(|i| Ipv4Addr::new(10, 0, 0, i)));
        let l = from_v4(&Reply { dns, ..reply() }, Instant::now()).unwrap();
        assert_eq!(l.dns.len(), MAX_SERVERS);
        assert_eq!(l.dns[0], IpAddr::V4(ip("10.0.0.1")));
    }

    fn v6(address: &str, preferred: u32, valid: u32, t1: u32, t2: u32) -> (Message, Ia) {
        let ia = Ia {
            t1,
            t2,
            addresses: vec![IaAddr {
                address: address.parse().unwrap(),
                preferred,
                valid,
            }],
            ..Ia::default()
        };
        let m = Message {
            server_id: Some(vec![1, 0xab]),
            dns: vec!["fe80::1".parse().unwrap(), "2001:db8::53".parse().unwrap()],
            ..Message::default()
        };
        (m, ia)
    }

    #[test]
    fn a_v6_lease_is_a_host_address_with_sane_times() {
        let now = Instant::now();
        let get = |(m, ia): (Message, Ia)| from_v6(&m, &ia, now);
        let l = get(v6("2001:db8::5", 50, 100, 20, 30)).unwrap();
        assert_eq!(l.address.to_string(), "2001:db8::5/128");
        assert_eq!(l.server.as_ref().unwrap().to_string(), "01ab");
        assert_eq!(l.dns.len(), 1, "a link-local server is left out");
        let t = |l: &Lease| (secs(now, l.renew_at), secs(now, l.rebind_at));
        assert_eq!(t(&l), (20, 30));
        // 0 leaves the times to the client; a deprecated address counts on
        // its valid lifetime.
        let l = get(v6("2001:db8::5", 50, 100, 0, 0)).unwrap();
        assert_eq!(t(&l), (25, 40));
        let l = get(v6("2001:db8::5", 0, 100, 0, 0)).unwrap();
        assert_eq!(t(&l), (50, 80));
        for (a, pref, valid, t1, t2) in [
            ("::", 50, 100, 0, 0),
            ("::1", 50, 100, 0, 0),
            ("fe80::1", 50, 100, 0, 0),
            ("ff02::1", 50, 100, 0, 0),
            ("::ffff:10.0.0.1", 50, 100, 0, 0),
            ("2001:db8::5", 101, 100, 0, 0),
            ("2001:db8::5", 5, 9, 0, 0),
            ("2001:db8::5", 50, 100, 40, 30),
        ] {
            assert!(get(v6(a, pref, valid, t1, t2)).is_err(), "{a} {pref}");
        }
        let (mut m, ia) = v6("2001:db8::5", 50, 100, 0, 0);
        m.server_id = None;
        assert!(from_v6(&m, &ia, now).is_err());
    }

    #[test]
    fn remaining_seconds_go_to_interfaced() {
        let now = Instant::now();
        let a = DhcpLeaseAddress {
            address: "10.0.0.5/24".parse().unwrap(),
            valid_secs: 30,
            preferred_secs: INFINITE,
        };
        let l = Lease::held(&a, now);
        assert!(l.server.is_none());
        assert_eq!(l.to_wire(now), a);
        let w = l.to_wire(now + Duration::from_secs(12));
        assert_eq!((w.valid_secs, w.preferred_secs), (18, INFINITE));
        assert_eq!(l.to_wire(now + Duration::from_secs(40)).valid_secs, 0);
    }
}
