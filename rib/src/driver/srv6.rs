//! `SRv6` (#1862, RFC 8986): the local SIDs `RibDriver::sync_srv6` installs as
//! `seg6local` routes, and the `seg6` encapsulation of a steered VPN route.

use std::net::Ipv6Addr;

use netlink_packet_core::{DefaultNla, Nla};
use netlink_packet_route::route::{RouteAddress, RouteAttribute, RouteLwEnCapType, RouteMessage};
use nos_nexthop::{local_encap, parse_local, LocalAction, NextCsid, LWTUNNEL_ENCAP_SEG6_LOCAL};
use rtnetlink::RouteMessageBuilder;

/// The protocol of every `seg6local` route: kept apart from `NOS_RTPROT`, so
/// the route dump-diff of `apply` never sees (and removes) a SID.
pub const SRV6_RTPROT: u8 = 201;

/// `RTA_ENCAP`.
const RTA_ENCAP: u16 = 22;
/// `NLA_F_NESTED`.
const NLA_F_NESTED: u16 = 0x8000;

/// What a local SID does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SidAction {
    /// `End`.
    End,
    /// `End.X` toward `next_hop` over `interface`.
    EndX {
        /// The neighbour.
        next_hop: Ipv6Addr,
        /// The link's name.
        interface: String,
    },
    /// `End.DT46` into the VRF of the table that asks.
    Dt46,
}

/// One local SID of a table, and the table whose FIB holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalSid {
    /// The SID.
    pub sid: Ipv6Addr,
    /// The prefix length of its route: 128, less for a uN and a uA, which
    /// serve every address that starts with them.
    pub prefix_len: u8,
    /// The NEXT-C-SID flavor of a uN or uA.
    pub csid: Option<NextCsid>,
    /// Its behavior.
    pub action: SidAction,
    /// The table the `seg6local` route goes in: where packets to the SID are
    /// looked up (the underlay's); `None` is the table that asks.
    pub in_table: Option<String>,
}

/// One `seg6local` route as the driver installed it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Installed {
    /// The kernel table that holds it.
    pub table_id: u32,
    /// Its destination.
    pub dst: (Ipv6Addr, u8),
    /// Its device.
    pub dev: u32,
    /// What it does.
    pub action: LocalAction,
}

/// The Linux version whose kernel knows the flavor of `action`; before it the
/// route installs without the flavor and without an error.
#[must_use]
pub fn csid_minimum_kernel(action: LocalAction) -> Option<&'static str> {
    match action {
        LocalAction::End { csid: Some(_) } => Some("6.1"),
        LocalAction::EndX { csid: Some(_), .. } => Some("6.6"),
        _ => None,
    }
}

/// The `(destination, action)` of a dumped `seg6local` route of ours.
#[must_use]
pub fn dumped(r: &RouteMessage) -> Option<((Ipv6Addr, u8), LocalAction)> {
    if u8::from(r.header.protocol) != SRV6_RTPROT {
        return None;
    }
    let mut dst = Ipv6Addr::UNSPECIFIED;
    let mut attrs = Vec::new();
    for a in &r.attributes {
        match a {
            RouteAttribute::Destination(RouteAddress::Inet6(d)) => dst = *d,
            RouteAttribute::Encap(v) => attrs.extend(v.iter().map(|n| {
                let mut value = vec![0; n.value_len()];
                n.emit_value(&mut value);
                (n.kind(), value)
            })),
            _ => {}
        }
    }
    Some((
        (dst, r.header.destination_prefix_length),
        parse_local(&attrs)?,
    ))
}

/// The `seg6local` route of `r`: `<sid>/<len> encap seg6local ... dev <dev>`.
/// A uN or uA covers a prefix the RIB can hold too (an anycast locator): its
/// metric 1 keeps the two routes apart and wins.
#[must_use]
pub fn local_route(r: &Installed) -> RouteMessage {
    let Installed {
        table_id,
        dst: (sid, len),
        dev,
        action,
    } = *r;
    let mut r = RouteMessageBuilder::<Ipv6Addr>::new()
        .destination_prefix(sid, len)
        .table_id(table_id)
        .protocol(netlink_packet_route::route::RouteProtocol::Other(
            SRV6_RTPROT,
        ))
        .output_interface(dev)
        .build();
    if len < 128 {
        r.attributes.push(RouteAttribute::Priority(1));
    }
    r.attributes
        .push(RouteAttribute::EncapType(RouteLwEnCapType::Other(
            LWTUNNEL_ENCAP_SEG6_LOCAL,
        )));
    r.attributes.push(RouteAttribute::Other(DefaultNla::new(
        RTA_ENCAP | NLA_F_NESTED,
        local_encap(action),
    )));
    r
}

/// `<sid>/128 via <gw> dev <oif>` in the main table: where the kernel looks
/// an `seg6` encapsulation's outer destination up.
#[must_use]
pub fn main_route(sid: Ipv6Addr, gw: Ipv6Addr, oif: u32) -> RouteMessage {
    RouteMessageBuilder::<Ipv6Addr>::new()
        .destination_prefix(sid, 128)
        .table_id(254)
        .protocol(netlink_packet_route::route::RouteProtocol::Other(
            SRV6_RTPROT,
        ))
        .gateway(gw)
        .output_interface(oif)
        .build()
}

#[cfg(test)]
mod tests {
    use super::*;
    use netlink_packet_core::{Emitable, Parseable};

    #[test]
    fn the_main_route_is_a_host_route_via_the_hop() {
        let r = main_route("fc00::1".parse().unwrap(), "fe80::1".parse().unwrap(), 4);
        assert_eq!(r.header.destination_prefix_length, 128);
        assert_eq!(
            r.header.protocol,
            netlink_packet_route::route::RouteProtocol::Other(201)
        );
    }

    #[test]
    fn the_route_carries_the_encap_type_and_nested_encap() {
        let r = local_route(&Installed {
            table_id: 101,
            dst: ("fc00:0:1:1::1".parse().unwrap(), 128),
            dev: 3,
            action: LocalAction::EndDt46 { table: 102 },
        });
        assert_eq!(r.header.destination_prefix_length, 128);
        assert!(!r
            .attributes
            .iter()
            .any(|a| matches!(a, RouteAttribute::Priority(_))));
        assert!(r
            .attributes
            .iter()
            .any(|a| matches!(a, RouteAttribute::EncapType(RouteLwEnCapType::Other(7)))));
        assert!(r.attributes.iter().any(|a| matches!(
            a,
            RouteAttribute::Other(n) if n.kind() == RTA_ENCAP | NLA_F_NESTED
        )));
    }

    /// The bytes the kernel would send back read as what was asked for.
    #[test]
    fn a_dumped_route_gives_the_action_with_its_flavor() {
        let csid = Some(NextCsid {
            block: 32,
            node_fn: 32,
        });
        for (len, action, kernel) in [
            (48, LocalAction::End { csid }, Some("6.1")),
            (
                64,
                LocalAction::EndX {
                    nh6: "fe80::2".parse().unwrap(),
                    oif: 3,
                    csid,
                },
                Some("6.6"),
            ),
            (128, LocalAction::End { csid: None }, None),
            (128, LocalAction::EndDt46 { table: 102 }, None),
        ] {
            let i = Installed {
                table_id: 101,
                dst: ("fc00:0:a::".parse().unwrap(), len),
                dev: 3,
                action,
            };
            let msg = local_route(&i);
            assert_eq!(
                msg.attributes.contains(&RouteAttribute::Priority(1)),
                len < 128
            );
            let mut bytes = vec![0; msg.buffer_len()];
            msg.emit(&mut bytes);
            let back = RouteMessage::parse(&bytes[..]);
            assert_eq!(dumped(&back.unwrap()), Some((i.dst, action)));
            assert_eq!(csid_minimum_kernel(action), kernel);
        }
        let foreign = main_route("fc00::1".parse().unwrap(), "fe80::1".parse().unwrap(), 4);
        assert_eq!(dumped(&foreign), None, "no seg6local encapsulation");
        assert_eq!(dumped(&RouteMessage::default()), None, "not ours");
    }
}
