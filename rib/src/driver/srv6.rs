//! `SRv6` (#1862, RFC 8986): the local SIDs `RibDriver::sync_srv6` installs as
//! `seg6local` routes, and the `seg6` encapsulation of a steered VPN route.

use std::net::Ipv6Addr;

use netlink_packet_core::DefaultNla;
use netlink_packet_route::route::{RouteAttribute, RouteLwEnCapType, RouteMessage};
use nos_nexthop::{local_encap, LocalAction, LWTUNNEL_ENCAP_SEG6_LOCAL};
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
    /// Its behavior.
    pub action: SidAction,
    /// The table the `seg6local` route goes in: where packets to the SID are
    /// looked up (the underlay's); `None` is the table that asks.
    pub in_table: Option<String>,
}

/// The `seg6local` route of `sid`: `<sid>/128 encap seg6local ... dev <dev>`.
#[must_use]
pub fn local_route(sid: Ipv6Addr, table_id: u32, dev: u32, action: LocalAction) -> RouteMessage {
    let mut r = RouteMessageBuilder::<Ipv6Addr>::new()
        .destination_prefix(sid, 128)
        .table_id(table_id)
        .protocol(netlink_packet_route::route::RouteProtocol::Other(
            SRV6_RTPROT,
        ))
        .output_interface(dev)
        .build();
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
        let r = local_route(
            "fc00:0:1:1::1".parse().unwrap(),
            101,
            3,
            LocalAction::EndDt46 { table: 102 },
        );
        assert_eq!(r.header.destination_prefix_length, 128);
        assert!(r
            .attributes
            .iter()
            .any(|a| matches!(a, RouteAttribute::EncapType(RouteLwEnCapType::Other(7)))));
        assert!(r.attributes.iter().any(|a| matches!(
            a,
            RouteAttribute::Other(n) if netlink_packet_core::Nla::kind(n) == RTA_ENCAP | NLA_F_NESTED
        )));
    }
}
