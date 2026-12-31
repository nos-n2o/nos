//! Route Monitoring (RFC 7854 section 4.6) and End-of-RIB builders (#864).
//! Pure: a stored route or a received UPDATE in, BMP frames out.
//!
//! Every PDU is re-encoded with 4-byte `AS_PATH` (so the A flag stays 0,
//! section 4.2 allows reformatting), one BMP message per BGP PDU.

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use ipnet::IpNet;
use tokio_util::codec::Encoder;

use super::{frame, PeerUpInfo, Scope};
use crate::evpn::EvpnNlri;
use crate::message::{
    BgpCodec, BgpMessage, MpReachNlri, MpUnreachNlri, PathAttributes, UpdateMessage, AFI_IPV4,
    AFI_IPV6, AFI_L2VPN, SAFI_EVPN, SAFI_VPN,
};
use crate::rib::{
    EvpnRoute, FlowspecKey, FlowspecRoute, OpaqueKey, RibRoute, VpnCopy, VpnFlowCopy, VpnRoute,
};
use crate::vpn::VpnNlri;

const TYPE_ROUTE_MONITORING: u8 = 0;
/// A BGP PDU's length field sits after the 16-byte marker.
const PDU_LEN_AT: usize = 16;

pub(crate) fn afi_of(prefix: IpNet) -> u16 {
    match prefix {
        IpNet::V4(_) => AFI_IPV4,
        IpNet::V6(_) => AFI_IPV6,
    }
}

/// Whether `update` carries any route or withdrawal (a bare End-of-RIB form or an
/// attribute-only UPDATE says nothing a collector keeps).
pub fn has_routes(update: &UpdateMessage) -> bool {
    !(update.withdrawn_routes.is_empty()
        && update.nlri.is_empty()
        && update.mp_reach.is_empty()
        && update.mp_unreach.is_empty())
}

/// The path attributes of a stored route; `next_hop` is the legacy
/// `NEXT_HOP` (only meaningful with plain NLRI).
fn attributes_of(r: &RibRoute, next_hop: Ipv4Addr) -> PathAttributes {
    PathAttributes {
        origin: r.bgp_origin,
        as_path: (*r.as_path).clone(),
        next_hop,
        local_pref: Some(r.local_pref),
        med: r.med,
        originator_id: r.originator_id,
        cluster_list: r.cluster_list.to_vec(),
        communities: r.communities.clone(),
        extended_communities: r.extended_communities.clone(),
        large_communities: r.large_communities.clone(),
        ipv6_extended_communities: Vec::new(),
        pmsi: None,
        pmsi_raw: None,
        atomic_aggregate: r.atomic_aggregate,
        aggregator: r.aggregator,
        otc: r.otc,
        unknown: std::sync::Arc::default(),
    }
}

fn reach(afi: u16, safi: u8, next_hop: IpAddr) -> MpReachNlri {
    MpReachNlri {
        opaque: Vec::new(),
        labeled: Vec::new(),
        afi,
        safi,
        next_hop,
        nlri: Vec::new(),
        nlri_path_ids: Vec::new(),
        evpn: Vec::new(),
        flowspec: Vec::new(),
        flowspec_vpn: Vec::new(),
        vpn: Vec::new(),
        rtc: Vec::new(),
    }
}

fn unreach(afi: u16, safi: u8) -> MpUnreachNlri {
    MpUnreachNlri {
        opaque: Vec::new(),
        labeled: Vec::new(),
        afi,
        safi,
        withdrawn: Vec::new(),
        withdrawn_path_ids: Vec::new(),
        evpn: Vec::new(),
        flowspec: Vec::new(),
        flowspec_vpn: Vec::new(),
        vpn: Vec::new(),
        rtc: Vec::new(),
    }
}

/// The UPDATE announcing a stored EVPN route, with the attributes it was
/// received with (#2057).
pub fn evpn_to_update(r: &EvpnRoute) -> UpdateMessage {
    let mut mp = reach(AFI_L2VPN, SAFI_EVPN, r.vtep());
    mp.evpn = vec![r.nlri.clone()];
    let mut attributes = attributes_of(&r.route, Ipv4Addr::UNSPECIFIED);
    attributes
        .ipv6_extended_communities
        .clone_from(&r.ipv6_extended_communities);
    attributes.pmsi = r.pmsi.filter(|_| {
        matches!(
            r.nlri,
            EvpnNlri::InclusiveMulticast { .. } | EvpnNlri::SPmsiAd { .. }
        )
    });
    attributes.pmsi_raw.clone_from(&r.pmsi_raw);
    attributes.unknown = r.route.unknown.clone();
    UpdateMessage {
        attributes: Some(attributes),
        mp_reach: vec![mp],
        ..Default::default()
    }
}

/// The UPDATE withdrawing an EVPN route.
pub fn evpn_withdraw_to_update(n: &EvpnNlri) -> UpdateMessage {
    let mut mp = unreach(AFI_L2VPN, SAFI_EVPN);
    mp.evpn = vec![n.clone()];
    UpdateMessage {
        mp_unreach: vec![mp],
        ..Default::default()
    }
}

/// The UPDATE announcing a stored Flowspec rule (RFC 8955: no next hop).
pub fn flowspec_to_update(r: &FlowspecRoute) -> UpdateMessage {
    let (afi, safi) = crate::gr::afi_safi(r.family);
    let mut mp = reach(afi, safi, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    mp.flowspec = vec![r.nlri.clone()];
    UpdateMessage {
        attributes: Some(r.attributes.clone()),
        mp_reach: vec![mp],
        ..Default::default()
    }
}

/// The UPDATE withdrawing a Flowspec rule.
pub fn flowspec_withdraw_to_update(k: &FlowspecKey) -> UpdateMessage {
    let (afi, safi) = crate::gr::afi_safi(k.0);
    let mut mp = unreach(afi, safi);
    mp.flowspec = vec![k.1.clone()];
    UpdateMessage {
        mp_unreach: vec![mp],
        ..Default::default()
    }
}

/// The UPDATE announcing a stored VPN Flowspec rule (SAFI 134, no next hop).
pub fn vpn_flowspec_to_update((k, id): &VpnFlowCopy, r: &FlowspecRoute) -> UpdateMessage {
    let (afi, safi) = crate::gr::afi_safi(k.0);
    let mut mp = reach(afi, safi, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    mp.flowspec_vpn = vec![crate::flowspec::FlowSpecVpn {
        rd: (k.1).0,
        flow: (k.1).1.clone(),
    }];
    mp.nlri_path_ids = vec![*id];
    UpdateMessage {
        attributes: Some(r.attributes.clone()),
        mp_reach: vec![mp],
        ..Default::default()
    }
}

/// The UPDATE withdrawing a VPN Flowspec rule.
pub fn vpn_flowspec_withdraw_to_update((k, id): &VpnFlowCopy) -> UpdateMessage {
    let (afi, safi) = crate::gr::afi_safi(k.0);
    let mut mp = unreach(afi, safi);
    mp.flowspec_vpn = vec![crate::flowspec::FlowSpecVpn {
        rd: (k.1).0,
        flow: (k.1).1.clone(),
    }];
    mp.withdrawn_path_ids = vec![*id];
    UpdateMessage {
        mp_unreach: vec![mp],
        ..Default::default()
    }
}

/// The UPDATE announcing a stored VPN path (labels, RD and PE next hop kept).
/// `add_path` writes the path id (the session negotiated it for this AFI).
pub fn vpn_to_update((k, id): &VpnCopy, r: &VpnRoute, add_path: bool) -> UpdateMessage {
    let unspecified = match k.1 {
        IpNet::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpNet::V6(_) => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
    };
    let mut mp = reach(
        afi_of(k.1),
        SAFI_VPN,
        r.route.next_hop.unwrap_or(unspecified),
    );
    mp.vpn = vec![VpnNlri {
        path_id: add_path.then_some(*id),
        labels: r.labels.clone(),
        rd: k.0,
        prefix: k.1,
    }];
    UpdateMessage {
        attributes: Some(attributes_of(&r.route, Ipv4Addr::UNSPECIFIED)),
        mp_reach: vec![mp],
        ..Default::default()
    }
}

/// The UPDATE withdrawing a VPN path.
pub fn vpn_withdraw_to_update((k, id): &VpnCopy, add_path: bool) -> UpdateMessage {
    let mut mp = unreach(afi_of(k.1), SAFI_VPN);
    mp.vpn = vec![VpnNlri {
        path_id: add_path.then_some(*id),
        labels: Vec::new(),
        rd: k.0,
        prefix: k.1,
    }];
    UpdateMessage {
        mp_unreach: vec![mp],
        ..Default::default()
    }
}

/// The UPDATE announcing a labeled-unicast path (SAFI 4, RFC 8277) with its
/// label, for the Loc-RIB.
pub fn labeled_to_update(prefix: IpNet, label: u32, r: &RibRoute) -> UpdateMessage {
    let unspecified = match prefix {
        IpNet::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpNet::V6(_) => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
    };
    let mut mp = reach(
        afi_of(prefix),
        crate::message::SAFI_LABELED,
        r.next_hop.unwrap_or(unspecified),
    );
    mp.labeled = vec![crate::labeled::LabeledNlri { label, prefix }];
    UpdateMessage {
        attributes: Some(attributes_of(r, Ipv4Addr::UNSPECIFIED)),
        mp_reach: vec![mp],
        ..Default::default()
    }
}

/// The UPDATE withdrawing a labeled-unicast route.
pub fn labeled_withdraw_to_update(prefix: IpNet) -> UpdateMessage {
    let mut mp = unreach(afi_of(prefix), crate::message::SAFI_LABELED);
    mp.labeled = vec![crate::labeled::LabeledNlri { label: 0, prefix }];
    UpdateMessage {
        mp_unreach: vec![mp],
        ..Default::default()
    }
}

/// The UPDATE announcing an RT-Constraint route (RFC 4684) for the Loc-RIB.
pub fn rtc_to_update(key: crate::message::RtcNlri, r: &RibRoute) -> UpdateMessage {
    let mut mp = reach(
        AFI_IPV4,
        crate::message::SAFI_RTC,
        r.next_hop.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
    );
    mp.rtc = vec![key];
    UpdateMessage {
        attributes: Some(attributes_of(r, Ipv4Addr::UNSPECIFIED)),
        mp_reach: vec![mp],
        ..Default::default()
    }
}

/// The UPDATE withdrawing an RT-Constraint route.
pub fn rtc_withdraw_to_update(key: crate::message::RtcNlri) -> UpdateMessage {
    let mut mp = unreach(AFI_IPV4, crate::message::SAFI_RTC);
    mp.rtc = vec![key];
    UpdateMessage {
        mp_unreach: vec![mp],
        ..Default::default()
    }
}

/// The UPDATE announcing a route of an opaque family (BGP-LS) as stored.
pub fn opaque_to_update(key: &OpaqueKey, r: &RibRoute) -> UpdateMessage {
    let (afi, safi) = crate::gr::afi_safi(key.0);
    let next_hop = r.next_hop.unwrap_or(Ipv4Addr::UNSPECIFIED.into());
    let mut mp = reach(afi, safi, next_hop);
    mp.opaque = vec![key.1.clone()];
    let mut attributes = attributes_of(r, Ipv4Addr::UNSPECIFIED);
    // The BGP-LS attribute is among them.
    attributes.unknown = r.unknown.clone();
    UpdateMessage {
        attributes: Some(attributes),
        mp_reach: vec![mp],
        ..Default::default()
    }
}

/// The UPDATE withdrawing a route of an opaque family.
pub fn opaque_withdraw_to_update(key: &OpaqueKey) -> UpdateMessage {
    let (afi, safi) = crate::gr::afi_safi(key.0);
    let mut mp = unreach(afi, safi);
    mp.opaque = vec![key.1.clone()];
    UpdateMessage {
        mp_unreach: vec![mp],
        ..Default::default()
    }
}

/// The UPDATE announcing path `id` of `prefix` as stored: IPv4 in `nlri`
/// (unless its next hop is IPv6, RFC 8950), everything else in `MP_REACH_NLRI`.
/// `add_path` writes the path id (the session negotiated it for this AFI).
pub fn rib_route_to_update(prefix: IpNet, id: u32, r: &RibRoute, add_path: bool) -> UpdateMessage {
    let legacy = match (prefix, r.next_hop) {
        (IpNet::V4(p), None | Some(IpAddr::V4(_))) => Some(p),
        _ => None,
    };
    let v4_hop = match r.next_hop {
        Some(IpAddr::V4(a)) => a,
        _ => Ipv4Addr::UNSPECIFIED,
    };
    let ids = if add_path { vec![id] } else { Vec::new() };
    let attributes = Some(attributes_of(
        r,
        if legacy.is_some() {
            v4_hop
        } else {
            Ipv4Addr::UNSPECIFIED
        },
    ));
    match legacy {
        Some(p) => UpdateMessage {
            nlri: vec![p],
            nlri_path_ids: ids,
            attributes,
            ..Default::default()
        },
        None => UpdateMessage {
            attributes,
            mp_reach: vec![MpReachNlri {
                opaque: Vec::new(),
                labeled: Vec::new(),
                afi: afi_of(prefix),
                safi: 1,
                next_hop: r.next_hop.unwrap_or(match prefix {
                    IpNet::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    IpNet::V6(_) => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
                }),
                nlri: vec![prefix],
                nlri_path_ids: ids,
                evpn: Vec::new(),
                flowspec: Vec::new(),
                flowspec_vpn: Vec::new(),
                vpn: Vec::new(),
                rtc: Vec::new(),
            }],
            ..Default::default()
        },
    }
}

/// The UPDATE withdrawing path `id` of `prefix`.
pub fn rib_withdraw_to_update(prefix: IpNet, id: u32, add_path: bool) -> UpdateMessage {
    let ids = if add_path { vec![id] } else { Vec::new() };
    match prefix {
        IpNet::V4(p) => UpdateMessage {
            withdrawn_routes: vec![p],
            withdrawn_path_ids: ids,
            ..Default::default()
        },
        IpNet::V6(_) => UpdateMessage {
            mp_unreach: vec![MpUnreachNlri {
                opaque: Vec::new(),
                labeled: Vec::new(),
                afi: AFI_IPV6,
                safi: 1,
                withdrawn: vec![prefix],
                withdrawn_path_ids: ids,
                evpn: Vec::new(),
                flowspec: Vec::new(),
                flowspec_vpn: Vec::new(),
                vpn: Vec::new(),
                rtc: Vec::new(),
            }],
            ..Default::default()
        },
    }
}

fn body(scope: &Scope, p: &PeerUpInfo, fl: (bool, bool, bool), ts: Duration, pdu: &[u8]) -> Bytes {
    let mut b = BytesMut::with_capacity(42 + pdu.len());
    p.put_header(&mut b, scope, ts, fl);
    b.extend_from_slice(pdu);
    frame(TYPE_ROUTE_MONITORING, &b)
}

/// Splits a buffer of concatenated BGP PDUs.
fn split_pdus(mut rest: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    while rest.len() > PDU_LEN_AT + 2 {
        let len = usize::from(u16::from_be_bytes([rest[PDU_LEN_AT], rest[PDU_LEN_AT + 1]]));
        if len < 19 || len > rest.len() {
            break;
        }
        out.push(&rest[..len]);
        rest = &rest[len..];
    }
    out
}

/// Route Monitoring frames for `update`: one per BGP PDU the encoder needs
/// (it splits an UPDATE over the 4096-byte limit). `post` sets the L flag.
pub fn route_monitoring(
    scope: &Scope,
    p: &PeerUpInfo,
    post: bool,
    update: &UpdateMessage,
    ts: Duration,
) -> Vec<Bytes> {
    let mut codec = BgpCodec {
        add_path_afis: p.add_path_afis.clone(),
        ..Default::default()
    };
    let mut buf = BytesMut::new();
    if codec
        .encode(BgpMessage::Update(update.clone()), &mut buf)
        .is_err()
    {
        return Vec::new();
    }
    split_pdus(&buf)
        .into_iter()
        .map(|pdu| body(scope, p, (false, post, false), ts, pdu))
        .collect()
}

/// Adj-RIB-Out Route Monitoring (RFC 8671, O = 1) frames for `pdus`, the
/// concatenated BGP PDUs exactly as encoded for the wire (`post`, L = 1) or
/// for a pre-policy candidate (L = 0). `a` is the A flag of those bytes.
pub fn out_frames(
    scope: &Scope,
    p: &PeerUpInfo,
    post: bool,
    a: bool,
    pdus: &[u8],
    ts: Duration,
) -> Vec<Bytes> {
    split_pdus(pdus)
        .into_iter()
        .map(|pdu| body(scope, p, (a, post, true), ts, pdu))
        .collect()
}

/// The pre-policy Adj-RIB-Out UPDATE of `prefix` (RFC 8671 section 5.2): the
/// Loc-RIB route as stored, next hop zero (not known before export policy).
pub fn pre_out_update(prefix: IpNet, route: &RibRoute) -> UpdateMessage {
    let mut r = route.clone();
    r.next_hop = None;
    rib_route_to_update(prefix, 0, &r, false)
}

/// The pre-policy Adj-RIB-Out withdrawal of `prefix`.
pub fn pre_out_withdraw(prefix: IpNet) -> UpdateMessage {
    rib_withdraw_to_update(prefix, 0, false)
}

/// The concatenated 4-octet-AS PDUs of `update`, no ADD-PATH (pre-policy Out).
pub fn encode_plain(update: &UpdateMessage) -> Bytes {
    let mut buf = BytesMut::new();
    let _ = BgpCodec::default().encode(BgpMessage::Update(update.clone()), &mut buf);
    buf.freeze()
}

/// A per-peer End-of-RIB marker (RFC 4724 form) for `afi`/`safi`.
pub fn end_of_rib(scope: &Scope, p: &PeerUpInfo, post: bool, afi: u16, safi: u8) -> Bytes {
    let pdu = super::bgp_pdu(BgpMessage::EndOfRib { afi, safi });
    body(scope, p, (false, post, false), super::now(), &pdu)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::{Origin, Pmsi};
    use std::sync::Arc;
    use tokio_util::codec::Decoder;

    fn peer(addr: &str, add_path: &[(u16, u8)]) -> PeerUpInfo {
        PeerUpInfo {
            peer: addr.parse().unwrap(),
            asn: 65002,
            bgp_id: Ipv4Addr::new(2, 2, 2, 2),
            two_octet_as: true,
            local: "192.0.2.1".parse().unwrap(),
            local_port: 179,
            remote_port: 1,
            sent_open: Bytes::new(),
            recv_open: Bytes::new(),
            time: Duration::ZERO,
            add_path_afis: add_path.iter().copied().collect(),
            loc_rib: None,
        }
    }

    fn route(next_hop: Option<&str>) -> RibRoute {
        RibRoute {
            origin: crate::rib::RouteOrigin::Peer("192.0.2.2".parse().unwrap()),
            as_path: Arc::new(crate::as_path::AsPath::from(vec![65002, 4_200_000_000])),
            bgp_origin: Origin::Igp,
            local_pref: 150,
            med: Some(7),
            learned_via_ibgp: false,
            learned_via_confed: false,
            router_id: None,
            next_hop: next_hop.map(|a| a.parse().unwrap()),
            received_at: std::time::Instant::now(),
            originator_id: None,
            cluster_list: Arc::new(Vec::new()),
            communities: vec![0x0001_0002],
            extended_communities: Vec::new(),
            large_communities: vec![(1, 2, 3)],
            atomic_aggregate: false,
            aggregator: None,
            otc: None,
            ignored_colors: None,
            unknown: std::sync::Arc::default(),
            validation_state: nos_rpl::ValidationState::NotFound,
            aspa_state: None,
            added_hops: 0,
            received_ov: None,
            tag: None,
            carried: false,
        }
    }

    fn decode(f: &Bytes) -> UpdateMessage {
        assert_eq!((f[0], f[5]), (3, 0), "BMP v3, Route Monitoring");
        assert_eq!(
            usize::try_from(u32::from_be_bytes(f[1..5].try_into().unwrap())).unwrap(),
            f.len()
        );
        let mut b = BytesMut::from(&f[6 + 42..]);
        match BgpCodec::default().decode(&mut b).unwrap().unwrap() {
            BgpMessage::Update(u) => u,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn ipv4_announce_round_trips_with_the_l_flag() {
        let p = "10.1.0.0/16".parse().unwrap();
        let u = rib_route_to_update(p, 0, &route(Some("192.0.2.2")), false);
        let post = route_monitoring(
            &Scope::default(),
            &peer("192.0.2.2", &[]),
            true,
            &u,
            Duration::new(5, 6000),
        );
        let pre = route_monitoring(
            &Scope::default(),
            &peer("192.0.2.2", &[]),
            false,
            &u,
            Duration::ZERO,
        );
        assert_eq!((post.len(), pre.len()), (1, 1));
        let h = &post[0][6..];
        assert_eq!(h[0], 0, "global peer");
        assert_eq!(
            h[1], 0x40,
            "L set, V clear, A clear even for a 2-octet session"
        );
        assert_eq!(pre[0][7], 0, "L clear pre-policy");
        assert_eq!(&h[34..38], &5u32.to_be_bytes());
        let back = decode(&post[0]);
        assert_eq!(back.nlri, vec!["10.1.0.0/16".parse().unwrap()]);
        let a = back.attributes.unwrap();
        assert_eq!(a.as_path.flat(), [65002, 4_200_000_000]);
        assert_eq!(
            (
                a.local_pref,
                a.med,
                a.communities,
                a.large_communities,
                a.next_hop
            ),
            (
                Some(150),
                Some(7),
                vec![0x0001_0002],
                vec![(1, 2, 3)],
                Ipv4Addr::new(192, 0, 2, 2)
            )
        );
    }

    #[test]
    fn ipv6_announce_uses_mp_reach_and_the_v_flag() {
        let p: IpNet = "2001:db8:1::/48".parse().unwrap();
        let u = rib_route_to_update(p, 0, &route(Some("2001:db8::2")), false);
        let f = route_monitoring(
            &Scope::default(),
            &peer("2001:db8::2", &[]),
            true,
            &u,
            Duration::ZERO,
        );
        assert_eq!(f[0][7], 0x80 | 0x40);
        let back = decode(&f[0]);
        assert_eq!(back.nlri, Vec::<ipnet::Ipv4Net>::new());
        assert_eq!(back.mp_reach[0].nlri, vec![p]);
        assert_eq!(
            back.mp_reach[0].next_hop,
            "2001:db8::2".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn ipv4_with_an_ipv6_next_hop_goes_through_mp_reach() {
        let p: IpNet = "10.2.0.0/16".parse().unwrap();
        let u = rib_route_to_update(p, 0, &route(Some("2001:db8::2")), false);
        assert_eq!(u.nlri, Vec::<ipnet::Ipv4Net>::new());
        assert_eq!(u.mp_reach[0].afi, AFI_IPV4);
    }

    #[test]
    fn add_path_ids_follow_the_session() {
        let p: IpNet = "10.1.0.0/16".parse().unwrap();
        let info = peer("192.0.2.2", &[(AFI_IPV4, 1)]);
        let ann = rib_route_to_update(p, 7, &route(None), true);
        let mut codec = BgpCodec {
            add_path_afis: info.add_path_afis.clone(),
            ..Default::default()
        };
        let f = route_monitoring(&Scope::default(), &info, true, &ann, Duration::ZERO);
        let mut b = BytesMut::from(&f[0][6 + 42..]);
        let Some(BgpMessage::Update(back)) = codec.decode(&mut b).unwrap() else {
            panic!()
        };
        assert_eq!(back.nlri_path_ids, [7]);
        let w = rib_withdraw_to_update(p, 7, true);
        let f = route_monitoring(&Scope::default(), &info, true, &w, Duration::ZERO);
        let mut b = BytesMut::from(&f[0][6 + 42..]);
        let Some(BgpMessage::Update(back)) = codec.decode(&mut b).unwrap() else {
            panic!()
        };
        assert_eq!(
            (back.withdrawn_routes, back.withdrawn_path_ids),
            (vec!["10.1.0.0/16".parse().unwrap()], vec![7])
        );
    }

    #[test]
    fn withdraws_for_both_families() {
        let v4 = rib_withdraw_to_update("10.1.0.0/16".parse().unwrap(), 0, false);
        assert_eq!(
            decode(
                &route_monitoring(
                    &Scope::default(),
                    &peer("192.0.2.2", &[]),
                    true,
                    &v4,
                    Duration::ZERO
                )[0]
            )
            .withdrawn_routes
            .len(),
            1
        );
        let v6 = rib_withdraw_to_update("2001:db8::/32".parse().unwrap(), 0, false);
        let back = decode(
            &route_monitoring(
                &Scope::default(),
                &peer("192.0.2.2", &[]),
                true,
                &v6,
                Duration::ZERO,
            )[0],
        );
        assert_eq!(back.mp_unreach[0].withdrawn.len(), 1);
    }

    #[test]
    fn end_of_rib_forms() {
        let i = peer("192.0.2.2", &[]);
        let v4 = end_of_rib(&Scope::default(), &i, true, 1, 1);
        assert_eq!(v4[7], 0x40);
        assert_eq!(&v4[6 + 42 + 16..], &[0, 23, 2, 0, 0, 0, 0]);
        let v6 = end_of_rib(&Scope::default(), &i, false, 2, 1);
        assert_eq!(v6[7], 0);
        assert_eq!(&v6[6 + 42 + 19..], &[0, 0, 0, 6, 0x80, 15, 3, 0, 2, 1]);
    }

    #[test]
    fn has_routes_ignores_attribute_only_updates() {
        let mut u = UpdateMessage::default();
        assert!(!has_routes(&u));
        u.withdrawn_routes.push("10.0.0.0/8".parse().unwrap());
        assert!(has_routes(&u));
    }

    fn mac(last: u8) -> EvpnNlri {
        EvpnNlri::MacIp {
            rd: [0, 0, 0xfd, 0xe8, 0, 0, 0, 1],
            esi: [0; 10],
            tag: 0,
            mac: [0xaa, 0, 0, 0, 0, last],
            ip: None,
            labels: vec![10_000],
        }
    }

    fn back(u: &UpdateMessage) -> UpdateMessage {
        let f = route_monitoring(
            &Scope::default(),
            &peer("192.0.2.2", &[]),
            true,
            u,
            Duration::ZERO,
        );
        assert_eq!(f.len(), 1);
        decode(&f[0])
    }

    #[test]
    fn evpn_round_trips_with_imet_pmsi() {
        let mut m = EvpnRoute::test(mac(1), "192.0.2.9".parse().unwrap());
        m.extended_communities = vec![0x0002_fde8_0000_2710];
        m.communities = vec![0x0001_0002];
        m.local_pref = 0;
        m.originator_id = Some("1.1.1.1".parse().unwrap());
        m.cluster_list = vec!["2.2.2.2".parse().unwrap()].into();
        m.large_communities = vec![(1, 2, 3)];
        m.as_path = std::sync::Arc::new(vec![65001].into());
        let got = back(&evpn_to_update(&m));
        assert_eq!(got.mp_reach[0].evpn, vec![mac(1)]);
        assert_eq!(Some(got.mp_reach[0].next_hop), m.next_hop);
        let a = got.attributes.unwrap();
        assert_eq!(
            (
                a.extended_communities.clone(),
                a.communities.clone(),
                a.local_pref
            ),
            (
                m.extended_communities.clone(),
                m.communities.clone(),
                Some(0)
            )
        );
        // The PDU carries what was received (#2057), not IGP and an empty path.
        assert_eq!(
            (
                a.originator_id,
                a.cluster_list,
                a.large_communities,
                a.as_path
            ),
            (
                m.originator_id,
                vec!["2.2.2.2".parse().unwrap()],
                vec![(1, 2, 3)],
                (*m.as_path).clone()
            )
        );
        let origin: IpAddr = "192.0.2.9".parse().unwrap();
        let imet = EvpnRoute {
            nlri: EvpnNlri::InclusiveMulticast {
                rd: [0, 0, 0xfd, 0xe8, 0, 0, 0, 1],
                tag: 0,
                origin,
            },
            pmsi: Some(Pmsi {
                vni: 10_100,
                tunnel_ip: origin,
            }),
            ..m
        };
        let a = back(&evpn_to_update(&imet)).attributes.unwrap();
        assert_eq!(a.pmsi.map(|p| (p.vni, p.tunnel_ip)), Some((10_100, origin)));
        let w = back(&evpn_withdraw_to_update(&mac(1)));
        assert_eq!(w.mp_unreach[0].evpn, vec![mac(1)]);
    }

    #[test]
    fn flowspec_round_trips_for_both_families() {
        use crate::flowspec::{Afi, FlowSpec};
        use nos_proto::AddressFamily;
        for (family, afi, bytes) in [
            (
                AddressFamily::Ipv4Flowspec,
                Afi::V4,
                vec![5u8, 1, 24, 10, 1, 0],
            ),
            (
                AddressFamily::Ipv6Flowspec,
                Afi::V6,
                vec![7, 1, 32, 0, 0x20, 0x01, 0x0d, 0xb8],
            ),
        ] {
            let nlri = FlowSpec::decode(afi, &bytes).unwrap().0;
            let mut attributes =
                rib_route_to_update("10.0.0.0/8".parse().unwrap(), 0, &route(None), false)
                    .attributes
                    .unwrap();
            attributes.extended_communities = vec![0x8006_0000_0000_0000];
            let r = FlowspecRoute {
                family,
                nlri: nlri.clone(),
                attributes,
                learned_via_ibgp: false,
                router_id: Ipv4Addr::new(2, 2, 2, 2),
                received_at: std::time::Instant::now(),
                validity: None,
            };
            let got = back(&flowspec_to_update(&r));
            assert_eq!(got.mp_reach[0].flowspec, vec![nlri.clone()]);
            assert_eq!(
                got.attributes.unwrap().extended_communities,
                vec![0x8006_0000_0000_0000]
            );
            let w = back(&flowspec_withdraw_to_update(&(family, nlri.clone())));
            assert_eq!(w.mp_unreach[0].flowspec, vec![nlri]);
        }
    }

    #[test]
    fn vpn_round_trips_for_both_families() {
        let rd = [0, 0, 0xfd, 0xe9, 0, 0, 0, 1];
        for (prefix, hop) in [
            ("10.10.0.0/24", "192.0.2.7"),
            ("2001:db8:10::/48", "2001:db8::7"),
        ] {
            let prefix: IpNet = prefix.parse().unwrap();
            let r = VpnRoute {
                labels: vec![100],
                route: route(Some(hop)),
            };
            let got = back(&vpn_to_update(&((rd, prefix), 0), &r, false));
            assert_eq!(
                got.mp_reach[0].vpn,
                vec![VpnNlri {
                    path_id: None,
                    labels: vec![100],
                    rd,
                    prefix
                }]
            );
            assert_eq!(got.mp_reach[0].next_hop, hop.parse::<IpAddr>().unwrap());
            let a = got.attributes.unwrap();
            assert_eq!((a.local_pref, a.med), (Some(150), Some(7)));
            let w = back(&vpn_withdraw_to_update(&((rd, prefix), 0), false));
            assert_eq!(w.mp_unreach[0].vpn[0].prefix, prefix);
            // A session with Add-Path for the family carries the id (#1133).
            assert_eq!(
                vpn_to_update(&((rd, prefix), 7), &r, true).mp_reach[0].vpn[0].path_id,
                Some(7)
            );
            assert_eq!(
                vpn_withdraw_to_update(&((rd, prefix), 7), true).mp_unreach[0].vpn[0].path_id,
                Some(7)
            );
        }
    }

    #[test]
    fn an_oversize_update_becomes_several_frames() {
        let mut u = rib_route_to_update("10.0.0.0/24".parse().unwrap(), 0, &route(None), false);
        u.nlri = (0..2000u32)
            .map(|i| ipnet::Ipv4Net::new(Ipv4Addr::from(0x0a00_0000 + (i << 8)), 24).unwrap())
            .collect();
        let frames = route_monitoring(
            &Scope::default(),
            &peer("192.0.2.2", &[]),
            false,
            &u,
            Duration::ZERO,
        );
        assert!(frames.len() > 1);
        let n: usize = frames.iter().map(|f| decode(f).nlri.len()).sum();
        assert_eq!(n, 2000);
    }

    #[test]
    fn pre_out_update_zeroes_the_next_hop_and_withdraws() {
        let r = route(Some("192.0.2.9"));
        let u = pre_out_update("10.0.0.0/8".parse().unwrap(), &r);
        assert_eq!(u.attributes.unwrap().next_hop, Ipv4Addr::UNSPECIFIED);
        let u6 = pre_out_update("2001:db8::/32".parse().unwrap(), &r);
        assert_eq!(
            u6.mp_reach[0].next_hop,
            IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
        );
        let w = pre_out_withdraw("10.0.0.0/8".parse().unwrap());
        assert_eq!(w.withdrawn_routes.len(), 1);
    }

    #[test]
    fn out_frames_carry_the_wire_pdu_byte_for_byte() {
        // A 2-octet-AS session: the PDU is the 2-byte encoding, A = 1.
        let u = rib_route_to_update(
            "10.1.0.0/16".parse().unwrap(),
            0,
            &route(Some("192.0.2.2")),
            false,
        );
        let mut codec = BgpCodec {
            two_octet_as: true,
            ..Default::default()
        };
        let mut wire = BytesMut::new();
        codec.encode(BgpMessage::Update(u), &mut wire).unwrap();
        let f = out_frames(
            &Scope::default(),
            &peer("192.0.2.2", &[]),
            true,
            true,
            &wire,
            Duration::ZERO,
        );
        assert_eq!(f.len(), 1);
        assert_eq!(&f[0][6 + 42..], &wire[..]);
        assert_eq!(f[0][7], 0x10 | 0x40 | 0x20);
    }
}

#[cfg(test)]
mod loc_rib_builders {
    use super::*;
    use crate::message::{SAFI_LABELED, SAFI_RTC};
    use tokio_util::codec::Decoder;

    fn back(u: &UpdateMessage) -> UpdateMessage {
        let mut buf = BytesMut::from(&encode_plain(u)[..]);
        match BgpCodec::default().decode(&mut buf).unwrap() {
            Some(BgpMessage::Update(u)) => u,
            other => panic!("{other:?}"),
        }
    }

    fn route() -> RibRoute {
        crate::rib::LabeledPath::local(3).route
    }

    /// Labeled and RT-Constraint Loc-RIB updates survive the codec, both ways.
    #[test]
    fn labeled_and_rtc_loc_rib_updates_round_trip() {
        let p: IpNet = "2001:db8::/32".parse().unwrap();
        let mut r = route();
        r.next_hop = Some("192.0.2.1".parse().unwrap());
        let u = back(&labeled_to_update(p, 3002, &r));
        assert_eq!(
            (u.mp_reach[0].afi, u.mp_reach[0].safi),
            (AFI_IPV6, SAFI_LABELED)
        );
        assert_eq!(u.mp_reach[0].labeled[0].label, 3002);
        assert_eq!(
            u.mp_reach[0].next_hop,
            "192.0.2.1".parse::<IpAddr>().unwrap()
        );
        let w = back(&labeled_withdraw_to_update(p));
        assert_eq!(w.mp_unreach[0].labeled[0].prefix, p);
        let key = crate::message::RtcNlri {
            origin_as: 65000,
            rt: 0x0002_fde8_0000_2710,
            bits: 96,
        };
        let u = back(&rtc_to_update(key, &r));
        assert_eq!(
            (u.mp_reach[0].afi, u.mp_reach[0].safi),
            (AFI_IPV4, SAFI_RTC)
        );
        assert_eq!(u.mp_reach[0].rtc, [key]);
        assert_eq!(back(&rtc_withdraw_to_update(key)).mp_unreach[0].rtc, [key]);
    }
}
