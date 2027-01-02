//! `nos-mrouted`'s IPC protocol (#1827, #1830): backs `show ip|ipv6 mroute`,
//! `show ip igmp ...`, `show ipv6 mld ...`, `show ip|ipv6 pim ...` and the
//! REST `GET /v1/mroute`, `/v1/multicast/...`, `/v1/pim/...`. A one-shot
//! request/event pair framed by `IpcCodec` over a Unix socket resolved
//! through the watchdog broker (`ServiceRef::Mrouted`), like `udld`.

use std::net::IpAddr;

use ipnet::IpNet;
use nos_proto_derive::View;
use serde::{Deserialize, Serialize};

/// The kind of one multicast route.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MrouteKind {
    /// Source-specific `(S,G)` state.
    Sg,
    /// Shared-tree `(*,G)` state (PIM-SM, toward the RP).
    StarG,
}

/// One multicast route (`(S,G)` installed in the kernel, or `(*,G)` daemon
/// state expanded into `(S,G)` entries on demand).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, View)]
pub struct MrouteEntry {
    /// Routing table name.
    #[view(brief, sort)]
    pub table: String,
    /// Source; `None` for `(*,G)`.
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    #[view(brief)]
    pub source: Option<IpAddr>,
    /// Group.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[view(brief)]
    pub group: IpAddr,
    /// `(S,G)` or `(*,G)`.
    #[view(brief, text)]
    pub kind: MrouteKind,
    /// Incoming interface; `None` while the RPF is unresolved.
    #[view(brief)]
    pub iif: Option<String>,
    /// Outgoing interfaces.
    #[view(brief, text)]
    pub oifs: Vec<String>,
    /// The RP of the group (PIM-SM), if any.
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    #[view(unit = text)]
    pub rp: Option<IpAddr>,
    /// RPF neighbor toward the source (or the RP for `(*,G)`).
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    #[view(unit = text)]
    pub rpf_neighbor: Option<IpAddr>,
    /// SPT bit: `(S,G)` traffic arrives on the source tree.
    #[view(unit = bool)]
    pub spt: bool,
    /// Register state of a DR toward the RP: `join`, `prune`, `join-pending`
    /// or `none`.
    #[view(unit = text)]
    pub register: String,
    /// Packets forwarded (kernel counter).
    #[view(brief, unit = count)]
    pub packets: u64,
    /// Bytes forwarded (kernel counter).
    #[view(unit = bytes)]
    pub bytes: u64,
    /// Packets that arrived on a wrong interface.
    #[view(unit = count)]
    pub wrong_if: u64,
    /// Seconds since the entry was created.
    #[view(unit = secs)]
    pub uptime_secs: u64,
}

/// IGMP/MLD filter mode of a group (RFC 3376 section 6.2.1).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FilterMode {
    /// Only the listed sources are wanted.
    Include,
    /// Every source but the listed ones is wanted.
    Exclude,
}

/// One group joined on one interface (IGMP or MLD).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, View)]
pub struct MembershipEntry {
    /// Routing table name.
    #[view(brief, sort)]
    pub table: String,
    /// Kernel device.
    #[view(brief)]
    pub interface: String,
    /// Group.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[view(brief)]
    pub group: IpAddr,
    /// Filter mode.
    #[view(brief, text)]
    pub mode: FilterMode,
    /// Sources (`include`: wanted, `exclude`: not wanted).
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    #[view(brief, text)]
    pub sources: Vec<IpAddr>,
    /// Compatibility version in force (IGMP 1-3, MLD 1-2).
    #[view(brief, unit = count)]
    pub version: u8,
    /// Last host that reported.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[view(unit = text)]
    pub last_reporter: IpAddr,
    /// Seconds until the group times out (0 in `include` mode: per source).
    #[view(brief, unit = secs)]
    pub expires_secs: u64,
}

/// Multicast state of one link and family.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, View)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "each bool is an independent show column"
)]
pub struct MulticastInterfaceState {
    /// Routing table name.
    #[view(brief, sort)]
    pub table: String,
    /// Kernel device.
    #[view(brief)]
    pub interface: String,
    /// `true` for IPv6 (MLD, `PIMv6`).
    #[view(brief, unit = bool)]
    pub ipv6: bool,
    /// Kernel VIF (MIF) index.
    #[view(unit = count)]
    pub vif: u16,
    /// IGMP/MLD runs on the link.
    #[view(brief, unit = bool)]
    pub membership: bool,
    /// Query version.
    #[view(brief, unit = count)]
    pub version: u8,
    /// This router is the querier.
    #[view(brief, unit = bool)]
    pub querier: bool,
    /// Querier address (ours or another router's).
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    #[view(unit = text)]
    pub querier_address: Option<IpAddr>,
    /// PIM runs on the link.
    #[view(brief, unit = bool)]
    pub pim: bool,
    /// The elected PIM DR.
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    #[view(brief)]
    pub dr: Option<IpAddr>,
    /// This router is the DR.
    #[view(unit = bool)]
    pub is_dr: bool,
    /// PIM neighbors on the link.
    #[view(brief, unit = count)]
    pub neighbors: u32,
    /// Groups joined on the link.
    #[view(unit = count)]
    pub groups: u32,
    /// IGMPv2/MLDv1 reports or `(*,G)` joins ignored in an SSM range.
    #[view(unit = count)]
    pub ssm_ignored: u64,
}

/// One PIM neighbor.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, View)]
pub struct PimNeighborEntry {
    /// Routing table name.
    #[view(brief, sort)]
    pub table: String,
    /// Kernel device.
    #[view(brief)]
    pub interface: String,
    /// Neighbor address (link-local for IPv6).
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[view(brief)]
    pub address: IpAddr,
    /// DR priority it advertises (`None`: it sent no DR priority option).
    #[view(brief)]
    pub dr_priority: Option<u32>,
    /// Generation ID it advertises.
    #[view(unit = text)]
    pub generation_id: Option<u32>,
    /// It is the DR of the link.
    #[view(brief, unit = bool)]
    pub dr: bool,
    /// Seconds since it was first heard.
    #[view(brief, unit = secs)]
    pub uptime_secs: u64,
    /// Seconds until it expires.
    #[view(brief, unit = secs)]
    pub expires_secs: u64,
}

/// Where an RP mapping comes from.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RpSource {
    /// Configured `rp`.
    Static,
    /// Learned from the BSR (RFC 5059).
    Bsr,
}

/// One entry of the RP-Set.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, View)]
pub struct PimRpEntry {
    /// Routing table name.
    #[view(brief, sort)]
    pub table: String,
    /// Group range.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[cfg_attr(feature = "arbitrary", arbitrary(with = crate::arbitrary_support::ip_net))]
    #[view(brief, text)]
    pub groups: IpNet,
    /// RP address.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[view(brief)]
    pub rp: IpAddr,
    /// RP priority (lower preferred; 0 for a static RP).
    #[view(brief, unit = count)]
    pub priority: u8,
    /// Where the mapping comes from.
    #[view(brief, text)]
    pub source: RpSource,
    /// A static `override` entry.
    #[view(unit = bool)]
    pub r#override: bool,
    /// Seconds until a BSR-learned entry expires (0 for static).
    #[view(brief, unit = secs)]
    pub expires_secs: u64,
    /// This router's own address in the Anycast-RP set (RFC 4610) of `rp`;
    /// `None` when it is not one of the set.
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    #[view(unit = text)]
    pub anycast_self: Option<IpAddr>,
    /// The other routers of that set.
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    #[view(brief, text)]
    pub anycast_peers: Vec<IpAddr>,
}

/// The RP chosen for one group (RFC 7761 section 4.7.1).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, View)]
pub struct PimRpHash {
    /// Routing table name.
    #[view(brief)]
    pub table: String,
    /// The group asked for.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[view(brief)]
    pub group: IpAddr,
    /// The RP; `None` when no RP covers the group (or it is SSM).
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    #[view(brief)]
    pub rp: Option<IpAddr>,
    /// Where the chosen mapping comes from.
    #[view(brief, text)]
    pub source: Option<RpSource>,
    /// The group falls in an SSM range.
    #[view(brief, unit = bool)]
    pub ssm: bool,
}

/// Bootstrap Router state of one table and family (RFC 5059).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, View)]
pub struct PimBsrState {
    /// Routing table name.
    #[view(brief, sort)]
    pub table: String,
    /// `true` for IPv6.
    #[view(brief, unit = bool)]
    pub ipv6: bool,
    /// The elected BSR; `None` before any Bootstrap message.
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    #[view(brief)]
    pub bsr: Option<IpAddr>,
    /// Its priority.
    #[view(brief, unit = count)]
    pub priority: u8,
    /// Its hash mask length.
    #[view(brief, unit = count)]
    pub hash_mask_len: u8,
    /// This router is the elected BSR.
    #[view(brief, unit = bool)]
    pub elected: bool,
    /// This router is a candidate BSR.
    #[view(unit = bool)]
    pub candidate: bool,
    /// Seconds until the Bootstrap Timer fires.
    #[view(brief, unit = secs)]
    pub expires_secs: u64,
}

/// Messages sent from a client to `nos-mrouted`'s IPC socket.
///
/// New variants must always be appended, never inserted: `postcard` encodes
/// enum variants by index.
#[derive(Debug, Serialize, Deserialize)]
pub enum MroutedRequest {
    /// One-shot: every multicast route.
    GetMroutes,
    /// One-shot: every IGMP/MLD group membership.
    GetMembership,
    /// One-shot: every multicast link and family.
    GetInterfaces,
    /// One-shot: every PIM neighbor.
    GetPimNeighbors,
    /// One-shot: the RP-Set of every table.
    GetPimRp,
    /// One-shot: the RP the hash picks for `group` in `table`.
    GetPimRpHash {
        /// Routing table name.
        table: String,
        /// The group.
        group: IpAddr,
    },
    /// One-shot: BSR state of every table and family.
    GetPimBsr,
    /// Push: a full `MroutedEvent::Membership` snapshot now and on every
    /// change. The subscriber never writes again.
    SubscribeMembership,
    /// Fire-and-forget, `nos-fdbd` only (OISM, RFC 9625): the flows remote
    /// PEs want routed out of `domain`'s SVI in `table`, replacing the last
    /// push for that domain. The SBD's `nos-fdbd` sends its SBD-SMET
    /// interest; a domain's IPMG-DF sends the non-OISM PEs' interest.
    PushInterest {
        /// Routing table name.
        table: String,
        /// Broadcast domain whose SVI is the outgoing link.
        domain: String,
        /// The wanted flows.
        interest: Vec<InterestEntry>,
    },
    /// Fire-and-forget, `nos-fdbd` only: whether this PE is the PEG DR of
    /// `domain` (RFC 9625 section 6.1.4); the PEG DR acts as first-hop
    /// router for the domain's sources.
    SetGatewayDr {
        /// Routing table name.
        table: String,
        /// Broadcast domain.
        domain: String,
        /// This PE is the domain's PEG DR.
        dr: bool,
    },
    /// Push, `nos-fdbd` only: a full `MroutedEvent::SgInterest` snapshot now
    /// and on every change. The subscriber never writes again.
    SubscribeSgInterest,
    /// Fire-and-forget, `nos-fdbd` only (OISM IPMG, RFC 9625 section
    /// 5.2.1): the sources behind non-OISM PEs on `domain`, replacing the
    /// last push for that domain. The IPMG-DF relays their frames to the
    /// OISM PEs at layer 2, so no PE routes them into the SBD. Appended.
    PushRelaySources {
        /// Routing table name.
        table: String,
        /// Broadcast domain the sources are on.
        domain: String,
        /// The sources (hosts behind non-OISM PEs).
        sources: Vec<IpAddr>,
    },
}

/// One flow a remote PE wants (`source` `None`: `(*,G)`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct InterestEntry {
    /// Source, `None` for any source.
    pub source: Option<IpAddr>,
    /// Group.
    pub group: IpAddr,
}

/// One flow a PIM neighbour joined that the table's EVPN domains must bring
/// here, announced as an SBD-SMET (RFC 9625 sections 6.1.4 and 7): `(S,G)`
/// for a source inside the domains, `(*,G)` for a group whose RP is inside.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SgInterestEntry {
    /// Routing table name.
    pub table: String,
    /// Source, `None` for `(*,G)`.
    pub source: Option<IpAddr>,
    /// Group.
    pub group: IpAddr,
}

/// Role classification of `nos-mrouted`'s requests, with no wildcard arm: a
/// new variant must be classified before it compiles.
#[must_use]
pub fn allowed(role: crate::Role, request: &MroutedRequest) -> bool {
    use crate::Role::{Fdbd, Restd, User};
    match request {
        MroutedRequest::GetMroutes
        | MroutedRequest::GetMembership
        | MroutedRequest::GetInterfaces
        | MroutedRequest::GetPimNeighbors
        | MroutedRequest::GetPimRp
        | MroutedRequest::GetPimRpHash { .. }
        | MroutedRequest::GetPimBsr => matches!(role, User | Restd),
        MroutedRequest::SubscribeMembership
        | MroutedRequest::PushInterest { .. }
        | MroutedRequest::SetGatewayDr { .. }
        | MroutedRequest::SubscribeSgInterest
        | MroutedRequest::PushRelaySources { .. } => matches!(role, Fdbd),
    }
}

/// Messages sent from `nos-mrouted` to a client.
#[derive(Debug, Serialize, Deserialize)]
pub enum MroutedEvent {
    /// Reply to `GetMroutes`.
    Mroutes(Vec<MrouteEntry>),
    /// Reply to `GetMembership`, and every push to a `SubscribeMembership`.
    Membership(Vec<MembershipEntry>),
    /// Reply to `GetInterfaces`.
    Interfaces(Vec<MulticastInterfaceState>),
    /// Reply to `GetPimNeighbors`.
    PimNeighbors(Vec<PimNeighborEntry>),
    /// Reply to `GetPimRp`.
    PimRp(Vec<PimRpEntry>),
    /// Reply to `GetPimRpHash`; `None` when the table runs no multicast.
    PimRpHash(Option<PimRpHash>),
    /// Reply to `GetPimBsr`.
    PimBsr(Vec<PimBsrState>),
    /// The request failed.
    Error(String),
    /// Every push to a `SubscribeSgInterest`. Appended.
    SgInterest(Vec<SgInterestEntry>),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Role;

    #[test]
    fn people_query_and_only_fdbd_subscribes() {
        for role in Role::ALL {
            let people = matches!(role, Role::User | Role::Restd);
            for r in [
                MroutedRequest::GetMroutes,
                MroutedRequest::GetMembership,
                MroutedRequest::GetInterfaces,
                MroutedRequest::GetPimNeighbors,
                MroutedRequest::GetPimRp,
                MroutedRequest::GetPimBsr,
                MroutedRequest::GetPimRpHash {
                    table: "t".into(),
                    group: "239.1.1.1".parse().unwrap(),
                },
            ] {
                assert_eq!(allowed(role, &r), people, "{role:?} {r:?}");
            }
            for r in [
                MroutedRequest::SubscribeMembership,
                MroutedRequest::SubscribeSgInterest,
                MroutedRequest::PushInterest {
                    table: "t".into(),
                    domain: "d".into(),
                    interest: vec![],
                },
                MroutedRequest::SetGatewayDr {
                    table: "t".into(),
                    domain: "d".into(),
                    dr: true,
                },
                MroutedRequest::PushRelaySources {
                    table: "t".into(),
                    domain: "d".into(),
                    sources: vec![],
                },
            ] {
                assert_eq!(allowed(role, &r), role == Role::Fdbd, "{role:?} {r:?}");
            }
        }
    }

    #[test]
    fn sg_interest_round_trips_both_kinds() {
        for source in [None, Some("10.1.0.9".parse().unwrap())] {
            let e = SgInterestEntry {
                table: "t".into(),
                source,
                group: "239.1.1.1".parse().unwrap(),
            };
            let b = postcard::to_allocvec(&e).unwrap();
            assert_eq!(postcard::from_bytes::<SgInterestEntry>(&b).unwrap(), e);
        }
    }

    #[test]
    fn variant_indexes_are_stable() {
        assert_eq!(
            postcard::to_allocvec(&MroutedRequest::GetMroutes).unwrap(),
            [0]
        );
        assert_eq!(
            postcard::to_allocvec(&MroutedRequest::SubscribeMembership).unwrap(),
            [7]
        );
        assert_eq!(
            postcard::to_allocvec(&MroutedEvent::Error(String::new())).unwrap(),
            [7, 0]
        );
        assert_eq!(
            postcard::to_allocvec(&MroutedRequest::SubscribeSgInterest).unwrap(),
            [10]
        );
        assert_eq!(
            postcard::to_allocvec(&MroutedRequest::PushRelaySources {
                table: String::new(),
                domain: String::new(),
                sources: vec![],
            })
            .unwrap(),
            [11, 0, 0, 0]
        );
        assert_eq!(
            postcard::to_allocvec(&MroutedEvent::SgInterest(vec![])).unwrap(),
            [8, 0]
        );
    }
}
