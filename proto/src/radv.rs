//! `nos-radvd`'s IPC query protocol — backs `nos-cli`'s `show ipv6
//! router-advertisements` and the REST `GET /v1/ipv6/router-advertisements`.
//! Same shape as `lldp`: a one-shot request/event pair framed by `IpcCodec`
//! over a Unix socket resolved via the watchdog broker (`ServiceRef::Radv`).

use std::net::Ipv6Addr;

use nos_proto_derive::View;
use serde::{Deserialize, Serialize};

use crate::schema::{RaDnssl, RaPreference, RaPrefix, RaRdnss};

/// A router heard advertising on a link we advertise on (RFC 4861 s6.1.2).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadvForeignRouter {
    /// Link-local source address of its last RA.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub source: Ipv6Addr,
    /// Router lifetime it advertised, seconds (0: not a default router).
    pub router_lifetime: u16,
    /// Its M flag.
    pub managed: bool,
    /// Its O flag.
    pub other_config: bool,
    /// Its default router preference (RFC 4191; the reserved value reads as medium).
    pub preference: RaPreference,
    /// Its last RA disagrees with ours on hop limit, M/O flags, reachable time,
    /// retransmit timer, MTU or a prefix lifetime (RFC 4861 s6.2.7).
    pub inconsistent: bool,
    /// Seconds since that RA.
    pub age_secs: u64,
}

/// What one link is advertising now, resolved from its `ra-profile`.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadvLinkAdvertisement {
    /// Kernel device (`eth1`, `eth1.100`).
    pub interface: String,
    /// Attached `ra-profile` name.
    pub profile: String,
    /// `MaxRtrAdvInterval`, seconds.
    pub max_interval: u32,
    /// Effective `MinRtrAdvInterval`, seconds.
    pub min_interval: u32,
    /// Effective router lifetime, seconds.
    pub router_lifetime: u32,
    /// Advertised current hop limit (0: unspecified).
    pub hop_limit: u8,
    /// M flag.
    pub managed: bool,
    /// O flag.
    pub other_config: bool,
    /// Default router preference.
    pub preference: RaPreference,
    /// Advertised reachable time, ms (0: unspecified).
    pub reachable_time: u32,
    /// Advertised retransmit timer, ms (0: unspecified).
    pub retrans_timer: u32,
    /// Advertised prefixes.
    pub prefixes: Vec<RaPrefix>,
    /// Advertised recursive DNS servers.
    pub rdnss: Vec<RaRdnss>,
    /// Advertised DNS search domains.
    pub dnssl: Vec<RaDnssl>,
    /// Seconds since the last RA left; `None` before the first.
    pub last_ra_age_secs: Option<u64>,
    /// Other routers heard on this link, ordered by source address.
    pub foreign_routers: Vec<RadvForeignRouter>,
}

/// One advertising link's counters, for `show ipv6 router-advertisements
/// statistics`. They reset when `nos-radvd` restarts or the link stops
/// advertising.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, View)]
pub struct RadvLinkStats {
    /// Kernel device.
    #[view(brief, sort)]
    pub interface: String,
    /// Periodic RAs sent.
    #[view(brief, unit = count)]
    pub ras_unsolicited: u64,
    /// RAs sent in reply to a Router Solicitation.
    #[view(brief, unit = count)]
    pub ras_solicited: u64,
    /// Final RAs (router lifetime 0) sent when the link stopped advertising.
    #[view(brief, unit = count)]
    pub ras_final: u64,
    /// Valid Router Solicitations received.
    #[view(brief, unit = count)]
    pub rs_received: u64,
    /// Router Solicitations that failed validation (RFC 4861 s6.1.1).
    #[view(brief, unit = count)]
    pub rs_invalid: u64,
    /// Valid foreign RAs received.
    #[view(brief, unit = count)]
    pub ra_received: u64,
    /// Foreign RAs that failed validation (RFC 4861 s6.1.2).
    #[view(brief, unit = count)]
    pub ra_invalid: u64,
    /// Foreign RAs that disagreed with ours (RFC 4861 s6.2.7).
    #[view(brief, unit = count)]
    pub inconsistencies: u64,
}

/// Messages sent from a client to `nos-radvd`'s IPC socket.
///
/// New variants must always be appended, never inserted — `postcard` encodes
/// enum variants by index.
#[derive(Debug, Serialize, Deserialize)]
pub enum RadvRequest {
    /// One-shot: what every advertising link sends now.
    GetAdvertisements,
    /// One-shot: every advertising link's counters.
    GetStatistics,
    /// Push (`nos-bgpd` only, #1742): a full `RadvEvent::Neighbours` snapshot
    /// now and again on every change. The subscriber never writes again.
    SubscribeNeighbours,
}

/// A router heard on a link: what an unnumbered BGP peer needs.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RadvNeighbour {
    /// Kernel device it was heard on.
    pub interface: String,
    /// Its ifindex (the IPv6 scope id of `source`).
    pub ifindex: u32,
    /// Link-local source of its last RA.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub source: Ipv6Addr,
    /// Seconds since that RA.
    pub age_secs: u64,
}

/// Role classification of `nos-radvd`'s requests, with no wildcard arm: a new
/// variant must be classified before it compiles (#1742).
#[must_use]
pub fn allowed(role: crate::Role, request: &RadvRequest) -> bool {
    use crate::Role::{Bgpd, Restd, User};
    match request {
        RadvRequest::GetAdvertisements | RadvRequest::GetStatistics => {
            matches!(role, User | Restd)
        }
        RadvRequest::SubscribeNeighbours => matches!(role, Bgpd),
    }
}

/// Messages sent from `nos-radvd` to a query client.
#[derive(Debug, Serialize, Deserialize)]
pub enum RadvEvent {
    /// Reply with per-link advertisements.
    Advertisements(Vec<RadvLinkAdvertisement>),
    /// Reply with per-link counters.
    Statistics(Vec<RadvLinkStats>),
    /// Push to a `SubscribeNeighbours` subscriber: every router heard now.
    Neighbours(Vec<RadvNeighbour>),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Role;

    #[test]
    fn only_people_query_and_only_bgpd_subscribes() {
        for role in Role::ALL {
            let people = matches!(role, Role::User | Role::Restd);
            assert_eq!(allowed(role, &RadvRequest::GetAdvertisements), people);
            assert_eq!(allowed(role, &RadvRequest::GetStatistics), people);
            assert_eq!(
                allowed(role, &RadvRequest::SubscribeNeighbours),
                role == Role::Bgpd
            );
        }
    }

    /// Appended variants keep the old indexes (postcard indexes by position).
    #[test]
    fn subscribe_neighbours_is_appended() {
        let bytes = postcard::to_allocvec(&RadvRequest::GetStatistics).unwrap();
        assert_eq!(bytes, [1]);
        assert_eq!(
            postcard::to_allocvec(&RadvRequest::SubscribeNeighbours).unwrap(),
            [2]
        );
    }
}
