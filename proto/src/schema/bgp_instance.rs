use std::net::{IpAddr, Ipv4Addr};

use garde::Validate;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use crate::validators::unique_key_in;

use super::bgp_peer_group;
use super::{sugar, BgpAuth, BgpPeer, BgpPeerGroup, Config};
use nos_proto_derive::Cli;

#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Validate, Cli)]
#[garde(context(Config as ctx))]
/// One BGP speaker: identity, peer-groups and peers; served by one `nos-bgpd` process.
pub struct BgpInstance {
    #[garde(
        length(min = 1, max = 64),
        custom(|n, _ctx: &Config| crate::validators::name_charset(n)),
        custom(|n, ctx: &Config| unique_key_in(n, &ctx.bgp_instances, |i| &i.name))
    )]
    #[cli(key)]
    /// Instance name, 1 to 64 characters (letters, digits, `_`, `-`), unique among BGP instances.
    pub name: String,

    // Ipv4Addr is structurally valid by construction; no additional garde rule needed.
    #[garde(skip)]
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[cli(topic = BgpInstanceRouterId)]
    /// BGP identifier sent in OPEN (RFC 4271 §4.2).
    pub router_id: Ipv4Addr,

    // RFC 6793: ASN 0 and 4_294_967_295 are reserved.
    #[garde(range(min = 1, max = 4_294_967_294u32))]
    #[cli(topic = BgpInstanceAsn)]
    /// Local AS number, 1 to 4294967294 (RFC 6793 reserves 0 and 4294967295).
    pub asn: u32,

    #[garde(
        dive,
        custom(|groups, ctx: &Config| bgp_peer_group::valid_peer_group_timers(groups, ctx))
    )]
    #[cli(topic = BgpPeerGroup)]
    /// Session templates; their timers are validated together.
    pub peer_groups: Vec<BgpPeerGroup>,

    #[garde(dive)]
    #[cli(topic = BgpPeer)]
    /// Neighbors, each naming one entry of `peer_groups`.
    pub peers: Vec<BgpPeer>,

    /// RFC 4456 route reflector cluster id. `None` resolves to this
    /// instance's own `router_id` — the standard single-RR-per-cluster
    /// convention. Only meaningful when at least one peer-group has
    /// `route_reflector_client` set; harmless (unused) otherwise.
    #[garde(skip)]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    #[cli(topic = BgpInstanceClusterId)]
    pub cluster_id: Option<Ipv4Addr>,

    /// How many equal paths' next hops a prefix installs in the kernel
    /// (BGP multipath): the best path plus every path tying with it up to
    /// the IGP cost to the next hop and learned from the same neighbouring
    /// AS. Only the best path is advertised. Unset or 1 installs the best
    /// path alone.
    #[serde(default)]
    #[garde(range(min = 1, max = 64))]
    #[cli(topic = BgpInstanceMaximumPaths)]
    pub maximum_paths: Option<u8>,

    /// `maximum-paths N weighted` (#1783): the multipath set is unequal
    /// cost, each next hop weighted by its path's link-bandwidth extended
    /// community; a path without one makes the whole set equal cost.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = BgpInstanceMaximumPathsWeighted, words = "maximum-paths weighted")]
    pub maximum_paths_weighted: bool,

    /// RFC 5065 confederation: once `identifier` is set, `asn` is this
    /// router's member AS and `identifier` the AS the confederation shows
    /// to the outside. A plain struct (not an `Option`) so the CLI can set
    /// its two fields one at a time. Checked by
    /// `valid_route_reflection_and_server`.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = BgpInstanceConfederation)]
    pub confederation: BgpConfederation,

    /// RFC 4724 graceful restart with RFC 8538's N bit: on unless
    /// `disabled`. While on, a peer that advertised the capability keeps its
    /// routes in use across a session reset, until it sends End-of-RIB or a
    /// timer expires. A plain struct (not an `Option`) so each field can be
    /// set and deleted on its own.
    #[serde(default)]
    #[garde(custom(|g: &BgpGracefulRestart, _ctx: &Config| valid_graceful_restart(g)))]
    #[cli(topic = BgpInstanceGracefulRestart)]
    pub graceful_restart: BgpGracefulRestart,

    /// EVPN MAC mobility duplicate detection (RFC 7432 section 15.2): how many
    /// moves in which window freeze a MAC, and whether the freeze lifts by
    /// itself. A plain struct so each field is set and deleted on its own.
    #[serde(default)]
    #[garde(custom(|m: &BgpMacMobility, _ctx: &Config| valid_mac_mobility(m)))]
    #[cli(topic = BgpInstanceMacMobility)]
    pub mac_mobility: BgpMacMobility,

    /// RFC 8210 RPKI-to-Router caches this instance's `nos-bgpd` takes its
    /// validated ROA payloads from, reached inside the instance's VRF. One
    /// is used at a time: the lowest `preference` that answers (RFC 8210
    /// §10), ties in list order.
    #[serde(default)]
    #[garde(custom(|c: &Vec<RpkiCache>, ctx: &Config| valid_rpki_caches(c, ctx)))]
    #[cli(topic = BgpInstanceRpkiCache, words = "rpki-cache")]
    pub rpki_caches: Vec<RpkiCache>,

    /// RFC 7854 BMP stations (collectors) this instance's `nos-bgpd` dials
    /// inside the instance's VRF and exports peer up/down events to.
    #[serde(default)]
    #[garde(custom(|s: &Vec<BmpStation>, ctx: &Config| valid_bmp_stations(s, ctx)))]
    #[cli(topic = BgpInstanceBmpStation, words = "bmp-station")]
    pub bmp_stations: Vec<BmpStation>,

    /// RFC 4271 §9.2.2.2 aggregates this instance originates while some
    /// more specific route is in its Loc-RIB.
    #[serde(default)]
    #[garde(custom(|a: &Vec<BgpAggregate>, _ctx: &Config| valid_aggregates(a)))]
    #[cli(topic = BgpInstanceAggregate, words = "aggregate-address")]
    pub aggregates: Vec<BgpAggregate>,

    /// The name of the `RoutingTable` that claims this instance (i.e. the
    /// VRF it belongs to), mirrored from that table's `bgp_instance` field.
    /// Derived and read-only: never set by any `BgpInstanceOp`, recomputed
    /// by `nos-config` (`crate::derive::sync_routing_table_refs`) on every
    /// commit and on load, so an operator only ever edits the one
    /// authoritative reference (`RoutingTable.bgp_instance`). `nos-bgpd`
    /// reads this directly to resolve its own VRF without scanning every
    /// routing table. Deliberately not rendered by `nos-cli`.
    #[garde(skip)]
    #[cli(hidden)]
    pub routing_table: Option<String>,

    /// The name of the RPL policy filtering routes redistributed into this
    /// instance, mirrored from the owning `RoutingTable.redistribute.policy`
    /// (only when `redistribute.to == Bgp`). Derived and read-only, exactly
    /// like `routing_table` above: never set by any `BgpInstanceOp`,
    /// recomputed by `nos-config` (`crate::derive::sync_routing_table_refs`)
    /// on every commit and on load. `nos-bgpd` reads this directly to
    /// resolve its own redistribution policy without scanning every routing
    /// table. Deliberately not rendered by `nos-cli`.
    #[garde(skip)]
    #[cli(hidden)]
    pub redistribute_policy: Option<String>,

    /// Dynamic neighbours (#1741): an inbound session from an address inside
    /// one of these prefixes is accepted with its peer-group's settings.
    #[serde(default)]
    #[garde(custom(|r: &Vec<BgpListenRange>, ctx: &Config| valid_listen_ranges(r, ctx)))]
    #[cli(topic = BgpInstanceListenRange, words = "listen-range")]
    pub listen_ranges: Vec<BgpListenRange>,

    /// Most dynamic peers at once, 1 to 5000; `None` is 100. Lowering it
    /// keeps live sessions and refuses new ones.
    #[serde(default)]
    #[garde(range(min = 1, max = 5000))]
    #[cli(topic = BgpInstanceListenLimit)]
    pub listen_limit: Option<u32>,

    /// Seconds a dynamic peer stays down before its slot is deleted; `None` is 60.
    #[serde(default)]
    #[garde(range(min = 1))]
    #[cli(topic = BgpInstanceListenIdle)]
    pub listen_idle: Option<u32>,

    /// Unnumbered peers (#1742): the neighbour's link-local address is
    /// learned from its Router Advertisements on the interface.
    #[serde(default)]
    #[garde(custom(|p: &Vec<BgpInterfacePeer>, ctx: &Config| valid_interface_peers(p, ctx)))]
    #[cli(topic = BgpInstanceInterfacePeer, words = "interface-peer")]
    pub interface_peers: Vec<BgpInterfacePeer>,

    /// The IGP instances whose topology this instance originates as BGP-LS
    /// (RFC 9552, #2061), toward the peer-groups with the `link-state` family.
    #[serde(default)]
    #[garde(custom(|s: &Vec<BgpLinkStateSource>, ctx: &Config| valid_link_state_sources(s, ctx)))]
    #[cli(topic = BgpInstanceLinkStateSource, words = "link-state-source")]
    pub link_state_sources: Vec<BgpLinkStateSource>,

    /// The AS number in the BGP-LS node descriptors we originate; `None` is
    /// `asn`. Every producer of one IGP domain must use the same one.
    #[serde(default)]
    #[garde(range(min = 1, max = 4_294_967_294u32))]
    #[cli(topic = BgpInstanceLinkStateAs, words = "link-state-as")]
    pub link_state_as: Option<u32>,
}

/// The protocol of a `link-state-source`.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize, Cli,
)]
pub enum LinkStateProtocol {
    /// IS-IS, both levels.
    #[default]
    Isis,
    /// `OSPFv2`.
    Ospf,
    /// `OSPFv3`.
    Ospfv3,
}

impl LinkStateProtocol {
    /// The CLI spelling of the protocol.
    pub fn as_str(self) -> &'static str {
        match self {
            LinkStateProtocol::Isis => "isis",
            LinkStateProtocol::Ospf => "ospf",
            LinkStateProtocol::Ospfv3 => "ospfv3",
        }
    }
}

/// One IGP instance exported as BGP-LS, keyed by a name of its own (the CLI
/// addresses a list element by one key, and two protocols may share an
/// instance name).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Cli)]
pub struct BgpLinkStateSource {
    /// Name of the source; the key.
    #[cli(key)]
    pub name: String,
    /// The protocol of the IGP instance.
    #[serde(default)]
    #[cli(topic = BgpInstanceLinkStateSourceProtocol)]
    pub protocol: LinkStateProtocol,
    /// The name of the IGP instance; it may belong to another routing table.
    #[serde(default)]
    #[cli(topic = BgpInstanceLinkStateSourceInstance, words = "igp-instance")]
    pub igp_instance: String,
    /// The BGP-LS Identifier (RFC 9552 section 5.2): the same on every
    /// producer of one IGP domain, different for two domains.
    #[serde(default)]
    #[cli(topic = BgpInstanceLinkStateSourceInstanceId, words = "instance-id")]
    pub instance_id: u64,
}

fn valid_link_state_sources(sources: &[BgpLinkStateSource], ctx: &Config) -> garde::Result {
    for (i, s) in sources.iter().enumerate() {
        crate::validators::name_charset(&s.name)?;
        crate::validators::no_normalized_collision(
            &s.name,
            sources.iter().map(|o| o.name.as_str()),
        )?;
        let err = |m: &str| {
            Err(garde::Error::new(format!(
                "link-state-source '{}': {m}",
                s.name
            )))
        };
        let exists = match s.protocol {
            LinkStateProtocol::Isis => ctx.isis_instances.iter().any(|x| x.name == s.igp_instance),
            LinkStateProtocol::Ospf => ctx.ospf_instances.iter().any(|x| x.name == s.igp_instance),
            LinkStateProtocol::Ospfv3 => {
                let mut all = ctx.ospfv3_instances.iter();
                all.any(|x| x.name == s.igp_instance)
            }
        };
        if !exists {
            return err(&format!(
                "{} instance '{}' does not exist",
                s.protocol.as_str(),
                s.igp_instance
            ));
        }
        let same =
            |o: &BgpLinkStateSource| o.protocol == s.protocol && o.igp_instance == s.igp_instance;
        if sources[..i].iter().any(|o| o.name == s.name || same(o)) {
            return err("the name, and the protocol with its igp-instance, must be unique");
        }
    }
    Ok(())
}

/// Dynamic-neighbour default for `BgpInstance.listen_limit`.
pub const LISTEN_LIMIT_DEFAULT: u32 = 100;
/// Dynamic-neighbour default for `BgpInstance.listen_idle`, seconds.
pub const LISTEN_IDLE_DEFAULT: u32 = 60;

/// One `listen-range`: inbound sessions from `prefix` use `peer_group`.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Cli)]
pub struct BgpListenRange {
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[cli(key)]
    /// Accepted source prefix; the key, unique across every instance.
    #[cfg_attr(feature = "arbitrary", arbitrary(with = crate::arbitrary_support::ip_net))]
    pub prefix: IpNet,
    #[cli(topic = BgpInstanceListenRangePeerGroup)]
    /// Peer-group whose settings the dynamic peers get; must exist.
    pub peer_group: String,
}

/// One unnumbered peer, keyed by interface.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Cli)]
pub struct BgpInterfacePeer {
    #[cli(key)]
    /// Interface carrying the session; needs an `ra_profile`.
    pub interface: String,
    #[cli(topic = BgpInstanceInterfacePeerGroup)]
    /// Peer-group whose settings the peer gets; must exist.
    pub peer_group: String,
}

fn valid_listen_ranges(ranges: &[BgpListenRange], ctx: &Config) -> garde::Result {
    for r in ranges {
        let n = ctx
            .bgp_instances
            .iter()
            .flat_map(|i| &i.listen_ranges)
            .filter(|o| o.prefix == r.prefix)
            .count();
        if n > 1 {
            return Err(garde::Error::new(format!(
                "listen-range {} is configured twice",
                r.prefix
            )));
        }
        let Some(g) = ctx
            .bgp_instances
            .iter()
            .flat_map(|i| &i.peer_groups)
            .find(|g| g.name == r.peer_group)
        else {
            return Err(garde::Error::new(format!(
                "listen-range {}: peer-group '{}' does not exist",
                r.prefix, r.peer_group
            )));
        };
        let af = if r.prefix.addr().is_ipv4() {
            crate::schema::AddressFamily::Ipv4Unicast
        } else {
            crate::schema::AddressFamily::Ipv6Unicast
        };
        let labeled = if r.prefix.addr().is_ipv4() {
            crate::schema::AddressFamily::Ipv4LabeledUnicast
        } else {
            crate::schema::AddressFamily::Ipv6LabeledUnicast
        };
        // ponytail: the range family must be carried by the group's own
        // families; a v6 range with only IPv4 NLRI would still be a valid
        // transport, but is refused to keep the check simple.
        if !g.address_families.contains(&af) && !g.address_families.contains(&labeled) {
            return Err(garde::Error::new(format!(
                "listen-range {} does not match the address families of peer-group '{}'",
                r.prefix, r.peer_group
            )));
        }
        // TCP-AO on a prefix: the kernel needs one key list per range, and
        // ranges cannot use per-peer secrets (checked by the group's auth).
    }
    Ok(())
}

fn valid_interface_peers(peers: &[BgpInterfacePeer], ctx: &Config) -> garde::Result {
    for (i, p) in peers.iter().enumerate() {
        if peers[..i].iter().any(|o| o.interface == p.interface) {
            return Err(garde::Error::new(format!(
                "interface-peer {} is configured twice",
                p.interface
            )));
        }
        let Some(iface) = ctx.interfaces.iter().find(|x| x.name == p.interface) else {
            return Err(garde::Error::new(format!(
                "interface-peer {}: no such interface",
                p.interface
            )));
        };
        if iface.ra_profile.is_none() {
            return Err(garde::Error::new(format!(
                "interface-peer {}: the interface needs an ra-profile",
                p.interface
            )));
        }
        let Some(g) = ctx
            .bgp_instances
            .iter()
            .flat_map(|i| &i.peer_groups)
            .find(|g| g.name == p.peer_group)
        else {
            return Err(garde::Error::new(format!(
                "interface-peer {}: peer-group '{}' does not exist",
                p.interface, p.peer_group
            )));
        };
        if g.auth.is_some() {
            return Err(garde::Error::new(format!(
                "interface-peer {}: MD5/TCP-AO is not supported on unnumbered peers",
                p.interface
            )));
        }
    }
    Ok(())
}

/// The well-known RPKI-RTR port (RFC 8210 §3 / IANA `rpki-rtr`).
pub const RPKI_RTR_PORT_DEFAULT: u16 = 323;

/// The well-known port of RPKI-RTR over TLS (RFC 8210 §9.2 / IANA `rpki-rtr-tls`).
pub const RPKI_RTR_TLS_PORT_DEFAULT: u16 = 324;

/// One RPKI-to-Router cache (RFC 8210), keyed by its address.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Cli)]
pub struct RpkiCache {
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[cli(key)]
    /// Address of the RPKI-to-Router cache; the key.
    pub address: IpAddr,
    #[serde(default)]
    #[cli(topic = BgpInstanceRpkiCachePort)]
    /// TCP port of the cache. Unset: `RPKI_RTR_PORT_DEFAULT` (323), or
    /// `RPKI_RTR_TLS_PORT_DEFAULT` (324) with `tls` (`effective_port`).
    pub port: Option<u16>,
    /// Lower is preferred (RFC 8210 §10).
    #[serde(default)]
    #[cli(topic = BgpInstanceRpkiCachePreference)]
    pub preference: u8,
    /// RTR session authentication (RFC 8210 §9): TCP-MD5 or TCP-AO toward the
    /// cache, same rules as `BgpPeerGroup.auth`. `None` is an unauthenticated
    /// session. Keys are admin-keystore labels, like `BgpPeerGroup.auth`.
    /// Appended last: postcard is positional.
    #[serde(default)]
    #[cli(topic = BgpInstanceRpkiCacheAuth, render = sugar::render_bgp_auth, sugar(word = "md5-password", with = sugar::md5_password, topic = BgpInstanceRpkiCacheMd5Password), sugar(word = "ao-key", with = sugar::ao_key, topic = BgpInstanceRpkiCacheAoKey))]
    pub auth: Option<BgpAuth>,
    /// RTR over TLS (RFC 8210 §9.2, #2062); `None` is plain TCP. Mutually
    /// exclusive with `auth`. Appended last: postcard is positional.
    #[serde(default)]
    #[cli(topic = BgpInstanceRpkiCacheTls)]
    pub tls: Option<RpkiTls>,
}

impl RpkiCache {
    /// `port`, or the well-known port of the transport.
    pub fn effective_port(&self) -> u16 {
        self.port.unwrap_or(if self.tls.is_some() {
            RPKI_RTR_TLS_PORT_DEFAULT
        } else {
            RPKI_RTR_PORT_DEFAULT
        })
    }
}

impl Default for RpkiCache {
    fn default() -> Self {
        RpkiCache {
            address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            port: None,
            preference: 0,
            auth: None,
            tls: None,
        }
    }
}

/// How the certificate of a TLS RPKI cache is checked. Post-quantum TLS 1.3
/// only, and server authentication only: `nos-bgpd` presents no client
/// certificate.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Cli)]
pub struct RpkiTls {
    /// PEM CA certificate(s) the cache's certificate must chain to. Exactly
    /// one of this and `fingerprint`; needs `server_name`.
    #[serde(default)]
    #[cli(topic = BgpInstanceRpkiCacheTlsTrustAnchor)]
    pub trust_anchor: Option<String>,

    /// `SHA-256:AB:CD:...`: the SHA-256 of the cache's own certificate.
    /// Exactly one of this and `trust_anchor`.
    #[serde(default)]
    #[cli(topic = BgpInstanceRpkiCacheTlsFingerprint)]
    pub fingerprint: Option<String>,

    /// The DNS name the cache's certificate must carry (subjectAltName).
    #[serde(default)]
    #[cli(topic = BgpInstanceRpkiCacheTlsServerName)]
    pub server_name: Option<String>,
}

fn valid_rpki_caches(caches: &[RpkiCache], cfg: &Config) -> garde::Result {
    for (i, c) in caches.iter().enumerate() {
        if c.port == Some(0) || c.address.is_unspecified() {
            return Err(garde::Error::new(
                "an rpki cache needs a specified address and a non-zero port",
            ));
        }
        if caches[..i].iter().any(|o| o.address == c.address) {
            return Err(garde::Error::new("rpki cache addresses must be unique"));
        }
        bgp_peer_group::valid_auth(c.auth.as_ref(), cfg)?;
        let Some(t) = &c.tls else { continue };
        if c.auth.is_some() {
            return Err(garde::Error::new(format!(
                "rpki cache {}: tls and auth (md5-password, ao-key) are mutually exclusive",
                c.address
            )));
        }
        super::logging::valid_tls_identity(
            &format!("rpki cache {}", c.address),
            t.trust_anchor.as_deref(),
            t.fingerprint.as_deref(),
            t.server_name.as_deref(),
        )?;
        if t.trust_anchor.is_some() && t.server_name.is_none() {
            return Err(garde::Error::new(format!(
                "rpki cache {}: tls trust-anchor needs a server-name",
                c.address
            )));
        }
    }
    Ok(())
}

/// One BMP station (RFC 7854), keyed by its name.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Cli)]
pub struct BmpStation {
    /// Name of the station; the key.
    #[cli(key)]
    pub name: String,
    /// The BMP station (collector): an IP or a DNS name (a name needs `dns server`).
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[cli(topic = BgpInstanceBmpStationAddress)]
    pub address: crate::schema::Host,
    /// TCP port of the station. Mandatory: BMP has no assigned port, so
    /// there is deliberately no serde default (and `Default` gives 0, which
    /// the commit refuses).
    #[cli(topic = BgpInstanceBmpStationPort)]
    pub port: u16,
    /// Which policy view of the Adj-RIB-In the station gets as Route
    /// Monitoring (#864). Appended last: postcard is positional.
    #[serde(default)]
    #[cli(topic = BgpInstanceBmpStationMonitor)]
    pub monitor: BmpMonitor,
    /// Seconds between Statistics Reports (RFC 7854 section 4.8); unset =
    /// none (#864). Appended last: postcard is positional.
    #[serde(default)]
    #[cli(topic = BgpInstanceBmpStationStatisticsInterval, words = "statistics-interval")]
    pub statistics_interval: Option<u32>,
    /// Which Adj-RIB-Out views (RFC 8671) the station gets: what NOS sends
    /// to each peer. Default `none`. Appended last: postcard is positional.
    #[serde(default)]
    #[cli(topic = BgpInstanceBmpStationMonitorOut, words = "monitor-out")]
    pub monitor_out: BmpMonitorOut,
    /// Also monitor the Loc-RIB (RFC 9069, #2063): the routes this instance
    /// selected, sent as an emulated peer of type 3. Off by default. Appended
    /// last: postcard is positional.
    #[serde(default)]
    #[cli(topic = BgpInstanceBmpStationMonitorLocRib, words = "monitor-loc-rib")]
    pub monitor_loc_rib: bool,
}

/// The Adj-RIB-Out views a `bmp-station` monitors (RFC 8671). Variant order
/// is the postcard index: `None` first, it is the default.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, Cli)]
pub enum BmpMonitorOut {
    /// No Adj-RIB-Out monitoring.
    #[default]
    None,
    /// Candidates before the export policy (unicast only).
    PrePolicy,
    /// Exactly the UPDATEs put on the wire.
    PostPolicy,
    /// Both views.
    Both,
}

impl BmpMonitorOut {
    /// Whether the pre-policy (`false`) or post-policy (`true`) view is on.
    pub fn wants(self, post: bool) -> bool {
        match self {
            BmpMonitorOut::None => false,
            BmpMonitorOut::Both => true,
            BmpMonitorOut::PostPolicy => post,
            BmpMonitorOut::PrePolicy => !post,
        }
    }
}

/// The policy view a `bmp-station` monitors (RFC 7854 section 5).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, Cli)]
pub enum BmpMonitor {
    /// Only routes after the import policy (what the Adj-RIB-In holds).
    PostPolicy,
    /// Only routes as received, before the import policy.
    PrePolicy,
    /// Both views.
    #[default]
    Both,
}

fn valid_bmp_stations(stations: &[BmpStation], ctx: &Config) -> garde::Result {
    for (i, s) in stations.iter().enumerate() {
        super::dns::host_resolvable(&s.address, ctx)?;
        crate::validators::name_charset(&s.name)?;
        if s.port == 0 {
            return Err(garde::Error::new(
                "a bmp-station needs a port: it is mandatory (BMP has no default port)",
            ));
        }
        if s.address.ip().is_some_and(|a| a.is_unspecified()) {
            return Err(garde::Error::new("a bmp-station needs a specified address"));
        }
        if s.statistics_interval
            .is_some_and(|n| !(1..=86400).contains(&n))
        {
            return Err(garde::Error::new(
                "a bmp-station statistics-interval is 1 to 86400 seconds",
            ));
        }
        if stations[..i].iter().any(|o| o.name == s.name) {
            return Err(garde::Error::new("bmp-station names must be unique"));
        }
        crate::validators::no_normalized_collision(
            &s.name,
            stations.iter().map(|o| o.name.as_str()),
        )?;
    }
    Ok(())
}

/// One aggregate (RFC 4271 §9.2.2.2), keyed by its prefix.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Cli)]
pub struct BgpAggregate {
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[cli(key)]
    /// Aggregate prefix to originate; the key.
    #[cfg_attr(feature = "arbitrary", arbitrary(with = crate::arbitrary_support::ip_net))]
    pub prefix: IpNet,
    /// Carry the contributors' ASNs as an `AS_SET` instead of setting
    /// `ATOMIC_AGGREGATE`.
    #[serde(default)]
    #[cli(topic = BgpInstanceAggregateAsSet)]
    pub as_set: bool,
    /// Withdraw the contributing more-specifics from every peer while the
    /// aggregate is active.
    #[serde(default)]
    #[cli(topic = BgpInstanceAggregateSummaryOnly)]
    pub summary_only: bool,
}

fn valid_aggregates(aggregates: &[BgpAggregate]) -> garde::Result {
    for (i, a) in aggregates.iter().enumerate() {
        if a.prefix != a.prefix.trunc() {
            return Err(garde::Error::new(
                "an aggregate-address must be a network address (no host bits set)",
            ));
        }
        if a.prefix.prefix_len() == a.prefix.max_prefix_len() {
            return Err(garde::Error::new(
                "an aggregate-address can't be a host route: nothing is more specific",
            ));
        }
        if aggregates[..i].iter().any(|o| o.prefix == a.prefix) {
            return Err(garde::Error::new(
                "aggregate-address prefixes must be unique",
            ));
        }
    }
    Ok(())
}

/// RFC 5065 §2: the confederation identifier (`None`: not in a
/// confederation) and the other member ASes (`peers`) — a peer-group whose
/// `remote_as` is one of them is a confederation-external peer, not an
/// external one.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Cli)]
pub struct BgpConfederation {
    #[serde(default)]
    #[cli(topic = BgpInstanceConfederationIdentifier)]
    /// AS number the outside world sees for the whole confederation (RFC 5065); `None` means no confederation.
    pub identifier: Option<u32>,
    #[serde(default)]
    #[cli(topic = BgpInstanceConfederationPeer)]
    /// AS numbers of the other member sub-ASes, reached over confederation eBGP.
    pub peers: Vec<u32>,
}

impl BgpInstance {
    /// Whether some peer may get a label of ours that `nos-ribd` must have an
    /// entry or a guard for (`PushBgpMpls`, #2072): any labeled-unicast
    /// family, and a VPN one with `vpn-next-hop-self` or over eBGP.
    #[must_use]
    pub fn gives_labels(&self) -> bool {
        use crate::AddressFamily::{
            Ipv4LabeledUnicast, Ipv6LabeledUnicast, Vpnv4Unicast, Vpnv6Unicast,
        };
        self.peer_groups.iter().any(|g| {
            let has = |a, b| g.address_families.iter().any(|f| *f == a || *f == b);
            let ebgp = g.remote_as_kind != Some(crate::RemoteAsKind::Internal)
                && g.remote_as != self.asn
                && !self.confederation.is_member(g.remote_as);
            has(Ipv4LabeledUnicast, Ipv6LabeledUnicast)
                || (has(Vpnv4Unicast, Vpnv6Unicast) && (g.vpn_next_hop_self || ebgp))
        })
    }
}

impl BgpConfederation {
    /// `asn` is another member AS — only meaningful with an identifier set.
    pub fn is_member(&self, asn: u32) -> bool {
        self.identifier.is_some() && self.peers.contains(&asn)
    }
}

/// RFC 7432 section 15.2 example thresholds: more than 5 moves in 180 s.
pub const MAC_MOBILITY_MOVE_LIMIT_DEFAULT: u16 = 5;
/// The move window in seconds.
pub const MAC_MOBILITY_MOVE_WINDOW_DEFAULT: u16 = 180;

/// EVPN MAC mobility duplicate detection of one BGP instance.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, Cli)]
pub struct BgpMacMobility {
    /// More than this many moves of one MAC inside the window freeze it
    /// (unset: 5, at least 1).
    #[serde(default)]
    #[cli(topic = BgpInstanceMacMobility, words = "move-limit")]
    pub move_limit: Option<u16>,
    /// The window in seconds (unset: 180, 1 to 3600).
    #[serde(default)]
    #[cli(topic = BgpInstanceMacMobility, words = "move-window")]
    pub move_window: Option<u16>,
    /// A frozen MAC is released when the window passes quietly (unset: yes).
    /// With `false` only `clear mac-mobility` releases it (RFC 7432 15.2).
    #[serde(default)]
    #[cli(topic = BgpInstanceMacMobility, words = "auto-release")]
    pub auto_release: Option<bool>,
}

impl BgpMacMobility {
    /// The move limit in force.
    pub fn limit(&self) -> u16 {
        self.move_limit.unwrap_or(MAC_MOBILITY_MOVE_LIMIT_DEFAULT)
    }
    /// The window in force, seconds.
    pub fn window(&self) -> u16 {
        self.move_window.unwrap_or(MAC_MOBILITY_MOVE_WINDOW_DEFAULT)
    }
    /// Whether a quiet window releases a freeze.
    pub fn auto_release(&self) -> bool {
        self.auto_release.unwrap_or(true)
    }
}

fn valid_mac_mobility(m: &BgpMacMobility) -> garde::Result {
    if m.move_limit == Some(0) {
        return Err(garde::Error::new("move-limit must be at least 1"));
    }
    if m.move_window.is_some_and(|w| !(1..=3600).contains(&w)) {
        return Err(garde::Error::new("move-window must be 1 to 3600 seconds"));
    }
    Ok(())
}

/// RFC 4724 §3: the default Restart Time (seconds) a peer gets to come back.
pub const GR_RESTART_TIME_DEFAULT: u16 = 120;
/// How long a returned peer's retained routes wait for its End-of-RIB.
pub const GR_STALE_TIME_DEFAULT: u16 = 180;
/// RFC 4724 §4.1 `Selection_Deferral_Timer` default.
pub const GR_SELECTION_DEFERRAL_TIME_DEFAULT: u16 = 360;
/// The Restart Time field is 12 bits wide.
pub const GR_RESTART_TIME_MAX: u16 = 4095;

/// RFC 4724 / RFC 8538 graceful restart of one BGP instance. `Default` is
/// on, with every timer at its default.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, Cli)]
pub struct BgpGracefulRestart {
    /// Turn graceful restart off: no capability is advertised, and no
    /// peer's routes are kept across a reset.
    #[serde(default)]
    #[cli(topic = BgpInstanceGracefulRestart, words = "disable")]
    pub disabled: bool,
    /// Seconds a peer may take to come back before its routes are dropped,
    /// advertised as our own Restart Time (unset: 120, at most 4095).
    #[serde(default)]
    #[cli(topic = BgpInstanceGracefulRestart)]
    pub restart_time: Option<u16>,
    /// Seconds a returned peer's kept routes wait for its End-of-RIB
    /// (unset: 180).
    #[serde(default)]
    #[cli(topic = BgpInstanceGracefulRestart)]
    pub stale_time: Option<u16>,
    /// Seconds a restarting instance waits for its peers' End-of-RIB before
    /// selecting and advertising routes (unset: 360).
    #[serde(default)]
    #[cli(topic = BgpInstanceGracefulRestart)]
    pub selection_deferral_time: Option<u16>,
    /// RFC 9494 long-lived graceful restart: seconds a peer's routes are
    /// kept, as least-preferred `LLGR_STALE`, after its restart time ran out
    /// (unset: off, at most 16777215). Advertised as our own LLST.
    #[serde(default)]
    #[cli(topic = BgpInstanceGracefulRestart)]
    pub long_lived_stale_time: Option<u32>,
    /// RFC 9494 section 4.6 partial deployment: an `LLGR_STALE` route is sent
    /// to an iBGP peer that did not negotiate LLGR with `NO_EXPORT` and
    /// `LOCAL_PREF` 0, instead of being withdrawn from it. Needs
    /// `long-lived-stale-time`.
    #[serde(default)]
    #[cli(topic = BgpInstanceGracefulRestart)]
    pub llgr_partial_deployment: bool,
}

/// RFC 9494 section 4.2: the Long-lived Stale Time field is 24 bits wide.
pub const LLGR_STALE_TIME_MAX: u32 = 0x00FF_FFFF;

impl BgpGracefulRestart {
    /// The LLST to advertise: `None` when graceful restart is disabled or
    /// long-lived graceful restart is not configured.
    pub fn llgr_stale_time(&self) -> Option<u32> {
        self.long_lived_stale_time.filter(|_| !self.disabled)
    }
    /// RFC 9494 section 4.6 knob, only meaningful with `llgr_stale_time`.
    pub fn llgr_partial_deployment(&self) -> bool {
        self.llgr_partial_deployment && self.llgr_stale_time().is_some()
    }
    /// The Restart Time to advertise, `None` when disabled.
    pub fn enabled_restart_time(&self) -> Option<u16> {
        (!self.disabled).then(|| self.restart_time.unwrap_or(GR_RESTART_TIME_DEFAULT))
    }
    /// Seconds a restarted peer's routes stay stale, `GR_STALE_TIME_DEFAULT` unless set.
    pub fn stale_time(&self) -> u16 {
        self.stale_time.unwrap_or(GR_STALE_TIME_DEFAULT)
    }
    /// Seconds to wait for End-of-RIB before route selection, 360 unless set.
    pub fn selection_deferral_time(&self) -> u16 {
        self.selection_deferral_time
            .unwrap_or(GR_SELECTION_DEFERRAL_TIME_DEFAULT)
    }
}

fn valid_graceful_restart(g: &BgpGracefulRestart) -> garde::Result {
    if g.restart_time.is_some_and(|t| t > GR_RESTART_TIME_MAX) {
        return Err(garde::Error::new(
            "graceful-restart restart-time must be at most 4095 seconds",
        ));
    }
    if g.stale_time == Some(0) || g.selection_deferral_time == Some(0) {
        return Err(garde::Error::new(
            "graceful-restart stale-time and selection-deferral-time must be at least 1 second",
        ));
    }
    if g.long_lived_stale_time
        .is_some_and(|t| t > LLGR_STALE_TIME_MAX)
    {
        return Err(garde::Error::new(
            "graceful-restart long-lived-stale-time must be at most 16777215 seconds",
        ));
    }
    if g.llgr_partial_deployment && g.long_lived_stale_time.is_none() {
        return Err(garde::Error::new(
            "graceful-restart llgr-partial-deployment needs long-lived-stale-time",
        ));
    }
    Ok(())
}

fn valid_confederation(instance: &BgpInstance) -> garde::Result {
    let c = &instance.confederation;
    let Some(id) = c.identifier else {
        if c.peers.is_empty() {
            return Ok(());
        }
        return Err(garde::Error::new(
            "confederation peers need a confederation identifier",
        ));
    };
    if id == 0 || id == u32::MAX || id == instance.asn {
        return Err(garde::Error::new(
            "confederation identifier must be a valid asn (1..=4294967294) different from this instance's asn",
        ));
    }
    let mut seen = std::collections::HashSet::new();
    for &p in &c.peers {
        if p == 0 || p == u32::MAX || p == instance.asn || p == id || !seen.insert(p) {
            return Err(garde::Error::new(
                "confederation peers must be distinct valid asns, neither this instance's asn nor the confederation identifier",
            ));
        }
    }
    Ok(())
}

/// The placeholder a new `BgpInstance` starts from (`edit` on a missing one).
impl Default for BgpInstance {
    fn default() -> Self {
        BgpInstance {
            name: String::new(),
            router_id: Ipv4Addr::UNSPECIFIED,
            asn: 0,
            peer_groups: Vec::new(),
            peers: Vec::new(),
            cluster_id: None,
            maximum_paths: None,
            maximum_paths_weighted: false,
            confederation: crate::schema::BgpConfederation::default(),
            mac_mobility: crate::schema::BgpMacMobility::default(),
            rpki_caches: Vec::new(),
            bmp_stations: Vec::new(),
            aggregates: Vec::new(),
            graceful_restart: crate::schema::BgpGracefulRestart::default(),
            routing_table: None,
            redistribute_policy: None,
            listen_ranges: Vec::new(),
            listen_limit: None,
            listen_idle: None,
            interface_peers: Vec::new(),
            link_state_sources: Vec::new(),
            link_state_as: None,
        }
    }
}

/// Cross-instance check needing both `BgpInstance.asn` and a sibling
/// `BgpPeerGroup`'s fields — a per-field `custom` closure scoped to
/// `peer_groups` can't see `asn` (a different field on the same parent), so
/// this is wired one level up, on `Config.bgp_instances` itself (mirrors
/// `routing_table::valid_redistribute_rules`'s wiring on
/// `Config.routing_tables`).
///
/// - `route_reflector_client` and `route_server_client` are mutually
///   exclusive on the same peer-group.
/// - `route_reflector_client` requires an iBGP peer-group (`remote_as ==
///   asn`) — reflection is an iBGP-only concept (RFC 4456).
/// - `announce_rpki_state` requires an iBGP peer-group: RFC 8097's
///   community is non-transitive, and ignored when received over eBGP.
/// - `blackhole` requires an eBGP peer-group (RFC 7999 is customer-facing).
/// - `graceful_shutdown` requires an eBGP peer-group (RFC 8326 is eBGP-only).
/// - `route_server_client` requires an eBGP peer-group (`remote_as != asn`)
///   — a route server's transparency (no `AS_PATH` prepend) is an eBGP concept
///   (RFC 7947) — outside the confederation, if there is one.
/// - `confederation`: identifier in 1..=4294967294 and not `asn`; peers
///   distinct, neither `asn` nor the identifier (RFC 5065).
pub(crate) fn valid_route_reflection_and_server(instances: &[BgpInstance]) -> garde::Result {
    for instance in instances {
        valid_confederation(instance)?;
        for group in &instance.peer_groups {
            if group.route_reflector_client && group.route_server_client {
                return Err(garde::Error::new(
                    "route-reflector-client and route-server-client are mutually exclusive",
                ));
            }
            if group.route_reflector_client && group.remote_as != instance.asn {
                return Err(garde::Error::new(
                    "route-reflector-client requires an iBGP peer-group (remote-as must equal this instance's asn)",
                ));
            }
            if group.announce_rpki_state && group.remote_as != instance.asn {
                return Err(garde::Error::new(
                    "announce-rpki-state requires an iBGP peer-group (remote-as must equal this instance's asn)",
                ));
            }
            if group.graceful_shutdown && group.remote_as == instance.asn {
                return Err(garde::Error::new(
                    "graceful-shutdown requires an eBGP peer-group (remote-as must differ from this instance's asn)",
                ));
            }
            if group.blackhole.is_some() && group.remote_as == instance.asn {
                return Err(garde::Error::new(
                    "blackhole requires an eBGP peer-group (remote-as must differ from this instance's asn)",
                ));
            }
            if group.damping.is_some() && group.remote_as == instance.asn {
                return Err(garde::Error::new(
                    "damping requires an eBGP peer-group (remote-as must differ from this instance's asn)",
                ));
            }
            if group.route_server_client && group.remote_as == instance.asn {
                return Err(garde::Error::new(
                    "route-server-client requires an eBGP peer-group (remote-as must differ from this instance's asn)",
                ));
            }
            if group.route_server_client && instance.confederation.is_member(group.remote_as) {
                return Err(garde::Error::new(
                    "route-server-client requires a peer-group outside the confederation (remote-as must not be a confederation peer)",
                ));
            }
            if group.add_path_send_count.is_some()
                && !matches!(
                    group.effective_add_path(),
                    Some(crate::schema::BgpAddPath::Send | crate::schema::BgpAddPath::Both)
                )
            {
                return Err(garde::Error::new(
                    "add-path-send-count requires add-path send or both",
                ));
            }
            valid_role(instance, group)?;
            valid_external_only_knobs(instance, group)?;
            if let Some(l) = group.local_as {
                valid_local_as(instance, group.remote_as, group.route_server_client, l.asn)?;
            }
        }
    }
    Ok(())
}

/// RFC 9234 roles are an eBGP concept (not iBGP, not a confederation
/// member); `strict-mode` and `aspa-reject-invalid` need a role; the role is the PEERS' role (#2070),
/// so a route-server-client group's peers are route-server-clients.
fn valid_role(instance: &BgpInstance, group: &crate::schema::BgpPeerGroup) -> garde::Result {
    use crate::schema::BgpRole::RouteServerClient;
    let Some(role) = group.role else {
        return if group.strict_mode {
            Err(garde::Error::new("strict-mode requires a role"))
        } else if group.aspa_reject_invalid {
            Err(garde::Error::new("aspa-reject-invalid requires a role"))
        } else {
            Ok(())
        };
    };
    if group.remote_as == instance.asn || instance.confederation.is_member(group.remote_as) {
        return Err(garde::Error::new(
            "role requires an eBGP peer-group outside the confederation",
        ));
    }
    if group.route_server_client && role != RouteServerClient {
        return Err(garde::Error::new(format!(
            "bgp-instance '{}' peer-group '{}': role {} is refused on a route-server-client peer-group; the role is the peers' role, use route-server-client",
            instance.name,
            group.name,
            role.as_str(),
        )));
    }
    Ok(())
}

/// #1740 `allowas-in`, `as-override` and `remove-private-as` rewrite eBGP
/// paths: refused on an iBGP group (`remote-as internal` or our own ASN) and
/// on a confederation member's group.
fn valid_external_only_knobs(
    instance: &BgpInstance,
    group: &crate::schema::BgpPeerGroup,
) -> garde::Result {
    let any = group.allowas_in.is_some() || group.as_override || group.remove_private_as.is_some();
    let internal = group.remote_as == instance.asn
        || group.remote_as_kind == Some(crate::schema::RemoteAsKind::Internal)
        || instance.confederation.is_member(group.remote_as);
    if any && internal {
        return Err(garde::Error::new(
            "allowas-in, as-override and remove-private-as need an eBGP peer-group outside the confederation",
        ));
    }
    Ok(())
}

/// `local-as` only means something toward a peer outside our AS (and
/// confederation), and must be an AS that is neither ours nor the peer's.
fn valid_local_as(
    instance: &BgpInstance,
    remote_as: u32,
    route_server_client: bool,
    asn: u32,
) -> garde::Result {
    let err = |m: &str| Err(garde::Error::new(format!("local-as {m}")));
    if asn == 0 || asn == u32::MAX {
        return err("must be in 1..=4294967294");
    }
    if remote_as == instance.asn || instance.confederation.is_member(remote_as) {
        return err("requires an eBGP peer-group outside the confederation");
    }
    if asn == instance.asn || instance.confederation.identifier == Some(asn) {
        return err("must differ from this instance's asn and confederation identifier");
    }
    if asn == remote_as {
        return err("must differ from the peer-group's remote-as");
    }
    if route_server_client {
        return err("and route-server-client are mutually exclusive");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use garde::Validate as _;

    use crate::schema::Config;

    use super::BgpInstance;

    fn instance(name: &str, asn: u32) -> BgpInstance {
        BgpInstance {
            name: name.to_string(),
            router_id: Ipv4Addr::new(1, 1, 1, 1),
            asn,
            peer_groups: Vec::new(),
            peers: Vec::new(),
            cluster_id: None,
            maximum_paths: None,
            maximum_paths_weighted: false,
            confederation: crate::schema::BgpConfederation::default(),
            mac_mobility: crate::schema::BgpMacMobility::default(),
            rpki_caches: Vec::new(),
            bmp_stations: Vec::new(),
            aggregates: Vec::new(),
            graceful_restart: crate::schema::BgpGracefulRestart::default(),
            routing_table: None,
            redistribute_policy: None,
            listen_ranges: Vec::new(),
            listen_limit: None,
            listen_idle: None,
            interface_peers: Vec::new(),
            link_state_sources: Vec::new(),
            link_state_as: None,
        }
    }

    fn config_with(instances: Vec<BgpInstance>) -> Config {
        Config {
            bgp_instances: instances,
            ..Default::default()
        }
    }

    #[test]
    fn valid_instance_passes() {
        let cfg = config_with(vec![instance("default", 65000)]);
        cfg.validate_with(&cfg).unwrap();
    }

    #[test]
    fn asn_zero_fails() {
        let cfg = config_with(vec![instance("default", 0)]);
        assert!(cfg.validate_with(&cfg).is_err());
    }

    #[test]
    fn asn_max_reserved_fails() {
        let cfg = config_with(vec![instance("default", 4_294_967_295)]);
        assert!(cfg.validate_with(&cfg).is_err());
    }

    #[test]
    fn graceful_restart_timers_are_checked() {
        use super::BgpGracefulRestart;
        let with = |f: fn(&mut BgpGracefulRestart)| {
            let mut g = BgpGracefulRestart::default();
            f(&mut g);
            g
        };
        let cases = [
            (BgpGracefulRestart::default(), true),
            (with(|g| g.restart_time = Some(4095)), true),
            (with(|g| g.restart_time = Some(4096)), false),
            (with(|g| g.stale_time = Some(0)), false),
            (with(|g| g.selection_deferral_time = Some(0)), false),
        ];
        for (g, ok) in cases {
            let mut i = instance("default", 65000);
            i.graceful_restart = g;
            let cfg = config_with(vec![i]);
            assert_eq!(cfg.validate_with(&cfg).is_ok(), ok, "{g:?}");
        }
    }

    /// Default-on: an instance saved before graceful restart existed loads
    /// with it enabled and default timers.
    #[test]
    fn graceful_restart_defaults_to_on() {
        let json = r#"{"name":"r1","router_id":"1.1.1.1","asn":65000,"peer_groups":[],
            "peers":[],"cluster_id":null,"routing_table":null,"redistribute_policy":null}"#;
        let i: BgpInstance = serde_json::from_str(json).unwrap();
        assert_eq!(i.graceful_restart.enabled_restart_time(), Some(120));
        assert_eq!(i.graceful_restart.stale_time(), 180);
        assert_eq!(i.graceful_restart.selection_deferral_time(), 360);
        let off = super::BgpGracefulRestart {
            disabled: true,
            ..Default::default()
        };
        assert_eq!(off.enabled_restart_time(), None);
    }

    #[test]
    fn llgr_knobs_validate() {
        use super::{valid_graceful_restart as v, BgpGracefulRestart as G};
        assert!(v(&G::default()).is_ok());
        let on = G {
            long_lived_stale_time: Some(20),
            ..Default::default()
        };
        assert!(v(&on).is_ok());
        assert_eq!(on.llgr_stale_time(), Some(20));
        assert!(v(&G {
            long_lived_stale_time: Some(0x0100_0000),
            ..Default::default()
        })
        .is_err());
        let pd = G {
            llgr_partial_deployment: true,
            ..Default::default()
        };
        assert!(v(&pd).is_err());
        let both = G {
            llgr_partial_deployment: true,
            ..on
        };
        assert!(v(&both).is_ok() && both.llgr_partial_deployment());
        let off = G {
            disabled: true,
            ..both
        };
        assert!(off.llgr_stale_time().is_none() && !off.llgr_partial_deployment());
    }

    #[test]
    fn add_path_send_count_range_and_mode() {
        use crate::schema::BgpAddPath::{Both, Receive, Send};
        let check = |count: u8, mode: Option<crate::schema::BgpAddPath>, rs: bool| {
            let mut i = instance("default", 65000);
            let mut g = group_with_flags("pg1", 65001, false, false);
            g.add_path = mode;
            g.route_server_client = rs;
            g.add_path_send_count = Some(count);
            i.peer_groups.push(g);
            let cfg = config_with(vec![i]);
            cfg.validate_with(&cfg).is_ok()
        };
        for (n, ok) in [(1, false), (2, true), (64, true), (65, false)] {
            assert_eq!(check(n, Some(Send), false), ok, "add-path-send-count {n}");
        }
        assert!(!check(2, Some(Receive), false));
        assert!(!check(2, None, false));
        assert!(check(2, Some(Both), false));
        assert!(
            check(2, None, true),
            "a route-server client is both by default"
        );
    }

    #[test]
    fn maximum_paths_range() {
        for (n, ok) in [(0, false), (1, true), (64, true), (65, false)] {
            let mut i = instance("default", 65000);
            i.maximum_paths = Some(n);
            let cfg = config_with(vec![i]);
            assert_eq!(cfg.validate_with(&cfg).is_ok(), ok, "maximum-paths {n}");
        }
    }

    #[test]
    fn duplicate_name_fails() {
        let cfg = config_with(vec![instance("vrf-a", 65001), instance("vrf-a", 65002)]);
        assert!(cfg.validate_with(&cfg).is_err());
    }

    #[test]
    fn normalized_name_collision_fails() {
        let cfg = config_with(vec![instance("vrf-a", 65001), instance("VRF_a", 65002)]);
        let e = cfg.validate_with(&cfg).unwrap_err().to_string();
        assert!(e.contains("collides with"), "{e}");
    }

    #[test]
    fn distinct_names_pass() {
        let cfg = config_with(vec![instance("vrf-a", 65001), instance("vrf-b", 65002)]);
        cfg.validate_with(&cfg).unwrap();
    }

    /// The cross-field `keepalive_interval < hold_time` check is wired on
    /// `peer_groups` (not on `BgpPeerGroup` itself, which can't see sibling
    /// fields) — this proves it fires per-group, not globally across the
    /// whole list.
    #[test]
    fn invalid_timer_combo_on_one_group_fails_even_with_another_valid_group() {
        use crate::schema::{AddressFamily, BgpPeerGroup};

        let mut inst = instance("r1", 65000);
        inst.peer_groups = vec![
            BgpPeerGroup {
                bfd: None,
                name: "valid".to_string(),
                remote_as: 65001,
                source_address: None,
                address_families: vec![AddressFamily::Ipv4Unicast],
                hold_time: Some(30),
                keepalive_interval: Some(10),
                connect_retry_time: None,
                mrai: None,
                route_refresh_stale_time: None,
                damping: None,
                max_hops: None,
                auth: None,
                next_hop: None,
                route_reflector_client: false,
                route_server_client: false,
                import_policy: None,
                export_policy: None,
                evpn_import_policy: None,
                evpn_export_policy: None,
                enforce_first_as: None,
                flowspec_validation: crate::schema::BgpFlowspecValidation::default(),
                flowspec_import_policy: None,
                flowspec_export_policy: None,
                shutdown: None,
                maximum_prefix: crate::schema::BgpMaximumPrefix::default(),
                announce_rpki_state: false,
                soft_reconfiguration_inbound: false,
                color_steering: false,
                graceful_shutdown: false,
                graceful_shutdown_receive_disabled: false,
                blackhole: None,
                local_as: None,
                remote_as_kind: None,
                allowas_in: None,
                as_override: false,
                remove_private_as: None,
                default_originate_ipv4: None,
                default_originate_ipv6: None,
                orf_receive: false,
                orf_send: None,
                aspa_reject_invalid: false,
                link_state_receive: false,
                vpn_next_hop_self: false,
                site_of_origin: None,
                add_path: None,
                add_path_send_count: None,
                role: None,
                strict_mode: false,
                send_hold_time: None,
            },
            BgpPeerGroup {
                bfd: None,
                name: "invalid".to_string(),
                remote_as: 65002,
                source_address: None,
                address_families: vec![AddressFamily::Ipv4Unicast],
                hold_time: Some(30),
                keepalive_interval: Some(30),
                connect_retry_time: None,
                mrai: None,
                route_refresh_stale_time: None,
                damping: None,
                max_hops: None,
                auth: None,
                next_hop: None,
                route_reflector_client: false,
                route_server_client: false,
                import_policy: None,
                export_policy: None,
                evpn_import_policy: None,
                evpn_export_policy: None,
                enforce_first_as: None,
                flowspec_validation: crate::schema::BgpFlowspecValidation::default(),
                flowspec_import_policy: None,
                flowspec_export_policy: None,
                shutdown: None,
                maximum_prefix: crate::schema::BgpMaximumPrefix::default(),
                announce_rpki_state: false,
                soft_reconfiguration_inbound: false,
                color_steering: false,
                graceful_shutdown: false,
                graceful_shutdown_receive_disabled: false,
                blackhole: None,
                local_as: None,
                remote_as_kind: None,
                allowas_in: None,
                as_override: false,
                remove_private_as: None,
                default_originate_ipv4: None,
                default_originate_ipv6: None,
                orf_receive: false,
                orf_send: None,
                aspa_reject_invalid: false,
                link_state_receive: false,
                vpn_next_hop_self: false,
                site_of_origin: None,
                add_path: None,
                add_path_send_count: None,
                role: None,
                strict_mode: false,
                send_hold_time: None,
            },
        ];
        let cfg = config_with(vec![inst]);
        assert!(cfg.validate_with(&cfg).is_err());
    }

    fn group_with_flags(
        name: &str,
        remote_as: u32,
        route_reflector_client: bool,
        route_server_client: bool,
    ) -> crate::schema::BgpPeerGroup {
        use crate::schema::AddressFamily;
        crate::schema::BgpPeerGroup {
            bfd: None,
            name: name.to_string(),
            remote_as,
            source_address: None,
            address_families: vec![AddressFamily::Ipv4Unicast],
            hold_time: None,
            keepalive_interval: None,
            connect_retry_time: None,
            mrai: None,
            route_refresh_stale_time: None,
            damping: None,
            max_hops: None,
            auth: None,
            next_hop: None,
            route_reflector_client,
            route_server_client,
            import_policy: None,
            export_policy: None,
            evpn_import_policy: None,
            evpn_export_policy: None,
            enforce_first_as: None,
            flowspec_validation: crate::schema::BgpFlowspecValidation::default(),
            flowspec_import_policy: None,
            flowspec_export_policy: None,
            shutdown: None,
            maximum_prefix: crate::schema::BgpMaximumPrefix::default(),
            announce_rpki_state: false,
            soft_reconfiguration_inbound: false,
            color_steering: false,
            graceful_shutdown: false,
            graceful_shutdown_receive_disabled: false,
            blackhole: None,
            local_as: None,
            remote_as_kind: None,
            allowas_in: None,
            as_override: false,
            remove_private_as: None,
            default_originate_ipv4: None,
            default_originate_ipv6: None,
            orf_receive: false,
            orf_send: None,
            aspa_reject_invalid: false,
            link_state_receive: false,
            vpn_next_hop_self: false,
            site_of_origin: None,
            add_path: None,
            add_path_send_count: None,
            role: None,
            strict_mode: false,
            send_hold_time: None,
        }
    }

    #[test]
    fn route_reflector_and_route_server_client_together_fails() {
        let mut inst = instance("r1", 65000);
        inst.peer_groups = vec![group_with_flags("pg1", 65000, true, true)];
        let cfg = config_with(vec![inst]);
        assert!(cfg.validate_with(&cfg).is_err());
    }

    #[test]
    fn route_reflector_client_on_ebgp_group_fails() {
        let mut inst = instance("r1", 65000);
        inst.peer_groups = vec![group_with_flags("pg1", 65001, true, false)];
        let cfg = config_with(vec![inst]);
        assert!(cfg.validate_with(&cfg).is_err());
    }

    #[test]
    fn announce_rpki_state_needs_an_ibgp_group() {
        for (remote_as, ok) in [(65001, false), (65000, true)] {
            let mut inst = instance("r1", 65000);
            let mut g = group_with_flags("pg1", remote_as, false, false);
            g.announce_rpki_state = true;
            inst.peer_groups = vec![g];
            let cfg = config_with(vec![inst]);
            assert_eq!(cfg.validate_with(&cfg).is_ok(), ok, "remote-as {remote_as}");
        }
    }

    #[test]
    fn graceful_shutdown_needs_an_ebgp_group() {
        for (remote_as, ok) in [(65001, true), (65000, false)] {
            let mut inst = instance("r1", 65000);
            let mut g = group_with_flags("pg1", remote_as, false, false);
            g.graceful_shutdown = true;
            // The receiver-side opt-out is accepted anywhere.
            g.graceful_shutdown_receive_disabled = true;
            inst.peer_groups = vec![g];
            let cfg = config_with(vec![inst]);
            assert_eq!(cfg.validate_with(&cfg).is_ok(), ok, "remote-as {remote_as}");
        }
    }

    #[test]
    fn route_reflector_client_on_ibgp_group_passes() {
        let mut inst = instance("r1", 65000);
        inst.peer_groups = vec![group_with_flags("pg1", 65000, true, false)];
        let cfg = config_with(vec![inst]);
        cfg.validate_with(&cfg).unwrap();
    }

    #[test]
    fn route_server_client_on_ibgp_group_fails() {
        let mut inst = instance("r1", 65000);
        inst.peer_groups = vec![group_with_flags("pg1", 65000, false, true)];
        let cfg = config_with(vec![inst]);
        assert!(cfg.validate_with(&cfg).is_err());
    }

    #[test]
    fn route_server_client_on_ebgp_group_passes() {
        let mut inst = instance("r1", 65000);
        inst.peer_groups = vec![group_with_flags("pg1", 65001, false, true)];
        let cfg = config_with(vec![inst]);
        cfg.validate_with(&cfg).unwrap();
    }

    #[test]
    fn confederation_is_checked() {
        use super::BgpConfederation;
        let check = |identifier: u32, peers: Vec<u32>, rs_remote: Option<u32>| {
            let mut inst = instance("r1", 65101);
            inst.confederation = BgpConfederation {
                identifier: Some(identifier),
                peers,
            };
            if let Some(r) = rs_remote {
                inst.peer_groups = vec![group_with_flags("pg1", r, false, true)];
            }
            let cfg = config_with(vec![inst]);
            cfg.validate_with(&cfg).is_ok()
        };
        assert!(check(65100, vec![65102, 65103], None));
        assert!(!check(0, vec![], None), "identifier 0");
        assert!(!check(65101, vec![], None), "identifier == asn");
        assert!(!check(65100, vec![65101], None), "peer == asn");
        assert!(!check(65100, vec![65100], None), "peer == identifier");
        assert!(!check(65100, vec![65102, 65102], None), "duplicate peer");
        assert!(check(65100, vec![65102], Some(65003)), "external rs client");
        assert!(!check(65100, vec![65102], Some(65102)), "confed rs client");
        let mut inst = instance("r1", 65101);
        inst.confederation.peers = vec![65102];
        let cfg = config_with(vec![inst]);
        assert!(cfg.validate_with(&cfg).is_err(), "peers without identifier");
    }

    #[test]
    fn aggregates_are_checked() {
        use super::BgpAggregate;
        let check = |prefixes: &[&str]| {
            let mut inst = instance("r1", 65000);
            inst.aggregates = prefixes
                .iter()
                .map(|p| BgpAggregate {
                    prefix: p.parse().unwrap(),
                    ..Default::default()
                })
                .collect();
            let cfg = config_with(vec![inst]);
            cfg.validate_with(&cfg).is_ok()
        };
        assert!(check(&["198.51.0.0/16", "2001:db8::/32"]));
        assert!(!check(&["198.51.1.0/16"]), "host bits set");
        assert!(!check(&["198.51.0.1/32"]), "host route");
        assert!(!check(&["2001:db8::1/128"]), "v6 host route");
        assert!(!check(&["198.51.0.0/16", "198.51.0.0/16"]), "duplicate");
    }

    #[test]
    fn rpki_caches_are_checked() {
        use super::RpkiCache;
        use crate::schema::BgpAuth;
        let check = |caches: Vec<RpkiCache>| {
            let mut inst = instance("r1", 65000);
            inst.rpki_caches = caches;
            let mut cfg = config_with(vec![inst]);
            cfg.admin.keys = vec![crate::schema::AdminKey {
                label: "k".to_string(),
                secret: "s3cr3t".to_string(),
            }];
            cfg.validate_with(&cfg).is_ok()
        };
        let cache = |a: &str, port: u16| RpkiCache {
            address: a.parse().unwrap(),
            port: Some(port),
            preference: 0,
            auth: None,
            tls: None,
        };
        assert!(check(vec![
            cache("192.0.2.1", 323),
            cache("2001:db8::1", 8282)
        ]));
        assert!(!check(vec![cache("192.0.2.1", 0)]), "port 0");
        assert!(!check(vec![RpkiCache::default()]), "unspecified address");
        assert!(
            !check(vec![cache("192.0.2.1", 323), cache("192.0.2.1", 8282)]),
            "duplicate address"
        );
        let old: super::BgpInstance = serde_json::from_str(
            r#"{"name":"r1","router_id":"1.1.1.1","asn":1,"peer_groups":[],"peers":[],"cluster_id":null,"routing_table":null,"redistribute_policy":null}"#,
        )
        .unwrap();
        assert!(
            old.rpki_caches.is_empty(),
            "a saved config without caches loads"
        );
        let c: RpkiCache = serde_json::from_str(r#"{"address":"192.0.2.1"}"#).unwrap();
        assert_eq!((c.port, c.effective_port(), c.preference), (None, 323, 0));
        assert_eq!(c.auth, None, "a saved cache without auth loads");
        assert_eq!(c.tls, None, "a saved cache without tls loads");
        let c: RpkiCache = serde_json::from_str(r#"{"address":"192.0.2.1","port":323}"#).unwrap();
        assert_eq!(c.port, Some(323), "a port saved as a number loads");
        // Same key rules as a peer-group's auth.
        let md5 = |label: &str| {
            let mut c = cache("192.0.2.1", 323);
            c.auth = Some(BgpAuth::Md5 {
                key_ref: label.into(),
            });
            c
        };
        assert!(check(vec![md5("k")]));
        assert!(!check(vec![md5("nope")]), "unknown admin key");
        let mut ao = cache("192.0.2.1", 323);
        ao.auth = Some(BgpAuth::Ao { keys: vec![] });
        assert!(!check(vec![ao]), "ao with no key");
        let json = serde_json::to_string(&md5("k")).unwrap();
        assert_eq!(serde_json::from_str::<RpkiCache>(&json).unwrap(), md5("k"));
    }

    #[test]
    fn rpki_cache_tls_is_checked() {
        use super::{RpkiCache, RpkiTls};
        let fp = format!("SHA-256:{}", ["ab"; 32].join(":"));
        let check = |tls: RpkiTls, md5: bool| {
            let mut inst = instance("r1", 65000);
            let c = RpkiCache {
                address: "192.0.2.1".parse().unwrap(),
                auth: md5.then(|| crate::schema::BgpAuth::Md5 {
                    key_ref: "k".into(),
                }),
                tls: Some(tls),
                ..Default::default()
            };
            assert_eq!(c.effective_port(), 324);
            inst.rpki_caches = vec![c];
            let mut cfg = config_with(vec![inst]);
            cfg.admin.keys = vec![crate::schema::AdminKey {
                label: "k".to_string(),
                secret: "s3cr3t".to_string(),
            }];
            cfg.validate_with(&cfg).is_ok()
        };
        let tls = |a: Option<&str>, f: Option<&str>, n: Option<&str>| RpkiTls {
            trust_anchor: a.map(Into::into),
            fingerprint: f.map(Into::into),
            server_name: n.map(Into::into),
        };
        let (pem, name) = (Some("pem"), Some("cache.example"));
        assert!(check(tls(pem, None, name), false));
        assert!(check(tls(None, Some(&fp), None), false));
        assert!(!check(tls(pem, None, name), true), "tls with md5");
        assert!(!check(tls(None, None, name), false), "no trust");
        assert!(!check(tls(pem, Some(&fp), name), false), "both trusts");
        assert!(!check(tls(pem, None, None), false), "anchor without a name");
        assert!(!check(tls(pem, None, Some("")), false), "empty name");
        assert!(!check(tls(None, Some("SHA-256:00"), None), false), "bad fp");
    }

    #[test]
    fn aspa_reject_invalid_needs_a_role() {
        for (role, ok) in [
            (None, false),
            (Some(crate::schema::BgpRole::Customer), true),
        ] {
            let mut inst = instance("r1", 65000);
            let mut g = group_with_flags("pg1", 65001, false, false);
            g.aspa_reject_invalid = true;
            g.role = role;
            inst.peer_groups = vec![g];
            let cfg = config_with(vec![inst]);
            assert_eq!(cfg.validate_with(&cfg).is_ok(), ok, "role {role:?}");
        }
    }

    #[test]
    fn bmp_stations_are_checked() {
        use super::BmpStation;
        let check = |stations: Vec<BmpStation>| {
            let mut inst = instance("r1", 65000);
            inst.bmp_stations = stations;
            let cfg = config_with(vec![inst]);
            cfg.validate_with(&cfg).is_ok()
        };
        let st = |n: &str, a: &str, port: u16| BmpStation {
            name: n.into(),
            address: a.parse().unwrap(),
            port,
            ..Default::default()
        };
        assert!(check(vec![
            st("a", "192.0.2.1", 5000),
            st("b", "2001:db8::1", 1)
        ]));
        assert!(!check(vec![st("a", "192.0.2.1", 0)]), "port 0");
        assert!(!check(vec![BmpStation {
            name: "a".into(),
            ..Default::default()
        }]));
        assert!(!check(vec![st("a", "0.0.0.0", 5000)]), "unspecified");
        assert!(
            !check(vec![st("a", "192.0.2.1", 1), st("a", "192.0.2.2", 1)]),
            "dup"
        );
        assert!(!check(vec![st("a b", "192.0.2.1", 1)]), "charset");
        for (n, ok) in [(0, false), (1, true), (86400, true), (86401, false)] {
            let mut s = st("a", "192.0.2.1", 1);
            s.statistics_interval = Some(n);
            assert_eq!(check(vec![s]), ok, "interval {n}");
        }
        assert!(
            serde_json::from_str::<BmpStation>(r#"{"name":"a","address":"192.0.2.1"}"#).is_err()
        );
    }

    #[test]
    fn link_state_sources_and_receive_are_checked() {
        use crate::schema::{BgpLinkStateSource, IsisInstance, LinkStateProtocol, OspfInstance};
        let src = |name: &str, protocol, igp: &str| BgpLinkStateSource {
            name: name.into(),
            protocol,
            igp_instance: igp.into(),
            instance_id: 7,
        };
        let check = |sources: Vec<BgpLinkStateSource>| {
            let mut inst = instance("r1", 65000);
            inst.link_state_sources = sources;
            let mut cfg = config_with(vec![inst]);
            cfg.isis_instances = vec![IsisInstance {
                name: "c".into(),
                net: "49.0001.0000.0000.0001.00".into(),
                ..Default::default()
            }];
            cfg.ospf_instances = vec![OspfInstance {
                name: "c".into(),
                router_id: Ipv4Addr::new(1, 1, 1, 1),
                ..Default::default()
            }];
            cfg.validate_with(&cfg).map_err(|e| e.to_string())
        };
        let (isis, ospf) = (LinkStateProtocol::Isis, LinkStateProtocol::Ospf);
        let ok = check(vec![src("a", isis, "c"), src("b", ospf, "c")]);
        assert_eq!(ok, Ok(()), "one instance name in two protocols");
        for bad in [
            vec![src("a", LinkStateProtocol::Ospfv3, "c")],
            vec![src("a", isis, "none")],
            vec![src("a", isis, "c"), src("b", isis, "c")],
            vec![src("a", isis, "c"), src("a", ospf, "c")],
            vec![src("a b", isis, "c")],
        ] {
            let e = check(bad).unwrap_err();
            assert!(e.contains("bgp_instances"), "{e}");
        }
        // The receive switch needs its family.
        let mut inst = instance("r1", 65000);
        let mut g = group_with_flags("pg1", 65001, false, false);
        g.link_state_receive = true;
        inst.peer_groups = vec![g];
        let mut cfg = config_with(vec![inst]);
        assert!(cfg.validate_with(&cfg).is_err());
        let fam = crate::schema::AddressFamily::LinkState;
        cfg.bgp_instances[0].peer_groups[0]
            .address_families
            .push(fam);
        assert!(cfg.validate_with(&cfg).is_ok());
    }

    #[test]
    fn vpn_next_hop_self_and_site_of_origin_are_checked() {
        use crate::schema::AddressFamily::{Ipv4Unicast, Vpnv6Unicast};
        let check = |af, rs, soo: Option<&str>| {
            let mut inst = instance("r1", 65000);
            let mut g = group_with_flags("pg1", 65001, false, rs);
            g.vpn_next_hop_self = true;
            g.site_of_origin = soo.map(Into::into);
            g.address_families = vec![af];
            inst.peer_groups = vec![g];
            let cfg = config_with(vec![inst]);
            cfg.validate_with(&cfg)
                .map_err(|e| e.to_string())
                .err()
                .unwrap_or_default()
        };
        assert_eq!(check(Vpnv6Unicast, false, Some("65001:7")), "");
        assert!(check(Ipv4Unicast, false, None).contains("needs the vpnv4"));
        assert!(check(Vpnv6Unicast, true, None).contains("mutually exclusive"));
        assert!(check(Vpnv6Unicast, false, Some("x")).contains("site-of-origin must be"));
        // An old configuration has neither field.
        let mut old = serde_json::to_value(group_with_flags("pg1", 65001, false, false)).unwrap();
        let o = old.as_object_mut().unwrap();
        assert!(o.remove("vpn_next_hop_self").is_some() && o.remove("site_of_origin").is_some());
        let g: crate::schema::BgpPeerGroup = serde_json::from_value(old).unwrap();
        assert!(!g.vpn_next_hop_self && g.site_of_origin.is_none());
    }

    #[test]
    fn local_as_is_checked() {
        let check = |remote_as: u32, asn: u32, rs: bool, confed: bool| {
            let mut inst = instance("r1", 65000);
            if confed {
                inst.confederation = crate::schema::BgpConfederation {
                    identifier: Some(65100),
                    peers: vec![65002],
                };
            }
            let mut g = group_with_flags("pg1", remote_as, false, rs);
            g.local_as = Some(crate::schema::BgpLocalAs {
                asn,
                ..Default::default()
            });
            inst.peer_groups = vec![g];
            let cfg = config_with(vec![inst]);
            cfg.validate_with(&cfg).is_ok()
        };
        assert!(check(65001, 65009, false, false));
        assert!(check(65001, 65009, false, true), "external, confederated");
        assert!(!check(65000, 65009, false, false), "iBGP group");
        assert!(!check(65002, 65009, false, true), "confed member group");
        assert!(!check(65001, 65000, false, false), "== asn");
        assert!(!check(65001, 65100, false, true), "== identifier");
        assert!(!check(65001, 65001, false, false), "== remote-as");
        assert!(!check(65001, 0, false, false), "asn 0");
        assert!(!check(65001, 65009, true, false), "route-server-client");
    }

    #[test]
    fn remote_as_is_a_number_xor_a_kind() {
        use crate::schema::RemoteAsKind;
        let check = |remote_as: u32, kind: Option<RemoteAsKind>| {
            let mut inst = instance("r1", 65000);
            let mut g = group_with_flags("pg1", remote_as, false, false);
            g.remote_as_kind = kind;
            inst.peer_groups = vec![g];
            let cfg = config_with(vec![inst]);
            cfg.validate_with(&cfg).is_ok()
        };
        assert!(check(65001, None));
        assert!(check(0, Some(RemoteAsKind::External)));
        assert!(!check(0, None), "neither");
        assert!(!check(65001, Some(RemoteAsKind::External)), "both");
    }

    #[test]
    fn listen_ranges_and_interface_peers_are_checked() {
        let range = |p: &str, g: &str| crate::schema::BgpListenRange {
            prefix: p.parse().unwrap(),
            peer_group: g.into(),
        };
        let check = |ranges: Vec<crate::schema::BgpListenRange>| {
            let mut inst = instance("r1", 65000);
            inst.peer_groups = vec![group_with_flags("pg1", 65001, false, false)];
            inst.listen_ranges = ranges;
            let cfg = config_with(vec![inst]);
            cfg.validate_with(&cfg).is_ok()
        };
        assert!(check(vec![range("10.9.0.0/16", "pg1")]));
        assert!(!check(vec![range("10.9.0.0/16", "nope")]), "unknown group");
        assert!(
            !check(vec![
                range("10.9.0.0/16", "pg1"),
                range("10.9.0.0/16", "pg1")
            ]),
            "duplicate prefix"
        );
        assert!(
            !check(vec![range("2001:db8::/32", "pg1")]),
            "family not in the group"
        );

        let mut inst = instance("r1", 65000);
        inst.peer_groups = vec![group_with_flags("pg1", 65001, false, false)];
        inst.interface_peers = vec![crate::schema::BgpInterfacePeer {
            interface: "eth9".into(),
            peer_group: "pg1".into(),
        }];
        let cfg = config_with(vec![inst]);
        assert!(cfg.validate_with(&cfg).is_err(), "no such interface");
    }

    #[test]
    fn as_path_knobs_need_an_ebgp_group() {
        use crate::schema::RemoteAsKind;
        let check = |remote_as: u32, kind: Option<RemoteAsKind>, confed: bool| {
            let mut inst = instance("r1", 65000);
            if confed {
                inst.confederation = crate::schema::BgpConfederation {
                    identifier: Some(65100),
                    peers: vec![65002],
                };
            }
            let mut g = group_with_flags("pg1", remote_as, false, false);
            g.remote_as_kind = kind;
            g.as_override = true;
            inst.peer_groups = vec![g];
            let cfg = config_with(vec![inst]);
            cfg.validate_with(&cfg).is_ok()
        };
        assert!(check(65001, None, false));
        assert!(check(0, Some(RemoteAsKind::External), false));
        assert!(!check(65000, None, false), "iBGP by ASN");
        assert!(
            !check(0, Some(RemoteAsKind::Internal), false),
            "iBGP by kind"
        );
        assert!(!check(65002, None, true), "confederation member");
    }

    #[test]
    fn blackhole_needs_an_ebgp_group_and_an_existing_prefix_list() {
        let check = |remote_as: u32, list: &str, defined: bool| {
            let mut inst = instance("r1", 65000);
            let mut g = group_with_flags("pg1", remote_as, false, false);
            g.blackhole = Some(crate::schema::BgpBlackhole {
                prefix_list: list.to_string(),
            });
            inst.peer_groups = vec![g];
            let mut cfg = config_with(vec![inst]);
            if defined {
                cfg.prefix_lists = vec![crate::schema::PrefixList {
                    name: "bh".to_string(),
                    entries: vec![crate::schema::PrefixListEntry {
                        cidr: "192.0.2.0/24".parse().unwrap(),
                        range: Some((32, 32)),
                    }],
                }];
            }
            cfg.validate_with(&cfg).is_ok()
        };
        assert!(check(65001, "bh", true));
        assert!(!check(65001, "bh", false), "unknown prefix-list");
        assert!(!check(65000, "bh", true), "iBGP group");
    }

    #[test]
    fn damping_needs_an_ebgp_group_and_sane_values() {
        let d = crate::schema::BgpDamping::default();
        let check = |remote_as: u32, damping: crate::schema::BgpDamping| {
            let mut inst = instance("r1", 65000);
            let mut g = group_with_flags("pg1", remote_as, false, false);
            g.damping = Some(damping);
            inst.peer_groups = vec![g];
            let cfg = config_with(vec![inst]);
            cfg.validate_with(&cfg).is_ok()
        };
        assert!(check(65001, d));
        assert!(!check(65000, d), "iBGP group");
        assert!(
            !check(65001, crate::schema::BgpDamping { suppress: 750, ..d }),
            "suppress <= reuse"
        );
        assert!(!check(
            65001,
            crate::schema::BgpDamping { half_life: 0, ..d }
        ));
    }

    #[test]
    fn role_is_checked() {
        use crate::schema::BgpRole::{Customer, Provider, RouteServer, RouteServerClient};
        let check = |remote_as: u32,
                     role: Option<crate::schema::BgpRole>,
                     strict: bool,
                     rs: bool,
                     confed: bool| {
            let mut inst = instance("r1", 65000);
            if confed {
                inst.confederation = crate::schema::BgpConfederation {
                    identifier: Some(65100),
                    peers: vec![65002],
                };
            }
            let mut g = group_with_flags("pg1", remote_as, false, rs);
            g.role = role;
            g.strict_mode = strict;
            inst.peer_groups = vec![g];
            let cfg = config_with(vec![inst]);
            cfg.validate_with(&cfg).is_ok()
        };
        assert!(check(65001, Some(Provider), true, false, false));
        assert!(check(65001, None, false, false, false));
        assert!(
            !check(65001, None, true, false, false),
            "strict needs a role"
        );
        assert!(!check(65000, Some(Provider), false, false, false), "iBGP");
        assert!(
            !check(65002, Some(Provider), false, false, true),
            "confed member"
        );
        assert!(check(65001, Some(RouteServerClient), false, true, false));
        assert!(
            !check(65001, Some(RouteServer), false, true, false),
            "rs-client group: the peers are clients"
        );
        assert!(!check(65001, Some(Customer), false, true, false));
    }

    #[test]
    fn labels_are_given_over_ebgp_or_with_next_hop_self() {
        use crate::AddressFamily::{Ipv4LabeledUnicast, Ipv4Unicast, Vpnv6Unicast};
        let gives = |remote_as: u32, family, nhs: bool| {
            let mut inst = instance("r1", 65000);
            inst.confederation = crate::schema::BgpConfederation {
                identifier: Some(65100),
                peers: vec![65002],
            };
            let mut g = group_with_flags("pg1", remote_as, false, false);
            g.address_families = vec![family];
            g.vpn_next_hop_self = nhs;
            inst.peer_groups = vec![g];
            inst.gives_labels()
        };
        assert!(gives(65000, Ipv4LabeledUnicast, false));
        assert!(gives(65001, Vpnv6Unicast, false));
        assert!(gives(65000, Vpnv6Unicast, true));
        assert!(!gives(65000, Vpnv6Unicast, false));
        assert!(!gives(65002, Vpnv6Unicast, false), "a confederation member");
        assert!(!gives(65001, Ipv4Unicast, false));
    }
}
