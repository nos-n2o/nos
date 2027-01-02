//! Routed multicast (#1827, #1830): `RoutingTable.multicast_routing` and the
//! per-link `multicast` section of `Interface`, `Subinterface` and
//! `BroadcastDomain`. Run by `nos-mrouted` (IGMP/MLD router side, PIM-SM/SSM,
//! BSR); see `docs/protocols/multicast.md`.

use std::collections::BTreeSet;
use std::net::IpAddr;

use ipnet::IpNet;
use nos_proto_derive::Cli;
use serde::{Deserialize, Serialize};

use super::{loopback_table_name, Config, InterfaceAddress, RoutingTable};

/// Kernel limit: 32 VIFs (and MIFs) per multicast routing table.
pub const MAX_VIFS: usize = 32;
/// Default IPv4 SSM range (RFC 4607).
pub const SSM_RANGE_V4: &str = "232.0.0.0/8";
/// Default IPv6 SSM range (RFC 4607: `ff3x::/32`, x the scope).
pub const SSM_RANGE_V6: &str = "ff30::/12";
/// Default register suppression time (RFC 7761 section 4.11), seconds.
pub const REGISTER_SUPPRESSION_DEFAULT: u16 = 60;
/// Default candidate-RP priority (RFC 7761 section 4.11, lower wins).
pub const RP_PRIORITY_DEFAULT: u8 = 192;
/// Default candidate-RP advertisement period (RFC 5059), seconds.
pub const RP_ADV_PERIOD_DEFAULT: u16 = 60;
/// Default candidate-BSR priority (RFC 5059 section 3.1.1, higher wins).
pub const BSR_PRIORITY_DEFAULT: u8 = 64;

/// When a last-hop router leaves the shared tree for the source tree.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, Cli)]
pub enum SptThreshold {
    /// Join the source tree on the first packet (RFC 7761 default).
    #[default]
    Immediate,
    /// Stay on the shared tree.
    Infinity,
}

/// A statically configured Rendezvous Point.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Cli)]
pub struct StaticRp {
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[cli(key)]
    /// The RP's unicast address; the key. Its family is the family it serves.
    pub address: IpAddr,
    /// Group ranges it serves; empty means every multicast group of its family.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    #[cfg_attr(feature = "arbitrary", arbitrary(with = crate::arbitrary_support::vec_ip_net))]
    #[cli(topic = MulticastRpGroups, words = "group")]
    pub groups: Vec<IpNet>,
    /// Wins over a BSR-learned RP for the same group (by default BSR wins).
    #[serde(default)]
    #[cli(topic = MulticastRpOverride, words = "override")]
    pub r#override: bool,
}

impl Default for StaticRp {
    fn default() -> Self {
        Self {
            address: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            groups: Vec::new(),
            r#override: false,
        }
    }
}

/// This router offers itself as RP through the BSR (RFC 5059 C-RP-Adv).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Cli)]
pub struct RpCandidate {
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[cli(key)]
    /// A local address of the table; the key. One candidate per family.
    pub address: IpAddr,
    /// RP priority, lower is preferred; `None` is 192.
    #[serde(default)]
    #[cli(topic = MulticastCandidatePriority, words = "priority")]
    pub priority: Option<u8>,
    /// Group ranges advertised; empty means every group of the family.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    #[cfg_attr(feature = "arbitrary", arbitrary(with = crate::arbitrary_support::vec_ip_net))]
    #[cli(topic = MulticastRpGroups, words = "group")]
    pub groups: Vec<IpNet>,
    /// C-RP-Adv period in seconds; `None` is 60.
    #[serde(default)]
    #[cli(topic = MulticastRpAdvPeriod, words = "adv-period")]
    pub adv_period: Option<u16>,
}

impl Default for RpCandidate {
    fn default() -> Self {
        Self {
            address: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            priority: None,
            groups: Vec::new(),
            adv_period: None,
        }
    }
}

/// This router stands for Bootstrap Router election (RFC 5059).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Cli)]
pub struct BsrCandidate {
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[cli(key)]
    /// A local address of the table; the key. One candidate per family.
    pub address: IpAddr,
    /// BSR priority, higher is preferred; `None` is 64.
    #[serde(default)]
    #[cli(topic = MulticastCandidatePriority, words = "priority")]
    pub priority: Option<u8>,
    /// Hash mask length; `None` is 30 (IPv4) or 126 (IPv6).
    #[serde(default)]
    #[cli(topic = MulticastBsrHashMaskLen, words = "hash-mask-length")]
    pub hash_mask_len: Option<u8>,
}

impl Default for BsrCandidate {
    fn default() -> Self {
        Self {
            address: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            priority: None,
            hash_mask_len: None,
        }
    }
}

/// An Anycast-RP set (RFC 4610): `address` is the RP address several routers
/// share; the router that gets a Register for it copies it to `peers`.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Cli)]
pub struct AnycastRp {
    /// The shared RP address, a local address of the table; the key.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[cli(key)]
    pub address: IpAddr,
    /// This router's own address in the set, a local address of the table:
    /// the source of the Register copies.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[cli(topic = MulticastAnycastRpSelf, words = "self")]
    pub self_address: IpAddr,
    /// The own addresses of the other routers of the set.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    #[cli(topic = MulticastAnycastRpPeer, words = "peer")]
    pub peers: Vec<IpAddr>,
}

impl Default for AnycastRp {
    fn default() -> Self {
        Self {
            address: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            self_address: IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
            peers: Vec::new(),
        }
    }
}

/// A static SSM mapping (RFC 4604 section 3): an IGMPv1/v2 or `MLDv1` report
/// for a group of `prefix` joins `(S,G)` for every source here.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Cli)]
pub struct SsmMap {
    /// The group range, inside an SSM range; the key.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[cfg_attr(feature = "arbitrary", arbitrary(with = crate::arbitrary_support::ip_net))]
    #[cli(key)]
    pub prefix: IpNet,
    /// The sources joined for it.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    #[cli(topic = MulticastSsmMapSource, words = "source")]
    pub sources: Vec<IpAddr>,
}

/// Multicast routing in one routing table (one MRT socket pair in
/// `nos-mrouted`).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Cli)]
pub struct MulticastRouting {
    /// Turns multicast routing on in this table.
    #[serde(default)]
    #[cli(topic = MulticastRoutingEnabled, words = "enabled")]
    pub enabled: bool,
    /// SSM ranges; empty means `232.0.0.0/8` and `ff3x::/32`.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    #[cfg_attr(feature = "arbitrary", arbitrary(with = crate::arbitrary_support::vec_ip_net))]
    #[cli(topic = MulticastSsmRange, words = "ssm-range")]
    pub ssm_ranges: Vec<IpNet>,
    /// Static Rendezvous Points.
    #[serde(default)]
    #[cli(topic = MulticastRp, words = "rp")]
    pub rp: Vec<StaticRp>,
    /// Candidate RP, at most one per family.
    #[serde(default)]
    #[cli(topic = MulticastRpCandidate, words = "rp-candidate")]
    pub rp_candidates: Vec<RpCandidate>,
    /// Candidate BSR, at most one per family.
    #[serde(default)]
    #[cli(topic = MulticastBsrCandidate, words = "bsr-candidate")]
    pub bsr_candidates: Vec<BsrCandidate>,
    /// When a last-hop router switches to the source tree.
    #[serde(default)]
    #[cli(topic = MulticastSptThreshold, words = "spt-threshold")]
    pub spt_threshold: SptThreshold,
    /// Register-Stop suppression time in seconds; `None` is 60.
    #[serde(default)]
    #[cli(topic = MulticastRegisterSuppression, words = "register-suppression")]
    pub register_suppression: Option<u16>,
    /// Source address of the Registers this router sends; `None`: the
    /// address of the interface toward the RP.
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    #[cli(topic = MulticastRegisterSource, words = "register-source")]
    pub register_source: Option<IpAddr>,
    /// EVPN Optimized Inter-Subnet Multicast (RFC 9625) in this IP-VRF.
    #[serde(default)]
    #[cli(topic = MulticastOism, words = "oism")]
    pub oism: Oism,
    /// Anycast-RP sets (RFC 4610). The shared address also needs an `rp` or
    /// `rp-candidate` entry: this one only says which routers share it.
    #[serde(default)]
    #[cli(topic = MulticastAnycastRp, words = "anycast-rp")]
    pub anycast_rp: Vec<AnycastRp>,
    /// Static SSM mappings for hosts without `IGMPv3`/`MLDv2`.
    #[serde(default)]
    #[cli(topic = MulticastSsmMap, words = "ssm-map")]
    pub ssm_map: Vec<SsmMap>,
}

/// RFC 9625 section 3.3: where tenant multicast routers may sit; it decides
/// which SMET routes a PE originates.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, Cli)]
pub enum OismTenantRouterCase {
    /// Case 1: no tenant multicast router anywhere.
    #[default]
    NoRouter,
    /// Case 2: tenant routers may sit on several domains: only SBD-SMET.
    MultiBd,
    /// Case 3: tenant routers on one domain only.
    SingleBd,
}

/// EVPN OISM settings of one IP-VRF (RFC 9625).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Cli)]
pub struct Oism {
    /// Turns OISM on; the table's `oism-sbd` domain is its SBD.
    #[serde(default)]
    #[cli(topic = OismEnabled, words = "enabled")]
    pub enabled: bool,
    /// RFC 9625 section 3.3 case.
    #[serde(default)]
    #[cli(topic = OismTenantRouterCase, words = "tenant-router-case")]
    pub tenant_router_case: OismTenantRouterCase,
    /// Section 6.2: the domain an external PIM router sits on.
    #[serde(default)]
    #[cli(topic = OismGatewayBd, words = "gateway-bd")]
    pub gateway_bd: Option<String>,
    /// Section 5: IP Multicast Gateway toward non-OISM PEs.
    #[serde(default)]
    #[cli(topic = OismIpmg, words = "ipmg")]
    pub ipmg: bool,
    /// Section 6.1.4: PIM/EVPN Gateway.
    #[serde(default)]
    #[cli(topic = OismPeg, words = "peg")]
    pub peg: bool,
}

impl MulticastRouting {
    /// The SSM ranges in force (the configured ones, else both defaults).
    #[must_use]
    pub fn effective_ssm_ranges(&self) -> Vec<IpNet> {
        if self.ssm_ranges.is_empty() {
            vec![
                SSM_RANGE_V4.parse().expect("constant"),
                SSM_RANGE_V6.parse().expect("constant"),
            ]
        } else {
            self.ssm_ranges.clone()
        }
    }

    /// Whether `group` falls in an SSM range.
    #[must_use]
    pub fn is_ssm(&self, group: IpAddr) -> bool {
        is_ssm_group(&self.effective_ssm_ranges(), group)
    }

    /// The Anycast-RP set of `rp` this router is in (RFC 4610).
    #[must_use]
    pub fn anycast(&self, rp: IpAddr) -> Option<&AnycastRp> {
        self.anycast_rp.iter().find(|a| a.address == rp)
    }

    /// The sources every `ssm-map` covering `group` names.
    #[must_use]
    pub fn mapped_sources(&self, group: IpAddr) -> BTreeSet<IpAddr> {
        self.ssm_map
            .iter()
            .filter(|m| m.prefix.contains(&group))
            .flat_map(|m| m.sources.iter().copied())
            .collect()
    }
}

/// Whether `group` falls in one of `ranges`. The IPv6 default `ff30::/12`
/// only matches the `ff3x::/32` part (RFC 4607: the second 16 bits are 0).
#[must_use]
pub fn is_ssm_group(ranges: &[IpNet], group: IpAddr) -> bool {
    ranges.iter().any(|r| {
        r.contains(&group)
            && match (r, group) {
                (IpNet::V6(n), IpAddr::V6(g)) if n.to_string() == SSM_RANGE_V6 => {
                    g.segments()[1] == 0
                }
                _ => true,
            }
    })
}

/// PIM-SM on one link.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Cli)]
pub struct PimInterface {
    /// Runs PIM (sparse mode, SSM in the SSM ranges) on this link.
    #[serde(default)]
    #[cli(topic = PimEnabled, words = "enabled")]
    pub enabled: bool,
    /// Hello period in seconds; `None` is 30.
    #[serde(default)]
    #[cli(topic = PimHelloInterval, words = "hello-interval")]
    pub hello_interval: Option<u16>,
    /// DR priority, higher wins; `None` is 1.
    #[serde(default)]
    #[cli(topic = PimDrPriority, words = "dr-priority")]
    pub dr_priority: Option<u32>,
    /// Join/Prune period in seconds; `None` is 60.
    #[serde(default)]
    #[cli(topic = PimJoinPruneInterval, words = "join-prune-interval")]
    pub join_prune_interval: Option<u16>,
    /// LAN Prune Delay propagation delay in milliseconds; `None` is 500.
    #[serde(default)]
    #[cli(topic = PimPruneDelay, words = "prune-delay")]
    pub prune_delay: Option<u16>,
}

/// IGMP/MLD router side and PIM on one routed link.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, Cli)]
pub struct MulticastInterface {
    /// IGMP router side (querier election, membership) on this link.
    #[serde(default)]
    #[cli(topic = MulticastIgmp, words = "igmp")]
    pub igmp: bool,
    /// MLD router side on this link.
    #[serde(default)]
    #[cli(topic = MulticastMld, words = "mld")]
    pub mld: bool,
    /// IGMP version, 2 or 3; `None` is 3. Requires `igmp`.
    #[serde(default)]
    #[cli(topic = MulticastIgmpVersion, words = "igmp-version")]
    pub igmp_version: Option<u8>,
    /// MLD version, 1 or 2; `None` is 2. Requires `mld`.
    #[serde(default)]
    #[cli(topic = MulticastMldVersion, words = "mld-version")]
    pub mld_version: Option<u8>,
    /// Query interval in seconds; `None` is 125.
    #[serde(default)]
    #[cli(topic = MulticastQueryInterval, words = "query-interval")]
    pub query_interval: Option<u16>,
    /// Query response interval in seconds; `None` is 10.
    #[serde(default)]
    #[cli(topic = MulticastQueryResponse, words = "query-response")]
    pub query_response: Option<u16>,
    /// Robustness variable; `None` is 2.
    #[serde(default)]
    #[cli(topic = MulticastRobustness, words = "robustness")]
    pub robustness: Option<u8>,
    /// Last member query interval in milliseconds; `None` is 1000.
    #[serde(default)]
    #[cli(topic = MulticastLastMemberQuery, words = "last-member-query")]
    pub last_member_query: Option<u16>,
    /// Minimum TTL a packet needs to be forwarded out of this link; `None` is 1.
    #[serde(default)]
    #[cli(topic = MulticastTtlThreshold, words = "ttl-threshold")]
    pub ttl_threshold: Option<u8>,
    /// PIM on this link.
    #[serde(default)]
    #[cli(topic = Pim, words = "pim")]
    pub pim: PimInterface,
}

impl MulticastInterface {
    /// Whether this link takes part in multicast routing at all.
    #[must_use]
    pub fn active(&self) -> bool {
        self.igmp || self.mld || self.pim.enabled
    }

    fn check(&self) -> Result<(), String> {
        if let Some(v) = self.igmp_version {
            if !matches!(v, 2 | 3) {
                return Err("igmp-version must be 2 or 3".into());
            }
            if !self.igmp {
                return Err("igmp-version requires igmp".into());
            }
        }
        if let Some(v) = self.mld_version {
            if !matches!(v, 1 | 2) {
                return Err("mld-version must be 1 or 2".into());
            }
            if !self.mld {
                return Err("mld-version requires mld".into());
            }
        }
        if matches!(self.query_interval, Some(0)) || matches!(self.robustness, Some(0 | 1)) {
            return Err("query-interval must be at least 1 and robustness at least 2".into());
        }
        if let (Some(r), q) = (self.query_response, self.query_interval.unwrap_or(125))
            && (r == 0 || r >= q)
        {
            return Err("query-response must be between 1 and query-interval - 1".into());
        }
        if matches!(self.pim.hello_interval, Some(0))
            || matches!(self.pim.join_prune_interval, Some(0))
        {
            return Err("pim hello-interval and join-prune-interval must be at least 1".into());
        }
        Ok(())
    }
}

/// One multicast attach point: its table and its settings.
struct Attach<'a> {
    what: String,
    table: Option<&'a str>,
    mcast: &'a MulticastInterface,
}

fn attach_points(ctx: &Config) -> Vec<Attach<'_>> {
    let mut v = Vec::new();
    for i in &ctx.interfaces {
        v.push(Attach {
            what: format!("interface {}", i.name),
            table: i.routing_table.as_deref(),
            mcast: &i.multicast,
        });
        for s in &i.subinterfaces {
            v.push(Attach {
                what: format!("interface {}.{}", i.name, s.tag),
                table: s.routing_table.as_deref(),
                mcast: &s.multicast,
            });
        }
    }
    for p in &ctx.port_aggregates {
        for s in &p.subinterfaces {
            v.push(Attach {
                what: format!("port-aggregate {}.{}", p.name, s.tag),
                table: s.routing_table.as_deref(),
                mcast: &s.multicast,
            });
        }
    }
    for d in &ctx.broadcast_domains {
        v.push(Attach {
            what: format!("broadcast domain {}", d.name),
            table: d.routing_table.as_deref(),
            mcast: &d.multicast,
        });
    }
    v
}

/// The addresses configured on the attach points of `table`, its loopback
/// (named after the table) included.
#[must_use]
pub fn local_addresses<'a>(ctx: &'a Config, table: &str) -> Vec<&'a InterfaceAddress> {
    let mut v = Vec::new();
    for i in &ctx.interfaces {
        if i.routing_table.as_deref() == Some(table) || loopback_table_name(&i.name) == Some(table)
        {
            v.extend(&i.addresses);
        }
        for s in &i.subinterfaces {
            if s.routing_table.as_deref() == Some(table) {
                v.extend(&s.addresses);
            }
        }
    }
    for p in &ctx.port_aggregates {
        for s in &p.subinterfaces {
            if s.routing_table.as_deref() == Some(table) {
                v.extend(&s.addresses);
            }
        }
    }
    for d in &ctx.broadcast_domains {
        if d.routing_table.as_deref() == Some(table) {
            v.extend(&d.addresses);
        }
    }
    v
}

fn check_table(t: &RoutingTable, ctx: &Config) -> Result<(), String> {
    let m = &t.multicast_routing;
    for r in &m.ssm_ranges {
        if !r.network().is_multicast() {
            return Err(format!("ssm-range {r} is not a multicast range"));
        }
    }
    let ssm = m.effective_ssm_ranges();
    for rp in &m.rp {
        if rp.address.is_multicast() || rp.address.is_unspecified() {
            return Err(format!("rp {} must be a unicast address", rp.address));
        }
        for g in &rp.groups {
            if !g.network().is_multicast() || g.addr().is_ipv4() != rp.address.is_ipv4() {
                return Err(format!(
                    "rp {} group {g} must be a multicast range of its family",
                    rp.address
                ));
            }
            if ssm.iter().any(|s| s.contains(g) || g.contains(s)) {
                return Err(format!("rp {} group {g} overlaps an ssm-range", rp.address));
            }
        }
    }
    let locals = local_addresses(ctx, &t.name);
    let is_local = |a: IpAddr| locals.iter().any(|x| x.address.addr() == a);
    for (what, addrs) in [
        (
            "rp-candidate",
            m.rp_candidates
                .iter()
                .map(|c| c.address)
                .collect::<Vec<_>>(),
        ),
        (
            "bsr-candidate",
            m.bsr_candidates.iter().map(|c| c.address).collect(),
        ),
    ] {
        if addrs.iter().filter(|a| a.is_ipv4()).count() > 1
            || addrs.iter().filter(|a| a.is_ipv6()).count() > 1
        {
            return Err(format!("at most one {what} per address family"));
        }
        if let Some(a) = addrs.iter().find(|a| !is_local(**a)) {
            return Err(format!(
                "{what} {a} is not an address of a link in this table"
            ));
        }
    }
    for c in &m.rp_candidates {
        for g in &c.groups {
            if !g.network().is_multicast() || g.addr().is_ipv4() != c.address.is_ipv4() {
                return Err(format!(
                    "rp-candidate group {g} must be a multicast range of its family"
                ));
            }
        }
    }
    for c in &m.bsr_candidates {
        let max = if c.address.is_ipv4() { 32 } else { 128 };
        if c.hash_mask_len.is_some_and(|l| l > max) {
            return Err(format!(
                "bsr-candidate hash-mask-length must be at most {max}"
            ));
        }
    }
    if let Some(src) = m.register_source
        && !is_local(src)
    {
        return Err(format!(
            "register-source {src} is not an address of a link in this table"
        ));
    }
    for r in &m.anycast_rp {
        check_anycast_rp(r, &is_local)?;
    }
    for e in &m.ssm_map {
        check_ssm_map(e, &ssm)?;
    }
    Ok(())
}

fn is_unicast(a: IpAddr) -> bool {
    !a.is_multicast() && !a.is_unspecified()
}

fn check_anycast_rp(r: &AnycastRp, is_local: &dyn Fn(IpAddr) -> bool) -> Result<(), String> {
    let what = format!("anycast-rp {}", r.address);
    if !is_local(r.address) {
        return Err(format!("{what} is not an address of a link in this table"));
    }
    if r.self_address == r.address || !is_local(r.self_address) {
        return Err(format!(
            "{what} self {} must be another address of a link in this table",
            r.self_address
        ));
    }
    if r.self_address.is_ipv4() != r.address.is_ipv4() {
        return Err(format!(
            "{what} self {} must be of its family",
            r.self_address
        ));
    }
    if r.peers.is_empty() {
        return Err(format!("{what} needs at least one peer"));
    }
    for p in &r.peers {
        if !is_unicast(*p) || p.is_ipv4() != r.address.is_ipv4() {
            return Err(format!(
                "{what} peer {p} must be a unicast address of its family"
            ));
        }
        if *p == r.address || *p == r.self_address {
            return Err(format!(
                "{what} peer {p} must be the own address of another router"
            ));
        }
    }
    Ok(())
}

fn check_ssm_map(e: &SsmMap, ssm: &[IpNet]) -> Result<(), String> {
    let what = format!("ssm-map {}", e.prefix);
    if !is_ssm_group(ssm, e.prefix.network()) || !ssm.iter().any(|s| s.contains(&e.prefix)) {
        return Err(format!("{what} is not inside an ssm-range"));
    }
    if e.sources.is_empty() {
        return Err(format!("{what} needs at least one source"));
    }
    if let Some(s) = e
        .sources
        .iter()
        .find(|s| !is_unicast(**s) || s.is_ipv4() != e.prefix.addr().is_ipv4())
    {
        return Err(format!(
            "{what} source {s} must be a unicast address of its family"
        ));
    }
    Ok(())
}

/// The table's OISM rules (RFC 9625): an IP-VRF with an L3 VNI and
/// multicast routing, one SBD, snooping EVPN domains, no Q-in-VNI.
fn check_oism(t: &RoutingTable, ctx: &Config) -> Result<(), String> {
    let o = &t.multicast_routing.oism;
    if !o.enabled {
        if o.ipmg || o.peg || o.gateway_bd.is_some() {
            return Err("ipmg, peg and gateway-bd require oism enabled".into());
        }
        return Ok(());
    }
    if !t.multicast_routing.enabled {
        return Err("requires multicast-routing enabled".into());
    }
    if t.evpn.l3_vni.is_none() {
        return Err("requires an evpn l3-vni".into());
    }
    let mine: Vec<_> = ctx
        .broadcast_domains
        .iter()
        .filter(|d| d.routing_table.as_deref() == Some(t.name.as_str()) && d.vni.is_some())
        .collect();
    let sbds = mine.iter().filter(|d| d.oism_sbd).count();
    if sbds != 1 {
        return Err(format!(
            "needs exactly one oism-sbd broadcast domain in the table, found {sbds}"
        ));
    }
    for d in &mine {
        if !(d.igmp_snooping || d.mld_snooping) {
            return Err(format!(
                "broadcast domain {} needs igmp-snooping or mld-snooping",
                d.name
            ));
        }
        if !(d.multicast.igmp || d.multicast.mld) {
            return Err(format!(
                "broadcast domain {} needs multicast igmp or mld (its SVI is a multicast link)",
                d.name
            ));
        }
        if !ctx.inner_vlans(&d.name).is_empty() {
            return Err(format!(
                "broadcast domain {} is Q-in-VNI, not supported",
                d.name
            ));
        }
    }
    if let Some(g) = &o.gateway_bd
        && !mine.iter().any(|d| &d.name == g && !d.oism_sbd)
    {
        return Err(format!(
            "gateway-bd {g} is not a non-SBD EVPN broadcast domain of the table"
        ));
    }
    Ok(())
}

/// Per-domain OISM rules: an SBD has a VNI, an SVI in an OISM table and no
/// member ports; an `oism-pmsi-vni` is unique among every VNI.
fn check_oism_domains(ctx: &Config) -> Result<(), String> {
    let oism_table = |d: &super::BroadcastDomain| {
        d.routing_table
            .as_deref()
            .and_then(|n| ctx.routing_tables.iter().find(|t| t.name == n))
            .filter(|t| t.multicast_routing.oism.enabled)
    };
    for d in &ctx.broadcast_domains {
        if d.oism_sbd {
            if d.vni.is_none() || oism_table(d).is_none() {
                return Err(format!(
                    "broadcast domain {}: oism-sbd needs a vni and a routing-table with oism enabled",
                    d.name
                ));
            }
            if ctx
                .switching_profiles
                .iter()
                .flat_map(|p| &p.members)
                .any(|m| m.broadcast_domain == d.name)
            {
                return Err(format!(
                    "broadcast domain {}: an oism-sbd has no member ports",
                    d.name
                ));
            }
        }
        let Some(v) = d.oism_pmsi_vni else {
            continue;
        };
        if d.vni.is_none() || !oism_table(d).is_some_and(|t| t.multicast_routing.oism.ipmg) {
            return Err(format!(
                "broadcast domain {}: oism-pmsi-vni needs a vni and a routing-table with oism ipmg",
                d.name
            ));
        }
        let clash = !(1..=0x00ff_ffff).contains(&v)
            || ctx
                .broadcast_domains
                .iter()
                .any(|o| o.vni == Some(v) || (o.name != d.name && o.oism_pmsi_vni == Some(v)))
            || ctx.routing_tables.iter().any(|t| t.evpn.l3_vni == Some(v));
        if clash {
            return Err(format!(
                "broadcast domain {}: oism-pmsi-vni {v} must be 1..16777215 and unlike every other vni",
                d.name
            ));
        }
    }
    Ok(())
}

/// Every multicast rule that needs the whole config, wired on
/// `Config.routing_tables`.
pub(crate) fn valid_multicast(ctx: &Config) -> garde::Result {
    let err = |m: String| Err(garde::Error::new(m));
    let points = attach_points(ctx);
    for p in &points {
        if let Err(e) = p.mcast.check() {
            return err(format!("{}: multicast {e}", p.what));
        }
        if !p.mcast.active() {
            continue;
        }
        let enabled = p
            .table
            .and_then(|n| ctx.routing_tables.iter().find(|t| t.name == n))
            .is_some_and(|t| t.multicast_routing.enabled);
        if !enabled {
            return err(format!(
                "{}: multicast needs a routing-table with multicast-routing enabled",
                p.what
            ));
        }
    }
    for d in &ctx.broadcast_domains {
        if d.multicast_querier && (d.multicast.igmp || d.multicast.mld) {
            return err(format!(
                "broadcast domain {}: multicast-querier (bridge) and multicast igmp/mld (router) are mutually exclusive",
                d.name
            ));
        }
    }
    if let Err(e) = check_oism_domains(ctx) {
        return err(e);
    }
    for t in &ctx.routing_tables {
        if let Err(e) = check_oism(t, ctx) {
            return err(format!("routing table {}: oism {e}", t.name));
        }
        if !t.multicast_routing.enabled {
            continue;
        }
        if let Err(e) = check_table(t, ctx) {
            return err(format!("routing table {}: multicast-routing {e}", t.name));
        }
        let mine: Vec<_> = points
            .iter()
            .filter(|p| p.table == Some(t.name.as_str()) && p.mcast.active())
            .collect();
        // `pimreg` takes one VIF once PIM runs anywhere in the table.
        let max = if mine.iter().any(|p| p.mcast.pim.enabled) {
            MAX_VIFS - 1
        } else {
            MAX_VIFS
        };
        if mine.len() > max {
            return err(format!(
                "routing table {}: {} multicast links, the kernel allows {max} (32 VIFs, one taken by pimreg with PIM)",
                t.name,
                mine.len()
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{BroadcastDomain, Interface, Subinterface};
    use garde::Validate;

    fn addr(a: &str) -> InterfaceAddress {
        InterfaceAddress {
            address: a.parse().unwrap(),
            label: None,
        }
    }

    fn cfg(m: MulticastRouting, link: MulticastInterface) -> Config {
        Config {
            routing_tables: vec![RoutingTable {
                name: "rt1".into(),
                multicast_routing: m,
                ..RoutingTable::default()
            }],
            interfaces: vec![Interface {
                name: "eth1".into(),
                subinterfaces: vec![Subinterface {
                    tag: 0,
                    addresses: vec![addr("10.0.0.1/24"), addr("2001:db8::1/64")],
                    routing_table: Some("rt1".into()),
                    multicast: link,
                    ..Subinterface::default()
                }],
                ..Interface::default()
            }],
            ..Config::default()
        }
    }

    fn on() -> MulticastRouting {
        MulticastRouting {
            enabled: true,
            ..MulticastRouting::default()
        }
    }

    fn igmp() -> MulticastInterface {
        MulticastInterface {
            igmp: true,
            ..MulticastInterface::default()
        }
    }

    fn msg(c: &Config) -> String {
        valid_multicast(c)
            .map_err(|e| e.to_string())
            .err()
            .unwrap_or_default()
    }

    #[test]
    fn a_link_needs_a_table_with_multicast_routing() {
        assert_eq!(msg(&cfg(on(), igmp())), "");
        assert!(
            msg(&cfg(MulticastRouting::default(), igmp())).contains("multicast-routing enabled")
        );
        assert_eq!(
            msg(&cfg(
                MulticastRouting::default(),
                MulticastInterface::default()
            )),
            ""
        );
        assert!(cfg(on(), igmp()).validate_with(&cfg(on(), igmp())).is_ok());
    }

    #[test]
    fn versions_and_timers_are_checked() {
        for (m, want) in [
            (
                MulticastInterface {
                    igmp_version: Some(3),
                    ..MulticastInterface::default()
                },
                "requires igmp",
            ),
            (
                MulticastInterface {
                    igmp: true,
                    igmp_version: Some(1),
                    ..MulticastInterface::default()
                },
                "2 or 3",
            ),
            (
                MulticastInterface {
                    mld_version: Some(2),
                    ..MulticastInterface::default()
                },
                "requires mld",
            ),
            (
                MulticastInterface {
                    mld: true,
                    mld_version: Some(3),
                    ..MulticastInterface::default()
                },
                "1 or 2",
            ),
            (
                MulticastInterface {
                    igmp: true,
                    robustness: Some(1),
                    ..MulticastInterface::default()
                },
                "robustness",
            ),
            (
                MulticastInterface {
                    igmp: true,
                    query_response: Some(125),
                    ..MulticastInterface::default()
                },
                "query-response",
            ),
            (
                MulticastInterface {
                    pim: PimInterface {
                        enabled: true,
                        hello_interval: Some(0),
                        ..PimInterface::default()
                    },
                    ..MulticastInterface::default()
                },
                "hello-interval",
            ),
        ] {
            assert!(msg(&cfg(on(), m)).contains(want), "{want}");
        }
    }

    #[test]
    fn bridge_querier_and_router_igmp_exclude_each_other() {
        let mut c = cfg(on(), MulticastInterface::default());
        c.broadcast_domains.push(BroadcastDomain {
            name: "bd1".into(),
            routing_table: Some("rt1".into()),
            igmp_snooping: true,
            multicast_querier: true,
            multicast: igmp(),
            ..BroadcastDomain::default()
        });
        assert!(msg(&c).contains("mutually exclusive"));
        c.broadcast_domains[0].multicast_querier = false;
        assert_eq!(msg(&c), "");
    }

    #[test]
    fn rp_and_candidates_are_checked() {
        let rp = |a: &str, g: &str| StaticRp {
            address: a.parse().unwrap(),
            groups: vec![g.parse().unwrap()],
            r#override: false,
        };
        let with = |f: &dyn Fn(&mut MulticastRouting)| {
            let mut m = on();
            f(&mut m);
            msg(&cfg(m, igmp()))
        };
        assert_eq!(with(&|m| m.rp.push(rp("10.9.9.9", "239.0.0.0/8"))), "");
        assert!(with(&|m| m.rp.push(rp("10.9.9.9", "232.1.0.0/16"))).contains("overlaps"));
        assert!(with(&|m| m.rp.push(rp("10.9.9.9", "ff0e::/16"))).contains("of its family"));
        assert!(with(&|m| m.rp.push(rp("224.0.0.1", "239.0.0.0/8"))).contains("unicast"));
        assert!(
            with(&|m| m.ssm_ranges.push("10.0.0.0/8".parse().unwrap())).contains("not a multicast")
        );
        let cand = |a: &str| RpCandidate {
            address: a.parse().unwrap(),
            ..RpCandidate::default()
        };
        assert_eq!(
            with(&|m| m
                .rp_candidates
                .extend([cand("10.0.0.1"), cand("2001:db8::1")])),
            ""
        );
        assert!(with(&|m| m.rp_candidates.push(cand("10.0.0.9"))).contains("not an address"));
        assert!(
            with(&|m| m.rp_candidates.extend([cand("10.0.0.1"), cand("10.0.0.1")]))
                .contains("per address family")
        );
        assert!(with(&|m| m.rp_candidates.push(RpCandidate {
            groups: vec!["10.0.0.0/8".parse().unwrap()],
            ..cand("10.0.0.1")
        }))
        .contains("rp-candidate group"));
        assert!(with(&|m| m.bsr_candidates.push(BsrCandidate {
            address: "10.0.0.1".parse().unwrap(),
            hash_mask_len: Some(33),
            priority: None,
        }))
        .contains("hash-mask-length"));
        assert!(
            with(&|m| m.register_source = Some("10.0.0.7".parse().unwrap()))
                .contains("register-source")
        );
        assert_eq!(
            with(&|m| m.register_source = Some("10.0.0.1".parse().unwrap())),
            ""
        );
    }

    #[test]
    fn anycast_rp_and_ssm_map_are_checked() {
        let base = || {
            let mut c = cfg(on(), igmp());
            c.interfaces.push(Interface {
                name: "loopback-rt1".into(),
                addresses: vec![addr("10.9.9.9/32"), addr("2001:db8:9::9/128")],
                ..Interface::default()
            });
            c
        };
        let rp = |f: &dyn Fn(&mut AnycastRp)| {
            let mut r = AnycastRp {
                address: "10.9.9.9".parse().unwrap(),
                self_address: "10.0.0.1".parse().unwrap(),
                peers: vec!["10.0.1.1".parse().unwrap()],
            };
            f(&mut r);
            let mut c = base();
            c.routing_tables[0].multicast_routing.anycast_rp.push(r);
            msg(&c)
        };
        assert_eq!(rp(&|_| ()), "");
        assert!(rp(&|r| r.address = "10.9.9.8".parse().unwrap()).contains("is not an address"));
        for bad in ["10.9.9.9", "10.0.0.2", "0.0.0.0"] {
            assert!(
                rp(&|r| r.self_address = bad.parse().unwrap()).contains("must be another address"),
                "{bad}"
            );
        }
        assert!(
            rp(&|r| r.self_address = "2001:db8::1".parse().unwrap()).contains("be of its family")
        );
        assert!(rp(&|r| r.peers.clear()).contains("at least one peer"));
        for bad in ["224.0.0.1", "0.0.0.0", "2001:db8::2"] {
            assert!(
                rp(&|r| r.peers.push(bad.parse().unwrap())).contains("unicast address of"),
                "{bad}"
            );
        }
        for bad in ["10.9.9.9", "10.0.0.1"] {
            assert!(
                rp(&|r| r.peers.push(bad.parse().unwrap())).contains("another router"),
                "{bad}"
            );
        }
        let map = |prefix: &str, sources: &[&str]| {
            let mut c = base();
            c.routing_tables[0].multicast_routing.ssm_map.push(SsmMap {
                prefix: prefix.parse().unwrap(),
                sources: sources.iter().map(|s| s.parse().unwrap()).collect(),
            });
            msg(&c)
        };
        assert_eq!(map("232.1.0.0/16", &["10.1.1.1", "10.1.1.2"]), "");
        assert_eq!(map("ff3e::/32", &["2001:db8::5"]), "");
        for bad in ["239.1.0.0/16", "224.0.0.0/4", "ff3e:40::/32", "10.0.0.0/8"] {
            assert!(
                map(bad, &["10.1.1.1"]).contains("not inside an ssm-range"),
                "{bad}"
            );
        }
        assert!(map("232.1.0.0/16", &[]).contains("at least one source"));
        for bad in ["2001:db8::5", "232.1.1.1"] {
            assert!(map("232.1.0.0/16", &[bad]).contains("source"), "{bad}");
        }
        // Every map that covers the group counts.
        let m = MulticastRouting {
            ssm_map: vec![
                SsmMap {
                    prefix: "232.1.0.0/16".parse().unwrap(),
                    sources: vec!["10.1.1.1".parse().unwrap()],
                },
                SsmMap {
                    prefix: "232.1.1.0/24".parse().unwrap(),
                    sources: vec!["10.1.1.2".parse().unwrap()],
                },
            ],
            ..MulticastRouting::default()
        };
        assert_eq!(m.mapped_sources("232.1.1.1".parse().unwrap()).len(), 2);
        assert_eq!(m.mapped_sources("232.1.2.1".parse().unwrap()).len(), 1);
        assert_eq!(m.mapped_sources("232.2.2.1".parse().unwrap()).len(), 0);
    }

    #[test]
    fn vif_ceiling_counts_pimreg() {
        let pim = MulticastInterface {
            pim: PimInterface {
                enabled: true,
                ..PimInterface::default()
            },
            ..MulticastInterface::default()
        };
        let mut c = cfg(on(), pim.clone());
        let subs: Vec<Subinterface> = (1..=31)
            .map(|tag| Subinterface {
                tag,
                routing_table: Some("rt1".into()),
                multicast: igmp(),
                ..Subinterface::default()
            })
            .collect();
        c.interfaces[0].subinterfaces.extend(subs);
        assert!(msg(&c).contains("the kernel allows 31"));
        c.interfaces[0].subinterfaces[0].multicast = igmp();
        assert_eq!(msg(&c), "");
    }

    fn oism_cfg() -> Config {
        let mut c = cfg(on(), MulticastInterface::default());
        c.routing_tables[0].evpn.l3_vni = Some(5000);
        c.routing_tables[0].multicast_routing.oism.enabled = true;
        let bd = |name: &str, vni, sbd| BroadcastDomain {
            name: name.into(),
            vni: Some(vni),
            routing_table: Some("rt1".into()),
            igmp_snooping: true,
            multicast: igmp(),
            oism_sbd: sbd,
            ..BroadcastDomain::default()
        };
        c.broadcast_domains = vec![bd("bd-a", 100, false), bd("sbd", 999, true)];
        c
    }

    #[test]
    fn oism_rules() {
        assert_eq!(msg(&oism_cfg()), "");
        let with = |f: &dyn Fn(&mut Config)| {
            let mut c = oism_cfg();
            f(&mut c);
            msg(&c)
        };
        assert!(with(&|c| c.routing_tables[0].evpn.l3_vni = None).contains("l3-vni"));
        assert!(
            with(&|c| c.routing_tables[0].multicast_routing.enabled = false)
                .contains("multicast-routing enabled")
        );
        assert!(with(&|c| c.broadcast_domains[1].oism_sbd = false).contains("found 0"));
        assert!(with(&|c| c.broadcast_domains[0].oism_sbd = true).contains("found 2"));
        assert!(with(&|c| c.broadcast_domains[0].igmp_snooping = false).contains("snooping"));
        assert!(
            with(&|c| c.broadcast_domains[0].multicast = MulticastInterface::default())
                .contains("multicast igmp or mld")
        );
        assert!(with(
            &|c| c.routing_tables[0].multicast_routing.oism.gateway_bd = Some("sbd".into())
        )
        .contains("gateway-bd"));
        assert_eq!(
            with(&|c| c.routing_tables[0].multicast_routing.oism.gateway_bd = Some("bd-a".into())),
            ""
        );
        assert!(with(&|c| {
            c.routing_tables[0].multicast_routing.oism.enabled = false;
            c.broadcast_domains[1].oism_sbd = false;
            c.routing_tables[0].multicast_routing.oism.peg = true;
        })
        .contains("require oism enabled"));
        assert!(
            with(&|c| c.routing_tables[0].multicast_routing.oism.enabled = false)
                .contains("oism-sbd needs")
        );
        assert!(with(&|c| {
            c.switching_profiles.push(crate::schema::SwitchingProfile {
                name: "sp".into(),
                members: vec![crate::schema::SwitchingProfileMember {
                    broadcast_domain: "sbd".into(),
                    ..Default::default()
                }],
                ..Default::default()
            });
        })
        .contains("no member ports"));
        // The second VNI of IPMG.
        assert!(with(&|c| c.broadcast_domains[0].oism_pmsi_vni = Some(7000)).contains("oism ipmg"));
        let ipmg = |v| {
            with(&move |c| {
                c.routing_tables[0].multicast_routing.oism.ipmg = true;
                c.broadcast_domains[0].oism_pmsi_vni = Some(v);
            })
        };
        assert_eq!(ipmg(7000), "");
        for bad in [100, 999, 5000, 0, 1 << 24] {
            assert!(ipmg(bad).contains("unlike every other vni"), "{bad}");
        }
    }

    #[test]
    fn ssm_membership() {
        let m = MulticastRouting::default();
        assert!(m.is_ssm("232.1.1.1".parse().unwrap()));
        assert!(!m.is_ssm("239.1.1.1".parse().unwrap()));
        assert!(m.is_ssm("ff3e::1:1".parse().unwrap()));
        assert!(!m.is_ssm("ff3e:40::1".parse().unwrap()));
        assert!(!m.is_ssm("ff0e::1".parse().unwrap()));
        let custom = MulticastRouting {
            ssm_ranges: vec!["239.1.0.0/16".parse().unwrap()],
            ..MulticastRouting::default()
        };
        assert!(custom.is_ssm("239.1.2.3".parse().unwrap()));
        assert!(!custom.is_ssm("232.1.1.1".parse().unwrap()));
    }
}
