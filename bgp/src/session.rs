use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use ipnet::IpNet;
use nos_proto::bgp::{BgpSessionState, PeerIdleStatus, PeerSummary};
use nos_proto::{
    AddressFamily, BgpAoAlgorithm, BgpAuth, BgpShutdown, Config, NextHopMode, RpkiCache,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Mutex, RwLock};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tracing::{debug, error, info, warn};

mod reeval;

use crate::collision::{FsmCommand, PeerSlot, Role};
use crate::fsm::{self, PeerContext};
use crate::gr::Disconnect;
use crate::message::CeaseSubcode;
use crate::page::{Keyed, Snapshot};
use crate::rib::{BgpRib, EvpnKey, FlowKey, SharedRib};
use crate::rpki;
use crate::status::{PeerState, PeerStatus};
use crate::tcp;

const BGP_PORT: u16 = 179;

/// Pauses before each retry of a failed listener bind (#977): 5 attempts in
/// all, ~1.5 s; after that the 10 s resync is the long-term retry.
const BIND_RETRY_DELAYS: [Duration; 4] = [
    Duration::from_millis(100),
    Duration::from_millis(200),
    Duration::from_millis(400),
    Duration::from_millis(800),
];

/// How long after a VRP change the policy-reading peers are asked for a
/// route refresh — a burst of serials (or a cache switch) costs one refresh.
const RPKI_REFRESH_DELAY: Duration = Duration::from_secs(5);

/// Whether, and how, this `nos-bgpd` instance is scoped into a VRF.
/// Sessions/the listener only ever come up in `Resolved` — see root
/// `CLAUDE.md`'s BGP section for why `Invalid` is a config error, not a
/// "run unscoped" fallback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VrfRequirement {
    /// The instance has no owning routing table.
    Invalid,
    /// An owning routing table exists but its VRF isn't known yet.
    Pending,
    /// The owning routing table's real Linux VRF interface name.
    Resolved(String),
}

/// This instance's own identity — used to build every OPEN message it sends
/// and to arbitrate RFC 4271 §6.8 collisions. Read fresh (via
/// `SessionManager`'s watch channel) by each connection attempt rather than
/// baked into a peer's task at spawn time, so a config change takes effect
/// on the next connection attempt without needing to restart already-running
/// peer tasks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalIdentity {
    pub asn: u32,
    pub router_id: Ipv4Addr,
    /// This instance's effective RFC 4456 cluster-id
    /// (`BgpInstance.cluster_id.unwrap_or(router_id)`, computed by
    /// `reconcile::resync`) — threaded straight through to
    /// `crate::rib::BgpRib::set_local_identity`.
    pub cluster_id: Ipv4Addr,
    /// RFC 5065 confederation identifier, when this instance is a member —
    /// `asn` is then its member AS. Threaded to
    /// `crate::rib::BgpRib::set_confederation`.
    pub confed_id: Option<u32>,
}

/// A configured peer with the fields needed to open its TCP session and
/// validate its OPEN message — resolved from a `BgpPeer` + its
/// `BgpPeerGroup` (see `reconcile::resync`). `hold_time`/`connect_retry_time`
/// are already defaulted (`nos_proto::HOLD_TIME_DEFAULT`/`fsm::CONNECT_RETRY_TIME`)
/// when the peer-group leaves them unset; `keepalive_interval` stays `None`
/// through to `fsm::run`, which derives `negotiated_hold / 3` itself.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // independent per-peer-group flags
pub struct ResolvedPeer {
    pub remote_address: IpAddr,
    pub source_address: Option<IpAddr>,
    pub remote_as: u32,
    /// `remote-as internal|external` (#1741); `remote_as` is 0 then.
    pub remote_as_kind: Option<nos_proto::RemoteAsKind>,
    /// The `listen-range` that accepted this dynamic peer (#1741); `None`
    /// for a configured peer. A dynamic slot is never dialed.
    pub dynamic_range: Option<IpNet>,
    /// The interface of an unnumbered peer and its ifindex, the scope of
    /// the link-local `remote_address` (#1742).
    pub interface: Option<String>,
    pub scope_id: Option<u32>,
    pub peer_group: String,
    pub hold_time: u16,
    pub keepalive_interval: Option<u16>,
    pub connect_retry_time: Duration,
    /// RFC 4271 §9.2.1.1; zero disables pacing (see `crate::mrai`).
    pub mrai: Duration,
    /// RFC 7313 §4 stale-route bound after a `BoRR`; zero disables it.
    pub route_refresh_stale_time: Duration,
    /// RFC 9687 Send Hold Timer in seconds; `None` = default, 0 = off.
    pub send_hold_time: Option<u16>,
    /// RFC 2439 flap damping of routes received from this peer.
    pub damping: Option<nos_proto::BgpDamping>,
    /// RFC 5082 GTSM hop count (see `tcp::apply_max_hops`); `None` = off.
    pub max_hops: Option<u8>,
    pub auth: Option<ResolvedAuth>,
    /// The owning peer-group's configured next-hop override, if any —
    /// threaded straight through to `fsm::PeerContext`.
    pub next_hop: Option<NextHopMode>,
    /// The owning peer-group's configured address families — threaded
    /// straight through to `fsm::PeerContext`, independent of
    /// `remote_address`'s own family (RFC 8950).
    pub address_families: Vec<AddressFamily>,
    /// The owning peer-group's `route_reflector_client`/`route_server_client`
    /// — threaded straight through to `fsm::PeerContext`.
    pub route_reflector_client: bool,
    pub route_server_client: bool,
    /// The owning peer-group's resolved import/export policy — always
    /// present, `deny-all` by default (see root `CLAUDE.md`'s "Default-deny
    /// rollout impact"), resolved by `reconcile::resync` from the
    /// peer-group's `import_policy`/`export_policy` names.
    pub import_policy: Arc<nos_rpl::CompiledPolicy>,
    pub export_policy: Arc<nos_rpl::CompiledPolicy>,
    /// The peer-group's EVPN import policy; `None` accepts every EVPN route.
    pub evpn_import_policy: Option<Arc<nos_rpl::CompiledPolicy>>,
    /// The peer-group's Flowspec import/export policies; `None` accepts
    /// every rule (`BgpRib::set_peer_flowspec_policies`).
    pub flowspec_import_policy: Option<Arc<nos_rpl::CompiledPolicy>>,
    pub flowspec_export_policy: Option<Arc<nos_rpl::CompiledPolicy>>,
    /// The peer-group's EVPN export policy (#2057); `None`: local and
    /// iBGP-reflected routes only (`BgpRib::set_peer_evpn_export_policy`).
    pub evpn_export_policy: Option<Arc<nos_rpl::CompiledPolicy>>,
    /// Effective administrative shutdown (the peer's own, else its
    /// peer-group's): no session is opened or accepted while set.
    pub shutdown: Option<BgpShutdown>,
    /// The peer-group's RFC 4486 maximum-prefix limits.
    pub maximum_prefix: nos_proto::BgpMaximumPrefix,
    /// The peer-group's RFC 8097 `announce_rpki_state` (see `BgpRib::set_peer_rpki_state`).
    pub announce_rpki_state: bool,
    /// The peer-group's `color_steering` (see `BgpRib::set_peer_color_steering`).
    pub color_steering: bool,
    /// The peer-group's `link_state_receive` (see `BgpRib::set_peer_link_state_receive`).
    pub link_state_receive: bool,
    /// The peer-group's `vpn_next_hop_self` (see `BgpRib::set_peer_vpn_next_hop_self`).
    pub vpn_next_hop_self: bool,
    /// The peer-group's `site_of_origin` (see `BgpRib::set_peer_site_of_origin`).
    pub site_of_origin: Option<u64>,
    /// The peer-group's `aspa_reject_invalid` (see `BgpRib::set_peer_aspa_reject`).
    pub aspa_reject_invalid: bool,
    /// The peer-group's `soft_reconfiguration_inbound` (see `BgpRib::set_peer_soft_reconfig`).
    pub soft_reconfiguration_inbound: bool,
    /// The peer-group's RFC 7999 blackhole prefix-list, resolved to its entries
    /// (`BgpRib::set_peer_blackhole`); an edit of the list restarts the session.
    pub blackhole: Option<Arc<Vec<nos_rpl::PrefixListEntry>>>,
    /// The peer-group's vendor `local-as` (see `BgpRib::set_peer_local_as`).
    pub local_as: Option<nos_proto::BgpLocalAs>,
    /// `allowas-in`, `as-override`, `remove-private-as` (#1740); in the
    /// session's AS handling, so a change restarts it (`diff_peers`).
    pub allowas_in: Option<u8>,
    pub as_override: bool,
    pub remove_private_as: Option<nos_proto::BgpRemovePrivateAs>,
    /// `default-originate` per family (#1740): `None` off, `Some(None)`
    /// unconditional, `Some(Some(p))` while `p` accepts a Loc-RIB route.
    pub default_originate_ipv4: Option<Option<Arc<nos_rpl::CompiledPolicy>>>,
    pub default_originate_ipv6: Option<Option<Arc<nos_rpl::CompiledPolicy>>>,
    /// RFC 5291/5292 prefix ORF (#2063), in the OPEN: a change restarts the
    /// session (`diff_peers`). `orf_receive`: accept the peer's filter;
    /// `orf_send`: we send ours.
    pub orf_receive: bool,
    pub orf_send: bool,
    /// The prefix-list sent as our ORF, as ORF entries. Not in the OPEN: a
    /// change is sent in place (`reapply_kind`, `FsmCommand::SendOrf`).
    pub orf_list: Arc<Vec<crate::orf::PrefixOrf>>,
    /// The peer-group's `enforce_first_as` with its default (on) applied; a
    /// route-server client is exempt regardless (`BgpRib::set_peer_enforce_first_as`).
    pub enforce_first_as: bool,
    /// The peer-group's `flowspec-validation` knobs
    /// (`BgpRib::set_peer_flowspec_validation`).
    pub flowspec_validation: nos_proto::BgpFlowspecValidation,
    /// RFC 7911 ADD-PATH mode with its default applied
    /// (`BgpPeerGroup::effective_add_path`); in the OPEN, so a change
    /// restarts the session (`diff_peers`).
    pub add_path: Option<nos_proto::BgpAddPath>,
    /// How many paths per prefix ADD-PATH send gives this peer
    /// (`BgpPeerGroup::effective_add_path_send_count`, `None`: every path;
    /// `BgpRib::set_peer_add_path_send_count`). Not in the OPEN, but a change
    /// restarts the session like every field (`diff_peers`). ponytail: re-run
    /// the fan-out for the peer instead, if anyone tunes it on a live router.
    pub add_path_send_count: Option<usize>,
    /// RFC 9234 role announced in the OPEN: OUR role, the counterpart of the
    /// group's configured `role` (the peers' role, #2070). Strict mode (a peer with no
    /// Role is refused). In the OPEN, so a change restarts the session.
    pub role: Option<nos_proto::BgpRole>,
    pub strict_mode: bool,
    /// RFC 5065: this instance's confederation identifier (what an
    /// external peer's OPEN carries), and whether `remote_as` is another
    /// member AS. Here rather than read from `LocalIdentity` so a change
    /// restarts the session (`diff_peers`).
    pub confed_id: Option<u32>,
    pub confed_member: bool,
    /// RFC 4724 graceful restart: our Restart Time, `None` when the
    /// instance turned it off. Here because it goes into the OPEN, so a
    /// change restarts the session (`diff_peers`).
    pub graceful_restart: Option<u16>,
    /// RFC 9494: our Long-lived Stale Time, `None` when off. In the OPEN
    /// too, so a change restarts the session.
    pub llgr: Option<u32>,
    /// RFC 9494 section 4.6 partial deployment; here so toggling it restarts
    /// the session and re-sends the table under the new rule.
    pub llgr_partial: bool,
}

/// RFC 5065 §2: how a peer relates to this instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerKind {
    /// Same AS (the member AS, in a confederation).
    Internal,
    /// Another member AS of our confederation.
    ConfedExternal,
    External,
}

impl ResolvedPeer {
    /// Whether the peer gets labels of ours over eBGP, so that its link is
    /// guarded (`BgpRib::set_peer_guard`); with its ifindex when link-local.
    pub fn guard(&self, kind: PeerKind) -> Option<Option<u32>> {
        let labels = |f: &AddressFamily| fsm::is_vpn(*f) || crate::rib::is_labeled(*f);
        (kind == PeerKind::External && self.address_families.iter().any(labels))
            .then_some(self.scope_id)
    }

    /// What the OPEN's AS must be (`fsm::ExpectedAs`).
    pub fn expected_as(&self) -> fsm::ExpectedAs {
        fsm::ExpectedAs::of(self.remote_as, self.remote_as_kind)
    }

    pub fn kind(&self, local_asn: u32) -> PeerKind {
        if self.remote_as == local_asn
            || self.remote_as_kind == Some(nos_proto::RemoteAsKind::Internal)
        {
            PeerKind::Internal
        } else if self.confed_member {
            PeerKind::ConfedExternal
        } else {
            PeerKind::External
        }
    }

    /// The AS this instance presents in its OPEN to this peer (RFC 5065
    /// §4): the confederation identifier to an external peer, else `asn` —
    /// or the peer-group's `local-as`, for an external peer.
    pub fn open_as(&self, local_asn: u32) -> u32 {
        match self.kind(local_asn) {
            PeerKind::External => self
                .local_as
                .map_or(self.confed_id.unwrap_or(local_asn), |l| l.asn),
            PeerKind::Internal | PeerKind::ConfedExternal => local_asn,
        }
    }
}

/// A peer-group's `BgpAuth` translated into `nos-tcp-auth`'s wire-level
/// types — resolved once by `reconcile::resync`, then applied at the socket
/// level (never touched by `fsm.rs`, since authentication is verified by
/// the kernel before a `TcpStream` even exists). Mirrors `BgpAuth`'s own
/// mutual exclusion between MD5 and TCP-AO.
#[derive(Clone, PartialEq, Eq)]
pub enum ResolvedAuth {
    Md5(String),
    Ao(Vec<nos_tcp_auth::AoKey>),
}

// Holds raw secrets and rides inside logged/asserted peer structs: never print them (#383).
impl std::fmt::Debug for ResolvedAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ResolvedAuth::Md5(_) => f.write_str("Md5(<hidden>)"),
            ResolvedAuth::Ao(keys) => write!(f, "Ao({} keys, <hidden>)", keys.len()),
        }
    }
}

impl ResolvedAuth {
    /// Looks every admin label of `auth` up in `cfg`. A dangling label cannot
    /// pass commit validation, but a stale snapshot can still hold one: the
    /// peer then gets no auth (its session fails loudly) and the label is
    /// logged, never the secret.
    pub fn resolve(auth: &BgpAuth, cfg: &Config) -> Option<Self> {
        let key = |label: &str| {
            let secret = cfg.key(label);
            if secret.is_none() {
                warn!(label = %label, "bgp auth references an unknown admin key");
            }
            secret
        };
        Some(match auth {
            BgpAuth::Md5 { key_ref } => ResolvedAuth::Md5(key(key_ref)?.to_string()),
            BgpAuth::Ao { keys } => ResolvedAuth::Ao(
                keys.iter()
                    .map(|k| {
                        Some(nos_tcp_auth::AoKey {
                            send_id: k.send_id,
                            recv_id: k.recv_id,
                            algorithm: match k.algorithm {
                                BgpAoAlgorithm::HmacSha1_96 => {
                                    nos_tcp_auth::AoAlgorithm::HmacSha1_96
                                }
                                BgpAoAlgorithm::AesCmac96 => nos_tcp_auth::AoAlgorithm::AesCmac96,
                            },
                            key: key(&k.key_ref)?.as_bytes().to_vec(),
                            set_current: k.is_current,
                            set_rnext: k.is_rnext,
                            exclude_options: k.exclude_options,
                        })
                    })
                    .collect::<Option<Vec<_>>>()?,
            ),
        })
    }
}

/// The key a connection advertises as its `RNextKeyID` (RFC 5925 §7.5): the
/// one flagged `is_rnext`, else the `is_current` one — so "no rnext" means
/// "don't ask the peer to switch". `None` for an empty list.
pub fn ao_rnext(keys: &[nos_tcp_auth::AoKey]) -> Option<&nos_tcp_auth::AoKey> {
    keys.iter()
        .find(|k| k.set_rnext)
        .or_else(|| keys.iter().find(|k| k.set_current))
        .or_else(|| keys.first())
}

/// What changed between two TCP-AO key lists for one peer, applicable to a
/// live socket without a reset (see `ao_delta`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AoDelta {
    pub add: Vec<nos_tcp_auth::AoKey>,
    /// `(send_id, recv_id)` of keys to delete.
    pub remove: Vec<(u8, u8)>,
    /// `RecvID` of the key to advertise as `RNextKeyID` afterwards.
    pub rnext_recv_id: u8,
}

/// The in-place delta from `old` to `new`, or `None` when the session has to
/// restart: either side is MD5 (or absent), or a kept key's material changed
/// (an MKT is immutable for a connection), or an added key's `RecvID` is one a
/// removed key still holds (the kernel refuses overlapping IDs, RFC 5925
/// §3.1, and adds run before deletes). Moving `is_current`/`is_rnext` is
/// in-place: the kernel follows the peer's `RNextKeyID` per connection
/// (§7.5.2), so only rnext is ever pushed to a live socket.
pub fn ao_delta(old: &ResolvedAuth, new: &ResolvedAuth) -> Option<AoDelta> {
    let (ResolvedAuth::Ao(old), ResolvedAuth::Ao(new)) = (old, new) else {
        return None;
    };
    let mut add = Vec::new();
    for key in new {
        match old.iter().find(|k| k.send_id == key.send_id) {
            None => add.push(key.clone()),
            Some(kept)
                if kept.recv_id != key.recv_id
                    || kept.algorithm != key.algorithm
                    || kept.key != key.key
                    || kept.exclude_options != key.exclude_options =>
            {
                return None;
            }
            Some(_) => {}
        }
    }
    let remove: Vec<(u8, u8)> = old
        .iter()
        .filter(|k| !new.iter().any(|n| n.send_id == k.send_id))
        .map(|k| (k.send_id, k.recv_id))
        .collect();
    if add
        .iter()
        .any(|a| remove.iter().any(|&(_, recv)| recv == a.recv_id))
    {
        return None;
    }
    Some(AoDelta {
        add,
        remove,
        rnext_recv_id: ao_rnext(new)?.recv_id,
    })
}

struct PeerTask {
    peer: ResolvedPeer,
    /// `None` for an administratively shut peer, which never dials out.
    task: Option<JoinHandle<()>>,
}

/// The `listen-range`s of the instance (#1741): one peer template per range
/// (`remote_address` is the range's network address, `dynamic_range` set).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListenRanges {
    pub ranges: Vec<ResolvedPeer>,
    /// Most dynamic peers at once; reaching it refuses new ones only.
    pub limit: usize,
    /// How long a dynamic peer stays down before its slot is deleted.
    pub idle: Duration,
}

impl ListenRanges {
    /// The peer for an inbound `addr`: the most specific range holding it.
    pub fn peer_for(&self, addr: IpAddr) -> Option<ResolvedPeer> {
        let template = self
            .ranges
            .iter()
            .filter(|t| t.dynamic_range.is_some_and(|r| r.contains(&addr)))
            .max_by_key(|t| t.dynamic_range.map(|r| r.prefix_len()))?;
        Some(ResolvedPeer {
            remote_address: addr,
            ..template.clone()
        })
    }
}

/// How often a refused dynamic connection is logged, per range.
const REFUSED_LOG_EVERY: Duration = Duration::from_secs(10);

/// Dynamic-peer bookkeeping beside `SessionManager.peers`.
#[derive(Default)]
struct Dynamic {
    /// Bumped at every start and end of a dynamic peer's session: an idle
    /// reaper deletes the slot only if the epoch it saw did not move.
    epochs: HashMap<IpAddr, u64>,
    /// Per range (`None`: outside every range), the last refusal line and
    /// the refusals since then.
    refused: HashMap<Option<IpNet>, (Option<Instant>, u64)>,
}

impl Dynamic {
    fn bump(&mut self, addr: IpAddr) -> u64 {
        let e = self.epochs.entry(addr).or_default();
        *e += 1;
        *e
    }

    /// Counts one refusal for `key`; `Some(refusals since the last line)`
    /// when a line is due (at most one per `REFUSED_LOG_EVERY`).
    fn refused(&mut self, key: Option<IpNet>, now: Instant) -> Option<u64> {
        let (last, n) = self.refused.entry(key).or_insert((None, 0));
        *n += 1;
        if last.is_some_and(|l| now.duration_since(l) < REFUSED_LOG_EVERY) {
            return None;
        }
        *last = Some(now);
        Some(std::mem::take(n))
    }
}

struct Listeners {
    vrf: String,
    v4: JoinHandle<()>,
    v6: JoinHandle<()>,
    /// Raw fds of the (still-owned-by-the-accept-loop-task) v4/v6 listening
    /// sockets — kept so incremental auth key changes can be applied to an
    /// already-bound-and-listening socket without needing to hold the
    /// `TcpListener` itself (it was moved into `accept_loop`'s spawned
    /// future). Valid for exactly as long as `v4`/`v6` haven't been aborted.
    v4_fd: RawFd,
    v6_fd: RawFd,
    /// Which peer address currently has which auth key installed on
    /// whichever of `v4_fd`/`v6_fd` matches its IP family — tracked so a
    /// later peer removal/change knows what to uninstall before installing
    /// the new state.
    applied_auth: HashMap<IpAddr, ResolvedAuth>,
    /// The `listen-range` keys installed on the listeners (`sync_range_auth`).
    range_auth: HashMap<IpNet, ResolvedAuth>,
}

/// The key snapshot of a `show bgp link-state` walk and the kind it is of.
pub type LinkStateSnapshot = (
    Option<nos_proto::LinkStateKind>,
    Snapshot<nos_proto::LinkStateCursor>,
);

/// A connection's `show bgp vpnv4|vpnv6` snapshot and the `(family, rd)` it
/// was built for.
pub type VpnSnapshot = (
    Option<(nos_proto::AddressFamily, Option<String>)>,
    Snapshot<nos_proto::VpnRouteCursor>,
);

/// What one `GetVpnRoutesPage` asks for.
pub struct VpnAsk<'a> {
    pub family: nos_proto::AddressFamily,
    pub rd: Option<&'a str>,
    pub after: Option<&'a nos_proto::VpnRouteCursor>,
    pub limit: u32,
}

/// Owns every raw-TCP + FSM session for one `nos-bgpd` process. `reconcile`
/// is the sole entry point, called by `crate::reconcile::run` on every
/// resync; it's idempotent and safe to call repeatedly with the same
/// desired state.
pub struct SessionManager {
    instance: String,
    local: watch::Sender<LocalIdentity>,
    peers: Arc<RwLock<HashMap<IpAddr, Arc<PeerSlot>>>>,
    peer_tasks: Mutex<HashMap<IpAddr, PeerTask>>,
    listeners: Mutex<Option<Listeners>>,
    vrf: watch::Sender<VrfRequirement>,
    bgp_rib: Arc<SharedRib>,
    /// The listener's port and the port peers are dialed on — both 179
    /// except in `with_listen`'s localhost tests.
    listen_port: u16,
    peer_port: u16,
    /// Scope sockets into the resolved VRF (`SO_BINDTODEVICE`). Always true
    /// except in `with_listen`'s tests; nothing in config reaches it.
    bind_vrf: bool,
    /// The RTR client (`rpki::Client`) and the task applying its data sets.
    rpki: Mutex<Option<(rpki::Client, JoinHandle<()>)>>,
    /// The BFD sessions `reconcile::resync` wants; `bfd_client` registers them.
    bfd_targets: watch::Sender<crate::bfd_client::Target>,
    /// What `nos-bfdd` last reported per guarded peer (`bfd_client::run`).
    bfd_states: std::sync::Mutex<HashMap<IpAddr, nos_proto::BfdState>>,
    /// The `listen-range`s (#1741); dynamic slots live in `peers`, marked by
    /// `ResolvedPeer::dynamic_range`, never in `peer_tasks`.
    listen: std::sync::Mutex<ListenRanges>,
    dynamic: std::sync::Mutex<Dynamic>,
    /// What `unnumbered` learned about the links of unnumbered peers (#1742).
    discovery: watch::Sender<crate::unnumbered::Discovery>,
    /// The `link-state-source`s `link_state_client` follows (#2061).
    link_state: watch::Sender<Vec<crate::link_state_client::Source>>,
    /// Wakes `reconcile::run` when `nos-ribd` pushed from a commit it has not
    /// reconciled (#2025).
    pub catch_up: tokio::sync::Notify,
}

/// `SessionManager::applied`.
#[cfg(test)]
pub(crate) struct Applied {
    pub peers: Vec<ResolvedPeer>,
    pub vrf: VrfRequirement,
    pub local: LocalIdentity,
    /// `None` while deferring (`BgpRib::push_snapshot` hides it).
    pub routing_table: Option<String>,
    pub fdb_domains: Vec<String>,
    pub evpn_tables: Vec<String>,
    pub deferral_waiting: Option<Vec<IpAddr>>,
}

/// What a BFD Down does to `peer` (RFC 5882 §4.3, RFC 9384).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BfdAction {
    /// Cease/10; `flush` wraps it in a Hard Reset so the peer drops our routes.
    Close {
        flush: bool,
    },
    /// Not established, routes held stale: act as if the restart timer expired.
    AbortGr,
    Nothing,
}

/// `cpi`: the C bit is set at both ends, so BFD is a forwarding verdict
/// independent of the control plane. Otherwise BFD fails along with a
/// restart and must not cancel the graceful restart (§4.3.2).
pub fn bfd_action(established: bool, has_stale: bool, cpi: bool) -> BfdAction {
    if established {
        BfdAction::Close { flush: cpi }
    } else if has_stale && cpi {
        BfdAction::AbortGr
    } else {
        BfdAction::Nothing
    }
}

impl SessionManager {
    pub fn new(instance: String) -> Arc<Self> {
        Self::with_listen(instance, BGP_PORT, BGP_PORT, true)
    }

    /// Test seam (#131): listen on `listen_port`, dial peers on `peer_port`,
    /// and, with `bind_vrf = false`, open every socket unscoped so two
    /// instances can peer over localhost without privileges. `pub` (not
    /// `cfg(test)`) only because `bgp/tests/` needs it; `main.rs` and config
    /// never call it, so `VrfRequirement` keeps its meaning in production.
    #[doc(hidden)]
    pub fn with_listen(
        instance: String,
        listen_port: u16,
        peer_port: u16,
        bind_vrf: bool,
    ) -> Arc<Self> {
        let (vrf, _) = watch::channel(VrfRequirement::Pending);
        let (local, _) = watch::channel(LocalIdentity {
            asn: 0,
            router_id: Ipv4Addr::UNSPECIFIED,
            cluster_id: Ipv4Addr::UNSPECIFIED,
            confed_id: None,
        });
        Arc::new(Self {
            instance,
            local,
            peers: Arc::new(RwLock::new(HashMap::new())),
            peer_tasks: Mutex::new(HashMap::new()),
            listeners: Mutex::new(None),
            vrf,
            bgp_rib: Arc::new(SharedRib::new(BgpRib::new())),
            listen_port,
            peer_port,
            bind_vrf,
            rpki: Mutex::new(None),
            bfd_targets: watch::channel(crate::bfd_client::Target::default()).0,
            bfd_states: std::sync::Mutex::default(),
            listen: std::sync::Mutex::default(),
            dynamic: std::sync::Mutex::default(),
            discovery: watch::channel(crate::unnumbered::Discovery::default()).0,
            link_state: watch::channel(Vec::new()).0,
            catch_up: tokio::sync::Notify::new(),
        })
    }

    /// What the last `reconcile` applied, for `reconcile::tests` (#344).
    #[cfg(test)]
    pub(crate) async fn applied(&self) -> Applied {
        let mut peers: Vec<ResolvedPeer> = self
            .peers
            .read()
            .await
            .values()
            .map(|s| s.peer.clone())
            .collect();
        peers.sort_by_key(|p| p.remote_address);
        let rib = self.bgp_rib.lock().await;
        Applied {
            peers,
            vrf: self.vrf.borrow().clone(),
            local: *self.local.borrow(),
            routing_table: rib.push_snapshot().0,
            fdb_domains: rib.fdb_domains().to_vec(),
            evpn_tables: rib.evpn_tables().to_vec(),
            deferral_waiting: rib.deferral_waiting(),
        }
    }

    /// The shared RIB, for the push clients' tests.
    #[cfg(test)]
    pub(crate) fn rib(&self) -> &SharedRib {
        &self.bgp_rib
    }

    /// What is known about unnumbered peers' links; `reconcile::run` resyncs
    /// on every change.
    pub fn discovery(&self) -> watch::Receiver<crate::unnumbered::Discovery> {
        self.discovery.subscribe()
    }

    /// Edits the discovery state; watchers wake when `f` returns true.
    pub fn update_discovery(&self, f: impl FnOnce(&mut crate::unnumbered::Discovery) -> bool) {
        self.discovery.send_if_modified(f);
    }

    /// Each unnumbered peer's link-local address and interface, for the
    /// device of a link-local next hop pushed to `nos-ribd` (#1742).
    pub async fn link_local_interfaces(&self) -> HashMap<IpAddr, String> {
        self.peers
            .read()
            .await
            .values()
            .filter_map(|s| Some((s.peer.remote_address, s.peer.interface.clone()?)))
            .collect()
    }

    pub fn bfd_targets(&self) -> watch::Receiver<crate::bfd_client::Target> {
        self.bfd_targets.subscribe()
    }

    pub fn set_bfd_states(&self, states: HashMap<IpAddr, nos_proto::BfdState>) {
        *self.bfd_states.lock().expect("bfd_states poisoned") = states;
    }

    /// `peer`'s BFD guard: `None` when not guarded, `Down` until a state is seen.
    fn bfd_state(&self, peer: IpAddr) -> nos_proto::BgpBfdState {
        use nos_proto::{BfdState, BgpBfdState};
        if !self.bfd_targets.borrow().peers.contains_key(&peer) {
            return BgpBfdState::None;
        }
        match self
            .bfd_states
            .lock()
            .expect("bfd_states poisoned")
            .get(&peer)
        {
            None | Some(BfdState::Down) => BgpBfdState::Down,
            Some(BfdState::Init) => BgpBfdState::Init,
            Some(BfdState::Up) => BgpBfdState::Up,
            Some(BfdState::AdminDown) => BgpBfdState::AdminDown,
        }
    }

    pub fn set_bfd_targets(&self, target: crate::bfd_client::Target) {
        self.bfd_targets.send_if_modified(|t| {
            let changed = *t != target;
            if changed {
                *t = target;
            }
            changed
        });
    }

    /// `nos-bfdd` reported `peer`'s session went `Up` -> `Down`.
    pub async fn bfd_down(&self, peer: IpAddr, cpi: bool) {
        let slot = self.peers.read().await.get(&peer).cloned();
        let established = match &slot {
            Some(s) => s.is_established().await,
            None => false,
        };
        let has_stale = !established && self.bgp_rib.lock().await.stale_count(peer) > 0;
        match bfd_action(established, has_stale, cpi) {
            BfdAction::Close { flush } => {
                if let Some(slot) = slot {
                    slot.send_command(FsmCommand::BfdDown { flush });
                }
            }
            BfdAction::AbortGr => {
                self.bgp_rib.lock().await.gr_abort(peer);
            }
            BfdAction::Nothing => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn reconcile(
        self: &Arc<Self>,
        vrf: VrfRequirement,
        routing_table: Option<String>,
        local: LocalIdentity,
        desired: Vec<ResolvedPeer>,
        listen: ListenRanges,
        redistribute_policy: Arc<nos_rpl::CompiledPolicy>,
        fdb_domains: Vec<String>,
        evpn_tables: Vec<String>,
        rpki_caches: &[RpkiCache],
        rpki_auths: HashMap<SocketAddr, ResolvedAuth>,
    ) {
        // `send_replace`, not `send`: `send` leaves the value unchanged when
        // no receiver exists yet — true on the very first reconcile, before
        // any peer task subscribed — so peers used to start with the
        // placeholder identity/`Pending` VRF until the 10s re-apply (#131).
        if *self.local.borrow() != local {
            self.local.send_replace(local);
        }
        {
            let mut bgp_rib = self.bgp_rib.lock().await;
            bgp_rib.set_local_identity(local.asn, local.router_id, local.cluster_id);
            bgp_rib.set_confederation(local.confed_id);
            // With the table, under one lock: `mpls_client` never sees a
            // table without the peers its first ILM push waits for (#2071).
            // The VPN routes matter to it only with `vpn-next-hop-self`.
            let vpn = desired.iter().any(|p| p.vpn_next_hop_self);
            bgp_rib.set_labeled_peers(
                desired
                    .iter()
                    .filter(|p| p.shutdown.is_none())
                    .flat_map(|p| {
                        p.address_families
                            .iter()
                            .filter(|f| crate::rib::is_labeled(**f) || (vpn && fsm::is_vpn(**f)))
                            .map(|f| (p.remote_address, *f))
                    })
                    .collect(),
            );
            bgp_rib.set_guarded_peers(
                &desired
                    .iter()
                    .filter_map(|p| Some((p.remote_address, p.guard(p.kind(local.asn))?)))
                    .collect(),
            );
            bgp_rib.set_routing_table(routing_table);
            bgp_rib.set_redistribute_policy(redistribute_policy);
            bgp_rib.set_fdb_domains(fdb_domains);
            bgp_rib.set_evpn_tables(evpn_tables);
        }
        if *self.vrf.borrow() != vrf {
            self.vrf.send_replace(vrf.clone());
        }
        self.rebind_listeners(&vrf, &desired).await;
        let statics: std::collections::HashSet<IpAddr> =
            desired.iter().map(|p| p.remote_address).collect();
        self.reconcile_dynamic(listen, &statics).await;
        self.sync_range_auth().await;
        self.reconcile_peers(desired).await;
        self.reconcile_rpki(rpki_caches, rpki_auths, &vrf).await;
    }

    /// Points the BMP exporter at `stations`. Like the sessions, it dials only
    /// once the VRF is `Resolved` (never `Pending`/`Invalid`); the hub
    /// restarts just the stations that changed.
    pub async fn set_bmp_stations(
        &self,
        stations: &[nos_proto::BmpStation],
        table: Option<String>,
        rd: Option<[u8; 8]>,
        dns: &nos_proto::schema::DnsSettings,
        watchdog_socket: &std::path::Path,
    ) {
        let vrf = match &*self.vrf.borrow() {
            VrfRequirement::Resolved(name) => Some(name.clone()),
            _ => None,
        };
        let want = match vrf {
            Some(vrf) => stations
                .iter()
                .map(|s| crate::bmp::StationCfg {
                    name: s.name.clone(),
                    addr: SocketAddr::new(
                        s.address
                            .ip()
                            .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
                        s.port,
                    ),
                    resolve: match &s.address {
                        nos_proto::schema::Host::Name(n) => Some(crate::bmp::Resolve {
                            host: n.clone(),
                            dns: dns.clone(),
                            watchdog_socket: watchdog_socket.to_path_buf(),
                        }),
                        nos_proto::schema::Host::Ip(_) => None,
                    },
                    vrf: self.bind_vrf.then(|| vrf.clone()),
                    sys_name: self.instance.clone(),
                    table: table.clone(),
                    scope: crate::bmp::Scope::for_rd(rd),
                    monitor: s.monitor,
                    statistics_interval: s.statistics_interval,
                    monitor_out: s.monitor_out,
                    monitor_loc_rib: s.monitor_loc_rib,
                })
                .collect(),
            None => Vec::new(),
        };
        self.bgp_rib.bmp().attach(Arc::downgrade(&self.bgp_rib));
        self.bgp_rib.bmp().set_stations(want).await;
    }

    /// RFC 9069: the emulated Loc-RIB peer of `own`, up while some station
    /// takes it (`monitor-loc-rib`) and the instance has a routing table; its
    /// name is the table's. A change of table, AS, router id or families is a
    /// Peer Down and a new Peer Up. Call after [`Self::set_bmp_stations`].
    pub fn set_bmp_loc_rib(&self, own: &nos_proto::BgpInstance, table: Option<String>) {
        let hub = self.bgp_rib.bmp();
        let want = table.filter(|_| hub.loc_enabled()).map(|table| {
            let mut families = vec![(1, 1), (2, 1)];
            for g in &own.peer_groups {
                for f in &g.address_families {
                    let pair = crate::gr::afi_safi(*f);
                    if !families.contains(&pair) {
                        families.push(pair);
                    }
                }
            }
            crate::bmp::LocRibCfg {
                table,
                asn: own.asn,
                router_id: own.router_id,
                families,
            }
        });
        hub.set_loc_rib(want);
    }

    /// (Re)starts the RTR client when the cache list or the VRF changes. It
    /// runs only once the VRF is resolved, like the sessions; without caches
    /// the data set is emptied, so every route is `not_found` again.
    async fn reconcile_rpki(
        self: &Arc<Self>,
        caches: &[RpkiCache],
        auths: HashMap<SocketAddr, ResolvedAuth>,
        vrf: &VrfRequirement,
    ) {
        let want = match vrf {
            VrfRequirement::Resolved(name) if !caches.is_empty() => Some((
                rpki::sorted(caches.to_vec()),
                auths,
                self.bind_vrf.then(|| name.clone()),
            )),
            _ => None,
        };
        let mut rpki = self.rpki.lock().await;
        let have = rpki
            .as_ref()
            .map(|(c, _)| (c.caches.clone(), c.auths.clone(), c.vrf.clone()));
        if want == have {
            return;
        }
        if let Some((client, applier)) = rpki.take() {
            client.task.abort();
            // It ends with the client, but never halfway through a data set.
            let _ = applier.await;
            info!(instance = %self.instance, "rpki client stopped");
        }
        if caches.is_empty() {
            let delta = self.install_rpki(rpki::RpkiData::default()).await;
            self.ask_again(delta).await;
        }
        if let Some((caches, auths, vrf)) = want {
            let current = self.bgp_rib.lock().await.rpki().clone();
            let (client, rx) = rpki::Client::spawn(&caches, auths, vrf, current);
            let applier = tokio::spawn(self.clone().apply_rpki(rx));
            info!(instance = %self.instance, caches = caches.len(), "rpki client started");
            *rpki = Some((client, applier));
        }
    }

    /// Installs every data set the RTR client publishes, then — once per
    /// `RPKI_REFRESH_DELAY` — gets back what an import policy rejected under
    /// the old one (`ask_again`). Ends with the client.
    async fn apply_rpki(self: Arc<Self>, mut rx: watch::Receiver<rpki::RpkiData>) {
        let mut pending = rpki::RpkiDelta::default();
        let mut refresh_at: Option<Instant> = None;
        loop {
            tokio::select! {
                changed = rx.changed() => {
                    if changed.is_err() {
                        self.ask_again(pending).await;
                        return;
                    }
                    let data = rx.borrow_and_update().clone();
                    pending.merge(self.install_rpki(data).await);
                    refresh_at.get_or_insert_with(|| Instant::now() + RPKI_REFRESH_DELAY);
                }
                () = tokio::time::sleep_until(refresh_at.unwrap_or_else(Instant::now)), if refresh_at.is_some() => {
                    refresh_at = None;
                    self.ask_again(std::mem::take(&mut pending)).await;
                }
            }
        }
    }

    /// Puts `data` in force and validates the held routes again: the tables
    /// are compared outside the RIB lock, then it is held for one peer, or
    /// for one chunk of changed prefixes, at a time.
    async fn install_rpki(&self, data: rpki::RpkiData) -> rpki::RpkiDelta {
        let old = self.bgp_rib.lock().await.rpki().clone();
        let delta = data.delta(&old);
        if delta == rpki::RpkiDelta::default() {
            return delta;
        }
        let started = Instant::now();
        let (vrps, aspas) = (data.vrps.len(), data.aspas.len());
        let peers = {
            let mut rib = self.bgp_rib.lock().await;
            rib.set_rpki(data, &delta);
            rib.unicast_peers()
        };
        let (mut verified, mut revalidated) = (0, 0);
        for peer in peers {
            let r = self.bgp_rib.lock().await.revalidate_peer(peer, &delta);
            verified += r.verified;
            revalidated += r.touched.len();
            for chunk in r.touched.chunks(crate::rib::REEVAL_CHUNK) {
                self.bgp_rib.lock().await.redecide(chunk);
                tokio::task::yield_now().await;
            }
        }
        let elapsed_us = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        info!(instance = %self.instance, vrps, aspas, verified, revalidated, elapsed_us,
            evt = "rpki-data-applied", "rpki data applied"
        );
        delta
    }

    /// A route an import policy rejected isn't held, so when the policy reads
    /// a state `delta` can change, the affected routes are judged again: from
    /// the retained copies, else by asking the peer to send everything again.
    async fn ask_again(self: &Arc<Self>, delta: rpki::RpkiDelta) {
        let slots: Vec<Arc<PeerSlot>> = self.peers.read().await.values().cloned().collect();
        for slot in slots {
            let policy = slot.import_policy();
            let reads = delta.vrps.any() && policy.reads_validation_state()
                || delta.aspas.any() && policy.reads_aspa_state() && slot.peer.role.is_some();
            if !reads || !slot.is_established().await {
                continue;
            }
            if slot.soft_reconfig() {
                self.start_revalidation(slot, delta.clone());
            } else if slot.send_command(FsmCommand::SendRouteRefresh) {
                info!(instance = %self.instance, peer = %slot.peer.remote_address,
                    evt = "rpki-change-requesting-route-refresh", "rpki change: requesting route refresh"
                );
            }
        }
    }

    /// Every configured RPKI cache's RTR session, for `show bgp rpki`.
    pub async fn rpki_summaries(&self) -> Vec<nos_proto::RpkiCacheStatus> {
        self.rpki
            .lock()
            .await
            .as_ref()
            .map_or_default(|(client, _)| rpki::summaries(&client.status))
    }

    /// Every `bmp-station`'s status, for `show bgp bmp`.
    pub fn bmp_status(&self) -> Vec<nos_proto::BmpStationStatus> {
        self.bgp_rib.bmp().station_status()
    }

    /// Applies one redistribution update pushed by `nos-ribd`, for
    /// `server.rs`'s fire-and-forget `BgpRequest::RedistributeRoutes` handler.
    pub async fn apply_redistribute_update(&self, update: nos_proto::RedistributeUpdate) {
        self.bgp_rib.lock().await.apply_redistribute_update(update);
    }

    /// [`Self::apply_redistribute_update`] for an update built from commit
    /// `version`; held and a resync requested while it is ahead of us.
    pub async fn apply_redistribute_versioned(
        &self,
        version: u64,
        update: nos_proto::RedistributeUpdate,
    ) {
        let held = self
            .bgp_rib
            .lock()
            .await
            .apply_redistribute_versioned(version, update);
        if held {
            self.catch_up.notify_one();
        }
    }

    /// `reconcile` applied config commit `version`.
    pub async fn config_reconciled(&self, version: u64) {
        self.bgp_rib.lock().await.config_reconciled(version);
    }

    /// How many prefixes `nos-ribd` redistributes into this instance (before
    /// policy).
    pub async fn redistribute_raw_len(&self) -> usize {
        self.bgp_rib.lock().await.redistribute_raw_len()
    }

    /// One `nos-fdbd`'s local MACs (`BgpRequest::RedistributeMacs`).
    pub async fn apply_evpn_local(&self, domain: &str, update: nos_proto::EvpnUpdate) {
        self.bgp_rib.lock().await.apply_evpn_local(domain, update);
    }

    /// One `nos-ribd`'s IP-VRF Type-5 routes (`BgpRequest::RedistributeEvpnPrefixes`).
    pub async fn apply_evpn_prefixes(&self, table: &str, update: nos_proto::EvpnUpdate) {
        self.bgp_rib
            .lock()
            .await
            .apply_evpn_source(crate::rib::EvpnSource::Table(table.to_string()), update);
    }

    /// How many local EVPN routes (`RedistributeMacs`,
    /// `RedistributeEvpnPrefixes`) are held, across every source.
    pub async fn evpn_local_len(&self) -> usize {
        self.bgp_rib.lock().await.evpn_local_len()
    }

    /// One `nos-ribd`'s VRF export (`BgpRequest::RedistributeVpnPrefixes`).
    pub async fn apply_vpn_prefixes(&self, table: &str, update: nos_proto::VpnPrefixUpdate) {
        self.bgp_rib.lock().await.apply_vpn_prefixes(table, update);
    }

    /// How many VPN export routes `nos-ribd` pushed are held, across tables.
    pub async fn vpn_local_len(&self) -> usize {
        self.bgp_rib.lock().await.vpn_local_len()
    }

    /// The consumers `fdb_push_client` feeds and what changed for them since
    /// its last drain (`BgpRib::evpn_feed_drain`): every received Type-5
    /// route to the IP-VRF routing tables (`to_tables`), every other received
    /// EVPN route to the broadcast domains, and a symmetric IRB MAC+IP to both
    /// (`rib::evpn_feeds`), so `nos-fdbd` never sees a Type-5. `None` while
    /// deferring (the consumers keep what they hold) or with no consumer.
    pub async fn evpn_feed_drain(
        &self,
        to_tables: bool,
    ) -> Option<(Vec<String>, crate::rib::EvpnDrained)> {
        self.bgp_rib.lock().await.quiet().evpn_feed_drain(to_tables)
    }

    /// Decays flap-damping penalties and re-decides any released prefixes,
    /// and purges graceful-restart stale routes whose timer expired.
    pub async fn damping_tick(&self) {
        let mut rib = self.bgp_rib.lock().await;
        rib.damping_tick();
        rib.gr_tick();
    }

    /// See `BgpRib::begin_ilm_hold`.
    pub async fn begin_ilm_hold(&self) {
        self.bgp_rib.lock().await.begin_ilm_hold();
    }

    /// RFC 4724 §4.1: `nos-ribd` kept `routes` BGP routes across this
    /// process's restart — see `BgpRib::begin_deferral`.
    pub async fn begin_deferral(
        &self,
        routes: u32,
        restart_time: u16,
        selection_deferral_time: u16,
        peers: impl IntoIterator<Item = IpAddr>,
    ) {
        self.bgp_rib.lock().await.begin_deferral(
            routes,
            restart_time,
            selection_deferral_time,
            peers,
        );
    }

    /// `BgpInstance.graceful_restart`'s stale time and RFC 9494 knobs, for the RIB.
    pub async fn set_graceful_restart(&self, g: &nos_proto::BgpGracefulRestart) {
        let mut rib = self.bgp_rib.lock().await;
        rib.set_gr_stale_time(g.stale_time());
        rib.set_llgr(g.llgr_stale_time(), g.llgr_partial_deployment());
    }

    /// Expires old EVPN MAC-mobility move history and lifts any freeze whose
    /// window has passed quietly.
    pub async fn mac_mobility_tick(&self) {
        self.bgp_rib.lock().await.mac_mobility_tick();
    }

    /// One page of `family`'s labeled paths after `after`, for
    /// `GetLabeledRoutesPage` (no snapshot: the table is small, a walk reads
    /// the live order).
    pub async fn labeled_page(
        &self,
        family: nos_proto::AddressFamily,
        after: Option<&nos_proto::LabeledRouteCursor>,
        limit: u32,
    ) -> (
        Vec<nos_proto::LabeledRouteSummary>,
        Option<nos_proto::LabeledRouteCursor>,
    ) {
        labeled_page_of(
            self.bgp_rib.lock().await.labeled_routes(family),
            after,
            limit,
        )
    }

    /// The `link-state-source`s to follow.
    pub fn link_state_config(&self) -> watch::Receiver<Vec<crate::link_state_client::Source>> {
        self.link_state.subscribe()
    }

    /// Applies the configured `link-state-source`s; the RIB first, so a task
    /// of a source that goes finds nothing to write to.
    pub async fn set_link_state_sources(&self, sources: Vec<crate::link_state_client::Source>) {
        if *self.link_state.borrow() == sources {
            return;
        }
        self.bgp_rib.lock().await.set_link_state_sources(&sources);
        self.link_state.send_replace(sources);
    }

    /// See `BgpRib::link_state_feed`.
    pub async fn link_state_feed(
        &self,
        source: &crate::link_state_client::Source,
        update: crate::rib::FeedUpdate,
    ) {
        self.bgp_rib.lock().await.link_state_feed(source, update);
    }

    /// One page of BGP-LS paths of `kind` after `after`, and every source,
    /// for `BgpRequest::GetLinkStatePage`.
    pub async fn link_state_page(
        &self,
        snapshot: &mut LinkStateSnapshot,
        kind: Option<nos_proto::LinkStateKind>,
        after: Option<&nos_proto::LinkStateCursor>,
        limit: u32,
        budget: usize,
    ) -> nos_proto::BgpEvent {
        if snapshot.0 != kind {
            *snapshot = (kind, Snapshot::default());
        }
        let rib = self.bgp_rib.lock().await;
        let (routes, next) = crate::page::page(
            &mut snapshot.1,
            &crate::page::Ask {
                after,
                limit: crate::page::clamp_limit(limit, nos_proto::BGP_PAGE_MAX),
                budget,
                now: std::time::Instant::now(),
            },
            || rib.link_state_keys(kind),
            |k| rib.link_state_at(k),
            nos_proto::page::wire_len,
        );
        nos_proto::BgpEvent::LinkStatePage {
            routes,
            sources: rib.link_state_sources(),
            next,
        }
    }

    /// The keys waiting for a label of ours (`rib::vpn_label`). Quiet, like
    /// every call of `mpls_client` below: it wakes on the RIB generation, so
    /// a bump would wake it again forever, and nothing here moves a route
    /// `nos-ribd` gets.
    pub async fn take_label_requests(&self) -> Vec<nos_proto::LabelKey> {
        self.bgp_rib.lock().await.quiet().take_label_requests()
    }

    /// Puts back label requests that could not be sent (the retry tick picks
    /// them up).
    pub async fn request_labels(&self, keys: Vec<nos_proto::LabelKey>) {
        self.bgp_rib.lock().await.quiet().request_labels(keys);
    }

    /// Labels allocated by `nos-ribd`.
    pub async fn set_local_labels(&self, labels: Vec<(nos_proto::LabelKey, u32)>) {
        self.bgp_rib.lock().await.quiet().set_local_labels(labels);
    }

    /// See `BgpRib::mpls_push`; with whether something waits for it.
    pub async fn mpls_push(&self) -> Option<(crate::rib::MplsPush, bool)> {
        let mut rib = self.bgp_rib.lock().await;
        let rib = rib.quiet();
        let push = rib.mpls_push(std::time::Instant::now())?;
        Some((push, rib.labels_waiting()))
    }

    /// See `BgpRib::mpls_pushed`.
    pub async fn mpls_pushed(
        &self,
        push: &crate::rib::MplsPush,
        failed: &[u32],
        unguarded: &[IpAddr],
    ) {
        let mut rib = self.bgp_rib.lock().await;
        rib.quiet().mpls_pushed(push, failed, unguarded);
    }

    /// See `BgpRib::set_vpn_attrs`.
    pub async fn set_vpn_attrs(&self, on: bool) {
        self.bgp_rib.lock().await.set_vpn_attrs(on);
    }

    /// Installs the IGP cost table polled by `igp_client`.
    pub async fn set_igp(&self, igp: std::collections::HashMap<IpNet, u32>) {
        self.bgp_rib.lock().await.set_igp(igp);
    }

    /// `BgpInstance.maximum_paths`, for the RIB's multipath selection.
    pub async fn set_maximum_paths(&self, maximum_paths: Option<u8>, weighted: bool) {
        self.bgp_rib
            .lock()
            .await
            .set_maximum_paths(maximum_paths, weighted);
    }

    /// `BgpInstance.mac_mobility` thresholds, applied live (#1835 item 2).
    pub async fn set_mac_mobility(&self, m: nos_proto::BgpMacMobility) {
        self.bgp_rib.lock().await.set_mac_mobility(m);
    }

    /// Operator `clear mac-mobility`: lifts the freeze of one MAC or all; how many were frozen.
    pub async fn clear_mac_mobility(&self, mac: Option<[u8; 6]>) -> usize {
        self.bgp_rib.lock().await.clear_mac_mobility(mac)
    }

    /// RFC 8326 knobs (`reconcile::gs_knobs`), applied live: a sender change
    /// re-advertises inside the RIB, and any change asks established peers
    /// to re-send, since rewritten routes are not retained. A peer without
    /// Route Refresh keeps its old `LOCAL_PREFs` until it re-announces.
    pub async fn set_graceful_shutdown(&self, knobs: HashMap<IpAddr, crate::rib::GsKnobs>) {
        let changed = self.bgp_rib.lock().await.set_graceful_shutdown(knobs);
        for (peer, _) in changed {
            let slot = self.peers.read().await.get(&peer).cloned();
            if let Some(slot) = slot
                && slot.is_established().await
                && slot.send_command(FsmCommand::SendRouteRefresh)
            {
                info!(%peer, "graceful-shutdown knob changed: requesting route refresh");
            }
        }
    }

    /// The VRFs this instance imports VPN routes into (`rib::vpn_import`).
    pub async fn set_vpn_vrfs(&self, vrfs: crate::vpn::VrfSet) {
        let mut rib = self.bgp_rib.lock().await;
        // Unchanged: no `&mut` access, so the push clients are not woken.
        if rib.vpn_vrfs() != &vrfs {
            rib.set_vpn_vrfs(vrfs);
        }
    }

    /// The Route Targets this instance originates RT-Constraint membership
    /// for (`rib::rtc_membership`).
    pub async fn set_rtc_membership(&self, rts: std::collections::BTreeSet<u64>) {
        let mut rib = self.bgp_rib.lock().await;
        // Unchanged: no `&mut` access, so the push clients are not woken.
        if rib.rtc_local() != &rts {
            rib.set_rtc_membership(rts);
        }
    }

    /// `BgpRib::vpn_import_drain`, for `vpn_push_client`, drained without
    /// waking the push tasks.
    pub async fn vpn_import_drain(&self) -> Option<crate::rib::VpnImportDrain> {
        self.bgp_rib.lock().await.quiet().vpn_import_drain()
    }

    /// `BgpInstance.aggregates` (RFC 4271 §9.2.2.2).
    pub async fn set_aggregates(&self, aggregates: Vec<nos_proto::BgpAggregate>) {
        self.bgp_rib.lock().await.set_aggregates(aggregates);
    }

    /// Resolves `changed()` after any RIB mutation; the push clients'
    /// wake-up (#420).
    pub fn push_changed(&self) -> watch::Receiver<u64> {
        self.bgp_rib.subscribe()
    }

    /// This process's BGP instance name.
    pub fn instance(&self) -> &str {
        &self.instance
    }

    /// The selected flowspec rules for `acl_push_client`; `None` while
    /// deferring (graceful restart).
    pub async fn flowspec_push_snapshot(&self) -> Option<Vec<nos_proto::FlowRule>> {
        self.bgp_rib.lock().await.flowspec_push_snapshot()
    }

    /// `BgpRib::flowspec_drain`, for `acl_push_client`, drained without
    /// waking the push tasks.
    pub async fn flowspec_drain(&self) -> Option<crate::rib::FlowDrain> {
        self.bgp_rib.lock().await.quiet().flowspec_drain()
    }

    /// The VPN flowspec rules valid in each VRF of this instance (#1083).
    pub async fn vpn_flowspec_push_snapshot(
        &self,
    ) -> Option<Vec<(String, Vec<nos_proto::FlowRule>)>> {
        self.bgp_rib.lock().await.vpn_flowspec_push_snapshot()
    }

    /// This instance's owning routing table name and current best-path
    /// snapshot (`None` table while deferring): the test reference of what
    /// `rib_push_client` holds.
    pub async fn bgp_push_snapshot(&self) -> (Option<String>, HashMap<IpNet, crate::rib::Hops>) {
        self.bgp_rib.lock().await.push_snapshot()
    }

    /// The owning routing table, `None` while deferring (`igp_client`):
    /// `bgp_push_snapshot`'s table without its copy of every route.
    pub async fn push_table(&self) -> Option<String> {
        let rib = self.bgp_rib.lock().await;
        if rib.deferring() {
            return None;
        }
        rib.routing_table().map(str::to_string)
    }

    /// What `rib_push_client` must resend (`BgpRib::unicast_drain`), drained
    /// without waking the push tasks.
    pub async fn bgp_push_drain(
        &self,
    ) -> Result<(String, crate::rib::UnicastDrained), Option<String>> {
        self.bgp_rib.lock().await.quiet().unicast_drain()
    }

    /// See `BgpRib::sr_policies`.
    pub async fn sr_policies(&self, sent: Option<u64>) -> Option<(u64, Vec<nos_proto::BgpSrPath>)> {
        self.bgp_rib.lock().await.sr_policies(sent)
    }

    /// Delivers an operator-triggered `FsmCommand` to `peer`'s live session,
    /// for `server.rs`'s `BgpRequest::SendRouteRefresh` handler. `false` if
    /// `peer` isn't configured or has no `Established` session right now —
    /// both cases are reported identically to the CLI as "nothing to
    /// refresh".
    pub async fn send_command(&self, peer: IpAddr, cmd: FsmCommand) -> bool {
        let peers = self.peers.read().await;
        let Some(slot) = peers.get(&peer) else {
            return false;
        };
        if !slot.is_established().await {
            return false;
        }
        slot.send_command(cmd)
    }

    /// `clear bgp <instance> <peer>`: releases a maximum-prefix hold, and
    /// resets an `Established` session with Cease/Administrative Reset (RFC
    /// 4486). The peer then reconnects on its next connect-retry tick (or its
    /// own inbound connect). `false` if `peer` isn't configured.
    pub async fn clear_peer(&self, peer: IpAddr) -> bool {
        let Some(slot) = self.peers.read().await.get(&peer).cloned() else {
            return false;
        };
        if slot.peer.dynamic_range.is_some() {
            // A dynamic peer: Cease, then delete; its next connect is new.
            self.stop_dynamic(peer, CeaseSubcode::AdministrativeReset)
                .await;
            info!(instance = %self.instance, peer = %peer, "bgp peer cleared");
            return true;
        }
        slot.clear_max_prefix();
        cease_established(&slot, CeaseSubcode::AdministrativeReset, Bytes::new()).await;
        info!(instance = %self.instance, peer = %peer, "bgp peer cleared");
        true
    }

    /// Every currently-configured peer's current session summary, for
    /// `server.rs`'s `BgpRequest::GetSummary` handler — backs `nos-cli`'s
    /// `show bgp summary`.
    pub async fn peer_summaries(&self) -> Vec<PeerSummary> {
        let peers = self.peers.read().await;
        let rib = self.bgp_rib.lock().await;
        let discovery = self.discovery.borrow().clone();
        let now = Instant::now();
        peers
            .values()
            .map(|slot| {
                let mut s = to_peer_summary(slot, &rib, self.bfd_state(slot.peer.remote_address));
                s.ra_age_secs = slot
                    .peer
                    .interface
                    .as_deref()
                    .and_then(|i| discovery.ra_age(i, now));
                s
            })
            .collect()
    }

    /// One page of received EVPN routes after `after`, for
    /// `BgpRequest::GetEvpnRoutesPage` — backs `nos-cli`'s `show bgp evpn`
    /// (#723). Same snapshot rules as [`Self::route_page`].
    pub async fn evpn_page(
        &self,
        snapshot: &mut Snapshot<EvpnKey>,
        after: Option<&nos_proto::EvpnRouteCursor>,
        limit: u32,
        budget: usize,
    ) -> (
        Vec<nos_proto::EvpnRouteSummary>,
        Option<nos_proto::EvpnRouteCursor>,
    ) {
        let rib = self.bgp_rib.lock().await;
        let after = after.cloned().map(Keyed::at);
        let (rows, next) = crate::page::page(
            snapshot,
            &crate::page::Ask {
                after: after.as_ref(),
                limit: crate::page::clamp_limit(limit, nos_proto::BGP_PAGE_MAX),
                budget,
                now: std::time::Instant::now(),
            },
            || rib.evpn_keys(),
            |k| {
                let (peer, route) = rib.evpn_at(k)?;
                Some(nos_proto::EvpnRouteSummary {
                    peer,
                    route_type: route.nlri.route_type(),
                    route: route.nlri.to_string(),
                    next_hop: route.vtep(),
                    extended_communities: route
                        .extended_communities
                        .iter()
                        .map(|&c| crate::evpn::format_ext_community(c))
                        .collect(),
                    local_pref: route.local_pref,
                    communities: route.communities.clone(),
                    tunnel_endpoint: route.pmsi.map(|p| p.tunnel_ip),
                    best: rib.evpn_is_best(peer, &route.nlri.route_key()),
                    as_path: route.route.as_path.to_string(),
                    originator_id: route.route.originator_id,
                    cluster_list: route.route.cluster_list.to_vec(),
                })
            },
            nos_proto::page::wire_len,
        );
        (rows, next.map(|k| k.cursor))
    }

    /// One page of received Flowspec routes after `after`, for
    /// `BgpRequest::GetFlowspecRoutesPage` — backs `nos-cli`'s `show bgp
    /// flowspec` (#723). `acld` is `nos-acld`'s `ShowFlowspec` reply (`None`:
    /// unreachable), joined on this instance and the flow text into each
    /// selected copy's `dataplane` (#562), for this page's rows only.
    pub async fn flowspec_page(
        &self,
        snapshot: &mut Snapshot<FlowKey>,
        after: Option<&nos_proto::FlowspecRouteCursor>,
        limit: u32,
        budget: usize,
        acld: Option<&[nos_proto::FlowspecRuleStatus]>,
        filter: &crate::rib::FlowFilter<'_>,
    ) -> (
        Vec<nos_proto::FlowspecRouteSummary>,
        Option<nos_proto::FlowspecRouteCursor>,
    ) {
        let rib = self.bgp_rib.lock().await;
        let after = after.cloned().map(Keyed::at);
        let (rows, next) = crate::page::page(
            snapshot,
            &crate::page::Ask {
                after: after.as_ref(),
                limit: crate::page::clamp_limit(limit, nos_proto::BGP_PAGE_MAX),
                budget,
                now: std::time::Instant::now(),
            },
            || rib.flowspec_keys(filter),
            |k| {
                let shown = rib.flowspec_at(k)?;
                let (peer, route) = (shown.peer, shown.route);
                Some(nos_proto::FlowspecRouteSummary {
                    dataplane: match (&shown.table, shown.rd) {
                        (None, None) => rib.flowspec_selected(peer, route),
                        // A SAFI 134 row is enforced per VRF: only in a VRF view.
                        (Some(t), Some(rd)) => rib.vpn_flow_enforced(
                            t,
                            peer,
                            &(route.family, (rd, route.nlri.clone())),
                            shown.path_id.unwrap_or(0),
                        ),
                        _ => false,
                    }
                    .then(|| {
                        crate::acl_push_client::dataplane(
                            &self.instance,
                            shown.table.as_deref(),
                            &route.nlri.to_string(),
                            acld,
                        )
                    }),
                    family: route.family.to_string(),
                    rd: shown.rd.map(|rd| crate::vpn::format_rd(&rd)),
                    // 0 is "no Add-Path": only a copy with an id is told apart.
                    path_id: shown.path_id.filter(|i| *i != 0),
                    peer,
                    nlri: route.nlri.to_string(),
                    extended_communities: route
                        .attributes
                        .extended_communities
                        .iter()
                        .map(|&c| crate::flowspec::format_action(c))
                        .collect(),
                    validity: shown.validity.unwrap_or_else(|| {
                        route
                            .validity
                            .map_or_else(|| "unknown".to_string(), |v| v.to_string())
                    }),
                    actions: crate::flowspec_action::describe(
                        &route.attributes.extended_communities,
                        &route.attributes.ipv6_extended_communities,
                    ),
                })
            },
            nos_proto::page::wire_len,
        );
        (rows, next.map(|k| k.cursor))
    }

    /// One page of received VPN paths of `family` after `after`, only those
    /// with Route Distinguisher `rd` when set (an unparsable one matches
    /// nothing), for `BgpRequest::GetVpnRoutesPage` (`show bgp
    /// vpnv4|vpnv6`, #723). The snapshot also remembers the `(family, rd)`
    /// it was built for and is rebuilt when a request asks for another.
    pub async fn vpn_page(
        &self,
        snapshot: &mut VpnSnapshot,
        ask: &VpnAsk<'_>,
        budget: usize,
    ) -> (
        Vec<nos_proto::VpnRouteSummary>,
        Option<nos_proto::VpnRouteCursor>,
    ) {
        let want = (ask.family, ask.rd.map(str::to_string));
        if snapshot.0.as_ref() != Some(&want) {
            *snapshot = (Some(want), Snapshot::default());
        }
        let rd = ask.rd.map(nos_proto::evpn_id::parse_rd);
        let rib = self.bgp_rib.lock().await;
        crate::page::page(
            &mut snapshot.1,
            &crate::page::Ask {
                after: ask.after,
                limit: crate::page::clamp_limit(ask.limit, nos_proto::BGP_PAGE_MAX),
                budget,
                now: std::time::Instant::now(),
            },
            || rib.vpn_keys(ask.family, rd),
            |c| {
                let (k, r, best) = rib.vpn_at(c)?;
                Some(nos_proto::VpnRouteSummary {
                    local_label: rib.vpn_local_label(r),
                    srv6_sid: crate::vpn::srv6::decode(&r.route.unknown, &r.labels)
                        .ok()
                        .flatten()
                        .map(|s| s.sid),
                    peer: c.peer,
                    rd: crate::vpn::format_rd(&k.0),
                    prefix: k.1.to_string(),
                    labels: r.labels.clone(),
                    next_hop: r.route.next_hop.unwrap_or(c.peer),
                    route_targets: crate::vpn::route_targets(&r.route.extended_communities)
                        .into_iter()
                        .map(crate::vpn::format_ext_community)
                        .collect(),
                    as_path: r.route.as_path.to_string(),
                    local_pref: r.route.local_pref,
                    best,
                    site_of_origin: crate::vpn::sites_of_origin(&r.route.extended_communities)
                        .first()
                        .map(|s| crate::vpn::format_soo(*s)),
                    path_id: (c.path_id != 0).then_some(c.path_id),
                })
            },
            nos_proto::page::wire_len,
        )
    }

    /// One page of unicast routes after `after`, for `BgpRequest::GetRoutesPage`
    /// (`show bgp routes`), through the connection's `snapshot` (#722). The RIB
    /// lock is held for this page only.
    pub async fn route_page(
        &self,
        snapshot: &mut crate::page::Snapshot<nos_proto::BgpRouteCursor>,
        after: Option<&nos_proto::BgpRouteCursor>,
        limit: u32,
        budget: usize,
    ) -> (
        Vec<nos_proto::BgpRouteSummary>,
        Option<nos_proto::BgpRouteCursor>,
    ) {
        let rib = self.bgp_rib.lock().await;
        crate::page::page(
            snapshot,
            &crate::page::Ask {
                after,
                limit: crate::page::clamp_limit(limit, nos_proto::BGP_PAGE_MAX),
                budget,
                now: std::time::Instant::now(),
            },
            || rib.route_keys(),
            |k| rib.route_at(k),
            nos_proto::page::wire_len,
        )
    }

    /// Tells every established peer we're going (Cease/Administrative
    /// Shutdown — a Hard Reset once RFC 8538's N is exchanged, so a
    /// graceful-restart peer doesn't keep forwarding to us: the watchdog
    /// only stops this process when the instance is removed or the router
    /// is stopping, and `nos-ribd` deletes the VRF on the same signal), then
    /// aborts every peer task and the listener, and clears all state.
    /// Called once when `crate::reconcile::run`'s loop exits on shutdown.
    pub async fn shutdown(&self) {
        let slots: Vec<Arc<PeerSlot>> = self.peers.read().await.values().cloned().collect();
        // Quiesce first: nothing may be accepted or redialed during the Cease
        // grace. Already-accepted passive sessions are their own tasks and
        // still get their Cease.
        for slot in &slots {
            slot.stop();
        }
        if let Some(listeners) = self.listeners.lock().await.take() {
            listeners.v4.abort();
            listeners.v6.abort();
        }
        futures::future::join_all(slots.iter().map(|slot| {
            cease_established(slot, CeaseSubcode::AdministrativeShutdown, Bytes::new())
        }))
        .await;
        let mut tasks = self.peer_tasks.lock().await;
        for (_, task) in tasks.drain() {
            if let Some(t) = task.task {
                t.abort();
            }
        }
        drop(tasks);
        self.bgp_rib.bmp().shutdown().await;
        let taken = self.rpki.lock().await.take();
        if let Some((client, applier)) = taken {
            client.task.abort();
            applier.abort();
        }
        self.peers.write().await.clear();
    }

    async fn rebind_listeners(self: &Arc<Self>, vrf: &VrfRequirement, desired: &[ResolvedPeer]) {
        let desired_vrf_name = match vrf {
            VrfRequirement::Resolved(name) => Some(name.clone()),
            VrfRequirement::Invalid | VrfRequirement::Pending => None,
        };

        let mut listeners = self.listeners.lock().await;
        let current_vrf_name = listeners.as_ref().map(|l| l.vrf.clone());
        if current_vrf_name == desired_vrf_name {
            return;
        }
        if let Some(old) = listeners.take() {
            old.v4.abort();
            old.v6.abort();
            info!(instance = %self.instance, vrf = %old.vrf, "bgp listener torn down");
        }
        if let Some(name) = desired_vrf_name {
            // ponytail: retries inline under the `listeners` lock (~1.5 s
            // worst case); the 10 s resync is the backstop.
            let mut attempt = 0;
            loop {
                match self.spawn_listeners(&name, desired) {
                    Ok(new) => {
                        info!(instance = %self.instance, vrf = %name, attempts = attempt + 1, evt = "bgp-listener-bound", "bgp listener bound");
                        *listeners = Some(new);
                        break;
                    }
                    Err(e) if attempt < BIND_RETRY_DELAYS.len() => {
                        if attempt == 0 {
                            warn!(
                                instance = %self.instance, vrf = %name, error = %e,
                                "failed to bind bgp listener, retrying"
                            );
                        } else {
                            debug!(
                                instance = %self.instance, vrf = %name, error = %e,
                                "failed to bind bgp listener, retrying"
                            );
                        }
                        tokio::time::sleep(BIND_RETRY_DELAYS[attempt]).await;
                        attempt += 1;
                    }
                    Err(e) => {
                        error!(
                            instance = %self.instance, vrf = %name, error = %e,
                            attempts = attempt + 1,
                            "giving up binding bgp listener until next resync"
                        );
                        break;
                    }
                }
            }
        }
    }

    /// Binds fresh v4/v6 listening sockets and primes every currently
    /// desired peer's auth key onto whichever socket matches its address
    /// family — needed here (not just via `sync_listener_auth`'s
    /// diff-against-previous-peer-set logic) because a fresh listener has no
    /// prior state to diff against even when the peer set itself is
    /// unchanged (e.g. a VRF flap with the same peers configured all along).
    fn spawn_listeners(
        self: &Arc<Self>,
        vrf: &str,
        desired: &[ResolvedPeer],
    ) -> io::Result<Listeners> {
        let scope = self.bind_vrf.then_some(vrf);
        let v4_listener = tcp::bind_listener(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), self.listen_port),
            scope,
        )?;
        let v6_listener = tcp::bind_listener(
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), self.listen_port),
            scope,
        )?;
        let v4_fd = v4_listener.as_raw_fd();
        let v6_fd = v6_listener.as_raw_fd();
        let mut applied_auth = HashMap::new();
        for peer in desired {
            if let Some(auth) = &peer.auth {
                let fd = listener_fd_for(peer.remote_address, v4_fd, v6_fd);
                match tcp::apply_auth(fd, peer.remote_address, auth, true) {
                    Ok(()) => {
                        applied_auth.insert(peer.remote_address, auth.clone());
                    }
                    Err(e) => warn!(
                        instance = %self.instance, peer = %peer.remote_address, error = %e,
                        "failed to install bgp listener auth key"
                    ),
                }
            }
        }
        let v4 = tokio::spawn(self.clone().accept_loop(v4_listener));
        let v6 = tokio::spawn(self.clone().accept_loop(v6_listener));
        Ok(Listeners {
            vrf: vrf.to_string(),
            v4,
            v6,
            v4_fd,
            v6_fd,
            applied_auth,
            range_auth: HashMap::new(),
        })
    }

    async fn accept_loop(self: Arc<Self>, listener: TcpListener) {
        // A persistent accept error (EMFILE, ...) must not spin the core:
        // back off 10 ms doubling to 1 s, log once per burst (#396).
        let mut failing: Option<Duration> = None;
        loop {
            match listener.accept().await {
                Ok((stream, addr)) => {
                    failing = None;
                    self.handle_inbound(stream, addr).await;
                }
                Err(e) => {
                    if failing.is_none() {
                        warn!(instance = %self.instance, error = %e, "bgp listener accept failed");
                    }
                    let delay = accept_backoff(failing);
                    failing = Some(delay);
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }

    #[allow(clippy::similar_names)] // is_rr_client (reflector) vs. is_rs_client (server)
    async fn handle_inbound(self: &Arc<Self>, stream: TcpStream, from: SocketAddr) {
        let remote = from.ip();
        let slot = self.peers.read().await.get(&remote).cloned();
        let slot = match slot {
            Some(slot) => Some(slot),
            None => self.dynamic_slot(remote).await,
        };
        let Some(slot) = slot else {
            return;
        };
        if !scope_matches(&slot.peer, from) {
            debug!(
                instance = %self.instance, peer = %from,
                "rejecting inbound tcp connection: link-local peer on another interface"
            );
            return;
        }
        if slot.peer.shutdown.is_some() {
            debug!(
                instance = %self.instance, peer = %remote,
                evt = "rejecting-inbound-tcp-connection-from-administratively-shut-peer", "rejecting inbound tcp connection from administratively shut peer"
            );
            return;
        }
        if slot.max_prefix_held() {
            debug!(
                instance = %self.instance, peer = %remote,
                evt = "rejecting-inbound-tcp-connection-from-peer-held-by-maximum-prefix-limit", "rejecting inbound tcp connection from peer held by maximum prefix limit"
            );
            return;
        }
        if let Some(hops) = slot.peer.max_hops
            && let Err(error) = tcp::apply_max_hops(stream.as_raw_fd(), remote, hops)
        {
            warn!(
                instance = %self.instance, peer = %remote, %error,
                "cannot apply max-hops to inbound connection, dropping it"
            );
            return;
        }
        if !slot.begin(Role::Passive).await {
            debug!(
                instance = %self.instance, peer = %remote,
                "rejecting inbound tcp connection: a previous inbound session for this peer is still being torn down"
            );
            return;
        }
        // An accepted socket advertises whatever the peer is signing with as
        // its RNextKeyID, not our configured rnext: set it, or a session
        // coming back passive mid-rollover never asks for the new key.
        if let Some(ResolvedAuth::Ao(keys)) = slot.auth()
            && let Some(key) = ao_rnext(&keys)
            && let Err(error) = nos_tcp_auth::set_ao_rnext(stream.as_raw_fd(), key.recv_id)
        {
            warn!(
                instance = %self.instance, peer = %remote, %error,
                "cannot set tcp-ao rnext on inbound connection"
            );
        }
        let dynamic = slot.peer.dynamic_range.is_some();
        if dynamic {
            self.dynamic.lock().expect("dynamic poisoned").bump(remote);
        }
        info!(instance = %self.instance, peer = %remote, "accepted inbound bgp tcp session");
        let instance = self.instance.clone();
        let local = *self.local.borrow();
        let remote_as = slot.peer.expected_as();
        let mrai = slot.peer.mrai;
        let route_refresh_stale_time = slot.peer.route_refresh_stale_time;
        let send_hold_time = slot.peer.send_hold_time;
        let damping = slot.peer.damping;
        let local_hold_time = slot.peer.hold_time;
        let keepalive_override = slot.peer.keepalive_interval;
        let next_hop = slot.peer.next_hop;
        let address_families = slot.peer.address_families.clone();
        let is_rr_client = slot.peer.route_reflector_client;
        let is_rs_client = slot.peer.route_server_client;
        let import_policy = slot.peer.import_policy.clone();
        let export_policy = slot.export_policies().0;
        let bgp_rib = self.bgp_rib.clone();
        let task_slot = slot.clone();
        let manager = self.clone();
        let task = tokio::spawn(async move {
            let outcome = fsm::run(
                stream,
                Role::Passive,
                local,
                PeerContext {
                    remote_address: remote,
                    expected_remote_as: remote_as,
                    local_hold_time,
                    keepalive_override,
                    mrai,
                    route_refresh_stale_time,
                    send_hold_time,
                    damping,
                    next_hop,
                    address_families,
                    is_rr_client,
                    is_rs_client,
                    import_policy,
                    export_policy,
                },
                slot.clone(),
                bgp_rib,
            )
            .await;
            slot.clear(Role::Passive).await;
            reset_status_if_not_established(&slot).await;
            info!(instance = %instance, peer = %remote, outcome = ?outcome, evt = "inbound-bgp-session-ended", "inbound bgp session ended");
            if dynamic {
                let epoch = manager
                    .dynamic
                    .lock()
                    .expect("dynamic poisoned")
                    .bump(remote);
                tokio::spawn(manager.reap_dynamic(remote, slot, epoch));
            }
        });
        task_slot.set_passive_task(task).await;
    }

    /// The slot for an inbound `remote` with no configured peer: a new
    /// dynamic peer from the most specific `listen-range` (#1741), or `None`
    /// (outside every range, or `listen-limit` reached; both logged at most
    /// once per 10 s per range with the refusals counted).
    async fn dynamic_slot(self: &Arc<Self>, remote: IpAddr) -> Option<Arc<PeerSlot>> {
        let (peer, limit) = {
            let listen = self.listen.lock().expect("listen poisoned");
            if listen.ranges.is_empty() {
                debug!(
                    instance = %self.instance, peer = %remote,
                    "rejecting inbound tcp connection from unconfigured peer"
                );
                return None;
            }
            (listen.peer_for(remote), listen.limit)
        };
        let Some(peer) = peer else {
            if let Some(refused) = self.refused(None) {
                info!(
                    instance = %self.instance, peer = %remote, refused,
                    evt = "bgp-listen-range-connection-rejected",
                    "rejecting inbound tcp connection from an address outside every listen-range"
                );
            }
            return None;
        };
        let range = peer.dynamic_range?;
        let mut peers = self.peers.write().await;
        if let Some(slot) = peers.get(&remote) {
            return Some(slot.clone());
        }
        let live = peers
            .values()
            .filter(|s| s.peer.dynamic_range.is_some())
            .count();
        if live >= limit {
            drop(peers);
            if let Some(refused) = self.refused(Some(range)) {
                warn!(
                    instance = %self.instance, peer = %remote, range = %range, limit, refused,
                    "bgp listen-limit reached, refusing dynamic peer"
                );
            }
            return None;
        }
        let slot = PeerSlot::new(peer);
        peers.insert(remote, slot.clone());
        drop(peers);
        let epoch = self.dynamic.lock().expect("dynamic poisoned").bump(remote);
        info!(instance = %self.instance, peer = %remote, range = %range,
            peer_group = %slot.peer.peer_group,
            evt = "bgp-dynamic-peer-created",
            "bgp dynamic peer created from listen-range"
        );
        tokio::spawn(self.clone().reap_dynamic(remote, slot.clone(), epoch));
        Some(slot)
    }

    fn refused(&self, range: Option<IpNet>) -> Option<u64> {
        self.dynamic
            .lock()
            .expect("dynamic poisoned")
            .refused(range, Instant::now())
    }

    /// Deletes a dynamic slot still down `listen-idle` after its session
    /// ended (or after it was created), unless a session started meanwhile.
    /// ponytail: a connection accepted between the epoch check and the
    /// removal runs on a slot no longer in `peers`; it ends with its session.
    async fn reap_dynamic(self: Arc<Self>, addr: IpAddr, slot: Arc<PeerSlot>, epoch: u64) {
        let idle = self.listen.lock().expect("listen poisoned").idle;
        tokio::time::sleep(idle).await;
        if slot.is_established().await {
            return;
        }
        let mut peers = self.peers.write().await;
        if !peers.get(&addr).is_some_and(|s| Arc::ptr_eq(s, &slot)) {
            return;
        }
        {
            let mut dynamic = self.dynamic.lock().expect("dynamic poisoned");
            if dynamic.epochs.get(&addr) != Some(&epoch) {
                return;
            }
            dynamic.epochs.remove(&addr);
        }
        peers.remove(&addr);
        drop(peers);
        info!(instance = %self.instance, peer = %addr, evt = "bgp-dynamic-peer-deleted-after-listen-idle", "bgp dynamic peer deleted after listen-idle");
    }

    /// Takes a dynamic peer down now (Cease `subcode`) and deletes its slot.
    async fn stop_dynamic(&self, addr: IpAddr, subcode: CeaseSubcode) -> bool {
        let Some(slot) = self.peers.write().await.remove(&addr) else {
            return false;
        };
        self.dynamic
            .lock()
            .expect("dynamic poisoned")
            .epochs
            .remove(&addr);
        slot.stop();
        cease_established(&slot, subcode, Bytes::new()).await;
        // The passive task is the only one a dynamic peer has (both-roles rule).
        slot.stop_passive().await;
        self.bgp_rib
            .bmp()
            .peer_down(addr, &crate::bmp::DownReason::LocalFsm(0));
        self.bgp_rib
            .lock()
            .await
            .peer_disconnected(addr, Disconnect::Hard);
        info!(instance = %self.instance, peer = %addr, ?subcode, evt = "bgp-dynamic-peer-stopped", "bgp dynamic peer stopped");
        true
    }

    /// Applies new `listen-range`s: a dynamic peer whose range is gone, now
    /// configured statically (a static peer wins) or whose settings changed
    /// is stopped; it reconnects through the new ranges. A lowered
    /// `listen-limit` keeps live peers. ponytail: a policy-only change
    /// restarts a dynamic peer instead of `Reapply`ing it in place.
    async fn reconcile_dynamic(
        &self,
        listen: ListenRanges,
        statics: &std::collections::HashSet<IpAddr>,
    ) {
        let running: Vec<(IpAddr, ResolvedPeer)> = self
            .peers
            .read()
            .await
            .iter()
            .filter(|(_, s)| s.peer.dynamic_range.is_some())
            .map(|(a, s)| (*a, s.peer.clone()))
            .collect();
        for (addr, peer) in running {
            let want = if statics.contains(&addr) {
                None
            } else {
                listen.peer_for(addr)
            };
            if want.as_ref() == Some(&peer) {
                continue;
            }
            let subcode = if want.is_none() {
                CeaseSubcode::PeerDeconfigured
            } else {
                CeaseSubcode::OtherConfigurationChange
            };
            self.stop_dynamic(addr, subcode).await;
        }
        *self.listen.lock().expect("listen poisoned") = listen;
    }

    /// Keeps each `listen-range`'s key installed on the listener for its
    /// whole prefix (#1741), the way `sync_listener_auth` does per peer.
    async fn sync_range_auth(&self) {
        let want: HashMap<IpNet, ResolvedAuth> = self
            .listen
            .lock()
            .expect("listen poisoned")
            .ranges
            .iter()
            .filter_map(|t| Some((t.dynamic_range?, t.auth.clone()?)))
            .collect();
        let mut listeners = self.listeners.lock().await;
        let Some(l) = listeners.as_mut() else {
            return;
        };
        let stale: Vec<IpNet> = l
            .range_auth
            .iter()
            .filter(|(n, a)| want.get(n) != Some(a))
            .map(|(n, _)| *n)
            .collect();
        for net in stale {
            let Some(auth) = l.range_auth.remove(&net) else {
                continue;
            };
            let fd = listener_fd_for(net.addr(), l.v4_fd, l.v6_fd);
            if let Err(e) = tcp::remove_range_auth(fd, net, &auth) {
                warn!(instance = %self.instance, range = %net, error = %e, "failed to remove bgp listen-range auth key");
            }
        }
        for (net, auth) in want {
            if l.range_auth.contains_key(&net) {
                continue;
            }
            let fd = listener_fd_for(net.addr(), l.v4_fd, l.v6_fd);
            match tcp::apply_range_auth(fd, net, &auth) {
                Ok(()) => {
                    l.range_auth.insert(net, auth);
                }
                Err(e) => warn!(
                    instance = %self.instance, range = %net, error = %e,
                    "failed to install bgp listen-range auth key"
                ),
            }
        }
    }

    #[allow(
        clippy::too_many_lines,
        reason = "one reconcile pass, split would hide the order"
    )]
    async fn reconcile_peers(self: &Arc<Self>, desired: Vec<ResolvedPeer>) {
        let desired: HashMap<IpAddr, ResolvedPeer> =
            desired.into_iter().map(|p| (p.remote_address, p)).collect();

        let mut tasks = self.peer_tasks.lock().await;
        let current: HashMap<IpAddr, ResolvedPeer> = tasks
            .iter()
            .map(|(addr, t)| (*addr, t.peer.clone()))
            .collect();
        let (mut to_stop, mut to_spawn, to_update, to_reapply) = diff_peers(&current, &desired);

        // Policy/flag-only changes that can't be applied in place restart.
        let mut reapply = Vec::new();
        for (peer, kind) in to_reapply {
            let slot = self.peers.read().await.get(&peer.remote_address).cloned();
            let established = match &slot {
                Some(s) => s.is_established().await,
                None => false,
            };
            match slot {
                // Enabling or refreshing needs the peer to re-send; without
                // Route Refresh only a new session learns everything again.
                Some(s)
                    if !(matches!(kind, Reapply::Enable | Reapply::Refresh)
                        && established
                        && !s.route_refresh_negotiated()) =>
                {
                    reapply.push((peer, kind, s, established));
                }
                _ => {
                    to_stop.push(peer.remote_address);
                    to_spawn.push(peer);
                }
            }
        }

        self.sync_listener_auth(&to_stop, &to_spawn, &to_update)
            .await;

        // A key-list-only change: no restart. The live session (if any) gets
        // the delta through its command channel — only when established, or
        // the command would sit in the channel until some later session — and
        // any other connection starts from `slot.auth()`.
        for (peer, delta) in to_update {
            let taken = self.peers.read().await.get(&peer.remote_address).cloned();
            if let Some(slot) = taken {
                slot.set_auth(peer.auth.clone());
                // ponytail: a connection still in its handshake keeps the
                // keys it started with until the next reset; no live update
                // is queued for it. Re-send once Established if it matters.
                if slot.is_established().await {
                    slot.send_command(FsmCommand::UpdateAo(delta));
                }
            }
            if let Some(task) = tasks.get_mut(&peer.remote_address) {
                task.peer = peer;
            }
        }

        for (peer, kind, slot, established) in reapply {
            let addr = peer.remote_address;
            slot.set_import_policy(peer.import_policy.clone());
            slot.set_family_import_policies(
                peer.evpn_import_policy.clone(),
                peer.flowspec_import_policy.clone(),
            );
            slot.set_soft_reconfig(peer.soft_reconfiguration_inbound);
            // Before the `established` check: a graceful restart keeps routes.
            slot.set_aspa_reject(peer.aspa_reject_invalid);
            self.bgp_rib
                .lock()
                .await
                .set_peer_aspa_reject(addr, peer.aspa_reject_invalid);
            let export_changed = current.get(&addr).is_some_and(|c| {
                c.export_policy != peer.export_policy
                    || c.flowspec_export_policy != peer.flowspec_export_policy
                    || c.evpn_export_policy != peer.evpn_export_policy
            });
            slot.set_export_policies((
                peer.export_policy.clone(),
                peer.flowspec_export_policy.clone(),
                peer.evpn_export_policy.clone(),
            ));
            // RFC 5291: a changed prefix-list is sent again in place.
            let orf_changed = current
                .get(&addr)
                .is_some_and(|c| c.orf_list != peer.orf_list);
            slot.set_orf_list(peer.orf_list.clone());
            if orf_changed && established {
                slot.send_command(FsmCommand::SendOrf);
                info!(peer = %addr, evt = "orf-list-changed-in-place", "ORF prefix-list changed in place");
            }
            if let Some(task) = tasks.get_mut(&addr) {
                task.peer = peer;
            }
            if !established {
                continue; // the next session retains from its first UPDATE
            }
            if export_changed {
                let (unicast, flowspec, evpn) = slot.export_policies();
                let mut rib = self.bgp_rib.lock().await;
                rib.reexport_peer(addr, unicast, flowspec, evpn);
                info!(peer = %addr, kind = "export", evt = "policy-changed-in-place", "policy changed in place");
            }
            match kind {
                Reapply::Export => {}
                Reapply::Refresh => {
                    // Later UPDATEs are judged by the RIB's copies of the
                    // EVPN and Flowspec policies, not the slot's.
                    self.bgp_rib
                        .lock()
                        .await
                        .set_peer_import_maps(addr, &slot.import_policies());
                    slot.send_command(FsmCommand::SendRouteRefresh);
                    info!(peer = %addr, kind = "import", evt = "policy-changed-in-place", "policy changed in place");
                }
                Reapply::Policy => self.start_reeval(slot, true, None),
                Reapply::Enable => {
                    self.bgp_rib
                        .lock()
                        .await
                        .enable_soft_reconfig_live(addr, slot.enhanced_refresh_negotiated());
                    slot.send_command(FsmCommand::SendRouteRefresh);
                }
                Reapply::Disable => {
                    self.bgp_rib
                        .lock()
                        .await
                        .set_peer_soft_reconfig(addr, false);
                    info!(peer = %addr, evt = "soft-reconfiguration-retention-disabled-memory-freed", "soft reconfiguration: retention disabled, memory freed");
                }
            }
        }

        // Tell every established session why it is going away (RFC 4486)
        // before the tasks are aborted — an abort sends nothing. Concurrent,
        // since each waits up to `CEASE_GRACE` for its NOTIFICATION to flush.
        let mut stopped = Vec::new();
        for addr in &to_stop {
            let slot = self.peers.write().await.remove(addr);
            if let Some(slot) = &slot {
                slot.stop();
            }
            let (subcode, data) = cease_reason(current.get(addr), desired.get(addr));
            stopped.push((*addr, slot, subcode, data));
        }
        futures::future::join_all(stopped.iter().map(|(_, slot, subcode, data)| async move {
            if let Some(slot) = slot {
                cease_established(slot, *subcode, data.clone()).await;
            }
        }))
        .await;

        for (addr, slot, subcode, _) in stopped {
            info!(peer = %addr, ?subcode, "bgp reconcile: stopping both roles of peer");
            // Both roles must stop: the active-connect loop owned here, and
            // any passively-accepted session, which is spawned per accepted
            // connection and tracked on the slot. Missing the passive one
            // left an established session running with the `ResolvedPeer` it
            // was accepted with — stale policies, auth and timers — for as
            // long as the session stayed up.
            if let Some(task) = tasks.remove(&addr).and_then(|t| t.task) {
                task.abort();
            }
            if let Some(slot) = slot {
                slot.stop_passive().await;
            }
            // Aborting cancels each task at whatever await point it was
            // parked on, so `fsm::run`'s own exit path — and with it its
            // `peer_disconnected` — never runs. Deregister here instead, or
            // the peer's `adj_rib_in`/`peer_outbox` would outlive the
            // sessions that owned them: the routes would stay in the Loc-RIB
            // (and keep being advertised) until something else happened to
            // evict them, which is exactly what a changed import policy must
            // not do.
            // RFC 8538: only Other Configuration Change keeps the routes.
            let kind = if subcode == CeaseSubcode::OtherConfigurationChange {
                Disconnect::Graceful
            } else {
                Disconnect::Hard
            };
            // The aborted session never reached its own exit path (#878).
            self.bgp_rib
                .bmp()
                .peer_down(addr, &crate::bmp::DownReason::LocalFsm(0));
            self.bgp_rib.lock().await.peer_disconnected(addr, kind);
        }
        for peer in to_spawn {
            info!(peer = %peer.remote_address, "bgp reconcile: spawning peer");
            let slot = PeerSlot::new(peer.clone());
            self.peers
                .write()
                .await
                .insert(peer.remote_address, slot.clone());
            let task = peer.shutdown.is_none().then(|| {
                tokio::spawn(active_connect_loop(
                    self.instance.clone(),
                    (self.peer_port, self.bind_vrf),
                    slot,
                    self.vrf.subscribe(),
                    self.local.subscribe(),
                    self.bgp_rib.clone(),
                ))
            });
            tasks.insert(peer.remote_address, PeerTask { peer, task });
        }
    }

    /// Keeps the shared listener sockets' installed auth keys in step with
    /// `to_stop`/`to_spawn` — the same diff `reconcile_peers` already
    /// computed for active-connect tasks, since "a peer stopped" and "a
    /// peer's listener key should be removed" (respectively "spawned"/
    /// "installed") are exactly the same event here. A no-op if no listener
    /// is currently bound (`VrfRequirement` not `Resolved`).
    async fn sync_listener_auth(
        &self,
        to_stop: &[IpAddr],
        to_spawn: &[ResolvedPeer],
        to_update: &[(ResolvedPeer, AoDelta)],
    ) {
        let mut listeners = self.listeners.lock().await;
        let Some(listeners) = listeners.as_mut() else {
            return;
        };
        for addr in to_stop {
            if let Some(auth) = listeners.applied_auth.remove(addr) {
                let fd = listener_fd_for(*addr, listeners.v4_fd, listeners.v6_fd);
                if let Err(e) = tcp::remove_auth(fd, *addr, &auth) {
                    warn!(
                        instance = %self.instance, peer = %addr, error = %e,
                        "failed to remove bgp listener auth key"
                    );
                }
            }
        }
        for (peer, delta) in to_update {
            let fd = listener_fd_for(peer.remote_address, listeners.v4_fd, listeners.v6_fd);
            // A listener has no current/rnext key, so nothing here can be busy.
            match tcp::apply_ao_delta(fd, peer.remote_address, delta, false) {
                Ok(()) => {
                    if let Some(auth) = &peer.auth {
                        listeners
                            .applied_auth
                            .insert(peer.remote_address, auth.clone());
                    }
                }
                Err(e) => warn!(
                    instance = %self.instance, peer = %peer.remote_address, error = %e,
                    "failed to update bgp listener auth keys"
                ),
            }
        }
        for peer in to_spawn {
            match &peer.auth {
                Some(auth) => {
                    let fd = listener_fd_for(peer.remote_address, listeners.v4_fd, listeners.v6_fd);
                    match tcp::apply_auth(fd, peer.remote_address, auth, true) {
                        Ok(()) => {
                            listeners
                                .applied_auth
                                .insert(peer.remote_address, auth.clone());
                        }
                        Err(e) => warn!(
                            instance = %self.instance, peer = %peer.remote_address, error = %e,
                            "failed to install bgp listener auth key"
                        ),
                    }
                }
                None => {
                    listeners.applied_auth.remove(&peer.remote_address);
                }
            }
        }
    }
}

/// How long `reconcile_peers` waits for a Cease NOTIFICATION to be written
/// and the session to end before it aborts the task regardless.
const CEASE_GRACE: Duration = Duration::from_secs(1);

/// The RFC 4486 Cease subcode (and NOTIFICATION data: an RFC 9003 message
/// for Administrative Shutdown) for taking a running peer down: `wanted` is
/// `None` when it left the config entirely.
fn cease_reason(
    running: Option<&ResolvedPeer>,
    wanted: Option<&ResolvedPeer>,
) -> (CeaseSubcode, Bytes) {
    match (running, wanted) {
        (_, None) => (CeaseSubcode::PeerDeconfigured, Bytes::new()),
        (Some(old), Some(new)) if new.shutdown.is_some() && new.shutdown != old.shutdown => (
            CeaseSubcode::AdministrativeShutdown,
            new.shutdown
                .as_ref()
                .and_then(|s| s.message.as_deref())
                .map_or_else(Bytes::new, crate::message::encode_shutdown_message),
        ),
        _ => (CeaseSubcode::OtherConfigurationChange, Bytes::new()),
    }
}

/// Asks an `Established` session to send a Cease and close, and waits (up to
/// `CEASE_GRACE`) for it to end. A no-op for a peer that isn't established.
async fn cease_established(slot: &PeerSlot, subcode: CeaseSubcode, data: Bytes) {
    async fn pass(slot: &PeerSlot, subcode: CeaseSubcode, data: Bytes) {
        if !slot.is_established().await || !slot.send_command(FsmCommand::Cease { subcode, data }) {
            return;
        }
        let _ = tokio::time::timeout(CEASE_GRACE, async {
            while slot.is_established().await {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
    }
    pass(slot, subcode, data.clone()).await;
    // A dial already in flight when the slot was stopped may have come up
    // meanwhile: Cease it too. ponytail: a handshake finishing after this
    // second pass is closed bare; waiting for "no connection in handshake"
    // would make shutdown wait on a hung SYN.
    if slot.is_stopping() {
        pass(slot, subcode, data).await;
    }
}

/// `SessionManager::labeled_page` over `rows` (in (peer, prefix) order).
fn labeled_page_of(
    rows: Vec<(IpAddr, IpNet, crate::rib::LabeledPath, bool)>,
    after: Option<&nos_proto::LabeledRouteCursor>,
    limit: u32,
) -> (
    Vec<nos_proto::LabeledRouteSummary>,
    Option<nos_proto::LabeledRouteCursor>,
) {
    let limit = usize::try_from(limit.clamp(1, nos_proto::BGP_PAGE_MAX)).unwrap_or(1);
    let mut page: Vec<_> = rows
        .into_iter()
        .filter(|(peer, prefix, ..)| after.is_none_or(|a| (*peer, *prefix) > (a.peer, a.prefix)))
        .take(limit + 1)
        .collect();
    let more = page.len() > limit;
    page.truncate(limit);
    let next = more
        .then(|| {
            page.last()
                .map(|(peer, prefix, ..)| nos_proto::LabeledRouteCursor {
                    peer: *peer,
                    prefix: *prefix,
                })
        })
        .flatten();
    let routes = page
        .into_iter()
        .map(|(peer, prefix, p, best)| nos_proto::LabeledRouteSummary {
            peer,
            prefix: prefix.to_string(),
            label: p.label,
            next_hop: p.route.next_hop.unwrap_or(peer),
            as_path: p.route.as_path.to_string(),
            local_pref: p.route.local_pref,
            best,
        })
        .collect();
    (routes, next)
}

/// Where to dial `peer`: a link-local address carries its interface as the
/// scope id (#1742).
fn peer_socket_addr(peer: &ResolvedPeer, port: u16) -> SocketAddr {
    match (peer.remote_address, peer.scope_id) {
        (IpAddr::V6(a), Some(scope)) => {
            SocketAddr::V6(std::net::SocketAddrV6::new(a, port, 0, scope))
        }
        (a, _) => SocketAddr::new(a, port),
    }
}

/// An inbound connection from a link-local peer must arrive on its interface.
fn scope_matches(peer: &ResolvedPeer, from: SocketAddr) -> bool {
    match (peer.scope_id, from) {
        (Some(scope), SocketAddr::V6(v6)) => v6.scope_id() == scope,
        _ => true,
    }
}

/// Which of a `Listeners`' two raw fds matches `addr`'s IP version —
/// `TCP_MD5SIG`/TCP-AO keys are scoped to one socket family, so a peer's key
/// only ever goes on the listener actually reachable by its address.
fn listener_fd_for(addr: IpAddr, v4_fd: RawFd, v6_fd: RawFd) -> RawFd {
    if addr.is_ipv4() {
        v4_fd
    } else {
        v6_fd
    }
}

/// The `Status` column, by precedence: shutdown, maximum-prefix hold, stale routes.
#[allow(clippy::fn_params_excessive_bools)] // four independent facts of one peer
fn idle_status(shutdown: bool, max_prefix_held: bool, stale: bool, llgr: bool) -> PeerIdleStatus {
    if shutdown {
        PeerIdleStatus::AdminShutdown
    } else if max_prefix_held {
        PeerIdleStatus::MaxPrefix
    } else if stale && llgr {
        PeerIdleStatus::LlgrStale
    } else if stale {
        PeerIdleStatus::GrStale
    } else {
        PeerIdleStatus::None
    }
}

/// Snapshots one peer's current status into the wire-serializable
/// `PeerSummary` — `PeerStatus.established_since` (a `tokio::time::Instant`)
/// isn't itself meaningful to another process, so it's converted to an
/// uptime measured right now instead.
fn total(m: &nos_proto::MessageCounts) -> u64 {
    m.open + m.update + m.notification + m.keepalive + m.route_refresh
}

fn to_peer_summary(
    slot: &PeerSlot,
    rib: &BgpRib,
    bfd_state: nos_proto::BgpBfdState,
) -> PeerSummary {
    let status = slot.status_receiver().borrow().clone();
    // ponytail: a session that ends between fsm::run returning and the next
    // OpenSent write clearing `status.fd` leaves a brief window where this fd
    // is stale/closed — get_ao_info then just errors (e.g. EBADF), reported
    // as `None` below, same as "no AO auth configured". Upgrade path: none
    // needed unless a closed fd is ever observed reused by an unrelated
    // socket in that same microsecond-scale window.
    let ao_info = match (slot.auth(), status.fd) {
        (Some(ResolvedAuth::Ao(_)), Some(fd)) => nos_tcp_auth::get_ao_info(fd).ok(),
        _ => None,
    };
    let shutdown = slot.peer.shutdown.is_some();
    let max_prefix_held = slot.max_prefix_held();
    let stale_prefixes = rib.stale_count(slot.peer.remote_address);
    let llgr_stale_prefixes = rib.llgr_stale_count(slot.peer.remote_address);
    let c = slot.counters().snapshot();
    let established = status.state == PeerState::Established;
    PeerSummary {
        dynamic: slot.peer.dynamic_range.is_some(),
        listen_range: slot.peer.dynamic_range.map(|r| r.to_string()),
        interface: slot.peer.interface.clone(),
        ra_age_secs: None,
        allowas_in: slot.peer.allowas_in,
        as_override: slot.peer.as_override,
        remove_private_as: slot.peer.remove_private_as.map(|r| {
            match (r.all, r.replace_as) {
                (false, false) => "on",
                (true, false) => "all",
                (false, true) => "replace-as",
                (true, true) => "all replace-as",
            }
            .to_string()
        }),
        default_originate: {
            let p = &slot.peer;
            let f: Vec<&str> = [
                p.default_originate_ipv4.is_some().then_some("ipv4"),
                p.default_originate_ipv6.is_some().then_some("ipv6"),
            ]
            .into_iter()
            .flatten()
            .collect();
            (!f.is_empty()).then(|| f.join(" "))
        },
        remote_address: slot.peer.remote_address,
        peer_group: slot.peer.peer_group.clone(),
        shutdown,
        remote_as: status.remote_asn,
        remote_bgp_id: status.remote_bgp_id,
        state: match status.state {
            PeerState::Idle => BgpSessionState::Idle,
            PeerState::OpenSent => BgpSessionState::OpenSent,
            PeerState::OpenConfirm => BgpSessionState::OpenConfirm,
            PeerState::Established => BgpSessionState::Established,
        },
        uptime_secs: status
            .established_since
            .map(|since| Instant::now().duration_since(since).as_secs()),
        negotiated_hold_time: status.negotiated_hold_time,
        negotiated_keepalive: status.negotiated_keepalive,
        ao_current_key: ao_info.as_ref().map(|i| i.current_key),
        ao_rnext_key: ao_info.as_ref().map(|i| i.rnext_key),
        ao_packets_good: ao_info.as_ref().map(|i| i.pkt_good),
        ao_packets_bad: ao_info.as_ref().map(|i| i.pkt_bad),
        ao_packets_key_not_found: ao_info.as_ref().map(|i| i.pkt_key_not_found),
        max_prefix_held,
        accepted_prefixes: (status.state == PeerState::Established).then(|| {
            let [ipv4, ipv6, evpn] = rib.accepted_prefixes(slot.peer.remote_address);
            nos_proto::PrefixCounts { ipv4, ipv6, evpn }
        }),
        graceful_restart: rib
            .peer_gr(slot.peer.remote_address)
            .map(|g| nos_proto::GrSummary {
                restart_time: g.time,
                notification: g.notification,
                restarting: g.restart,
                families: g
                    .families()
                    .into_iter()
                    .map(|f| nos_proto::GrFamily {
                        family: f,
                        forwarding: g.forwarding(f),
                    })
                    .collect(),
                long_lived: g.llgr.then(|| nos_proto::LlgrSummary {
                    families: AddressFamily::ALL
                        .into_iter()
                        .filter(|f| g.llgr_has(*f))
                        .map(|f| nos_proto::LlgrFamily {
                            family: f,
                            forwarding: g.llgr_forwarding(f),
                            stale_time: g.llst(f),
                        })
                        .collect(),
                    partial_deployment: slot.peer.llgr_partial,
                }),
            }),
        stale_prefixes,
        llgr_stale_prefixes,
        messages_received: total(&c.received),
        messages_sent: total(&c.sent),
        msg_received: c.received,
        msg_sent: c.sent,
        last_notification_sent: c.last_sent,
        last_notification_received: c.last_received,
        last_reset_reason: c.last_reset,
        flap_count: c.flaps,
        refresh_tokens: Some(c.refresh_tokens),
        local_role: slot.peer.role,
        disabled_families: rib
            .disabled_families(slot.peer.remote_address)
            .iter()
            .map(ToString::to_string)
            .collect(),
        remote_role: slot
            .peer
            .role
            .filter(|_| rib.peer_role_negotiated(slot.peer.remote_address))
            .map(nos_proto::BgpRole::counterpart),
        received_prefixes: established
            .then(|| rib.received_prefixes(slot.peer.remote_address))
            .flatten()
            .map(|[ipv4, ipv6, evpn]| nos_proto::PrefixCounts { ipv4, ipv6, evpn }),
        advertised_prefixes: established.then(|| {
            let [ipv4, ipv6, evpn] = rib.advertised_prefixes(slot.peer.remote_address);
            nos_proto::PrefixCounts { ipv4, ipv6, evpn }
        }),
        negotiated: status.negotiated.clone(),
        local_address: status.local_addr,
        local_port: status.local_port,
        bfd_state,
        status: idle_status(
            shutdown,
            max_prefix_held,
            stale_prefixes > 0 && status.state != PeerState::Established,
            llgr_stale_prefixes > 0,
        ),
    }
}

/// Resets a peer's reported status to `Idle` once one of its connections has
/// ended — but only if no session remains `Established` via the other role
/// (mirrors the guard in `fsm::run`'s own initial status write): a
/// losing/redundant connection ending must never clobber the winning
/// connection's already-reported `Established` status.
async fn reset_status_if_not_established(slot: &PeerSlot) {
    if !slot.is_established().await {
        slot.status.send_modify(|s| *s = PeerStatus::default());
    }
}

/// `diff_peers`' result: to stop, to spawn, AO key updates, in-place reapplies.
type PeerDiff = (
    Vec<IpAddr>,
    Vec<ResolvedPeer>,
    Vec<(ResolvedPeer, AoDelta)>,
    Vec<(ResolvedPeer, Reapply)>,
);

/// Diffs `current` (what's running) against `desired` (what config wants):
/// peers no longer desired, or whose fields changed, are stopped (and, if
/// still desired with new fields, respawned); newly desired peers are
/// spawned; a peer differing only by an in-place-applicable TCP-AO key
/// change (`ao_delta`) is updated instead. Pure and synchronous, like
/// `interface`'s `diff_addresses`.
fn diff_peers(
    current: &HashMap<IpAddr, ResolvedPeer>,
    desired: &HashMap<IpAddr, ResolvedPeer>,
) -> PeerDiff {
    let mut to_stop = Vec::new();
    let mut to_spawn = Vec::new();
    let mut to_update = Vec::new();
    let mut to_reapply = Vec::new();

    for (addr, running) in current {
        match desired.get(addr) {
            None => to_stop.push(*addr),
            Some(wanted) if wanted != running => {
                let delta = running
                    .auth
                    .as_ref()
                    .zip(wanted.auth.as_ref())
                    .and_then(|(old, new)| ao_delta(old, new))
                    .filter(|_| {
                        let mut same = running.clone();
                        same.auth.clone_from(&wanted.auth);
                        same == *wanted
                    });
                if let Some(delta) = delta {
                    to_update.push((wanted.clone(), delta));
                } else if let Some(kind) = reapply_kind(running, wanted) {
                    to_reapply.push((wanted.clone(), kind));
                } else {
                    to_stop.push(*addr);
                    to_spawn.push(wanted.clone());
                }
            }
            Some(_) => {}
        }
    }
    for (addr, wanted) in desired {
        if !current.contains_key(addr) {
            to_spawn.push(wanted.clone());
        }
    }

    (to_stop, to_spawn, to_update, to_reapply)
}

/// How a peer whose only differences are its import policies (unicast/VPN,
/// EVPN, Flowspec) and `soft_reconfiguration_inbound` is updated without a restart (#859).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reapply {
    /// Flag on before and after: re-evaluate the retained routes.
    Policy,
    /// Flag off to on: retain from now, ask the peer to re-send.
    Enable,
    /// Flag on to off with the policy unchanged: free the retention.
    Disable,
    /// Flag off before and after, an import policy changed (#629): ask the
    /// peer to re-send, the new policy judges the refreshed routes.
    Refresh,
    /// Only an export policy changed (#629): re-diff against what was sent.
    /// Also a changed ORF list or `aspa-reject-invalid`, which ride along
    /// with every kind.
    Export,
}

/// `None`: restart. Anything else changing, or dropping the flag together
/// with an import policy change, restarts. Export policies ride along with any
/// kind (`reconcile_peers` re-exports when they differ).
fn reapply_kind(running: &ResolvedPeer, wanted: &ResolvedPeer) -> Option<Reapply> {
    let mut same = running.clone();
    same.import_policy.clone_from(&wanted.import_policy);
    same.evpn_import_policy
        .clone_from(&wanted.evpn_import_policy);
    same.flowspec_import_policy
        .clone_from(&wanted.flowspec_import_policy);
    same.soft_reconfiguration_inbound = wanted.soft_reconfiguration_inbound;
    same.export_policy.clone_from(&wanted.export_policy);
    same.flowspec_export_policy
        .clone_from(&wanted.flowspec_export_policy);
    same.evpn_export_policy
        .clone_from(&wanted.evpn_export_policy);
    same.orf_list.clone_from(&wanted.orf_list);
    same.aspa_reject_invalid = wanted.aspa_reject_invalid;
    if same != *wanted {
        return None;
    }
    let policy_changed = running.import_policy != wanted.import_policy
        || running.evpn_import_policy != wanted.evpn_import_policy
        || running.flowspec_import_policy != wanted.flowspec_import_policy;
    match (
        running.soft_reconfiguration_inbound,
        wanted.soft_reconfiguration_inbound,
    ) {
        (true, true) if policy_changed => Some(Reapply::Policy),
        (false, false) if policy_changed => Some(Reapply::Refresh),
        (a, b) if a == b => Some(Reapply::Export),
        (false, true) => Some(Reapply::Enable),
        (true, false) if !policy_changed => Some(Reapply::Disable),
        _ => None,
    }
}

/// One peer's outbound side: while the VRF is resolved, attempts a connect
/// every jittered retry interval (each attempt bounded by it too); on success, runs the FSM until the session
/// ends, then resumes retrying. Runs until aborted by `SessionManager`
/// (peer removed from config, or process shutdown).
async fn active_connect_loop(
    instance: String,
    (peer_port, bind_vrf): (u16, bool),
    slot: Arc<PeerSlot>,
    mut vrf: watch::Receiver<VrfRequirement>,
    local: watch::Receiver<LocalIdentity>,
    bgp_rib: Arc<SharedRib>,
) {
    loop {
        let current_vrf = vrf.borrow().clone();
        if let VrfRequirement::Resolved(vrf_name) = current_vrf {
            if slot.is_stopping() || slot.is_established().await || slot.max_prefix_held() {
                // Already up (via either role) — dialing out again would
                // just create a pointless collision the existing session
                // would win anyway. Wait for the retry interval (or a VRF
                // change) and check again, rather than actually connecting.
                // Held down by its maximum-prefix limit: not until released.
            } else if slot.begin(Role::Active).await {
                let remote = peer_socket_addr(&slot.peer, peer_port);
                debug!(instance = %instance, peer = %slot.peer.remote_address, evt = "bgp-connect-attempt", "bgp connect attempt");
                // RFC 4271 §8.2.2: ConnectRetryTimer expiring in Connect drops
                // the attempt — an unanswered SYN would otherwise hold the
                // Active role for the kernel's whole SYN-retry budget (~2min).
                let connect = tokio::time::timeout(
                    slot.peer.connect_retry_time,
                    tcp::connect(
                        remote,
                        slot.peer.source_address,
                        bind_vrf.then_some(vrf_name.as_str()),
                        slot.auth().as_ref(),
                        slot.peer.max_hops,
                    ),
                )
                .await
                .unwrap_or_else(|_| {
                    Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "connect timed out after connect-retry-time",
                    ))
                });
                match connect {
                    Ok(stream) => {
                        info!(
                            instance = %instance, peer = %slot.peer.remote_address,
                            "established outbound bgp tcp connection"
                        );
                        let local_identity = *local.borrow();
                        let outcome = fsm::run(
                            stream,
                            Role::Active,
                            local_identity,
                            PeerContext {
                                remote_address: slot.peer.remote_address,
                                expected_remote_as: slot.peer.expected_as(),
                                local_hold_time: slot.peer.hold_time,
                                keepalive_override: slot.peer.keepalive_interval,
                                mrai: slot.peer.mrai,
                                route_refresh_stale_time: slot.peer.route_refresh_stale_time,
                                send_hold_time: slot.peer.send_hold_time,
                                damping: slot.peer.damping,
                                next_hop: slot.peer.next_hop,
                                address_families: slot.peer.address_families.clone(),
                                is_rr_client: slot.peer.route_reflector_client,
                                is_rs_client: slot.peer.route_server_client,
                                import_policy: slot.peer.import_policy.clone(),
                                export_policy: slot.export_policies().0,
                            },
                            slot.clone(),
                            bgp_rib.clone(),
                        )
                        .await;
                        info!(instance = %instance, peer = %slot.peer.remote_address,
                            outcome = ?outcome, evt = "outbound-bgp-session-ended", "outbound bgp session ended"
                        );
                    }
                    Err(e) => debug!(
                        instance = %instance, peer = %slot.peer.remote_address, error = %e,
                        "outbound bgp connect failed, retrying"
                    ),
                }
                slot.clear(Role::Active).await;
                reset_status_if_not_established(&slot).await;
            }
        }
        tokio::select! {
            () = tokio::time::sleep(jittered(slot.peer.connect_retry_time)) => {}
            _ = vrf.changed() => {}
        }
    }
}

/// `d` scaled by a random factor in `[0.75, 1.0]` — RFC 4271 §10's jitter on
/// `ConnectRetryTimer`, so two routers whose sessions ended together (a §6.8
/// collision closes both connections at once) don't redial in lockstep and
/// collide again every cycle. std-only: `RandomState` is randomly seeded.
fn jittered(d: Duration) -> Duration {
    use std::hash::BuildHasher;
    let r = std::hash::RandomState::new().hash_one(std::time::Instant::now());
    let r = f64::from(u32::try_from(r >> 32).unwrap_or(0)) / f64::from(u32::MAX);
    d.mul_f64(0.75 + 0.25 * r)
}

/// Next accept-error sleep: 10 ms, doubling to 1 s (`None` = first failure).
fn accept_backoff(prev: Option<Duration>) -> Duration {
    prev.map_or(Duration::from_millis(10), |d| {
        (d * 2).min(Duration::from_secs(1))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accept_backoff_doubles_to_one_second() {
        let mut d = accept_backoff(None);
        let mut seq = vec![d.as_millis()];
        for _ in 0..8 {
            d = accept_backoff(Some(d));
            seq.push(d.as_millis());
        }
        assert_eq!(seq, [10, 20, 40, 80, 160, 320, 640, 1000, 1000]);
    }

    /// RFC 5882 §4.3: established -> Cease/10 (flushing only with C at both
    /// ends); down with stale routes -> abort the restart only with C.
    #[test]
    fn bfd_down_decision_table() {
        use BfdAction::*;
        for (established, stale, cpi, want) in [
            (true, false, true, Close { flush: true }),
            (true, true, false, Close { flush: false }),
            (false, true, true, AbortGr),
            (false, true, false, Nothing),
            (false, false, true, Nothing),
            (false, false, false, Nothing),
        ] {
            assert_eq!(bfd_action(established, stale, cpi), want);
        }
    }

    fn attributes() -> crate::message::PathAttributes {
        crate::message::PathAttributes {
            origin: crate::message::Origin::Igp,
            as_path: vec![65001].into(),
            next_hop: std::net::Ipv4Addr::UNSPECIFIED,
            local_pref: None,
            med: None,
            originator_id: None,
            atomic_aggregate: false,
            aggregator: None,
            otc: None,
            unknown: std::sync::Arc::default(),
            cluster_list: vec![],
            communities: vec![],
            // RT:65000:1, and a non-RT (encap) that is not listed.
            extended_communities: vec![0x0002_fde8_0000_0001, 0x030c_0000_0000_0008],
            large_communities: vec![],
            ipv6_extended_communities: vec![],
            pmsi: None,
            pmsi_raw: None,
        }
    }

    /// #2062: the reply of `soft-in` counts every prefix, also when a pass over
    /// the few prefixes of an RPKI change runs.
    #[tokio::test]
    async fn a_soft_in_does_not_join_a_partial_pass() {
        let m = Arc::new(SessionManager::new("r1".into()));
        let addr: IpAddr = "10.0.0.1".parse().unwrap();
        let slot = PeerSlot::new(ResolvedPeer {
            soft_reconfiguration_inbound: true,
            ..peer("10.0.0.1")
        });
        m.peers.write().await.insert(addr, slot.clone());
        let [ours, theirs] = [1, 2].map(std::net::Ipv4Addr::from);
        slot.on_open(Role::Active, ours, theirs, Arc::default(), false)
            .await;
        slot.mark_established(Role::Active, false, Arc::default())
            .await;
        let mut rib = m.bgp_rib.lock().await;
        rib.set_peer_soft_reconfig(addr, true);
        let update = crate::message::UpdateMessage {
            nlri: vec![
                "10.1.0.0/24".parse().unwrap(),
                "10.2.0.0/24".parse().unwrap(),
            ],
            attributes: Some(crate::message::PathAttributes {
                next_hop: "10.0.0.1".parse().unwrap(),
                ..attributes()
            }),
            ..Default::default()
        };
        let id = "10.0.0.1".parse().unwrap();
        rib.handle_update(addr, false, id, &update, &nos_rpl::ACCEPT_ALL);
        // Both passes wait for the RIB: the partial one is still at its start.
        m.start_revalidation(
            slot,
            rpki::RpkiDelta {
                vrps: rpki::Changed::These(vec!["10.1.0.0/24".parse().unwrap()]),
                ..Default::default()
            },
        );
        let (families, ()) = tokio::join!(m.soft_in_local(addr), async {
            tokio::task::yield_now().await;
            drop(rib);
        });
        assert_eq!(families.unwrap().unwrap()[0].retained, 2);
    }

    #[tokio::test]
    async fn vpn_summaries_render_rd_labels_and_rts_and_filter_by_family_and_rd() {
        let m = SessionManager::new("r1".into());
        let peer: IpAddr = "10.0.0.1".parse().unwrap();
        let rd = |n| [0, 0, 0xfd, 0xe9, 0, 0, 0, n];
        let attrs = attributes();
        let update = crate::message::UpdateMessage {
            withdrawn_routes: vec![],
            withdrawn_path_ids: vec![],
            nlri: vec![],
            nlri_path_ids: vec![],
            attributes: Some(attrs),
            mp_reach: vec![crate::message::MpReachNlri {
                opaque: Vec::new(),
                labeled: Vec::new(),
                afi: 1,
                safi: crate::message::SAFI_VPN,
                next_hop: peer,
                nlri: vec![],
                nlri_path_ids: vec![],
                evpn: vec![],
                flowspec: vec![],
                flowspec_vpn: vec![],
                rtc: vec![],
                vpn: [1, 2]
                    .map(|n| crate::vpn::VpnNlri {
                        path_id: None,
                        labels: vec![100 * u32::from(n)],
                        rd: rd(n),
                        prefix: "10.10.0.0/24".parse().unwrap(),
                    })
                    .to_vec(),
            }],
            mp_unreach: vec![],
            ..Default::default()
        };
        m.bgp_rib.lock().await.handle_update(
            peer,
            false,
            "2.2.2.2".parse().unwrap(),
            &update,
            &nos_rpl::ACCEPT_ALL,
        );
        let mgr = &m;
        let vpn = |family, rd| async move {
            mgr.vpn_page(
                &mut VpnSnapshot::default(),
                &VpnAsk {
                    family,
                    rd,
                    after: None,
                    limit: 0,
                },
                usize::MAX,
            )
            .await
            .0
        };
        let all = vpn(AddressFamily::Vpnv4Unicast, None).await;
        assert_eq!(all.len(), 2);
        assert_eq!(
            all[0],
            nos_proto::VpnRouteSummary {
                local_label: None,
                srv6_sid: None,
                peer,
                rd: "65001:1".into(),
                prefix: "10.10.0.0/24".into(),
                labels: vec![100],
                next_hop: peer,
                route_targets: vec!["RT:65000:1".into()],
                as_path: "65001".into(),
                local_pref: 100,
                best: true,
                site_of_origin: None,
                path_id: None,
            }
        );
        let one = vpn(AddressFamily::Vpnv4Unicast, Some("65001:2")).await;
        assert_eq!((one.len(), one[0].labels.clone()), (1, vec![200]));
        for (family, rd) in [
            (AddressFamily::Vpnv6Unicast, None),
            (AddressFamily::Vpnv4Unicast, Some("not-an-rd")),
        ] {
            assert_eq!(vpn(family, rd).await.len(), 0);
        }

        // Pages of one path each walk both paths once, in order; the RD
        // filter holds across pages.
        let walk = |rd: Option<&'static str>| async move {
            let mut snap = VpnSnapshot::default();
            let (mut after, mut seen) = (None, Vec::new());
            loop {
                let (rows, next) = mgr
                    .vpn_page(
                        &mut snap,
                        &VpnAsk {
                            family: AddressFamily::Vpnv4Unicast,
                            rd,
                            after: after.as_ref(),
                            limit: 1,
                        },
                        usize::MAX,
                    )
                    .await;
                assert_eq!(rows.len(), 1);
                seen.push(rows[0].rd.clone());
                match next {
                    Some(n) => after = Some(n),
                    None => return seen,
                }
            }
        };
        assert_eq!(walk(None).await, ["65001:1", "65001:2"]);
        assert_eq!(walk(Some("65001:2")).await, ["65001:2"]);

        // A page for other parameters on the same connection rebuilds the
        // snapshot instead of reading the old one: after the first path of
        // an unfiltered walk, a request filtered on that RD finds nothing
        // further (the old snapshot would have served the second RD).
        let mut snap = VpnSnapshot::default();
        let ask = |rd, after| VpnAsk {
            family: AddressFamily::Vpnv4Unicast,
            rd,
            after,
            limit: 1,
        };
        let (_, next) = m.vpn_page(&mut snap, &ask(None, None), usize::MAX).await;
        let (rows, next) = m
            .vpn_page(&mut snap, &ask(Some("65001:1"), next.as_ref()), usize::MAX)
            .await;
        assert_eq!((rows.len(), next), (0, None));
    }

    /// #723: EVPN and Flowspec pages of one row each walk every row once, in
    /// the old unpaged order, and a byte budget below one row still serves
    /// one row per page.
    #[tokio::test]
    async fn evpn_and_flowspec_pages_walk_every_row_once() {
        let m = SessionManager::new("r1".into());
        let peer: IpAddr = "10.0.0.1".parse().unwrap();
        let update = |mp| crate::message::UpdateMessage {
            withdrawn_routes: vec![],
            withdrawn_path_ids: vec![],
            nlri: vec![],
            nlri_path_ids: vec![],
            attributes: Some(crate::message::PathAttributes {
                origin: crate::message::Origin::Igp,
                as_path: vec![65001].into(),
                next_hop: std::net::Ipv4Addr::UNSPECIFIED,
                local_pref: None,
                med: None,
                originator_id: None,
                atomic_aggregate: false,
                aggregator: None,
                otc: None,
                unknown: std::sync::Arc::default(),
                cluster_list: vec![],
                communities: vec![],
                extended_communities: vec![0x0002_fde8_0000_2710],
                large_communities: vec![],
                ipv6_extended_communities: vec![],
                pmsi: None,
                pmsi_raw: None,
            }),
            mp_reach: vec![mp],
            mp_unreach: vec![],
            ..Default::default()
        };
        let mp = |afi, safi| crate::message::MpReachNlri {
            opaque: Vec::new(),
            labeled: Vec::new(),
            afi,
            safi,
            next_hop: peer,
            nlri: vec![],
            nlri_path_ids: vec![],
            evpn: vec![],
            flowspec: vec![],
            flowspec_vpn: vec![],
            vpn: vec![],
            rtc: Vec::new(),
        };
        let mut evpn = mp(crate::message::AFI_L2VPN, crate::message::SAFI_EVPN);
        evpn.evpn = [3u8, 1, 2]
            .map(|n| crate::evpn::EvpnNlri::MacIp {
                rd: [0, 0, 0xfd, 0xe8, 0, 0, 0, 1],
                esi: [0; 10],
                tag: 0,
                mac: [0xaa, 0, 0, 0, 0, n],
                ip: None,
                labels: vec![10_000],
            })
            .to_vec();
        let mut flow = mp(1, crate::message::SAFI_FLOWSPEC);
        flow.flowspec = [3u8, 1, 2]
            .map(|n| {
                crate::flowspec::FlowSpec::decode(crate::flowspec::Afi::V4, &[5, 1, 24, 10, n, 0])
                    .unwrap()
                    .0
            })
            .to_vec();
        let mut rib = m.bgp_rib.lock().await;
        for mp in [evpn, flow] {
            rib.handle_update(
                peer,
                false,
                "2.2.2.2".parse().unwrap(),
                &update(mp),
                &nos_rpl::ACCEPT_ALL,
            );
        }
        let want_evpn: Vec<String> = rib
            .evpn_routes()
            .iter()
            .map(|(_, n, _)| n.to_string())
            .collect();
        let want_flow: Vec<String> = rib
            .flowspec_routes()
            .iter()
            .map(|(_, r)| r.nlri.to_string())
            .collect();
        drop(rib);
        assert_eq!((want_evpn.len(), want_flow.len()), (3, 3));

        for (limit, budget) in [(1, usize::MAX), (0, 0), (2, usize::MAX)] {
            let (mut snap, mut after, mut seen) = (Snapshot::default(), None, Vec::new());
            loop {
                let (rows, next) = m.evpn_page(&mut snap, after.as_ref(), limit, budget).await;
                seen.extend(rows.into_iter().map(|r| r.route));
                match next {
                    Some(n) => after = Some(n),
                    None => break,
                }
            }
            assert_eq!(seen, want_evpn, "evpn limit {limit} budget {budget}");

            let (mut snap, mut after, mut seen) = (Snapshot::default(), None, Vec::new());
            loop {
                let (rows, next) = m
                    .flowspec_page(
                        &mut snap,
                        after.as_ref(),
                        limit,
                        budget,
                        None,
                        &crate::rib::FlowFilter::default(),
                    )
                    .await;
                seen.extend(rows.into_iter().map(|r| r.nlri));
                match next {
                    Some(n) => after = Some(n),
                    None => break,
                }
            }
            assert_eq!(seen, want_flow, "flowspec limit {limit} budget {budget}");
        }
    }

    #[test]
    fn jittered_stays_between_three_quarters_and_whole() {
        let d = Duration::from_secs(3);
        let samples: Vec<_> = (0..100).map(|_| jittered(d)).collect();
        assert!(samples.iter().all(|j| *j >= d.mul_f64(0.75) && *j <= d));
        assert!(samples.iter().any(|j| *j != samples[0]));
    }

    fn peer(addr: &str) -> ResolvedPeer {
        ResolvedPeer {
            remote_address: addr.parse().unwrap(),
            source_address: None,
            remote_as: 65000,
            peer_group: "pg1".to_string(),
            hold_time: 90,
            keepalive_interval: None,
            connect_retry_time: fsm::CONNECT_RETRY_TIME,
            mrai: Duration::ZERO,
            route_refresh_stale_time: Duration::ZERO,
            send_hold_time: None,
            damping: None,
            max_hops: None,
            auth: None,
            next_hop: None,
            address_families: vec![AddressFamily::Ipv4Unicast],
            route_reflector_client: false,
            route_server_client: false,
            import_policy: std::sync::Arc::new(nos_rpl::ACCEPT_ALL.clone()),
            export_policy: std::sync::Arc::new(nos_rpl::ACCEPT_ALL.clone()),
            evpn_import_policy: None,
            flowspec_import_policy: None,
            flowspec_export_policy: None,
            evpn_export_policy: None,
            enforce_first_as: true,
            flowspec_validation: nos_proto::BgpFlowspecValidation::default(),
            shutdown: None,
            maximum_prefix: nos_proto::BgpMaximumPrefix::default(),
            announce_rpki_state: false,
            blackhole: None,
            soft_reconfiguration_inbound: false,
            color_steering: false,
            aspa_reject_invalid: false,
            link_state_receive: false,
            vpn_next_hop_self: false,
            site_of_origin: None,
            local_as: None,
            allowas_in: None,
            remote_as_kind: None,
            dynamic_range: None,
            interface: None,
            scope_id: None,
            as_override: false,
            remove_private_as: None,
            default_originate_ipv4: None,
            default_originate_ipv6: None,
            orf_receive: false,
            orf_send: false,
            orf_list: std::sync::Arc::default(),
            add_path: None,
            add_path_send_count: None,
            role: None,
            strict_mode: false,
            confed_id: None,
            confed_member: false,
            graceful_restart: None,
            llgr: None,
            llgr_partial: false,
        }
    }

    /// RFC 5065 §4: the OPEN carries the confederation identifier only to a
    /// peer outside the confederation.
    #[test]
    fn labeled_pages_walk_every_row_once() {
        let path = crate::rib::LabeledPath::local;
        let rows: Vec<_> = (1..=3)
            .map(|i| {
                (
                    format!("10.0.0.{i}").parse().unwrap(),
                    "10.9.0.0/16".parse().unwrap(),
                    path(1000 + i),
                    i == 1,
                )
            })
            .collect();
        let (p1, next) = labeled_page_of(rows.clone(), None, 2);
        assert_eq!(p1.len(), 2);
        assert!(p1[0].best && !p1[1].best);
        let (p2, last) = labeled_page_of(rows, next.as_ref(), 2);
        assert_eq!((p2.len(), p2[0].label, last), (1, 1003, None));
    }

    #[test]
    fn a_link_local_peer_is_dialed_and_matched_on_its_interface() {
        let mut p = peer("fe80::2");
        assert_eq!(peer_socket_addr(&p, 179).to_string(), "[fe80::2]:179");
        p.scope_id = Some(7);
        let addr = peer_socket_addr(&p, 179);
        assert_eq!(addr.to_string(), "[fe80::2%7]:179");
        assert!(scope_matches(&p, addr));
        assert!(!scope_matches(&p, "[fe80::2%8]:179".parse().unwrap()));
        assert!(scope_matches(
            &peer("10.0.0.1"),
            "10.0.0.1:179".parse().unwrap()
        ));
    }

    #[test]
    fn listen_range_picks_the_most_specific_range_per_family() {
        let range = |p: &str, group: &str| ResolvedPeer {
            dynamic_range: Some(p.parse().unwrap()),
            peer_group: group.to_string(),
            ..peer("0.0.0.0")
        };
        let listen = ListenRanges {
            ranges: vec![
                range("10.0.0.0/8", "wide"),
                range("10.9.0.0/16", "narrow"),
                range("2001:db8::/32", "v6"),
            ],
            limit: 10,
            idle: Duration::from_secs(1),
        };
        let at = |a: &str| listen.peer_for(a.parse().unwrap());
        let p = at("10.9.1.1").unwrap();
        assert_eq!(p.peer_group, "narrow");
        assert_eq!(p.remote_address, "10.9.1.1".parse::<IpAddr>().unwrap());
        assert_eq!(at("10.1.1.1").unwrap().peer_group, "wide");
        assert_eq!(at("2001:db8::7").unwrap().peer_group, "v6");
        assert!(at("192.0.2.1").is_none());
        assert!(at("2001:db9::1").is_none());
    }

    #[test]
    fn refusal_lines_are_rate_limited_per_range_and_count_the_drops() {
        let mut d = Dynamic::default();
        let t0 = Instant::now();
        let r = Some("10.0.0.0/8".parse().unwrap());
        assert_eq!(d.refused(r, t0), Some(1));
        assert_eq!(d.refused(r, t0 + Duration::from_secs(1)), None);
        assert_eq!(d.refused(None, t0), Some(1), "other key");
        assert_eq!(d.refused(r, t0 + Duration::from_secs(2)), None);
        assert_eq!(d.refused(r, t0 + REFUSED_LOG_EVERY), Some(3));
        assert_eq!(d.bump("10.0.0.1".parse().unwrap()), 1);
        assert_eq!(d.bump("10.0.0.1".parse().unwrap()), 2);
    }

    #[test]
    fn open_as_by_peer_kind() {
        let p = |remote_as, confed_member| ResolvedPeer {
            remote_as,
            confed_id: Some(65100),
            confed_member,
            ..peer("10.0.0.1")
        };
        assert_eq!(p(65101, false).kind(65101), PeerKind::Internal);
        assert_eq!(p(65101, false).open_as(65101), 65101);
        assert_eq!(p(65102, true).kind(65101), PeerKind::ConfedExternal);
        assert_eq!(p(65102, true).open_as(65101), 65101);
        assert_eq!(p(65003, false).kind(65101), PeerKind::External);
        assert_eq!(p(65003, false).open_as(65101), 65100);
        let plain = ResolvedPeer {
            remote_as: 65003,
            ..peer("10.0.0.1")
        };
        assert_eq!(plain.open_as(65101), 65101);
        // local-as wins toward an external peer only.
        let local_as = Some(nos_proto::BgpLocalAs {
            asn: 65009,
            ..Default::default()
        });
        let l = |remote_as, confed_member| ResolvedPeer {
            local_as,
            ..p(remote_as, confed_member)
        };
        assert_eq!(l(65003, false).open_as(65101), 65009);
        assert_eq!(l(65101, false).open_as(65101), 65101);
        assert_eq!(l(65102, true).open_as(65101), 65101);
        let plain = ResolvedPeer {
            remote_as: 65003,
            local_as,
            ..peer("10.0.0.1")
        };
        assert_eq!(plain.open_as(65101), 65009);
    }

    #[test]
    fn to_peer_summary_of_a_never_connected_peer_is_idle() {
        let slot = PeerSlot::new(peer("10.0.0.1"));
        let summary = to_peer_summary(&slot, &BgpRib::new(), nos_proto::BgpBfdState::None);
        assert_eq!(
            summary.remote_address,
            "10.0.0.1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(summary.peer_group, "pg1");
        assert_eq!(summary.remote_as, None);
        assert_eq!(summary.remote_bgp_id, None);
        assert_eq!(summary.state, BgpSessionState::Idle);
        assert_eq!(summary.uptime_secs, None);
        assert_eq!(summary.negotiated_hold_time, None);
        assert_eq!(summary.negotiated_keepalive, None);
        assert_eq!(summary.ao_current_key, None);
        assert_eq!(summary.ao_rnext_key, None);
        assert_eq!(summary.ao_packets_good, None);
        assert_eq!(summary.ao_packets_bad, None);
        assert_eq!(summary.ao_packets_key_not_found, None);
        assert!(!summary.max_prefix_held);
        assert_eq!(summary.accepted_prefixes, None);
        assert_eq!(summary.advertised_prefixes, None);
        assert_eq!(summary.received_prefixes, None);
        assert_eq!(summary.negotiated, None);
        assert_eq!(summary.local_address, None);
        assert_eq!(summary.local_port, None);
        assert_eq!(summary.bfd_state, nos_proto::BgpBfdState::None);
    }

    #[test]
    fn to_peer_summary_of_an_established_peer_has_its_session_details() {
        let slot = PeerSlot::new(peer("10.0.0.1"));
        let neg = nos_proto::NegotiatedSummary {
            four_octet_as: true,
            route_refresh: true,
            enhanced_route_refresh: false,
            extended_message: false,
            graceful_restart: false,
            families: vec!["ipv4-unicast".into()],
            add_path: vec![],
            orf: vec![],
        };
        slot.status.send_modify(|s| {
            s.state = PeerState::Established;
            s.local_addr = Some("10.0.0.2".parse().unwrap());
            s.local_port = Some(179);
            s.negotiated = Some(neg.clone());
        });
        let summary = to_peer_summary(&slot, &BgpRib::new(), nos_proto::BgpBfdState::Up);
        assert_eq!(summary.local_address, Some("10.0.0.2".parse().unwrap()));
        assert_eq!(summary.local_port, Some(179));
        assert_eq!(summary.negotiated, Some(neg));
        assert_eq!(summary.bfd_state, nos_proto::BgpBfdState::Up);
        assert_eq!(
            summary.advertised_prefixes,
            Some(nos_proto::PrefixCounts::default())
        );
        assert_eq!(summary.received_prefixes, None, "no soft-reconfig");
    }

    #[test]
    fn to_peer_summary_shows_the_as_path_knobs_and_dynamic_origin() {
        let rpa = |all, replace_as| {
            let mut p = peer("10.0.0.1");
            p.remove_private_as = Some(nos_proto::BgpRemovePrivateAs { all, replace_as });
            to_peer_summary(
                &PeerSlot::new(p),
                &BgpRib::new(),
                nos_proto::BgpBfdState::None,
            )
            .remove_private_as
        };
        assert_eq!(rpa(false, false).as_deref(), Some("on"));
        assert_eq!(rpa(true, false).as_deref(), Some("all"));
        assert_eq!(rpa(false, true).as_deref(), Some("replace-as"));
        assert_eq!(rpa(true, true).as_deref(), Some("all replace-as"));
        let mut p = peer("10.0.0.1");
        p.allowas_in = Some(2);
        p.as_override = true;
        p.default_originate_ipv4 = Some(None);
        p.default_originate_ipv6 = Some(None);
        p.dynamic_range = Some("10.0.0.0/8".parse().unwrap());
        let s = to_peer_summary(
            &PeerSlot::new(p),
            &BgpRib::new(),
            nos_proto::BgpBfdState::None,
        );
        assert_eq!((s.allowas_in, s.as_override), (Some(2), true));
        assert_eq!(s.default_originate.as_deref(), Some("ipv4 ipv6"));
        assert!(s.dynamic);
        assert_eq!(s.listen_range.as_deref(), Some("10.0.0.0/8"));
        let plain = to_peer_summary(
            &PeerSlot::new(peer("10.0.0.1")),
            &BgpRib::new(),
            nos_proto::BgpBfdState::None,
        );
        assert_eq!(
            (plain.default_originate, plain.remove_private_as),
            (None, None)
        );
    }

    #[test]
    fn bfd_state_is_none_unguarded_and_down_until_reported() {
        use nos_proto::{BfdState, BgpBfdState};
        let m = SessionManager::new("r1".into());
        let p: IpAddr = "10.0.0.1".parse().unwrap();
        assert_eq!(m.bfd_state(p), BgpBfdState::None);
        let want = crate::bfd_client::Want {
            profile: nos_proto::schema::BfdProfile::default(),
            multihop: false,
            local: None,
        };
        m.set_bfd_targets(crate::bfd_client::Target {
            table: "rt1".into(),
            peers: HashMap::from([(p, want)]),
        });
        assert_eq!(m.bfd_state(p), BgpBfdState::Down);
        m.set_bfd_states(HashMap::from([(p, BfdState::Up)]));
        assert_eq!(m.bfd_state(p), BgpBfdState::Up);
        m.set_bfd_states(HashMap::from([(p, BfdState::Init)]));
        assert_eq!(m.bfd_state(p), BgpBfdState::Init);
    }

    #[test]
    fn idle_status_precedence() {
        use PeerIdleStatus::*;
        assert_eq!(idle_status(true, true, true, true), AdminShutdown);
        assert_eq!(idle_status(false, true, true, true), MaxPrefix);
        assert_eq!(idle_status(false, false, true, true), LlgrStale);
        assert_eq!(idle_status(false, false, true, false), GrStale);
        assert_eq!(idle_status(false, false, false, false), None);
    }

    /// A TCP-AO peer with no `fd` recorded yet (e.g. `OpenSent`, before
    /// `Established`) reports no AO info either, even though `slot.peer.auth`
    /// is `Some(ResolvedAuth::Ao(_))` — `to_peer_summary` must gate on both.
    #[test]
    fn to_peer_summary_of_ao_peer_with_no_fd_yet_has_no_ao_info() {
        let mut p = peer("10.0.0.1");
        p.auth = Some(ResolvedAuth::Ao(vec![nos_tcp_auth::AoKey {
            send_id: 1,
            recv_id: 1,
            algorithm: nos_tcp_auth::AoAlgorithm::HmacSha1_96,
            key: b"secret".to_vec(),
            set_current: true,
            set_rnext: false,
            exclude_options: false,
        }]));
        let slot = PeerSlot::new(p);
        let summary = to_peer_summary(&slot, &BgpRib::new(), nos_proto::BgpBfdState::None);
        assert_eq!(summary.ao_current_key, None);
        assert_eq!(summary.ao_rnext_key, None);
    }

    #[test]
    fn new_peer_is_spawned() {
        let current = HashMap::new();
        let desired = HashMap::from([("10.0.0.1".parse().unwrap(), peer("10.0.0.1"))]);
        let (to_stop, to_spawn, _, _) = diff_peers(&current, &desired);
        assert_eq!(to_stop, [] as [IpAddr; 0]);
        assert_eq!(to_spawn, vec![peer("10.0.0.1")]);
    }

    #[test]
    fn removed_peer_is_stopped() {
        let addr: IpAddr = "10.0.0.1".parse().unwrap();
        let current = HashMap::from([(addr, peer("10.0.0.1"))]);
        let desired = HashMap::new();
        let (to_stop, to_spawn, _, _) = diff_peers(&current, &desired);
        assert_eq!(to_stop, vec![addr]);
        assert_eq!(to_spawn, []);
    }

    #[test]
    fn unchanged_peer_is_left_alone() {
        let addr: IpAddr = "10.0.0.1".parse().unwrap();
        let current = HashMap::from([(addr, peer("10.0.0.1"))]);
        let desired = HashMap::from([(addr, peer("10.0.0.1"))]);
        let (to_stop, to_spawn, _, _) = diff_peers(&current, &desired);
        assert_eq!(to_stop, [] as [IpAddr; 0]);
        assert_eq!(to_spawn, []);
    }

    #[test]
    fn changed_peer_is_restarted() {
        let addr: IpAddr = "10.0.0.1".parse().unwrap();
        let current = HashMap::from([(addr, peer("10.0.0.1"))]);
        let mut changed = peer("10.0.0.1");
        changed.source_address = Some("10.0.0.9".parse().unwrap());
        let desired = HashMap::from([(addr, changed.clone())]);
        let (to_stop, to_spawn, _, _) = diff_peers(&current, &desired);
        assert_eq!(to_stop, vec![addr]);
        assert_eq!(to_spawn, vec![changed]);
    }

    #[test]
    fn remote_as_change_triggers_restart() {
        let addr: IpAddr = "10.0.0.1".parse().unwrap();
        let current = HashMap::from([(addr, peer("10.0.0.1"))]);
        let mut changed = peer("10.0.0.1");
        changed.remote_as = 65001;
        let desired = HashMap::from([(addr, changed.clone())]);
        let (to_stop, to_spawn, _, _) = diff_peers(&current, &desired);
        assert_eq!(to_stop, vec![addr]);
        assert_eq!(to_spawn, vec![changed]);
    }

    #[test]
    fn auth_change_triggers_restart() {
        let addr: IpAddr = "10.0.0.1".parse().unwrap();
        let current = HashMap::from([(addr, peer("10.0.0.1"))]);
        let mut changed = peer("10.0.0.1");
        changed.auth = Some(ResolvedAuth::Md5("secret".to_string()));
        let desired = HashMap::from([(addr, changed.clone())]);
        let (to_stop, to_spawn, _, _) = diff_peers(&current, &desired);
        assert_eq!(to_stop, vec![addr]);
        assert_eq!(to_spawn, vec![changed]);
    }

    #[test]
    fn resolved_auth_from_bgp_auth_md5() {
        let auth = BgpAuth::Md5 {
            key_ref: "lbl".to_string(),
        };
        assert_eq!(
            ResolvedAuth::resolve(&auth, &admin_cfg("secret")),
            Some(ResolvedAuth::Md5("secret".to_string()))
        );
    }

    fn admin_cfg(secret: &str) -> Config {
        Config {
            admin: nos_proto::Admin {
                keys: vec![nos_proto::AdminKey {
                    label: "lbl".to_string(),
                    secret: secret.to_string(),
                }],
            },
            ..Default::default()
        }
    }

    #[test]
    fn resolved_auth_dangling_label_is_none() {
        let md5 = BgpAuth::Md5 {
            key_ref: "gone".to_string(),
        };
        assert_eq!(ResolvedAuth::resolve(&md5, &admin_cfg("s")), None);
        let ao = BgpAuth::Ao {
            keys: vec![nos_proto::BgpAoKey {
                send_id: 1,
                recv_id: 1,
                algorithm: BgpAoAlgorithm::HmacSha1_96,
                key_ref: "gone".to_string(),
                is_current: true,
                is_rnext: false,
                exclude_options: false,
            }],
        };
        assert_eq!(ResolvedAuth::resolve(&ao, &admin_cfg("s")), None);
    }

    #[test]
    fn rotated_secret_changes_the_resolved_auth_and_debug_hides_it() {
        let auth = BgpAuth::Md5 {
            key_ref: "lbl".to_string(),
        };
        let (old, new) = (
            ResolvedAuth::resolve(&auth, &admin_cfg("one")),
            ResolvedAuth::resolve(&auth, &admin_cfg("two")),
        );
        assert_ne!(old, new);
        let shown = format!("{old:?} {new:?}");
        assert!(!shown.contains("one") && !shown.contains("two"), "{shown}");
    }

    #[test]
    fn resolved_auth_from_bgp_auth_ao() {
        let auth = BgpAuth::Ao {
            keys: vec![nos_proto::BgpAoKey {
                send_id: 1,
                recv_id: 2,
                algorithm: BgpAoAlgorithm::AesCmac96,
                key_ref: "lbl".to_string(),
                is_current: true,
                is_rnext: false,
                exclude_options: true,
            }],
        };
        assert_eq!(
            ResolvedAuth::resolve(&auth, &admin_cfg("secret")),
            Some(ResolvedAuth::Ao(vec![nos_tcp_auth::AoKey {
                send_id: 1,
                recv_id: 2,
                algorithm: nos_tcp_auth::AoAlgorithm::AesCmac96,
                key: b"secret".to_vec(),
                set_current: true,
                set_rnext: false,
                exclude_options: true,
            }]))
        );
    }

    #[test]
    fn shutting_a_peer_restarts_it_with_an_administrative_shutdown_cease() {
        let addr: IpAddr = "10.0.0.1".parse().unwrap();
        let running = peer("10.0.0.1");
        let mut wanted = peer("10.0.0.1");
        wanted.shutdown = Some(BgpShutdown {
            message: Some("maint".to_string()),
        });
        let current = HashMap::from([(addr, running.clone())]);
        let desired = HashMap::from([(addr, wanted.clone())]);
        let (to_stop, to_spawn, _, _) = diff_peers(&current, &desired);
        assert_eq!(to_stop, vec![addr]);
        assert_eq!(to_spawn, vec![wanted.clone()]);
        assert_eq!(
            cease_reason(Some(&running), Some(&wanted)),
            (
                CeaseSubcode::AdministrativeShutdown,
                crate::message::encode_shutdown_message("maint")
            )
        );
    }

    #[test]
    fn cease_reason_for_removal_and_other_changes() {
        let a = peer("10.0.0.1");
        let mut b = peer("10.0.0.1");
        b.hold_time = 30;
        assert_eq!(
            cease_reason(Some(&a), None),
            (CeaseSubcode::PeerDeconfigured, Bytes::new())
        );
        assert_eq!(
            cease_reason(Some(&a), Some(&b)),
            (CeaseSubcode::OtherConfigurationChange, Bytes::new())
        );
    }

    fn ao(send_id: u8, secret: &str, current: bool, rnext: bool) -> nos_tcp_auth::AoKey {
        nos_tcp_auth::AoKey {
            send_id,
            recv_id: send_id,
            algorithm: nos_tcp_auth::AoAlgorithm::HmacSha1_96,
            key: secret.as_bytes().to_vec(),
            set_current: current,
            set_rnext: rnext,
            exclude_options: false,
        }
    }

    fn ao_auth(keys: Vec<nos_tcp_auth::AoKey>) -> ResolvedAuth {
        ResolvedAuth::Ao(keys)
    }

    #[test]
    fn ao_delta_add_only_advertises_the_flagged_rnext() {
        let old = ao_auth(vec![ao(1, "a", true, false)]);
        let new = ao_auth(vec![ao(1, "a", true, false), ao(2, "b", false, true)]);
        let d = ao_delta(&old, &new).unwrap();
        assert_eq!(d.add, vec![ao(2, "b", false, true)]);
        assert_eq!(d.remove, Vec::<(u8, u8)>::new());
        assert_eq!(d.rnext_recv_id, 2);
    }

    #[test]
    fn ao_delta_promote_and_remove_fall_back_to_current_as_rnext() {
        let old = ao_auth(vec![ao(1, "a", true, false), ao(2, "b", false, true)]);
        // Step 2: 2 becomes current (rnext flag dropped).
        let promoted = ao_auth(vec![ao(1, "a", false, false), ao(2, "b", true, false)]);
        let d = ao_delta(&old, &promoted).unwrap();
        assert!(d.add.is_empty() && d.remove.is_empty());
        assert_eq!(d.rnext_recv_id, 2);
        // Step 3: 1 removed.
        let d = ao_delta(&promoted, &ao_auth(vec![ao(2, "b", true, false)])).unwrap();
        assert_eq!(d.remove, vec![(1, 1)]);
        assert_eq!(d.rnext_recv_id, 2);
    }

    #[test]
    fn ao_delta_rnext_move_is_in_place() {
        let old = ao_auth(vec![ao(1, "a", true, true), ao(2, "b", false, false)]);
        let new = ao_auth(vec![ao(1, "a", true, false), ao(2, "b", false, true)]);
        assert_eq!(ao_delta(&old, &new).unwrap().rnext_recv_id, 2);
    }

    #[test]
    fn ao_delta_needs_a_restart_when_a_kept_key_changes() {
        let old = ao_auth(vec![ao(1, "a", true, false)]);
        assert_eq!(
            ao_delta(&old, &ao_auth(vec![ao(1, "other", true, false)])),
            None
        );
        let mut excl = ao(1, "a", true, false);
        excl.exclude_options = true;
        assert_eq!(ao_delta(&old, &ao_auth(vec![excl])), None);
        let mut recv = ao(1, "a", true, false);
        recv.recv_id = 9;
        assert_eq!(ao_delta(&old, &ao_auth(vec![recv])), None);
    }

    #[test]
    fn ao_delta_needs_a_restart_when_an_added_recv_id_is_still_held() {
        let old = ao_auth(vec![ao(1, "a", true, false)]);
        let mut reused = ao(2, "b", true, false);
        reused.recv_id = 1;
        assert_eq!(ao_delta(&old, &ao_auth(vec![reused])), None);
    }

    #[test]
    fn ao_delta_needs_a_restart_for_md5() {
        let ao_one = ao_auth(vec![ao(1, "a", true, false)]);
        let md5 = ResolvedAuth::Md5("x".to_string());
        assert_eq!(ao_delta(&md5, &ao_one), None);
        assert_eq!(ao_delta(&ao_one, &md5), None);
        assert_eq!(ao_delta(&md5, &md5.clone()), None);
    }

    #[test]
    fn diff_peers_ao_only_change_is_an_in_place_update() {
        let mut a = peer("10.0.0.1");
        a.auth = Some(ao_auth(vec![ao(1, "a", true, false)]));
        let mut b = a.clone();
        b.auth = Some(ao_auth(vec![
            ao(1, "a", true, false),
            ao(2, "b", false, true),
        ]));
        let (current, desired) = (map_of(&a), map_of(&b));
        let (stop, spawn, update, _) = diff_peers(&current, &desired);
        assert!(stop.is_empty() && spawn.is_empty());
        assert_eq!(update.len(), 1);
        assert_eq!(update[0].0, b);
        assert_eq!(update[0].1.rnext_recv_id, 2);
    }

    #[test]
    fn diff_peers_ao_change_with_another_field_still_restarts() {
        let mut a = peer("10.0.0.1");
        a.auth = Some(ao_auth(vec![ao(1, "a", true, false)]));
        let mut b = a.clone();
        b.auth = Some(ao_auth(vec![
            ao(1, "a", true, false),
            ao(2, "b", false, true),
        ]));
        b.remote_as += 1;
        let (stop, spawn, update, _) = diff_peers(&map_of(&a), &map_of(&b));
        assert_eq!(stop.len(), 1);
        assert_eq!(spawn.len(), 1);
        assert_eq!(update.len(), 0);
    }

    fn reapply(a: &ResolvedPeer, b: &ResolvedPeer) -> (bool, Option<Reapply>) {
        let (stop, spawn, _, re) = diff_peers(&map_of(a), &map_of(b));
        let restarted = !stop.is_empty() && !spawn.is_empty();
        assert!(restarted || re.len() == 1 || (stop.is_empty() && spawn.is_empty()));
        (restarted, re.first().map(|r| r.1))
    }

    fn flagged(on: bool, deny: bool) -> ResolvedPeer {
        let mut p = peer("10.0.0.1");
        p.address_families = vec![AddressFamily::Ipv4Unicast];
        p.soft_reconfiguration_inbound = on;
        if deny {
            p.import_policy = Arc::new(nos_rpl::DENY_ALL.clone());
        }
        p
    }

    #[test]
    fn diff_peers_orf_list_change_is_in_place_but_the_capability_restarts() {
        let a = flagged(false, false);
        let mut list = a.clone();
        list.orf_list = Arc::new(vec![crate::orf::from_prefix_list(
            1,
            "10.0.0.0/8".parse().unwrap(),
            None,
        )]);
        assert_eq!(reapply(&a, &list), (false, Some(Reapply::Export)));
        let mut reject = a.clone();
        reject.aspa_reject_invalid = true;
        assert_eq!(reapply(&a, &reject), (false, Some(Reapply::Export)));
        let mut cap = a.clone();
        cap.orf_send = true;
        assert!(reapply(&a, &cap).0, "the OPEN changed: restart");
        let mut rx = a.clone();
        rx.orf_receive = true;
        assert!(reapply(&a, &rx).0);
        let mut link_state = a.clone();
        link_state.link_state_receive = true;
        assert!(reapply(&a, &link_state).0, "the help says so");
    }

    #[test]
    fn diff_peers_policy_change_with_the_flag_is_reapplied_in_place() {
        assert_eq!(
            reapply(&flagged(true, false), &flagged(true, true)),
            (false, Some(Reapply::Policy))
        );
    }

    #[test]
    fn diff_peers_policy_change_without_the_flag_refreshes_in_place() {
        assert_eq!(
            reapply(&flagged(false, false), &flagged(false, true)),
            (false, Some(Reapply::Refresh))
        );
    }

    #[test]
    fn diff_peers_export_only_change_is_in_place_with_or_without_the_flag() {
        for on in [false, true] {
            let a = flagged(on, false);
            let mut b = a.clone();
            b.export_policy = Arc::new(nos_rpl::DENY_ALL.clone());
            assert_eq!(reapply(&a, &b), (false, Some(Reapply::Export)));
            // Another field alongside still restarts.
            b.remote_as += 1;
            assert_eq!(reapply(&a, &b), (true, None));
        }
    }

    #[test]
    fn diff_peers_policy_change_plus_another_field_restarts() {
        let mut b = flagged(true, true);
        b.remote_as += 1;
        assert_eq!(reapply(&flagged(true, false), &b), (true, None));
    }

    #[test]
    fn diff_peers_policy_change_on_a_non_unicast_peer_is_reapplied_in_place() {
        let (mut a, mut b) = (flagged(true, false), flagged(true, true));
        a.address_families.push(AddressFamily::L2vpnEvpn);
        b.address_families.push(AddressFamily::L2vpnEvpn);
        assert_eq!(reapply(&a, &b), (false, Some(Reapply::Policy)));
    }

    #[test]
    fn diff_peers_evpn_or_flowspec_import_and_export_changes_are_reapplied() {
        let deny = Arc::new(nos_rpl::DENY_ALL.clone());
        let a = flagged(true, false);
        let mut evpn = a.clone();
        evpn.evpn_import_policy = Some(deny.clone());
        assert_eq!(reapply(&a, &evpn), (false, Some(Reapply::Policy)));
        let mut flow = a.clone();
        flow.flowspec_import_policy = Some(deny.clone());
        assert_eq!(reapply(&a, &flow), (false, Some(Reapply::Policy)));
        let mut export = a.clone();
        export.flowspec_export_policy = Some(deny.clone());
        assert_eq!(reapply(&a, &export), (false, Some(Reapply::Export)));
        let mut evpn_export = a.clone();
        evpn_export.evpn_export_policy = Some(deny);
        assert_eq!(reapply(&a, &evpn_export), (false, Some(Reapply::Export)));
        // Without the flag an import change is a route refresh.
        let mut off = flagged(false, false);
        let mut off_evpn = off.clone();
        off_evpn.evpn_import_policy = Some(Arc::new(nos_rpl::DENY_ALL.clone()));
        off.soft_reconfiguration_inbound = false;
        assert_eq!(reapply(&off, &off_evpn), (false, Some(Reapply::Refresh)));
    }

    #[test]
    fn diff_peers_flag_toggles_are_in_place() {
        assert_eq!(
            reapply(&flagged(false, false), &flagged(true, false)),
            (false, Some(Reapply::Enable))
        );
        assert_eq!(
            reapply(&flagged(true, false), &flagged(false, false)),
            (false, Some(Reapply::Disable))
        );
        // Dropping the flag together with a policy change loses the retained
        // routes the old policy rejected: restart.
        assert_eq!(
            reapply(&flagged(true, false), &flagged(false, true)),
            (true, None)
        );
    }

    fn map_of(p: &ResolvedPeer) -> HashMap<IpAddr, ResolvedPeer> {
        HashMap::from([(p.remote_address, p.clone())])
    }

    fn resolved(name: &str) -> VrfRequirement {
        VrfRequirement::Resolved(name.into())
    }

    /// #977: a port busy at first is bound by a later attempt.
    #[tokio::test(start_paused = true)]
    async fn rebind_retries_until_the_port_frees() {
        let port = nos_test_support::free_port();
        let hold = std::net::TcpListener::bind(("0.0.0.0", port)).unwrap();
        let m = SessionManager::with_listen("r".into(), port, port, false);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            drop(hold);
        });
        m.rebind_listeners(&resolved("v"), &[]).await;
        assert!(m.listeners.lock().await.is_some());
    }

    /// #977: a port that never frees ends the retry in bounded time; the
    /// next call binds once it is free.
    #[tokio::test(start_paused = true)]
    async fn rebind_gives_up_then_next_call_binds() {
        let port = nos_test_support::free_port();
        let hold = std::net::TcpListener::bind(("0.0.0.0", port)).unwrap();
        let m = SessionManager::with_listen("r".into(), port, port, false);
        m.rebind_listeners(&resolved("v"), &[]).await;
        assert!(m.listeners.lock().await.is_none());
        drop(hold);
        m.rebind_listeners(&resolved("v"), &[]).await;
        assert!(m.listeners.lock().await.is_some());
    }
}
