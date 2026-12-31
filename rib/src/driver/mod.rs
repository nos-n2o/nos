use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;

use async_trait::async_trait;
use nos_proto::{IlmRoute, IpNet, LabelKey};
use thiserror::Error;

use crate::evpn::{L3Vni, Mac};
use crate::rib::RibEntry;

pub mod guard;
pub mod linux;
pub mod mpls;
pub mod nexthop_groups;
pub mod noop;
pub mod route_channel;
pub mod srv6;
pub mod table_registry;

pub use linux::LinuxRibDriver;
pub use mpls::Mpls;
pub use noop::NoopRibDriver;

/// `RibDriver::installed_check`'s answer: is this winner in the kernel?
pub type InstalledCheck<'a> = Box<dyn Fn(&RibEntry) -> bool + Send + Sync + 'a>;

/// Where a label guard sits (#2072): the link toward a directly connected
/// peer, or one by ifindex (a link-local peer).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GuardLink {
    Peer(IpAddr),
    Ifindex(u32),
}

/// Errors from applying `Rib` state to a real (or simulated) OS backend.
/// Never fatal to the daemon — every call site logs and keeps running, the
/// same resilience philosophy as a failed config fetch (see
/// `reconcile::resync`).
#[derive(Debug, Error)]
pub enum DriverError {
    #[error("netlink error: {0}")]
    Netlink(#[from] rtnetlink::Error),
    #[error("table-id registry error: {0}")]
    Registry(#[from] std::io::Error),
    #[error("{0}")]
    Other(String),
}

/// Applies one routing table's computed best-path state to the OS (or a
/// stand-in). One instance lives for the process lifetime, shared as
/// `Arc<dyn RibDriver>` between `reconcile::run` and `server::start`.
/// Implementations own all "current vs desired" diffing internally (e.g.
/// dumping live kernel routes and computing an add/remove patch) — callers
/// always pass full desired state, never a precomputed patch, mirroring the
/// existing full-rebuild pattern in `rib::build_from_config`.
#[async_trait]
pub trait RibDriver: Send + Sync {
    /// Ensures a kernel VRF/table for `table_name` exists — allocating and
    /// persisting a fresh id on first use, or reusing the previously-
    /// persisted one across restarts — and installs the *winning* route
    /// per prefix from `best_routes` into it. `Rib`'s multi-candidate view
    /// stays a `show route` query-serving concern, never installed
    /// wholesale.
    async fn apply(
        &self,
        table_name: &str,
        best_routes: &HashMap<IpNet, RibEntry>,
    ) -> Result<(), DriverError>;

    /// Applies only these per-prefix deltas directly — `Some(entry)`
    /// installs/replaces that prefix's kernel route, `None` removes it —
    /// using the driver's own record of what it last installed rather than
    /// a fresh kernel dump. Callers only ever include a prefix here when
    /// its *winner* actually changed (see `Rib::upsert_and_diff`/
    /// `remove_and_diff`). This is the hot path for incremental BGP
    /// pushes; `apply`'s full dump-diff-converge remains the correctness
    /// backstop that keeps a driver's internal bookkeeping honest
    /// (periodic reconcile, initial apply, and any `Full` snapshot).
    async fn apply_delta(
        &self,
        table_name: &str,
        changes: &HashMap<IpNet, Option<RibEntry>>,
    ) -> Result<(), DriverError>;

    /// Startup hold (#654): while `on`, `apply` leaves in place the kernel
    /// routes that have no desired slot and that this process never
    /// installed (a crashed predecessor's, not yet re-pushed). A route this
    /// process installed and no longer wants is removed as usual (#1894).
    /// `sync_ilm` treats the MPLS ILM entries the same way (#1897). The next
    /// `apply` after `keep_stale(false)` removes what is still stale. The
    /// default does nothing.
    fn keep_stale(&self, _on: bool) {}

    /// Allocates `table_name`'s kernel table id and creates its VRF device
    /// when missing (#1893), so `nos-interfaced` resolves the table's
    /// loopback to `lo<id>` from the first resync on. Idempotent; touches no
    /// route. The default does nothing.
    async fn ensure_table(&self, _table_name: &str) -> Result<(), DriverError> {
        Ok(())
    }

    /// Whether `table_name`'s kernel table holds a route of ours, or an MPLS
    /// ILM entry over its VRF (#1897), a crashed predecessor's: read once at
    /// process start to decide the startup hold (#1894). Never allocates a
    /// table id. `true` when unsure; the default.
    async fn has_nos_routes(&self, _table_name: &str) -> bool {
        true
    }

    /// For `show route` (#1896): a check, built once per query, of whether the
    /// driver's record holds an entry's primary route with exactly its next
    /// hops. Reads memory and the table id registry only: no netlink, no
    /// kernel gate. The default (`noop`) answers yes.
    fn installed_check(&self, _table_name: &str) -> InstalledCheck<'_> {
        Box::new(|_| true)
    }

    /// The kernel name of interface `ifindex`, for `show route`.
    fn interface_name(&self, _ifindex: u32) -> Option<String> {
        None
    }

    /// Deletes every route in `table_name`'s kernel table and the VRF
    /// device itself. Leaves any persisted table-id registry entry
    /// untouched, so a later `apply` for the same `table_name` (an
    /// ordinary restart, not necessarily a real removal — see
    /// `reconcile::run`) recreates the exact same VRF name.
    async fn teardown(&self, table_name: &str) -> Result<(), DriverError>;

    /// Current VRF interface name for `table_name`, if one has been
    /// allocated/created — backs `RibRequest::GetVrfName`. `None` for
    /// `NoopRibDriver` (no real VRF ever exists), or if `apply` hasn't
    /// successfully run yet. Read-only — never allocates.
    async fn vrf_name(&self, table_name: &str) -> Option<String>;

    /// Current kernel table id for `table_name`, if one has been
    /// allocated — backs `RibRequest::GetTableId`. `None` for
    /// `NoopRibDriver`, or if `apply` hasn't successfully run yet.
    /// Read-only — never allocates.
    async fn table_id(&self, table_name: &str) -> Option<u32>;

    /// Brings `table_name`'s EVPN L3 VNI devices in line with `l3`: a bridge
    /// `brv<vni>` in the table's VRF holding `vx<vni>` (`None` deletes both),
    /// and, per remote VTEP in `remotes`, the permanent neighbour (`<vtep>
    /// lladdr <rmac>` on the bridge) and FDB entry (`<rmac> dst <vtep>` on the
    /// VXLAN device) its `Evpn` routes are reached through. Returns our
    /// Router's MAC (the bridge's address), `None` when there is no L3 VNI.
    /// Must run before `apply` installs the table's `Evpn` routes, which
    /// leave through the bridge. The default builds nothing.
    /// RFC 7490 remote LFA: with `enabled`, ensures `table_name`'s IP-in-IP
    /// device (`rlfa<table-id>`), which carries this table's tunnel backups
    /// out and decapsulates other routers' into the table; without, deletes
    /// it. Must run before `apply` installs a `backup_tunnel` route. The
    /// default builds nothing.
    async fn sync_tunnel(&self, _table_name: &str, _enabled: bool) -> Result<(), DriverError> {
        Ok(())
    }

    async fn sync_l3vni(
        &self,
        _table_name: &str,
        _l3: Option<&L3Vni>,
        _remotes: &BTreeMap<IpAddr, Mac>,
    ) -> Result<Option<Mac>, DriverError> {
        Ok(None)
    }

    /// L3VPN (#581): with `mpls`, ensures the `AF_MPLS` route `<label> dev
    /// <vrf>` (pop, IP lookup in this table) and the `net.mpls` sysctls it
    /// needs, and records the underlay that `apply` resolves a labelled
    /// route's PE next hop in; `None` removes the route. An `Err` means the
    /// label cannot be forwarded, so the caller must not advertise it. Must
    /// run before `apply` installs a labelled (`Vpn`) route. The default
    /// builds nothing.
    async fn sync_mpls(&self, _table_name: &str, _mpls: Option<&Mpls>) -> Result<(), DriverError> {
        Ok(())
    }

    /// `SRv6` (#1862): converges the local SIDs this table owns to exactly
    /// `sids` (`seg6local` routes, with the sysctls they need): installs
    /// each, removes the ones a previous call installed and `sids` no longer
    /// holds. An `Err` means a SID the kernel cannot serve, so the caller
    /// must not advertise it. The default builds nothing.
    async fn sync_srv6(
        &self,
        _table_name: &str,
        _sids: &[srv6::LocalSid],
    ) -> Result<(), DriverError> {
        Ok(())
    }

    /// The label of each of `keys` that BGP `instance` re-advertises (#1819,
    /// #2072), clear of `reserved`. The default keeps them in memory only
    /// (the noop and test drivers) and never releases one.
    async fn bgp_labels(
        &self,
        instance: &str,
        keys: &[LabelKey],
        _reserved: &HashSet<u32>,
    ) -> Result<Vec<u32>, DriverError> {
        static MEM: std::sync::Mutex<Option<HashMap<(String, LabelKey), u32>>> =
            std::sync::Mutex::new(None);
        let mut guard = MEM
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mem = guard.get_or_insert_with(HashMap::new);
        Ok(keys
            .iter()
            .map(|k| {
                let next = table_registry::BGP_LABEL_BASE + u32::try_from(mem.len()).unwrap_or(0);
                *mem.entry((instance.to_string(), k.clone())).or_insert(next)
            })
            .collect())
    }

    /// Releases the VPN next hop labels of `instance` not in `keep` (#2072).
    async fn release_bgp_labels(
        &self,
        _instance: &str,
        _keep: &HashSet<u32>,
    ) -> Result<(), DriverError> {
        Ok(())
    }

    /// The label guard (#2072): on the link each of `guards` names, incoming
    /// MPLS passes with a label of that link only; a link guarded before and
    /// not named any more is opened. With `add_only` (a partial push) nothing
    /// a predecessor left is taken away: neither a label nor a guarded link.
    /// `Err` names what is not in place, so the
    /// caller must not let those labels out. The default builds nothing.
    async fn sync_guards(
        &self,
        _table_name: &str,
        _guards: &BTreeMap<GuardLink, BTreeSet<u32>>,
        _add_only: bool,
    ) -> Result<(), (Vec<GuardLink>, DriverError)> {
        Ok(())
    }

    /// Segment routing (#1165): converges this table's `AF_MPLS` ILM entries
    /// to exactly `routes` (the merged set of every pusher): installs or
    /// replaces what changed, removes the entries a previous call or a crashed
    /// predecessor left that are no longer wanted; under the startup hold
    /// (`keep_stale`) a predecessor's entry stays until the hold ends (#1897).
    /// A failed delete or replace keeps its record, so the next call retries.
    /// An entry whose next hop has no egress interface yet is deferred to the
    /// next call. `Err` for a
    /// label the kernel would refuse (`mpls::check_ilm`). `failed` gets the
    /// label of each entry that is not in the kernel afterwards; an `Err`
    /// that adds none means all of them. The default builds nothing.
    async fn sync_ilm(
        &self,
        _table_name: &str,
        _routes: &[IlmRoute],
        _failed: &mut Vec<u32>,
    ) -> Result<(), DriverError> {
        Ok(())
    }
}
