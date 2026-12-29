//! `LinkManager`'s segment routing side (RFC 8666, #1815): the settings, the
//! ILM pushed to `nos-ribd`, the flexible-algorithm routes and the
//! `show ospfv3 segment-routing` summary. The pure parts are `crate::sr`.

use std::collections::{BTreeMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::Arc;

use tokio::sync::Mutex;
use tracing::info;

use super::{router_lsa_links, LinkConfig, LinkManager, LinkStatus};
use crate::lsa::Lsa;
use crate::lsdb::Lsdb;
use crate::spf::RouteEntry;
use crate::sr::{self, SrDb, SrSettings};

/// RFC 7770 §2.4 capability bits of the RI LSA, numbered from the most
/// significant: graceful-restart capable and helper (RFC 5187), stub router
/// (RFC 6987).
const RI_CAP_GR_CAPABLE: u32 = 1 << 31;
const RI_CAP_GR_HELPER: u32 = 1 << 30;
const RI_CAP_STUB_ROUTER: u32 = 1 << 29;

/// Each router's SR algorithms and first SRGB range, as last logged.
pub(super) type SrSeen = BTreeMap<Ipv4Addr, (Vec<u8>, Option<(u32, u32)>)>;

/// The flexible-algorithm routes of every area and the algorithms this
/// router takes part in.
#[derive(Default)]
struct FlexResult {
    routes: Vec<RouteEntry>,
    /// The IPv6 routes to `SRv6` locators with their algorithm.
    locators: Vec<(u8, RouteEntry)>,
    participating: HashSet<u8>,
}

impl LinkManager {
    /// The resolved `segment-routing` section (`reconcile`, every resync).
    pub fn set_sr(&self, settings: SrSettings) {
        *self.sr.lock().unwrap() = settings;
    }

    pub(super) fn sr_settings(&self) -> SrSettings {
        let mut s = self.sr.lock().unwrap().clone();
        if s.enabled() {
            for (link, d) in self.delays.valid() {
                s.link_attrs.entry(link).or_default().delay = Some(d);
            }
        }
        s
    }

    /// SR is configured and the extended LSAs it rides on are originated.
    pub(super) fn sr_on(&self) -> bool {
        self.extended_lsa.load(std::sync::atomic::Ordering::Relaxed)
            && self.sr.lock().unwrap().enabled()
    }

    /// The shared risk link groups of our links, by interface id, for TI-LFA.
    pub(super) async fn srlg_by_interface(&self, settings: &SrSettings) -> Vec<(u32, Vec<u32>)> {
        if settings.srlg.is_empty() {
            return Vec::new();
        }
        self.links
            .lock()
            .await
            .values()
            .filter_map(|e| {
                let groups = settings.srlg.get(&e.config.attach_point)?;
                Some((e.config.interface_id, groups.clone()))
            })
            .collect()
    }

    /// The Informational Capabilities this router's RI LSA carries.
    pub(super) fn ri_capabilities(&self) -> u32 {
        let mut caps = RI_CAP_GR_HELPER | RI_CAP_STUB_ROUTER;
        if self.grace_period() > 0 {
            caps |= RI_CAP_GR_CAPABLE;
        }
        caps
    }

    /// Every adjacency with its Adj-SID; empty when SR is off.
    pub(super) async fn adjacencies(&self) -> Vec<sr::Adjacency> {
        if !self.sr_on() {
            return Vec::new();
        }
        let Some(router_id) = *self.router_id.lock().await else {
            return Vec::new();
        };
        let snapshot: Vec<(LinkConfig, LinkStatus)> = self
            .links
            .lock()
            .await
            .values()
            .map(|e| (e.config.clone(), e.status.borrow().clone()))
            .collect();
        sr::adjacencies(
            &snapshot,
            |p| router_lsa_links(router_id, std::slice::from_ref(p), false),
            &mut self.adj_labels.lock().unwrap(),
        )
    }

    /// The area stores' LSAs with each area's link stores (the Link-LSAs the
    /// flexible-algorithm gateways come from).
    async fn area_lsas(&self, area_id: Ipv4Addr, store: &Arc<Mutex<Lsdb>>) -> Vec<Arc<Lsa>> {
        let mut lsas = store.lock().await.all();
        for (_, link_store) in self.link_local_lsdbs_in(area_id).await {
            lsas.extend(link_store.lock().await.all());
        }
        lsas
    }

    /// The ILM for `routes`, the output of `compute_routes`: swap and PHP
    /// entries toward each Prefix-SID route (algorithm 0 and every flexible
    /// algorithm this router takes part in), an egress entry per SID this
    /// router advertises, and an Adj-SID pop per adjacency. Empty with SR off.
    pub async fn ilm_routes(&self, routes: &[RouteEntry]) -> Vec<nos_proto::IlmRoute> {
        self.log_sr_capabilities().await;
        let settings = self.sr_settings();
        let (true, Some(srgb)) = (self.sr_on(), settings.srgb) else {
            return Vec::new();
        };
        let flex = self.compute_flex(&settings).await;
        let participating: Vec<u8> = flex.participating.iter().copied().collect();
        let own = settings.own_sids(&participating);
        let all: Vec<RouteEntry> = routes.iter().chain(&flex.routes).cloned().collect();
        let mut ilm = sr::ilm_routes(Some(srgb), &own, &all);
        ilm.extend(sr::adj_ilm(&self.adjacencies().await));
        ilm
    }

    /// The IPv6 routes to the `SRv6` locators of the flexible algorithms this
    /// router takes part in (RFC 9513 section 5), one per prefix: the lowest
    /// algorithm, then the lowest metric.
    /// `ponytail:` the flexible SPFs run again for the ILM; cache them per
    /// LSDB generation if they ever show up.
    pub(super) async fn flex_locator_routes(&self) -> Vec<RouteEntry> {
        if !self.sr_on() {
            return Vec::new();
        }
        let mut all = self.compute_flex(&self.sr_settings()).await.locators;
        all.sort_by_key(|(a, r)| (r.prefix, *a, r.metric));
        all.dedup_by_key(|(_, r)| r.prefix);
        all.into_iter().map(|(_, r)| r).collect()
    }

    /// The flexible-algorithm routes of every area: one pseudo route per
    /// Prefix-SID of an algorithm this router takes part in, only ever fed to
    /// the ILM. Logs participation changes (`ospfv3 flex-algo
    /// participating|stopped`).
    async fn compute_flex(&self, settings: &SrSettings) -> FlexResult {
        let algos = settings.algorithms();
        let mut result = FlexResult::default();
        let Some(root) = *self.router_id.lock().await else {
            return result;
        };
        if algos.is_empty() {
            return result;
        }
        let stores: Vec<(Ipv4Addr, Arc<Mutex<Lsdb>>)> = self
            .lsdbs
            .lock()
            .await
            .iter()
            .map(|(a, s)| (*a, Arc::clone(s)))
            .collect();
        let mut state: BTreeMap<u8, Option<Ipv4Addr>> = BTreeMap::new();
        for (area_id, store) in stores {
            let lsas = self.area_lsas(area_id, &store).await;
            let db = SrDb::from_lsas(&lsas);
            let near = crate::spf::reachable_routers(root, &lsas);
            for algo in &algos {
                match db.select_fad(&near, *algo) {
                    Ok((fad_router, fad)) => {
                        state.insert(*algo, Some(fad_router));
                        result.participating.insert(*algo);
                        let (routes, locators) = sr::compute_flex(root, &lsas, &db, &fad);
                        let here = |mut r: RouteEntry| {
                            r.area = area_id;
                            r
                        };
                        result.routes.extend(routes.into_iter().map(here));
                        result
                            .locators
                            .extend(locators.into_iter().map(|r| (*algo, here(r))));
                    }
                    Err(reason) => {
                        if state.get(algo).is_none_or(Option::is_none) {
                            state.insert(*algo, None);
                        }
                        let seen = self.flex_state.lock().unwrap();
                        if seen.get(algo) != Some(&None) {
                            info!(
                                algorithm = algo,
                                reason,
                                evt = "ospfv3-flex-algo-stopped",
                                "ospfv3 flex-algo stopped"
                            );
                        }
                    }
                }
            }
        }
        let mut seen = self.flex_state.lock().unwrap();
        for (algo, router) in &state {
            if seen.get(algo) != Some(router)
                && let Some(r) = router
            {
                info!(algorithm = algo, fad_router = %r, evt = "ospfv3-flex-algo-participating", "ospfv3 flex-algo participating");
            }
        }
        for algo in seen.keys().filter(|a| !state.contains_key(a)) {
            info!(
                algorithm = algo,
                reason = "removed",
                evt = "ospfv3-flex-algo-stopped",
                "ospfv3 flex-algo stopped"
            );
        }
        *seen = state;
        result
    }

    /// `show ospfv3 segment-routing`: the SRGBs, Prefix-SIDs and Adj-SIDs in
    /// every area's LSDB, ours included (we hold our own LSAs).
    pub async fn sr_summary(&self) -> nos_proto::Ospfv3SrSummary {
        let stores: Vec<Arc<Mutex<Lsdb>>> = self.lsdbs.lock().await.values().cloned().collect();
        let root = *self.router_id.lock().await;
        let mut dbs = Vec::new();
        for store in stores {
            // The AS-scope store's externals carry SIDs too; the one store is
            // folded into every area's view and the summary dedups.
            let mut lsas = store.lock().await.all();
            let near = root.map_or_else(HashSet::new, |r| crate::spf::reachable_routers(r, &lsas));
            lsas.extend(self.as_lsdb.lock().await.all());
            dbs.push((SrDb::from_lsas(&lsas), near));
        }
        sr::summary(&dbs)
    }

    /// Logs each other router's SR capabilities once, and again when they
    /// change (`ospfv3 sr capabilities received`).
    pub(super) async fn log_sr_capabilities(&self) {
        let Some(root) = *self.router_id.lock().await else {
            return;
        };
        let stores: Vec<Arc<Mutex<Lsdb>>> = self.lsdbs.lock().await.values().cloned().collect();
        let mut seen: SrSeen = BTreeMap::new();
        for store in stores {
            let db = SrDb::from_lsas(&store.lock().await.all());
            for (r, a) in db.algorithms {
                if r != root {
                    seen.insert(r, (a, db.srgb.get(&r).copied()));
                }
            }
        }
        let mut old = self.sr_seen.lock().unwrap();
        for (router, v) in &seen {
            if old.get(router) != Some(v) {
                info!(router = %router, algorithms = ?v.0, srgb = ?v.1, "ospfv3 sr capabilities received");
            }
        }
        *old = seen;
    }
}
