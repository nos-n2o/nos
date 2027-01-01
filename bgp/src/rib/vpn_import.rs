//! VRF import of received VPN-IPv4/IPv6 paths (RFC 4364 section 4.3.2,
//! #579): every path of the VPN Adj-RIB-In whose Route Targets match a VRF's
//! import set (`VrfSet::import_by_table`) is a candidate in that VRF, the RD
//! stripped, so paths under different RDs for one prefix compete there
//! (section 4.3.5 keeps them apart only in the VPN table itself). The best
//! set per (VRF, prefix) (the best path plus, up to `maximum-paths`, the
//! ones tying with it as for unicast multipath, RD ignored) is what
//! `vpn_push_client` resolves and pushes. Install-only: `select_vpn` /
//! `vpn_out` (what is re-advertised) still picks one best.
//!
//! Per customer prefix (`vpn_import_prefix`, #1892): `vpn_in` marks the
//! prefixes a copy changed, `vpn_import_drain` re-imports only those; a VRF
//! set, IGP or `maximum-paths` change marks every prefix.
//! `vpn_import_snapshot` (the import over every prefix) is the test reference.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use ipnet::IpNet;

use super::decision::multipath_ties;
use super::{best_index, BgpRib, Candidate, VpnRoute};
use crate::vpn::{Rd, VpnKey, VrfSet};

/// A held copy: its peer, path id and route.
type Held<'a> = (IpAddr, u32, &'a VpnRoute);

/// One route imported into one VRF.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VpnImport {
    /// Never empty, sorted by (PE, labels).
    pub paths: Vec<VpnImportPath>,
    /// The best path's attributes, for a VRF with `redistribute from vpn`.
    pub attrs: Option<Box<nos_proto::VpnAttrs>>,
}

/// One next hop of an imported route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VpnImportPath {
    /// The remote PE (the path's BGP next hop), still to resolve in the
    /// underlay.
    pub pe: IpAddr,
    pub labels: Vec<u32>,
    pub rd: Rd,
    /// The `SRv6` service SID of the path (RFC 9252), when it carries one.
    pub srv6: Option<std::net::Ipv6Addr>,
    /// The colours steering the path onto an SR policy (#2059).
    pub colors: Vec<nos_proto::SrColor>,
}

/// A path a VRF refused by Site of Origin: (table, RD, prefix, Site of Origin).
pub type SooSkip = (String, Rd, IpNet, u64);

/// Per VRF table (every one of the set, even empty), per prefix.
pub type VpnImports = HashMap<String, HashMap<IpNet, VpnImport>>;

/// `vpn_push_client`'s drain (`BgpRib::vpn_import_drain`).
#[derive(Debug)]
pub struct VpnImportDrain {
    /// Every VRF table of the set.
    pub tables: Vec<String>,
    /// This instance's own table, where PE next hops resolve.
    pub underlay: Option<String>,
    /// Per changed prefix: its import per table and its Site of Origin skips.
    pub drained: super::Drained<IpNet, (HashMap<String, VpnImport>, HashSet<SooSkip>)>,
}

impl BgpRib {
    /// The VRFs whose `vpn.bgp_instance` is this instance (`reconcile.rs`).
    pub fn set_vpn_vrfs(&mut self, vrfs: VrfSet) {
        // `reconcile` sets it every pass: only a real change re-imports
        // every prefix (#1892).
        if vrfs != self.vpn_vrfs {
            self.vpn_adj_rib_in.changes.mark_all();
            self.flow_changes.mark_all();
        }
        self.vpn_vrfs = vrfs;
        self.revalidate_all_vpn_flows();
    }

    pub fn vpn_vrfs(&self) -> &VrfSet {
        &self.vpn_vrfs
    }

    /// This instance's (underlay) routing table, where PE next hops resolve,
    /// and what each VRF imports; `None` while deferring (graceful restart:
    /// the VRFs keep what they hold). A path whose PE is unfeasible
    /// (`vpn_path_feasible`) is no candidate.
    pub fn vpn_import_snapshot(&self) -> (Option<String>, Option<VpnImports>) {
        if self.deferring() {
            return (None, None);
        }
        let mut out: VpnImports = self
            .vpn_vrfs
            .tables()
            .map(|t| (t.to_string(), HashMap::new()))
            .collect();
        for prefix in self.vpn_adj_rib_in.prefixes() {
            for (table, import) in self.vpn_import_prefix(*prefix) {
                out.entry(table).or_default().insert(*prefix, import);
            }
        }
        (self.owning_routing_table.clone(), Some(out))
    }

    /// What each VRF imports of one customer prefix (absent: nothing):
    /// `vpn_import_snapshot` is it over every prefix (#1892).
    pub fn vpn_import_prefix(&self, prefix: IpNet) -> HashMap<String, VpnImport> {
        // Every copy, with its peer and path id (the deterministic tie order).
        let held: Vec<(&VpnKey<IpNet>, Held<'_>)> = self
            .vpn_adj_rib_in
            .copies_of(prefix)
            .map(|(p, c, r)| (&c.0, (p, c.1, r)))
            .filter(|(_, (_, _, r))| self.vpn_path_feasible(r))
            .collect();
        let paths = held
            .iter()
            .map(|(k, h)| (*k, h.2.route.extended_communities.as_slice(), h));
        let mut out = HashMap::new();
        for (table, routes) in self.vpn_vrfs.import_by_table(paths) {
            let cands = routes.into_iter().map(|(k, h)| (k, *h)).collect();
            let attrs = self.vpn_vrfs.redistributes(table);
            if let Some(best) = self.best_import(cands, attrs) {
                out.insert(table.to_string(), best);
            }
        }
        out
    }

    /// The Site of Origin skips of one customer prefix (`vpn_soo_skipped`).
    fn vpn_soo_prefix(&self, prefix: IpNet) -> HashSet<SooSkip> {
        self.vpn_adj_rib_in
            .copies_of(prefix)
            .flat_map(|(_, c, r)| {
                self.vpn_vrfs
                    .soo_blocked(&r.route.extended_communities)
                    .into_iter()
                    .map(move |(t, soo)| (t.to_string(), c.0 .0, prefix, soo))
            })
            .collect()
    }

    /// What `vpn_push_client` must re-import (#1892): the VRF tables, the
    /// underlay table (where PEs resolve) and, per changed prefix, its
    /// imports and Site of Origin skips. `None` without a consumer (no VRF,
    /// or deferring): tracking goes off, the caller clears its mirror.
    /// Run through `RibGuard::quiet`.
    pub fn vpn_import_drain(&mut self) -> Option<VpnImportDrain> {
        let consumer = !self.deferring() && self.vpn_vrfs.tables().next().is_some();
        let changes = &mut self.vpn_adj_rib_in.changes;
        changes.set_on(consumer);
        let (all, prefixes): (bool, Vec<IpNet>) = match changes.drain() {
            super::Changes::Off => return None,
            super::Changes::All => (true, self.vpn_adj_rib_in.prefixes().copied().collect()),
            super::Changes::Keys(k) => (false, k.into_iter().collect()),
        };
        let entries = prefixes
            .into_iter()
            .map(|p| (p, (self.vpn_import_prefix(p), self.vpn_soo_prefix(p))))
            .collect();
        Some(VpnImportDrain {
            tables: self.vpn_vrfs.tables().map(str::to_string).collect(),
            underlay: self.owning_routing_table.clone(),
            drained: super::Drained { all, entries },
        })
    }

    /// The (table, RD, prefix, Site of Origin) of every held path a VRF
    /// refused for carrying its own Site of Origin (RFC 4364 section 7).
    pub fn vpn_soo_skipped(&self) -> HashSet<SooSkip> {
        self.vpn_adj_rib_in
            .prefixes()
            .flat_map(|p| self.vpn_soo_prefix(*p))
            .collect()
    }

    /// The unicast decision process over one VRF prefix's candidates, then
    /// the multipath ties (`multipath_ties`, RD plays no part). They are
    /// ordered by (RD, peer, path id) and the position is the step-10 path id,
    /// so a full tie always picks the lowest RD, then peer, then path id
    /// (the input comes from `HashMap` iteration, #1133). Only an identical
    /// (PE, labels) pair is collapsed: one PE under two RDs with different
    /// labels stays two next hops.
    fn best_import(
        &self,
        mut cands: Vec<(&VpnKey<IpNet>, Held<'_>)>,
        attrs: bool,
    ) -> Option<VpnImport> {
        let srv6 = |r: &VpnRoute| crate::vpn::srv6::decode(&r.route.unknown, &r.labels);
        // RFC 9252 section 4: an SRv6 path without a usable SID is not eligible.
        cands.retain(|(_, (_, _, r))| srv6(r).is_ok());
        cands.sort_by_key(|(k, (peer, id, _))| (k.0, *peer, *id));
        let scored: Vec<Candidate> = cands
            .iter()
            .zip(0u32..)
            .map(|((_, (_, _, r)), id)| (r.route.clone(), id))
            .collect();
        let i = best_index(&scored, &self.igp)?;
        let best = &scored[i].0;
        best.next_hop?;
        let mut paths: Vec<VpnImportPath> = Vec::new();
        for tie in multipath_ties(&scored, best, &self.igp, usize::MAX) {
            if paths.len() >= self.maximum_paths {
                break;
            }
            // `tie` borrows `scored`; its index maps back to the VPN key.
            let j = scored.iter().position(|(r, _)| std::ptr::eq(r, tie))?;
            let (k, (_, _, r)) = cands[j];
            let path = VpnImportPath {
                pe: r.route.next_hop?,
                labels: r.labels.clone(),
                rd: k.0,
                srv6: srv6(r).ok()?.map(|s| s.sid),
                colors: r.route.steering_colors(),
            };
            // The colours of the better path win for one (PE, labels).
            if !paths
                .iter()
                .any(|p| (p.pe, &p.labels, p.srv6) == (path.pe, &path.labels, path.srv6))
            {
                paths.push(path);
            }
        }
        paths.sort_by(|a, b| (a.pe, &a.labels, a.srv6).cmp(&(b.pe, &b.labels, b.srv6)));
        let attrs = attrs.then(|| Box::new(super::decision::attrs_of(best)));
        Some(VpnImport { paths, attrs })
    }
}
