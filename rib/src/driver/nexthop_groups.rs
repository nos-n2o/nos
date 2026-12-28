//! Pure bookkeeping of the kernel nexthop objects `nos-ribd` owns for one
//! table (#1587): which hop and group ids exist, which slots use which group.
//! No netlink here; `linux.rs` does the I/O and feeds the results back.
//!
//! Ids are `table_id << 20 | seq` (`seq` from 1; hops and groups share the
//! space; freed seqs are reused). Nothing outside `range()` is ever listed or
//! deleted.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::ops::RangeInclusive;

use nos_nexthop::NexthopRecord;
use nos_proto::IpNet;

use crate::rib::Via;

/// Bits of an id below the table id.
const SEQ_BITS: u32 = 20;
const SEQ_MAX: u32 = (1 << SEQ_BITS) - 1;

/// A kernel route slot (prefix, backup), as `linux.rs` calls it.
pub type Slot = (IpNet, bool);

/// What a gateway nexthop object carries: `(gateway, oif, onlink, labels)`.
/// Unlike the route `Key`, it holds the oif and onlink actually sent.
pub type HopKey = (IpAddr, Option<u32>, bool, Vec<u32>);
/// A group's members with their weight (1 = equal cost, UCMP #1783),
/// sorted. Hop objects are shared; only the group differs per weight vector.
pub type Members = Vec<(HopKey, u16)>;
/// What a group is addressed by: the BGP next hops it stands for (#2071,
/// with their colours, `RibEntry.via`; empty: a plain content-addressed group) and its members.
/// A BGP gateway set has a group of its own even when another set resolves
/// to the same hops, so an IGP move of one is one replace of its group.
pub type GroupKey = (Vec<Via>, Members);

/// The ids `ensure` reserved: what `linux.rs` must still create, in order
/// (hops first, the group last).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub group: u32,
    /// `group` was not known: it must be created.
    pub new_group: bool,
    /// Every member id, in `GroupKey` order.
    pub members: Vec<u32>,
    /// The hops to create.
    pub new_hops: Vec<(u32, HopKey)>,
}

/// The labels of a dumped nexthop as a `NextHop` has them: `SRv6` segments
/// are encoded as labels there.
pub fn encap_labels(r: &NexthopRecord) -> Vec<u32> {
    if r.segments.is_empty() {
        r.labels.clone()
    } else {
        nos_proto::srv6_labels(&r.segments)
    }
}

#[derive(Debug)]
pub struct NexthopTable {
    base: u32,
    hops: HashMap<HopKey, u32>,
    groups: HashMap<GroupKey, u32>,
    /// Member ids of each group, for the garbage collection.
    members: HashMap<u32, Vec<u32>>,
    next_seq: u32,
    free: BTreeSet<u32>,
    /// The group each slot's installed route uses.
    slots: HashMap<Slot, u32>,
    refs: HashMap<u32, usize>,
    /// `reset_slots` ran: the slots are the kernel's truth, so unreferenced
    /// objects really are garbage. Before that (a delta before the first
    /// full `apply`) nothing is collected.
    reconciled: bool,
}

impl NexthopTable {
    pub fn new(table_id: u32) -> Self {
        Self {
            base: table_id << SEQ_BITS,
            hops: HashMap::new(),
            groups: HashMap::new(),
            members: HashMap::new(),
            next_seq: 1,
            free: BTreeSet::new(),
            slots: HashMap::new(),
            refs: HashMap::new(),
            reconciled: false,
        }
    }

    /// The group slot `slot`'s installed route uses.
    pub fn slot_gid(&self, slot: &Slot) -> Option<u32> {
        self.slots.get(slot).copied()
    }

    /// The ids this table may list or delete.
    pub fn range(&self) -> RangeInclusive<u32> {
        self.base..=self.base + SEQ_MAX
    }

    fn alloc(&mut self) -> Option<u32> {
        if let Some(seq) = self.free.pop_first() {
            return Some(self.base | seq);
        }
        (self.next_seq <= SEQ_MAX).then(|| {
            self.next_seq += 1;
            self.base | (self.next_seq - 1)
        })
    }

    fn release_id(&mut self, id: u32) {
        self.free.insert(id & SEQ_MAX);
    }

    /// Reserves the ids a group over `key` needs (nothing for what exists).
    /// `None`: out of ids, the caller installs inline. The reservation stays
    /// until `forget` (creation failed) or until the garbage collection.
    pub fn ensure(&mut self, key: &GroupKey) -> Option<Plan> {
        let mut plan = self.reserve_hops(key)?;
        if let Some(id) = self.groups.get(key) {
            plan.group = *id;
        } else {
            let Some(id) = self.alloc() else {
                self.forget(&plan);
                return None;
            };
            self.groups.insert(key.clone(), id);
            self.members.insert(id, plan.members.clone());
            plan.group = id;
            plan.new_group = true;
        }
        Some(plan)
    }

    /// Reserves the hop ids of `key` only (no group): `Plan.group` is 0.
    /// `None`: out of ids, nothing is left reserved.
    pub fn reserve_hops(&mut self, key: &GroupKey) -> Option<Plan> {
        let mut plan = Plan::default();
        for (hop, _) in &key.1 {
            let id = if let Some(id) = self.hops.get(hop) {
                *id
            } else if let Some(id) = self.alloc() {
                self.hops.insert(hop.clone(), id);
                plan.new_hops.push((id, hop.clone()));
                id
            } else {
                self.forget(&plan);
                return None;
            };
            plan.members.push(id);
        }
        Some(plan)
    }

    /// The members of `plan` with the weights of `key` (same order), as a
    /// kernel group wants them.
    pub fn weighted(plan: &Plan, key: &GroupKey) -> Vec<(u32, u16)> {
        plan.members
            .iter()
            .zip(&key.1)
            .map(|(m, (_, w))| (*m, *w))
            .collect()
    }

    /// Group `gid` now has the members of `key` (the kernel replaced it in
    /// place, #1588): the key map follows, the slots keep their group.
    pub fn repoint(&mut self, gid: u32, key: GroupKey, members: Vec<u32>) {
        self.groups.retain(|_, id| *id != gid);
        self.groups.insert(key, gid);
        self.members.insert(gid, members);
    }

    /// The groups a batch may replace in place instead of moving each of
    /// their slots (#1588). `want` holds every touched slot that now uses a
    /// group, with the group key it wants (`None`: leaves group form or
    /// cannot say). A group is repointed to `K'` when every slot using it is
    /// in `want` (an untouched user would be moved too), all want the same
    /// `K'` (2+ hops or a BGP gateway set's, not the current key), and no
    /// other live or already chosen group has `K'` (the key map stays
    /// injective).
    pub fn plan_repoints(&self, want: &HashMap<Slot, Option<GroupKey>>) -> Vec<(u32, GroupKey)> {
        let mut by_group: HashMap<u32, (usize, Option<&Option<GroupKey>>, bool)> = HashMap::new();
        for (slot, k) in want {
            let Some(g) = self.slots.get(slot) else {
                continue;
            };
            let e = by_group.entry(*g).or_insert((0, None, true));
            e.0 += 1;
            match e.1 {
                None => e.1 = Some(k),
                Some(first) => e.2 &= first == k,
            }
        }
        let mut claimed: HashSet<GroupKey> = HashSet::new();
        let mut out: Vec<(u32, GroupKey)> = by_group
            .into_iter()
            .filter_map(|(g, (n, k, same))| {
                let k = k?.as_ref()?;
                (same && n == self.refs.get(&g).copied().unwrap_or(0)).then_some((g, k))
            })
            .filter(|(g, k)| {
                (k.1.len() >= 2 || !k.0.is_empty())
                    && !self.groups.contains_key(*k)
                    && self.members.contains_key(g)
            })
            .map(|(g, k)| (g, k.clone()))
            .collect();
        out.sort_by_key(|(g, _)| *g);
        out.retain(|(_, k)| claimed.insert(k.clone()));
        out
    }

    /// The groups every route of which `gone` removes (#2071): deleting one
    /// takes all its routes in one request. Groups also kept by routes the
    /// shadow does not hold (the startup hold) are not among them.
    pub fn plan_deletes(&self, gone: &[Slot]) -> Vec<u32> {
        if !self.reconciled {
            return Vec::new();
        }
        let mut n: HashMap<u32, usize> = HashMap::new();
        for s in gone {
            if let Some(g) = self.slots.get(s) {
                *n.entry(*g).or_default() += 1;
            }
        }
        let mut out: Vec<u32> = n
            .into_iter()
            .filter(|(g, c)| self.refs.get(g) == Some(c))
            .map(|(g, _)| g)
            .collect();
        out.sort_unstable();
        out
    }

    /// Group `gid` is gone from the kernel: its id is free and its key is
    /// unknown again. Its hops stay (the next collection takes the unused).
    pub fn forget_group(&mut self, gid: u32) {
        self.groups.retain(|_, id| *id != gid);
        self.members.remove(&gid);
        self.release_id(gid);
    }

    /// Undoes `ensure`'s reservations (the kernel refused the creation).
    pub fn forget(&mut self, plan: &Plan) {
        for (id, hop) in &plan.new_hops {
            self.hops.remove(hop);
            self.release_id(*id);
        }
        if plan.new_group {
            self.forget_group(plan.group);
        }
    }

    /// Slot `slot`'s installed route now uses group `gid` (none: inline or
    /// gone).
    pub fn set_slot(&mut self, slot: Slot, gid: Option<u32>) {
        let old = match gid {
            Some(g) => self.slots.insert(slot, g),
            None => self.slots.remove(&slot),
        };
        if old == gid {
            return;
        }
        if let Some(o) = old
            && let Some(n) = self.refs.get_mut(&o)
        {
            *n -= 1;
            if *n == 0 {
                self.refs.remove(&o);
            }
        }
        if let Some(g) = gid {
            *self.refs.entry(g).or_default() += 1;
        }
    }

    /// Replaces every slot's group at once; `extra` are groups kept alive by
    /// routes the shadow does not hold (stale routes kept by the startup
    /// hold, #654).
    pub fn reset_slots(&mut self, slots: HashMap<Slot, u32>, extra: impl IntoIterator<Item = u32>) {
        self.refs.clear();
        for g in slots.values().copied().chain(extra) {
            *self.refs.entry(g).or_default() += 1;
        }
        self.slots = slots;
        self.reconciled = true;
    }

    /// Takes the objects nothing uses: groups first, then the hops no
    /// remaining group has. The caller deletes them in that order.
    pub fn take_unreferenced(&mut self) -> (Vec<u32>, Vec<u32>) {
        if !self.reconciled {
            return (vec![], vec![]);
        }
        let mut groups: Vec<u32> = self
            .groups
            .values()
            .copied()
            .filter(|g| !self.refs.contains_key(g))
            .collect();
        groups.sort_unstable();
        for g in &groups {
            self.members.remove(g);
            self.release_id(*g);
        }
        self.groups.retain(|_, id| !groups.contains(id));
        let used: HashSet<u32> = self.members.values().flatten().copied().collect();
        let mut hops: Vec<u32> = self
            .hops
            .values()
            .copied()
            .filter(|h| !used.contains(h))
            .collect();
        hops.sort_unstable();
        for h in &hops {
            self.release_id(*h);
        }
        self.hops.retain(|_, id| used.contains(id));
        (groups, hops)
    }

    /// Rebuilds the hop and group maps from a kernel dump, so a restarted
    /// `nos-ribd` adopts its own objects instead of recreating them. Slots
    /// and refs are left to `reset_slots`.
    pub fn seed(&mut self, records: &[NexthopRecord]) {
        let range = self.range();
        let mut hop_of: HashMap<u32, HopKey> = HashMap::new();
        for r in records.iter().filter(|r| range.contains(&r.id)) {
            if let (Some(gw), false) = (r.gateway, r.fdb) {
                hop_of.insert(r.id, (gw, r.oif, r.onlink, encap_labels(r)));
            }
        }
        self.hops = hop_of.iter().map(|(id, h)| (h.clone(), *id)).collect();
        // The kernel keeps no BGP gateway set: the known ones stay (#2071).
        let mut vias: HashMap<u32, Vec<Via>> = self
            .groups
            .drain()
            .map(|((via, _), id)| (id, via))
            .collect();
        self.members.clear();
        let mut max = 0;
        for r in records.iter().filter(|r| range.contains(&r.id)) {
            max = max.max(r.id & SEQ_MAX);
            let Some(group) = &r.group else { continue };
            let ids: Vec<u32> = group.iter().map(|(id, _)| *id).collect();
            let mut key: Option<Members> = group
                .iter()
                .map(|(i, w)| Some((hop_of.get(i)?.clone(), *w)))
                .collect();
            if let Some(k) = key.as_mut() {
                // Same order as `key`'s sort; members follow it.
                let mut paired: Vec<_> = k.drain(..).zip(ids).collect();
                paired.sort();
                let (k2, ids2): (Vec<_>, Vec<_>) = paired.into_iter().unzip();
                // ponytail: after a restart no set is known, so an adopted
                // group is content-addressed until its first repoint gives it
                // its key back; two adopted sets of equal content share one
                // map slot (the other still serves its routes, #2071).
                let via = vias.remove(&r.id).unwrap_or_default();
                self.groups.insert((via, k2), r.id);
                self.members.insert(r.id, ids2);
            }
        }
        self.next_seq = max + 1;
        let used: HashSet<u32> = records
            .iter()
            .filter(|r| range.contains(&r.id))
            .map(|r| r.id & SEQ_MAX)
            .collect();
        self.free = (1..=max).filter(|s| !used.contains(s)).collect();
    }

    /// The group an installed route (id `gid`) belongs to, for a log line.
    #[cfg(test)]
    fn group_len(&self, gid: u32) -> usize {
        self.members.get(&gid).map_or(0, Vec::len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table() -> NexthopTable {
        NexthopTable {
            reconciled: true,
            ..NexthopTable::new(100)
        }
    }

    #[test]
    fn nothing_is_collected_before_the_first_reconcile() {
        let mut t = NexthopTable::new(100);
        t.ensure(&key(&[hop("10.0.0.1", 2)])).unwrap();
        assert_eq!(t.take_unreferenced(), (vec![], vec![]));
    }

    fn hop(gw: &str, oif: u32) -> HopKey {
        (gw.parse().unwrap(), Some(oif), false, vec![])
    }
    fn key(hops: &[HopKey]) -> GroupKey {
        let mut k: Members = hops.iter().map(|h| (h.clone(), 1)).collect();
        k.sort();
        (Vec::new(), k)
    }
    fn slot(p: &str) -> Slot {
        (p.parse().unwrap(), false)
    }

    #[test]
    fn ids_live_in_the_tables_range() {
        let mut t = table();
        let p = t
            .ensure(&key(&[hop("10.0.0.1", 2), hop("10.0.0.2", 3)]))
            .unwrap();
        assert!(p.new_group);
        assert_eq!(p.new_hops.len(), 2);
        for id in p.members.iter().chain([&p.group]) {
            assert!(t.range().contains(id));
            assert_eq!(id >> SEQ_BITS, 100);
        }
        assert_eq!(*t.range().start(), 100 << 20);
        assert_eq!(t.group_len(p.group), 2);
    }

    /// #1783: two weight vectors over the same hops are two groups sharing
    /// the hop objects; `weighted` pairs each member with its weight.
    #[test]
    fn weights_make_distinct_groups_over_shared_hops() {
        let mut t = table();
        let (a, b) = (hop("10.0.0.1", 2), hop("10.0.0.2", 3));
        let equal = key(&[a.clone(), b.clone()]);
        let mut weighted = vec![(a, 1), (b, 3)];
        weighted.sort();
        let weighted: GroupKey = (Vec::new(), weighted);
        let p1 = t.ensure(&equal).unwrap();
        let p2 = t.ensure(&weighted).unwrap();
        assert_ne!(p1.group, p2.group);
        assert!(p2.new_group && p2.new_hops.is_empty());
        assert_eq!(p1.members, p2.members);
        assert_eq!(
            NexthopTable::weighted(&p2, &weighted),
            vec![(p2.members[0], 1), (p2.members[1], 3)]
        );
    }

    #[test]
    fn the_same_hop_set_shares_one_group_and_hops_are_shared() {
        let mut t = table();
        let a = hop("10.0.0.1", 2);
        let b = hop("10.0.0.2", 3);
        let c = hop("10.0.0.3", 4);
        let p1 = t.ensure(&key(&[a.clone(), b.clone()])).unwrap();
        let p2 = t.ensure(&key(&[b.clone(), a.clone()])).unwrap();
        assert!(!p2.new_group && p2.new_hops.is_empty());
        assert_eq!(p1.group, p2.group);
        let p3 = t.ensure(&key(&[a, c])).unwrap();
        assert!(p3.new_group);
        assert_eq!(p3.new_hops.len(), 1);
        assert_ne!(p3.group, p1.group);
    }

    #[test]
    fn a_label_stack_makes_another_hop() {
        let mut t = table();
        let plain = hop("10.0.0.1", 2);
        let mut labelled = plain.clone();
        labelled.3 = vec![100];
        let other = hop("10.0.0.2", 3);
        let p1 = t.ensure(&key(&[plain, other.clone()])).unwrap();
        let p2 = t.ensure(&key(&[labelled, other])).unwrap();
        assert_ne!(p1.group, p2.group);
        assert_eq!(p2.new_hops.len(), 1);
    }

    #[test]
    fn refcounts_hold_a_group_until_its_last_slot_goes() {
        let mut t = table();
        let p = t
            .ensure(&key(&[hop("10.0.0.1", 2), hop("10.0.0.2", 3)]))
            .unwrap();
        t.set_slot(slot("10.1.0.0/16"), Some(p.group));
        t.set_slot(slot("10.2.0.0/16"), Some(p.group));
        assert_eq!(t.take_unreferenced(), (vec![], vec![]));
        t.set_slot(slot("10.1.0.0/16"), None);
        assert_eq!(t.take_unreferenced(), (vec![], vec![]));
        // Moving a slot between groups releases the old one.
        let q = t
            .ensure(&key(&[hop("10.0.0.1", 2), hop("10.0.0.9", 3)]))
            .unwrap();
        t.set_slot(slot("10.2.0.0/16"), Some(q.group));
        let (groups, hops) = t.take_unreferenced();
        assert_eq!(groups, vec![p.group]);
        // 10.0.0.2 is used by no remaining group; 10.0.0.1 still is.
        assert_eq!(hops, vec![p.members[1]]);
    }

    #[test]
    fn collection_lists_groups_before_hops_and_reuses_ids() {
        let mut t = table();
        let p = t
            .ensure(&key(&[hop("10.0.0.1", 2), hop("10.0.0.2", 3)]))
            .unwrap();
        let (groups, hops) = t.take_unreferenced();
        assert_eq!(groups, vec![p.group]);
        assert_eq!(hops.len(), 2);
        // Freed ids come back, smallest first.
        let again = t.ensure(&key(&[hop("10.0.0.5", 2)])).unwrap();
        assert_eq!(again.new_hops[0].0 & SEQ_MAX, 1);
    }

    #[test]
    fn forget_gives_a_failed_creation_back() {
        let mut t = table();
        let k = key(&[hop("10.0.0.1", 2), hop("10.0.0.2", 3)]);
        let p = t.ensure(&k).unwrap();
        t.forget(&p);
        assert_eq!(t.take_unreferenced(), (vec![], vec![]));
        let p2 = t.ensure(&k).unwrap();
        assert!(p2.new_group && p2.new_hops.len() == 2);
    }

    #[test]
    fn running_out_of_ids_is_none_and_leaves_nothing_behind() {
        let mut t = table();
        t.next_seq = SEQ_MAX; // one id left
        assert!(t
            .ensure(&key(&[hop("10.0.0.1", 2), hop("10.0.0.2", 3)]))
            .is_none());
        assert!(t.hops.is_empty() && t.groups.is_empty());
        // The id the rollback freed is back in the pool.
        assert_eq!(t.free.len(), 1);
    }

    #[test]
    #[allow(clippy::many_single_char_names, reason = "a, b: two hops")]
    fn seed_adopts_the_kernels_objects() {
        let mut t = table();
        let a = hop("10.0.0.1", 2);
        let b = hop("10.0.0.2", 3);
        let id = |n: u32| (100 << SEQ_BITS) | n;
        let rec = |n, h: &HopKey| NexthopRecord {
            id: id(n),
            gateway: Some(h.0),
            oif: h.1,
            onlink: h.2,
            labels: h.3.clone(),
            ..Default::default()
        };
        let records = vec![
            rec(1, &a),
            rec(2, &b),
            NexthopRecord {
                id: id(5),
                group: Some(vec![(id(2), 1), (id(1), 1)]),
                ..Default::default()
            },
        ];
        t.seed(&records);
        let p = t.ensure(&key(&[a.clone(), b.clone()])).unwrap();
        assert!(!p.new_group && p.new_hops.is_empty());
        assert_eq!(p.group, id(5));
        // Members follow the key's sort order.
        assert_eq!(p.members, vec![id(1), id(2)]);
        // Seqs 3 and 4 are free, the next fresh one is 6.
        let n = t.ensure(&key(&[hop("10.0.0.7", 2)])).unwrap();
        assert_eq!(n.new_hops[0].0, id(3));
        t.reset_slots(HashMap::from([(slot("10.1.0.0/16"), id(5))]), []);
        assert_eq!(t.take_unreferenced().0, vec![n.group]);
    }

    #[test]
    fn stale_routes_keep_their_group() {
        let mut t = table();
        let p = t
            .ensure(&key(&[hop("10.0.0.1", 2), hop("10.0.0.2", 3)]))
            .unwrap();
        t.reset_slots(HashMap::new(), [p.group]);
        assert_eq!(t.take_unreferenced(), (vec![], vec![]));
        t.reset_slots(HashMap::new(), []);
        assert_eq!(t.take_unreferenced().0, vec![p.group]);
    }

    #[test]
    #[allow(
        clippy::many_single_char_names,
        clippy::similar_names,
        reason = "hops a..d and their keys"
    )]
    fn repoint_planning() {
        let mut t = table();
        let (a, b, c) = (hop("10.0.0.1", 2), hop("10.0.0.2", 3), hop("10.0.0.3", 4));
        let k_ab = key(&[a.clone(), b.clone()]);
        let k_ac = key(&[a.clone(), c.clone()]);
        let p = t.ensure(&k_ab).unwrap();
        let n = 1000;
        let slots: Vec<Slot> = (0..n)
            .map(|i| slot(&format!("10.{}.{}.0/24", i / 256, i % 256)))
            .collect();
        for s in &slots {
            t.set_slot(*s, Some(p.group));
        }
        let all = |k: Option<GroupKey>| -> HashMap<Slot, Option<GroupKey>> {
            slots.iter().map(|s| (*s, k.clone())).collect()
        };
        // 1000 slots, one group: one request instead of 1000 route replaces.
        assert_eq!(
            t.plan_repoints(&all(Some(k_ac.clone()))),
            vec![(p.group, k_ac.clone())]
        );
        // An untouched user, a single hop, no key, the current key: no.
        let mut part = all(Some(k_ac.clone()));
        part.remove(&slots[0]);
        assert_eq!(t.plan_repoints(&part), vec![]);
        assert_eq!(
            t.plan_repoints(&all(Some(key(std::slice::from_ref(&a))))),
            vec![]
        );
        assert_eq!(t.plan_repoints(&all(None)), vec![]);
        assert_eq!(t.plan_repoints(&all(Some(k_ab.clone()))), vec![]);
        // Users disagree.
        let mut mixed = all(Some(k_ac.clone()));
        mixed.insert(slots[0], Some(key(&[b.clone(), c.clone()])));
        assert_eq!(t.plan_repoints(&mixed), vec![]);
        // K' is another live group.
        let q = t.ensure(&k_ac).unwrap();
        assert_eq!(t.plan_repoints(&all(Some(k_ac.clone()))), vec![]);
        t.set_slot(slot("11.0.0.0/8"), Some(q.group));
        // Commit: the key map follows, the old key is free again.
        t.repoint(p.group, k_ac.clone(), vec![p.members[0], q.members[1]]);
        assert_eq!(t.ensure(&k_ac).unwrap().group, p.group);
    }

    #[test]
    #[allow(clippy::many_single_char_names, reason = "hops a..d")]
    fn two_groups_never_repoint_to_one_key() {
        let mut t = table();
        let (a, b, c, d) = (
            hop("10.0.0.1", 2),
            hop("10.0.0.2", 3),
            hop("10.0.0.3", 4),
            hop("10.0.0.4", 5),
        );
        let g1 = t.ensure(&key(&[a.clone(), b.clone()])).unwrap().group;
        let g2 = t.ensure(&key(&[a.clone(), d.clone()])).unwrap().group;
        t.set_slot(slot("10.1.0.0/16"), Some(g1));
        t.set_slot(slot("10.2.0.0/16"), Some(g2));
        let k = key(&[a, c]);
        let want = HashMap::from([
            (slot("10.1.0.0/16"), Some(k.clone())),
            (slot("10.2.0.0/16"), Some(k)),
        ]);
        assert_eq!(t.plan_repoints(&want).len(), 1);
    }

    /// #2071: two BGP gateway sets over the same hops are two groups (hops
    /// shared), so one set's IGP move is one replace of its own group, a
    /// one-member group included.
    #[test]
    fn a_bgp_gateway_set_has_its_own_group_and_moves_alone() {
        let mut t = table();
        let (a, b) = (hop("10.0.0.1", 2), hop("10.0.0.2", 3));
        let via =
            |g: &str, h: &[HopKey]| -> GroupKey { (vec![(g.parse().unwrap(), vec![])], key(h).1) };
        let g1 = t
            .ensure(&via("203.0.113.1", std::slice::from_ref(&a)))
            .unwrap();
        let g2 = t
            .ensure(&via("203.0.113.2", std::slice::from_ref(&a)))
            .unwrap();
        assert_ne!(g1.group, g2.group);
        assert!(g2.new_hops.is_empty(), "the hop object is shared");
        let slots: Vec<Slot> = (0..100).map(|i| slot(&format!("10.1.{i}.0/24"))).collect();
        for s in &slots {
            t.set_slot(*s, Some(g1.group));
        }
        t.set_slot(slot("10.2.0.0/16"), Some(g2.group));
        let moved = via("203.0.113.1", std::slice::from_ref(&b));
        let want: HashMap<Slot, Option<GroupKey>> =
            slots.iter().map(|s| (*s, Some(moved.clone()))).collect();
        assert_eq!(t.plan_repoints(&want), vec![(g1.group, moved)]);
        // Labelled and coloured (#2059): the key moves as well.
        let mut stack = b.clone();
        stack.3 = vec![18004];
        let mut steered = via("203.0.113.1", &[stack]);
        steered.0[0].1 = vec![nos_proto::SrColor { color: 100, co: 0 }];
        let want: HashMap<Slot, Option<GroupKey>> =
            slots.iter().map(|s| (*s, Some(steered.clone()))).collect();
        assert_eq!(t.plan_repoints(&want), vec![(g1.group, steered)]);
        // A plain one-hop key never repoints (it is inline).
        let plain: HashMap<Slot, Option<GroupKey>> = slots
            .iter()
            .map(|s| (*s, Some(key(std::slice::from_ref(&b)))))
            .collect();
        assert_eq!(t.plan_repoints(&plain), vec![]);
    }

    /// #2071: each full reconcile seeds from a dump, which carries no BGP
    /// gateway set. The sets already known stay, so an unchanged table plans
    /// no replace (seen in `next-hop-reachability`: one per tick).
    #[test]
    fn a_seed_keeps_the_known_gateway_sets() {
        let mut t = table();
        let a = hop("10.0.0.1", 2);
        let via = |g: &str| -> GroupKey {
            let members = key(std::slice::from_ref(&a)).1;
            (vec![(g.parse().unwrap(), vec![])], members)
        };
        let (k1, k2) = (via("203.0.113.1"), via("203.0.113.2"));
        let (g1, g2) = (t.ensure(&k1).unwrap(), t.ensure(&k2).unwrap());
        let group = |id: u32| NexthopRecord {
            id,
            group: Some(vec![(g1.members[0], 1)]),
            ..Default::default()
        };
        let records = [
            NexthopRecord {
                id: g1.members[0],
                gateway: Some(a.0),
                oif: a.1,
                ..Default::default()
            },
            group(g1.group),
            group(g2.group),
        ];
        t.seed(&records);
        let (s1, s2) = (slot("10.1.0.0/16"), slot("10.2.0.0/16"));
        t.reset_slots(HashMap::from([(s1, g1.group), (s2, g2.group)]), []);
        let want = HashMap::from([(s1, Some(k1)), (s2, Some(k2))]);
        assert_eq!(t.plan_repoints(&want), vec![]);
    }

    /// #2071 (`ospfv3-spf-ecmp`): one batch removes the last route of a group
    /// and adds another over the same hops. The deleted id is dead: the new
    /// route gets a group to create, over the hop objects that still exist.
    #[test]
    fn a_deleted_group_is_not_handed_out_again_in_the_same_batch() {
        let mut t = table();
        let ab = key(&[hop("10.0.0.1", 2), hop("10.0.0.2", 3)]);
        let ac = key(&[hop("10.0.0.1", 2), hop("10.0.0.3", 4)]);
        let (old, other) = (t.ensure(&ab).unwrap(), t.ensure(&ac).unwrap());
        let (s1, s2) = (slot("10.1.0.0/16"), slot("10.2.0.0/16"));
        t.reset_slots(HashMap::from([(s1, old.group), (s2, other.group)]), []);
        // A move onto the doomed group's hops is no repoint: that key is live.
        let want = HashMap::from([(s1, None), (s2, Some(ab.clone()))]);
        assert_eq!(t.plan_repoints(&want), vec![]);
        assert_eq!(t.plan_deletes(&[s1]), vec![old.group]);
        t.forget_group(old.group);
        t.set_slot(s1, None);

        let new = t.ensure(&ab).unwrap();
        assert!(new.new_group, "the kernel no longer has {}", old.group);
        assert_eq!((new.members, new.new_hops), (old.members, vec![]));
        // Both routes use it; only the emptied group and its hop are garbage.
        t.set_slot(slot("10.3.0.0/16"), Some(new.group));
        t.set_slot(s2, Some(new.group));
        assert_eq!(
            t.take_unreferenced(),
            (vec![other.group], vec![other.members[1]])
        );
    }

    /// #2071: a group whose every route goes is deleted in one request; one
    /// still used by another route, or before the first reconcile, is not.
    #[test]
    fn a_group_is_deleted_only_with_all_its_routes() {
        let mut t = table();
        let p = t
            .ensure(&key(&[hop("10.0.0.1", 2), hop("10.0.0.2", 3)]))
            .unwrap();
        let (s1, s2) = (slot("10.1.0.0/16"), slot("10.2.0.0/16"));
        t.set_slot(s1, Some(p.group));
        t.set_slot(s2, Some(p.group));
        assert_eq!(t.plan_deletes(&[s1]), [] as [u32; 0]);
        assert_eq!(t.plan_deletes(&[s1, s2]), vec![p.group]);
        t.reconciled = false;
        assert_eq!(t.plan_deletes(&[s1, s2]), [] as [u32; 0]);
    }

    #[test]
    fn foreign_ids_are_ignored_by_seed() {
        let mut t = table();
        t.seed(&[NexthopRecord {
            id: 7,
            gateway: Some("10.0.0.1".parse().unwrap()),
            ..Default::default()
        }]);
        assert!(t.hops.is_empty());
    }
}
