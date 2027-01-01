use std::collections::HashMap;
use std::io::{self, Write as _};
use std::path::Path;

use fs2::FileExt as _;
use nos_proto::LabelKey;
use serde::{Deserialize, Serialize};
use tracing::{debug, error, info, trace, warn};

/// Linux reserves 0 (unspec), 253 (default), 254 (main), 255 (local).
pub const MIN_TABLE_ID: u32 = 100;
pub const MAX_TABLE_ID: u32 = 252;
/// Allocated VPN labels start here: below it are the reserved labels (0-15)
/// and room for operator-chosen static ones.
pub const LABEL_BASE: u32 = 1000;
/// The largest 20-bit MPLS label.
pub const MAX_LABEL: u32 = 1_048_575;

#[derive(Debug, Default, Serialize, Deserialize)]
struct Registry {
    #[serde(default)]
    by_name: HashMap<String, u32>,
    /// Per-VRF VPN label (#580), allocated like the table ids, never freed.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    labels: HashMap<String, u32>,
    /// Per BGP instance, the label of each labeled-unicast prefix (#1819,
    /// never freed) and VPN next hop (#2072) it re-advertises, by `key_text`.
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    bgp_labels: HashMap<String, std::collections::BTreeMap<String, u32>>,
    /// Where the search of the next `bgp_labels` one starts.
    #[serde(default)]
    bgp_label_next: u32,
}

/// First label of the BGP range (#1819, #2072): clear of the VRF labels
/// (from `LABEL_BASE`) and of the default SRGB (16000-23999).
pub const BGP_LABEL_BASE: u32 = 100_000;

/// Returns the persisted kernel table id for `table_name`, allocating
/// (smallest unused id in `MIN_TABLE_ID..=MAX_TABLE_ID`) and persisting a
/// fresh one on first use. Reused verbatim on every later call for the same
/// name — including across a full process restart, since it's read from
/// disk, not recomputed — so a crash/restart reuses the same VRF name. This
/// is purely `nos-ribd`'s own private persistence: no other process ever
/// reads this file (see `LinuxRibDriver::vrf_name`/`RibRequest::GetVrfName`
/// for how other daemons learn the resulting name instead).
///
/// Takes an exclusive lock on a `.lock` sibling file for the whole
/// read-allocate-write sequence: multiple `nos-ribd` instances (one per
/// table) share this one file, and the first-diff-is-authoritative watchdog
/// sync (root `CLAUDE.md`) can spawn several of them at once, so without
/// locking two instances could both compute the same "smallest free id" and
/// collide.
pub fn ensure_table_id(path: &Path, table_name: &str) -> io::Result<u32> {
    locked(path, table_name, |reg| {
        if let Some(&id) = reg.by_name.get(table_name) {
            trace!(table = %table_name, table_id = id, "reusing allocated table id");
            return Ok(id);
        }
        let used: std::collections::HashSet<u32> = reg.by_name.values().copied().collect();
        let id = (MIN_TABLE_ID..=MAX_TABLE_ID)
            .find(|id| !used.contains(id))
            .ok_or_else(|| {
                error!(
                    table = %table_name,
                    min = MIN_TABLE_ID,
                    max = MAX_TABLE_ID,
                    "table id range exhausted, cannot allocate"
                );
                io::Error::other(format!(
                    "table id range ({MIN_TABLE_ID}..={MAX_TABLE_ID}) exhausted"
                ))
            })?;
        reg.by_name.insert(table_name.to_string(), id);
        save(path, reg)?;
        info!(table = %table_name, table_id = id, "allocated new kernel routing table id");
        Ok(id)
    })
}

/// Runs `f` over the loaded registry under the exclusive `.lock` (see
/// `ensure_table_id`); `f` saves what it changed.
fn locked<T>(
    path: &Path,
    table_name: &str,
    f: impl FnOnce(&mut Registry) -> io::Result<T>,
) -> io::Result<T> {
    if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir)?;
    }
    let lock_file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(lock_path(path))?;
    lock_file.lock_exclusive()?;
    let result = load(path).and_then(|mut reg| f(&mut reg));
    if let Err(e) = fs2::FileExt::unlock(&lock_file) {
        warn!(table = %table_name, error = %e, "failed to unlock table-id registry lock file");
    }
    result
}

/// The persisted VPN label of `table_name`, allocating the smallest label of
/// `LABEL_BASE..=MAX_LABEL` that no other table holds and that is not in
/// `reserved` (every explicit `vpn.label` and binding SID of the config) on first use, under
/// the same lock and in the same file as the table ids. A persisted label
/// that has since become someone's explicit one is replaced. Never freed, so
/// re-adding `vpn` gets the same label back.
pub fn ensure_label<S: std::hash::BuildHasher>(
    path: &Path,
    table_name: &str,
    reserved: &std::collections::HashSet<u32, S>,
) -> io::Result<u32> {
    locked(path, table_name, |reg| {
        if let Some(&l) = reg.labels.get(table_name).filter(|l| !reserved.contains(l)) {
            return Ok(l);
        }
        let used: std::collections::HashSet<u32> = reg
            .labels
            .iter()
            .filter(|(t, _)| t.as_str() != table_name)
            .map(|(_, &l)| l)
            .collect();
        let label = (LABEL_BASE..=MAX_LABEL)
            .find(|l| !used.contains(l) && !reserved.contains(l))
            .ok_or_else(|| io::Error::other("vpn label range exhausted"))?;
        reg.labels.insert(table_name.to_string(), label);
        save(path, reg)?;
        info!(table = %table_name, label, "vpn label allocated");
        Ok(label)
    })
}

/// The registry's spelling of a label key: the prefix (as before #2072), or
/// `nh <next hop> <label>/<label>..`.
fn key_text(k: &LabelKey) -> String {
    match k {
        LabelKey::Prefix(p) => p.to_string(),
        LabelKey::NextHop(nh, labels) => {
            let labels: Vec<String> = labels.iter().map(u32::to_string).collect();
            format!("{NEXT_HOP_KEY}{nh} {}", labels.join("/"))
        }
    }
}

/// What starts the key of a VPN next hop's label.
const NEXT_HOP_KEY: &str = "nh ";

/// The persisted label of each of `keys` for BGP `instance` (#1819, #2072),
/// under the registry lock. A new key takes the next free label after the
/// last one given, round the range from `BGP_LABEL_BASE`: a released label is
/// not given again at once, a neighbour may still send to it. A label in
/// `reserved` is never given, and one that became reserved is replaced.
pub fn ensure_bgp_labels<S: std::hash::BuildHasher>(
    path: &Path,
    instance: &str,
    keys: &[LabelKey],
    reserved: &std::collections::HashSet<u32, S>,
) -> io::Result<Vec<u32>> {
    locked(path, instance, |reg| {
        let mut used: std::collections::HashSet<u32> = reg
            .bgp_labels
            .values()
            .flat_map(|m| m.values().copied())
            .chain(reg.labels.values().copied())
            .chain(reserved.iter().copied())
            .collect();
        let mut changed = false;
        let mut out = Vec::with_capacity(keys.len());
        let mine = reg.bgp_labels.entry(instance.to_string()).or_default();
        for k in keys {
            let text = key_text(k);
            if let Some(&l) = mine.get(&text).filter(|l| !reserved.contains(l)) {
                out.push(l);
                continue;
            }
            let start = reg.bgp_label_next.max(BGP_LABEL_BASE);
            let label = (start..=MAX_LABEL)
                .chain(BGP_LABEL_BASE..start)
                .find(|l| !used.contains(l))
                .ok_or_else(|| io::Error::other("bgp label range exhausted"))?;
            used.insert(label);
            info!(instance = %instance, key = %text, label, "bgp label allocated");
            mine.insert(text, label);
            reg.bgp_label_next = label + 1;
            out.push(label);
            changed = true;
        }
        if changed {
            save(path, reg)?;
        }
        Ok(out)
    })
}

/// Releases every VPN next hop label of BGP `instance` that is not in `keep`
/// (#2072); a prefix's label stays for good.
pub fn release_bgp_labels<S: std::hash::BuildHasher>(
    path: &Path,
    instance: &str,
    keep: &std::collections::HashSet<u32, S>,
) -> io::Result<()> {
    let goes = |k: &str, l: &u32| k.starts_with(NEXT_HOP_KEY) && !keep.contains(l);
    // Without the lock first: nearly every push releases nothing.
    let idle = |reg: &Registry| {
        reg.bgp_labels
            .get(instance)
            .is_none_or(|m| !m.iter().any(|(k, l)| goes(k, l)))
    };
    if idle(&load(path)?) {
        return Ok(());
    }
    locked(path, instance, |reg| {
        if let Some(mine) = reg.bgp_labels.get_mut(instance) {
            mine.retain(|k, l| !goes(k, l));
        }
        save(path, reg)
    })
}

/// Read-only, no lock needed — atomic renames (see `save`) mean a reader
/// never observes a torn write. `None` if this table has never had
/// `ensure_table_id` succeed. Backs `teardown` and `vrf_name`.
pub fn lookup_table_id(path: &Path, table_name: &str) -> Option<u32> {
    load(path).ok()?.by_name.get(table_name).copied()
}

pub fn vrf_ifname(table_id: u32) -> String {
    format!("vrf{table_id}")
}

fn lock_path(path: &Path) -> std::path::PathBuf {
    path.with_extension("lock")
}

fn load(path: &Path) -> io::Result<Registry> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(serde_norway::from_slice(&bytes).unwrap_or_else(|e| {
            warn!(
                path = %path.display(),
                error = %e,
                "failed to parse table-id registry, starting from an empty registry"
            );
            Registry::default()
        })),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Registry::default()),
        Err(e) => Err(e),
    }
}

/// Same atomic-write pattern as `config::persistence::save_to_disk`: a temp
/// file in the same directory (guaranteeing the same filesystem, so the
/// final rename is atomic), then renamed over `path`.
fn save(path: &Path, reg: &Registry) -> io::Result<()> {
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty());
    let yaml = serde_norway::to_string(reg).expect("Registry serialization cannot fail");

    let mut tmp = match dir {
        Some(dir) => tempfile::NamedTempFile::new_in(dir),
        None => tempfile::NamedTempFile::new(),
    }?;
    tmp.write_all(yaml.as_bytes())?;
    tmp.persist(path).map_err(|e| e.error)?;
    debug!(path = %path.display(), entries = reg.by_name.len(), "persisted table-id registry");
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::thread;

    use super::*;

    #[test]
    fn bgp_labels_are_stable_per_key_and_clear_of_reserved_ones() {
        use std::collections::HashSet;
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("table-ids.yaml");
        let vpn = ensure_label(&path, "rt1", &HashSet::new()).unwrap();
        let p = |s: &str| LabelKey::Prefix(s.parse().unwrap());
        let get = |i: &str, k: &[LabelKey], r: &[u32]| {
            ensure_bgp_labels(&path, i, k, &r.iter().copied().collect::<HashSet<_>>()).unwrap()
        };
        let a = get("r1", &[p("10.0.0.0/8"), p("2001:db8::/32")], &[]);
        assert_eq!(a, [BGP_LABEL_BASE, BGP_LABEL_BASE + 1]);
        assert!(!a.contains(&vpn));
        let b = get("r1", &[p("2001:db8::/32"), p("10.9.0.0/16")], &[]);
        assert_eq!(b, [BGP_LABEL_BASE + 1, BGP_LABEL_BASE + 2]);
        // An explicit label or an SRGB is stepped over, for another instance too.
        let c = get("r2", &[p("10.0.0.0/8")], &[BGP_LABEL_BASE + 3]);
        assert_eq!(c, [BGP_LABEL_BASE + 4], "another instance, another label");
        // One that became explicit is replaced.
        assert_eq!(
            get("r2", &[p("10.0.0.0/8")], &[BGP_LABEL_BASE + 4]),
            [BGP_LABEL_BASE + 5]
        );
    }

    #[test]
    fn a_released_next_hop_label_comes_back_last() {
        use std::collections::HashSet;
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("table-ids.yaml");
        let none = HashSet::<u32>::new();
        let nh = |n: u8, l: &[u32]| LabelKey::NextHop([10, 0, 0, n].into(), l.to_vec());
        let prefix = LabelKey::Prefix("10.9.0.0/16".parse().unwrap());
        let first = ensure_bgp_labels(
            &path,
            "r1",
            &[nh(1, &[1000]), nh(1, &[1000, 7]), prefix.clone()],
            &none,
        )
        .unwrap();
        assert_eq!(first, [100_000, 100_001, 100_002], "the stack is the key");
        release_bgp_labels(&path, "r1", &HashSet::from([100_001])).unwrap();
        release_bgp_labels(&path, "gone", &none).unwrap();
        // 100000 is free but not given at once; the prefix kept its label.
        let next = ensure_bgp_labels(
            &path,
            "r1",
            &[nh(2, &[1000]), nh(1, &[1000, 7]), prefix],
            &none,
        )
        .unwrap();
        assert_eq!(next, [100_003, 100_001, 100_002]);
        // Round the end of the range, over the labels in use.
        let all: HashSet<u32> = (100_004..=MAX_LABEL).collect();
        let k = [nh(3, &[1])];
        assert_eq!(ensure_bgp_labels(&path, "r1", &k, &all).unwrap(), [100_000]);
        let k = [nh(4, &[1])];
        assert!(ensure_bgp_labels(&path, "r1", &k, &all).is_err());
    }

    /// #415: a file written by the old `serde_yaml` 0.9 still loads under `serde_norway`.
    #[test]
    fn registry_written_by_serde_yaml_0_9_still_loads() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("table-ids.yaml");
        std::fs::write(&path, "by_name:\n  rt1: 100\n  rt2: 101\n").unwrap();
        assert_eq!(lookup_table_id(&path, "rt2"), Some(101));
        assert_eq!(ensure_table_id(&path, "rt3").unwrap(), 102);
    }

    /// #580: a registry written before labels existed still loads, and a
    /// label persists across a reload without disturbing the table ids.
    #[test]
    fn vpn_labels_are_stable_skip_explicit_ones_and_coexist_with_table_ids() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("table-ids.yaml");
        std::fs::write(&path, "by_name:\n  red: 100\n").unwrap();
        let none: std::collections::HashSet<u32> = std::collections::HashSet::new();
        assert_eq!(ensure_label(&path, "red", &none).unwrap(), LABEL_BASE);
        assert_eq!(ensure_label(&path, "red", &none).unwrap(), LABEL_BASE);
        assert_eq!(lookup_table_id(&path, "red"), Some(100));
        let reserved: std::collections::HashSet<u32> = [LABEL_BASE + 1].into_iter().collect();
        assert_eq!(
            ensure_label(&path, "blue", &reserved).unwrap(),
            LABEL_BASE + 2
        );
        // `red`'s label became another table's explicit one: reallocated.
        let taken: std::collections::HashSet<u32> = [LABEL_BASE].into_iter().collect();
        assert_eq!(ensure_label(&path, "red", &taken).unwrap(), LABEL_BASE + 1);
        assert_eq!(ensure_table_id(&path, "blue").unwrap(), 101);
        assert_eq!(ensure_label(&path, "blue", &none).unwrap(), LABEL_BASE + 2);
    }

    #[test]
    fn vpn_label_exhaustion_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("table-ids.yaml");
        let all: std::collections::HashSet<u32> = (LABEL_BASE..=MAX_LABEL).collect();
        let err = ensure_label(&path, "red", &all).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other);
    }

    #[test]
    fn allocating_twice_for_the_same_name_reuses_the_id() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("table-ids.yaml");

        let first = ensure_table_id(&path, "rt1").unwrap();
        let second = ensure_table_id(&path, "rt1").unwrap();
        assert_eq!(first, second);
    }

    #[test]
    fn different_names_get_distinct_ids() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("table-ids.yaml");

        let a = ensure_table_id(&path, "rt1").unwrap();
        let b = ensure_table_id(&path, "rt2").unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn allocation_picks_smallest_free_id() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("table-ids.yaml");

        let a = ensure_table_id(&path, "rt1").unwrap();
        assert_eq!(a, MIN_TABLE_ID);
        let b = ensure_table_id(&path, "rt2").unwrap();
        assert_eq!(b, MIN_TABLE_ID + 1);
    }

    #[test]
    fn lookup_of_missing_entry_is_none() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("table-ids.yaml");
        assert!(lookup_table_id(&path, "rt1").is_none());

        ensure_table_id(&path, "rt1").unwrap();
        assert!(lookup_table_id(&path, "rt2").is_none());
        assert_eq!(lookup_table_id(&path, "rt1"), Some(MIN_TABLE_ID));
    }

    #[test]
    fn lookup_against_a_missing_file_is_none() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("does-not-exist.yaml");
        assert!(lookup_table_id(&path, "rt1").is_none());
    }

    #[test]
    fn range_exhaustion_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("table-ids.yaml");

        for i in 0..=(MAX_TABLE_ID - MIN_TABLE_ID) {
            ensure_table_id(&path, &format!("rt{i}")).unwrap();
        }
        let err = ensure_table_id(&path, "one-too-many").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::Other);
    }

    #[test]
    fn vrf_ifname_formats_from_id() {
        assert_eq!(vrf_ifname(100), "vrf100");
        assert_eq!(vrf_ifname(252), "vrf252");
    }

    #[test]
    fn concurrent_allocations_for_different_names_never_collide() {
        let tmp = tempfile::tempdir().unwrap();
        let path = Arc::new(tmp.path().join("table-ids.yaml"));

        let handles: Vec<_> = (0..20)
            .map(|i| {
                let path = Arc::clone(&path);
                thread::spawn(move || ensure_table_id(&path, &format!("rt{i}")).unwrap())
            })
            .collect();
        let ids: Vec<u32> = handles.into_iter().map(|h| h.join().unwrap()).collect();

        let unique: std::collections::HashSet<u32> = ids.iter().copied().collect();
        assert_eq!(
            unique.len(),
            ids.len(),
            "two threads allocated the same id: {ids:?}"
        );
    }
}
