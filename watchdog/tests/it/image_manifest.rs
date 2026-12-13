//! `packaging/manifest.json` is what image builders (nos-os) read; it must say the same as the
//! sources it describes (#2008). Every check is two-way, so neither side can drift alone.

use std::collections::{BTreeMap, BTreeSet};

use nos_proto::broker::Role;
use nos_watchdog::uids::role_uid;
use serde_json::Value;

const MANIFEST: &str = include_str!("../../../packaging/manifest.json");
const DOCKERFILE: &str = include_str!("../../../Dockerfile");
const DEV_FEATURES: &str = include_str!("../../../tools/ci/dev-features.txt");
const COMPOSE: &str = include_str!("../../../docker-compose.yml");
const PREFLIGHT: &str = include_str!("../../../tools/ci/e2e-preflight.sh");
const MAKEFILE: &str = include_str!("../../../Makefile");
const SHARED_FEATURES: &str = include_str!("../../../tools/ci/shared-features.txt");

/// Binary name -> its file capabilities.
type Binaries = BTreeMap<String, BTreeSet<String>>;

fn manifest() -> Value {
    serde_json::from_str(MANIFEST).expect("packaging/manifest.json is JSON")
}

fn object(v: &Value) -> &serde_json::Map<String, Value> {
    v.as_object().expect("a JSON object")
}

fn declared(binaries: &Value) -> Binaries {
    object(binaries)
        .iter()
        .map(|(name, b)| {
            let caps = b["caps"].as_array().into_iter().flatten();
            let caps = caps.map(|c| c.as_str().expect("cap name").to_owned());
            (name.clone(), caps.collect())
        })
        .collect()
}

/// The binaries a Dockerfile stage copies in, with the capabilities it `setcap`s on them.
fn installed(stage: &str) -> Binaries {
    let mut out = Binaries::new();
    for line in stage.lines() {
        if let Some(rest) = line.strip_prefix("COPY --from=builder /app/target/release/") {
            let name = rest.split_whitespace().next().expect("a source");
            // shared objects are the manifest's `modules`, not `binaries`
            if std::path::Path::new(name).extension().is_none() {
                out.entry(name.to_owned()).or_default();
            }
        }
    }
    for line in stage.lines() {
        let Some((_, rest)) = line.split_once("setcap '") else {
            continue;
        };
        let (caps, path) = rest.split_once("=ep' /usr/local/bin/").expect("setcap");
        let name = path.split_whitespace().next().expect("a binary");
        let caps = caps
            .split(',')
            .map(|c| c.trim_start_matches("cap_").to_owned());
        out.get_mut(name)
            .unwrap_or_else(|| panic!("setcap on {name}, which the stage does not copy"))
            .extend(caps);
    }
    out
}

fn stages() -> (&'static str, &'static str) {
    DOCKERFILE
        .split_once("FROM runtime AS lab")
        .expect("the lab stage")
}

#[test]
fn binaries_and_capabilities_match_the_dockerfile() {
    let m = manifest();
    let (runtime, lab) = stages();
    // The Dockerfile builds glibc images: a musl-only binary is not in them.
    let mut binaries = m["binaries"].clone();
    binaries
        .as_object_mut()
        .expect("a JSON object")
        .retain(|_, b| b["libc"] != "musl");
    assert_eq!(declared(&binaries), installed(runtime), "runtime stage");
    assert_eq!(declared(&m["dev"]["binaries"]), installed(lab), "lab stage");
}

#[allow(
    clippy::disallowed_types,
    reason = "`cargo metadata` is the independent oracle for the targets and features (#228)"
)]
fn metadata() -> Value {
    let out = std::process::Command::new(env!("CARGO"))
        .args(["metadata", "--no-deps", "--format-version", "1"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("cargo metadata");
    assert!(out.status.success(), "cargo metadata failed");
    serde_json::from_slice(&out.stdout).expect("cargo metadata JSON")
}

/// A binary that exists only for tests and labs has `required-features`, so a plain
/// `cargo build --workspace` leaves it out; those are exactly the manifest's `dev.binaries` (#2011).
#[test]
fn feature_gated_binaries_are_the_dev_binaries() {
    let meta = metadata();
    let features: BTreeSet<&str> = DEV_FEATURES.trim().split(',').collect();
    let mut gated = BTreeSet::new();
    for package in meta["packages"].as_array().expect("packages") {
        let targets = package["targets"].as_array().expect("targets");
        for t in targets.iter().filter(|t| t["kind"][0] == "bin") {
            let name = t["name"].as_str().expect("target name");
            if t["required-features"].is_null() {
                assert!(!name.ends_with("-stub"), "{name} is not feature-gated");
                continue;
            }
            let feature = format!("{}/stub", package["name"].as_str().expect("name"));
            assert!(
                features.contains(feature.as_str()),
                "dev-features.txt lacks {feature}"
            );
            gated.insert(name.to_owned());
        }
    }
    let dev: BTreeSet<String> = declared(&manifest()["dev"]["binaries"])
        .into_keys()
        .collect();
    assert_eq!(gated, dev);
}

/// `build.musl` is what `make musl` runs, so an image builder builds what CI proves.
#[test]
fn musl_build_matches_the_makefile() {
    let m = manifest();
    let musl = &m["build"]["musl"];
    let text = |v: &Value| v.as_str().expect("a string").to_owned();
    let env: Vec<String> = object(&musl["env"])
        .iter()
        .map(|(k, v)| format!("{k}={}", text(v)))
        .collect();
    let exclude: Vec<String> = musl["exclude"]
        .as_array()
        .expect("a list")
        .iter()
        .map(text)
        .collect();
    for (var, value) in [
        ("MUSL_PROFILE", text(&musl["profile"])),
        ("MUSL_RUSTFLAGS", text(&musl["rustflags"])),
        ("MUSL_ENV", env.join(" ")),
        ("MUSL_FEATURES_FILE", text(&musl["features_file"])),
        ("MUSL_EXCLUDE", exclude.join(" ")),
    ] {
        let line = format!("\n{var} := {value}\n");
        assert!(MAKEFILE.contains(&line), "Makefile lacks: {line}");
    }
}

/// Every crate with a `shared` feature is in `shared-features.txt`, and no other.
#[test]
fn shared_features_file_lists_every_shared_crate() {
    let listed: BTreeSet<String> = SHARED_FEATURES
        .trim()
        .split(',')
        .map(str::to_owned)
        .collect();
    let with_feature: BTreeSet<String> = metadata()["packages"]
        .as_array()
        .expect("packages")
        .iter()
        .filter(|p| !p["features"]["shared"].is_null())
        .map(|p| format!("{}/shared", p["name"].as_str().expect("name")))
        .collect();
    assert_eq!(listed, with_feature);
}

/// File capabilities are reachable by group `nos` only. The `Dockerfile` does not set these modes.
#[test]
fn capability_binaries_are_group_nos_only() {
    let m = manifest();
    for set in [&m["binaries"], &m["dev"]["binaries"]] {
        for (name, b) in object(set).iter().filter(|(_, b)| !b["caps"].is_null()) {
            assert_eq!(
                (&b["mode"], &b["group"]),
                (&"0750".into(), &"nos".into()),
                "{name}"
            );
        }
    }
}

#[test]
fn users_match_the_dockerfile_and_the_role_table() {
    let m = manifest();
    let users: BTreeMap<String, u64> = object(&m["users"])
        .iter()
        .map(|(n, u)| (n.clone(), u.as_u64().expect("a uid")))
        .collect();
    let created: BTreeMap<String, u64> = DOCKERFILE
        .lines()
        .filter_map(|l| l.split_once("useradd --system --uid "))
        .map(|(_, rest)| {
            let words: Vec<_> = rest.trim_end_matches('\\').split_whitespace().collect();
            let uid = words[0].parse().expect("a uid");
            (words[words.len() - 1].to_owned(), uid)
        })
        .collect();
    assert_eq!(users, created, "Dockerfile useradd lines");
    for role in Role::ALL {
        let Some(uid) = role_uid(role).filter(|u| *u != 0) else {
            continue; // root, the watchdog and people have no role user
        };
        let name = format!("nos-{}", role.as_str());
        assert_eq!(users.get(&name), Some(&u64::from(uid)), "{name}");
    }
    let group = format!("groupadd --system --gid {} nos", m["group"]["gid"]);
    assert!(DOCKERFILE.contains(&group), "Dockerfile lacks: {group}");
}

#[test]
fn entrypoint_and_login_match_the_image() {
    let m = manifest();
    let cmd = m["entrypoint"]["command"].to_string().replace(',', ", ");
    assert!(DOCKERFILE.contains(&format!("ENTRYPOINT {cmd}")), "{cmd}");
    let user = m["entrypoint"]["user"].as_str().expect("user");
    assert!(DOCKERFILE.contains(&format!("\nUSER {user}\n")));
    let pam = &m["login"]["pam_service"];
    let copy = format!(
        "COPY {} {}",
        pam["source"].as_str().expect("source"),
        pam["path"].as_str().expect("path")
    );
    assert!(DOCKERFILE.contains(&copy), "Dockerfile lacks: {copy}");
}

#[test]
fn kernel_modules_match_the_e2e_preflight() {
    let m = manifest();
    let k = &m["kernel"];
    let declared: BTreeSet<&str> = object(&k["modules"])
        .keys()
        .chain(object(&k["test_modules"]).keys())
        .map(String::as_str)
        .collect();
    let (_, rest) = PREFLIGHT.split_once("table='\n").expect("the module table");
    let (table, _) = rest.split_once("\n'").expect("end of the table");
    let needed: BTreeSet<&str> = table
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .collect();
    assert_eq!(declared, needed);
}

#[test]
fn sysctls_match_compose() {
    let m = manifest();
    let declared: BTreeSet<String> = object(&m["sysctls"])
        .iter()
        .map(|(k, v)| format!("{k}: {v}"))
        .collect();
    let set: BTreeSet<String> = COMPOSE
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("net."))
        .map(str::to_owned)
        .collect();
    assert_eq!(declared, set);
}
