//! `net.ipv{4,6}.conf.<dev>.*`, the `L3Settings` knobs (#1536). Pure file
//! logic over a sysctl root (`/proc/sys`, a tempdir in tests); the Linux
//! driver only owns an instance.
//!
//! Kernel combining rules (`include/linux/inetdevice.h`), why `conf.all` is
//! managed too: `send_redirects` and `proxy_arp` are `IN_DEV_ORCONF`
//! (`all || dev`), so a per-device 0 means nothing while `all` is 1 (the
//! kernel default): while NOS manages any device it holds `all` at the
//! neutral 0. `forwarding`, `accept_ra` and `autoconf` are per device.
//!
//! Originals live in memory only, like `MplsInput`'s state: a restart
//! forgets them, and a later removal then leaves the NOS-written value
//! (logged), never a guessed default.

use std::collections::{HashMap, HashSet};
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::Mutex;

use nos_proto::{loopback_table_name, Forwarding, L3Settings};
use tracing::{debug, info, warn};

use crate::state::InterfaceState;

/// `conf.all` knobs the kernel ORs with the device's, held at 0.
const ALL_NEUTRAL: [&str; 2] = ["send_redirects", "proxy_arp"];

#[derive(Default)]
struct State {
    /// Value found before NOS's first write of a path, per relative path.
    originals: HashMap<String, String>,
    /// Kernel devices managed by the previous `apply`.
    devices: HashSet<String>,
    all_on: bool,
    /// Devices whose `rp_filter` the previous `apply` managed (#1538).
    urpf_devs: HashSet<String>,
    /// Devices already reported as ignoring linkdown routes (#1533).
    linkdown_logged: HashSet<String>,
    /// The unwritable `/proc/sys` warning is given once per process.
    linkdown_warned: bool,
}

pub struct L3Sysctl {
    root: PathBuf,
    state: Mutex<State>,
}

impl Default for L3Sysctl {
    fn default() -> Self {
        Self::new("/proc/sys")
    }
}

fn rel(family: &str, dev: &str, key: &str) -> String {
    format!("net/{family}/conf/{dev}/{key}")
}

/// Every `(relative path, value)` NOS writes for one device. `accept_ra` is 2
/// on a forwarding link: the kernel ignores 1 there.
fn knobs(dev: &str, l3: L3Settings) -> Vec<(String, &'static str)> {
    let b = |v: bool| if v { "1" } else { "0" };
    let on = |f: Forwarding| f == Forwarding::Enabled;
    let accept_ra = match (l3.accept_ra, on(l3.ipv6_forwarding)) {
        (false, _) => "0",
        (true, true) => "2",
        (true, false) => "1",
    };
    vec![
        (rel("ipv4", dev, "forwarding"), b(on(l3.ipv4_forwarding))),
        (rel("ipv6", dev, "forwarding"), b(on(l3.ipv6_forwarding))),
        (rel("ipv6", dev, "accept_ra"), accept_ra),
        (rel("ipv6", dev, "autoconf"), b(l3.accept_ra)),
        (rel("ipv4", dev, "proxy_arp"), b(l3.proxy_arp)),
        (rel("ipv4", dev, "send_redirects"), b(l3.send_redirects)),
    ]
}

fn device_paths(dev: &str) -> Vec<String> {
    knobs(dev, L3Settings::default())
        .into_iter()
        .map(|(p, _)| p)
        .collect()
}

fn rp(dev: &str) -> String {
    rel("ipv4", dev, "rp_filter")
}

fn all_paths() -> Vec<String> {
    ALL_NEUTRAL.iter().map(|k| rel("ipv4", "all", k)).collect()
}

/// The `(kernel device, settings)` set for `interfaces`: L3 links only (an L2
/// member's settings are never written), `<if>.<tag>` per tag > 0
/// subinterface, `loopback_device` mapping a `loopback-<table>` name to its
/// kernel device (`None` = not resolvable now, skipped).
pub fn targets(
    interfaces: &[&InterfaceState],
    loopback_device: impl Fn(&str) -> Option<String>,
) -> Vec<(String, L3Settings)> {
    let mut out = Vec::new();
    for i in interfaces {
        if i.switching_profile.is_some() || i.port_aggregate.is_some() {
            continue;
        }
        if let Some(table) = loopback_table_name(&i.name) {
            if let Some(dev) = loopback_device(table) {
                out.push((dev, i.l3));
            }
            continue;
        }
        out.push((i.name.clone(), i.l3));
        for s in i.subinterfaces.iter().filter(|s| s.tag > 0) {
            out.push((format!("{}.{}", i.name, s.tag), s.l3));
        }
    }
    out
}

impl L3Sysctl {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            state: Mutex::new(State::default()),
        }
    }

    /// Makes the kernel match `desired` (every managed kernel device with its
    /// settings), and releases what a device that left `desired` (or the
    /// `all` entries once `desired` is empty) had. Read first, written only
    /// when different; failures are logged, never returned (next resync retries).
    pub fn apply(&self, desired: &[(String, L3Settings)]) {
        let mut st = self.state.lock().unwrap();
        for (dev, l3) in desired {
            for (path, want) in knobs(dev, *l3) {
                self.set(&mut st, dev, &path, want);
            }
        }
        if !desired.is_empty() {
            for path in all_paths() {
                self.set(&mut st, "all", &path, "0");
            }
        }
        for (dev, _) in desired {
            self.ignore_linkdown(&mut st, dev);
        }
        // rp_filter (#1538): only for devices that set `urpf`. The kernel takes
        // max(all, dev), so `all` is held at 0 while any device is managed.
        let urpf: HashSet<String> = desired
            .iter()
            .filter(|(_, l3)| l3.urpf.is_some())
            .map(|(d, _)| d.clone())
            .collect();
        for (dev, l3) in desired {
            if let Some(u) = l3.urpf {
                self.set(&mut st, dev, &rp(dev), u.kernel_value());
            }
        }
        if !urpf.is_empty() {
            self.set(&mut st, "all", &rp("all"), "0");
        }
        let unmanaged: Vec<String> = st.urpf_devs.difference(&urpf).cloned().collect();
        for dev in unmanaged {
            self.release(&mut st, &dev, &rp(&dev));
        }
        if urpf.is_empty() && !st.urpf_devs.is_empty() {
            self.release(&mut st, "all", &rp("all"));
        }
        st.urpf_devs = urpf;
        let now: HashSet<String> = desired.iter().map(|(d, _)| d.clone()).collect();
        let gone: Vec<String> = st.devices.difference(&now).cloned().collect();
        for dev in gone {
            for path in device_paths(&dev) {
                self.release(&mut st, &dev, &path);
            }
        }
        if st.all_on && desired.is_empty() {
            for path in all_paths() {
                self.release(&mut st, "all", &path);
            }
        }
        st.all_on = !desired.is_empty();
        st.devices = now;
    }

    /// `ignore_routes_with_linkdown` = 1 on `dev`, v4 and v6 (#1533): a route
    /// over a down link is skipped for forwarding. The kernel ORs `all` with
    /// the device, so `all` already 1 satisfies it. Never reverted (only ever
    /// set to 1). An unwritable `/proc/sys` (read-only mount, or an LSM such as
    /// `AppArmor`) is one warning with the first I/O error, not a failure: set
    /// `net.ipv{4,6}.conf.{all,default}` with the container's `--sysctl`.
    /// ponytail: bonds and bridges are not in `targets`, so only `all` covers them.
    fn ignore_linkdown(&self, st: &mut State, dev: &str) {
        let mut failed = None;
        for fam in ["ipv4", "ipv6"] {
            let read = |d: &str| {
                std::fs::read_to_string(self.root.join(rel(fam, d, "ignore_routes_with_linkdown")))
            };
            if read("all").is_ok_and(|v| v.trim() == "1") {
                continue;
            }
            let res = match read(dev) {
                Ok(v) if v.trim() == "1" => Ok(()),
                Ok(_) => {
                    let f = self.root.join(rel(fam, dev, "ignore_routes_with_linkdown"));
                    std::fs::write(f, "1")
                }
                Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e),
            };
            failed = failed.or(res.err());
        }
        match failed {
            None => {
                if st.linkdown_logged.insert(dev.to_string()) {
                    info!(interface = %dev, evt = "ignoring-routes-with-linkdown", "ignoring routes with linkdown");
                }
            }
            Some(e) => {
                if !std::mem::replace(&mut st.linkdown_warned, true) {
                    warn!(
                        interface = %dev,
                        error = %e,
                        "ignore_routes_with_linkdown not set: cannot write /proc/sys (read-only mount, or an LSM such as AppArmor), set net.ipv4.conf.all/default and net.ipv6.conf.all/default with docker --sysctl"
                    );
                }
            }
        }
    }

    fn set(&self, st: &mut State, dev: &str, path: &str, want: &str) {
        let file = self.root.join(path);
        let cur = match std::fs::read_to_string(&file) {
            Ok(v) => v.trim().to_string(),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                debug!(interface = %dev, sysctl = %path, "sysctl not present, skipped");
                return;
            }
            Err(e) => {
                warn!(interface = %dev, sysctl = %path, error = %e, "failed to set sysctl");
                return;
            }
        };
        if cur == want {
            return;
        }
        match std::fs::write(&file, want) {
            Ok(()) => {
                st.originals.entry(path.to_string()).or_insert(cur);
                info!(interface = %dev, sysctl = %path, value = %want, evt = "set-sysctl", "set sysctl");
            }
            Err(e) => {
                warn!(interface = %dev, sysctl = %path, error = %e, "failed to set sysctl");
            }
        }
    }

    /// Puts back the recorded original; with none (a restart forgot it), leaves
    /// the kernel value alone and says so.
    fn release(&self, st: &mut State, dev: &str, path: &str) {
        let file = self.root.join(path);
        let Ok(cur) = std::fs::read_to_string(&file) else {
            st.originals.remove(path); // device or entry gone with the link
            return;
        };
        let cur = cur.trim();
        match st.originals.remove(path) {
            Some(orig) if orig == cur => {}
            Some(orig) => match std::fs::write(&file, &orig) {
                Ok(()) => {
                    info!(interface = %dev, sysctl = %path, value = %orig, evt = "restored-sysctl", "restored sysctl");
                }
                Err(e) => {
                    warn!(interface = %dev, sysctl = %path, error = %e, "failed to set sysctl");
                }
            },
            None => info!(
                interface = %dev, sysctl = %path, value = %cur,
                reason = "no recorded original", evt = "left-sysctl", "left sysctl"
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_proto::Urpf;

    fn tree(devs: &[&str]) -> tempfile::TempDir {
        let t = tempfile::tempdir().unwrap();
        for d in devs.iter().copied().chain(["all"]) {
            for p in device_paths(d) {
                let f = t.path().join(&p);
                std::fs::create_dir_all(f.parent().unwrap()).unwrap();
                // kernel-ish defaults: forwarding off, redirects/RA on.
                let on = ["send_redirects", "autoconf", "accept_ra"]
                    .iter()
                    .any(|k| p.ends_with(k));
                std::fs::write(f, if on { "1\n" } else { "0\n" }).unwrap();
            }
        }
        t
    }

    fn get(t: &tempfile::TempDir, dev: &str, fam: &str, key: &str) -> String {
        std::fs::read_to_string(t.path().join(rel(fam, dev, key)))
            .unwrap()
            .trim()
            .to_string()
    }

    fn l3(f: impl FnOnce(&mut L3Settings)) -> L3Settings {
        let mut v = L3Settings::default();
        f(&mut v);
        v
    }

    fn put(t: &tempfile::TempDir, dev: &str, fam: &str, v: &str) {
        let f = t.path().join(rel(fam, dev, "ignore_routes_with_linkdown"));
        std::fs::create_dir_all(f.parent().unwrap()).unwrap();
        std::fs::write(f, v).unwrap();
    }

    fn linkdown(t: &tempfile::TempDir, dev: &str, fam: &str) -> String {
        get(t, dev, fam, "ignore_routes_with_linkdown")
    }

    #[test]
    fn ignore_linkdown_writes_one_unless_all_or_the_device_already_has_it() {
        let t = tree(&["eth0", "eth1"]);
        for fam in ["ipv4", "ipv6"] {
            put(&t, "all", fam, "0\n");
            put(&t, "eth0", fam, "0\n");
            put(&t, "eth1", fam, "1\n");
        }
        put(&t, "all", "ipv4", "0\n");
        let on = [("eth0".to_string(), L3Settings::default())];
        let s = L3Sysctl::new(t.path());
        s.apply(&on);
        s.apply(&on); // second pass: logged once, nothing to write
        assert_eq!(linkdown(&t, "eth0", "ipv4"), "1");
        assert_eq!(linkdown(&t, "eth0", "ipv6"), "1");
        // `all` = 1 satisfies the device without a write.
        put(&t, "all", "ipv4", "1\n");
        put(&t, "eth1", "ipv4", "0\n");
        L3Sysctl::new(t.path()).apply(&[("eth1".to_string(), L3Settings::default())]);
        assert_eq!(linkdown(&t, "eth1", "ipv4"), "0");
        // A device without the entry is skipped.
        L3Sysctl::new(t.path()).apply(&[("nope".to_string(), L3Settings::default())]);
    }

    #[derive(Clone, Default)]
    struct Buf(std::sync::Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Everything `f` logs at info and above, as one string.
    fn captured(f: impl FnOnce()) -> String {
        let buf = Buf::default();
        let b = buf.clone();
        let sub = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || b.clone())
            .finish();
        tracing::subscriber::with_default(sub, f);
        let bytes = buf.0.lock().unwrap().clone();
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn ignore_linkdown_warns_once_with_the_os_error_when_unwritable() {
        let t = tree(&["eth0", "eth1"]);
        // eth0: a directory where the file belongs, so the read fails.
        std::fs::create_dir_all(
            t.path()
                .join(rel("ipv4", "eth0", "ignore_routes_with_linkdown")),
        )
        .unwrap();
        // eth1: reads fine, the write fails, as root too.
        let f = t
            .path()
            .join(rel("ipv4", "eth1", "ignore_routes_with_linkdown"));
        std::os::unix::fs::symlink("/proc/version", f).unwrap();
        for (dev, os_error) in [("eth0", "os error 21"), ("eth1", "os error")] {
            let s = L3Sysctl::new(t.path());
            let on = [(dev.to_string(), L3Settings::default())];
            let log = captured(|| {
                s.apply(&on);
                s.apply(&on);
            });
            assert_eq!(
                log.matches("ignore_routes_with_linkdown not set").count(),
                1,
                "{log}"
            );
            assert!(log.contains("error=") && log.contains(os_error), "{log}");
            assert!(log.contains("AppArmor"), "{log}");
            assert!(!log.contains("ignoring routes with linkdown"), "{log}");
        }
    }

    #[test]
    fn targets_skip_l2_members_and_name_loopbacks_and_tagged_subs() {
        let plain = |name: &str| InterfaceState {
            name: name.into(),
            ..Default::default()
        };
        let mut eth0 = plain("eth0");
        eth0.subinterfaces = vec![
            crate::state::SubinterfaceState {
                tag: 0,
                ..Default::default()
            },
            crate::state::SubinterfaceState {
                tag: 100,
                l3: l3(|v| v.proxy_arp = true),
                ..Default::default()
            },
        ];
        let mut member = plain("eth1");
        member.port_aggregate = Some("bond1".into());
        let lo = plain("loopback-rt1");
        let lost = plain("loopback-rt2");
        let got = targets(&[&eth0, &member, &lo, &lost], |t| {
            (t == "rt1").then(|| "lo100".to_string())
        });
        let names: Vec<_> = got.iter().map(|(d, _)| d.as_str()).collect();
        assert_eq!(names, ["eth0", "eth0.100", "lo100"]);
        assert!(got[1].1.proxy_arp);
    }

    #[test]
    fn writes_router_defaults_and_neutralises_all() {
        let t = tree(&["eth0"]);
        L3Sysctl::new(t.path()).apply(&[("eth0".into(), L3Settings::default())]);
        assert_eq!(get(&t, "eth0", "ipv4", "forwarding"), "1");
        assert_eq!(get(&t, "eth0", "ipv6", "forwarding"), "1");
        assert_eq!(get(&t, "eth0", "ipv6", "accept_ra"), "0");
        assert_eq!(get(&t, "eth0", "ipv6", "autoconf"), "0");
        assert_eq!(get(&t, "eth0", "ipv4", "send_redirects"), "0");
        assert_eq!(get(&t, "all", "ipv4", "send_redirects"), "0");
    }

    #[test]
    fn a_value_already_right_is_not_rewritten() {
        let t = tree(&["eth0"]);
        let s = L3Sysctl::new(t.path());
        let d = [("eth0".to_string(), L3Settings::default())];
        s.apply(&d);
        let f = t.path().join("net/ipv4/conf/all/proxy_arp");
        std::fs::write(&f, "0\n").unwrap(); // the newline marks an untouched file
        s.apply(&d);
        assert_eq!(std::fs::read_to_string(f).unwrap(), "0\n");
    }

    #[test]
    fn accept_ra_is_2_on_a_forwarding_link_else_1() {
        let t = tree(&["eth0"]);
        let s = L3Sysctl::new(t.path());
        s.apply(&[("eth0".into(), l3(|v| v.accept_ra = true))]);
        assert_eq!(get(&t, "eth0", "ipv6", "accept_ra"), "2");
        assert_eq!(get(&t, "eth0", "ipv6", "autoconf"), "1");
        let no_fwd = l3(|v| {
            v.accept_ra = true;
            v.ipv6_forwarding = Forwarding::Disabled;
        });
        s.apply(&[("eth0".into(), no_fwd)]);
        assert_eq!(get(&t, "eth0", "ipv6", "accept_ra"), "1");
    }

    #[test]
    fn a_leaving_device_gets_its_original_back_and_all_with_the_last() {
        let t = tree(&["eth0", "eth1"]);
        let s = L3Sysctl::new(t.path());
        let on = l3(|v| v.proxy_arp = true);
        s.apply(&[("eth0".into(), on), ("eth1".into(), on)]);
        assert_eq!(get(&t, "eth1", "ipv4", "proxy_arp"), "1");
        s.apply(&[("eth0".into(), on)]);
        assert_eq!(get(&t, "eth1", "ipv4", "proxy_arp"), "0");
        assert_eq!(get(&t, "eth1", "ipv4", "send_redirects"), "1", "original");
        assert_eq!(get(&t, "all", "ipv4", "send_redirects"), "0", "still used");
        s.apply(&[]);
        assert_eq!(get(&t, "eth0", "ipv4", "send_redirects"), "1");
        assert_eq!(get(&t, "all", "ipv4", "send_redirects"), "1");
    }

    fn rp_tree(t: &tempfile::TempDir, devs: &[&str]) {
        for d in devs.iter().copied().chain(["all"]) {
            std::fs::write(t.path().join(rp(d)), "2\n").unwrap();
        }
    }

    fn urpf(u: Urpf) -> L3Settings {
        l3(|v| v.urpf = Some(u))
    }

    #[test]
    fn urpf_unset_touches_no_rp_filter() {
        let t = tree(&["eth0"]);
        rp_tree(&t, &["eth0"]);
        let s = L3Sysctl::new(t.path());
        s.apply(&[("eth0".into(), L3Settings::default())]);
        s.apply(&[]);
        assert_eq!(get(&t, "eth0", "ipv4", "rp_filter"), "2");
        assert_eq!(get(&t, "all", "ipv4", "rp_filter"), "2");
    }

    #[test]
    fn urpf_maps_modes_zeroes_all_and_restores_last() {
        let t = tree(&["eth0", "eth1"]);
        rp_tree(&t, &["eth0", "eth1"]);
        let s = L3Sysctl::new(t.path());
        s.apply(&[
            ("eth0".into(), urpf(Urpf::Strict)),
            ("eth1".into(), urpf(Urpf::Loose)),
        ]);
        assert_eq!(get(&t, "eth0", "ipv4", "rp_filter"), "1");
        assert_eq!(get(&t, "eth1", "ipv4", "rp_filter"), "2");
        assert_eq!(get(&t, "all", "ipv4", "rp_filter"), "0");
        s.apply(&[
            ("eth0".into(), urpf(Urpf::Loose)),
            ("eth1".into(), urpf(Urpf::Off)),
        ]);
        assert_eq!(get(&t, "eth0", "ipv4", "rp_filter"), "2");
        assert_eq!(get(&t, "eth1", "ipv4", "rp_filter"), "0");
        s.apply(&[
            ("eth0".into(), urpf(Urpf::Strict)),
            ("eth1".into(), L3Settings::default()),
        ]);
        assert_eq!(get(&t, "eth1", "ipv4", "rp_filter"), "2");
        assert_eq!(get(&t, "all", "ipv4", "rp_filter"), "0");
        s.apply(&[("eth1".into(), L3Settings::default())]);
        assert_eq!(get(&t, "eth0", "ipv4", "rp_filter"), "2");
        assert_eq!(get(&t, "all", "ipv4", "rp_filter"), "2");
    }

    #[test]
    fn urpf_after_a_restart_is_left() {
        let t = tree(&["eth0"]);
        rp_tree(&t, &["eth0"]);
        let on = [("eth0".to_string(), urpf(Urpf::Strict))];
        L3Sysctl::new(t.path()).apply(&on);
        let fresh = L3Sysctl::new(t.path());
        fresh.apply(&on);
        fresh.apply(&[("eth0".into(), L3Settings::default())]);
        assert_eq!(get(&t, "eth0", "ipv4", "rp_filter"), "1");
        assert_eq!(get(&t, "all", "ipv4", "rp_filter"), "0");
    }

    #[test]
    fn the_first_original_is_kept_over_a_later_nos_write() {
        let t = tree(&["eth0"]);
        let s = L3Sysctl::new(t.path());
        s.apply(&[("eth0".into(), l3(|v| v.proxy_arp = true))]);
        s.apply(&[("eth0".into(), L3Settings::default())]);
        s.apply(&[("eth0".into(), l3(|v| v.proxy_arp = true))]);
        s.apply(&[]);
        assert_eq!(get(&t, "eth0", "ipv4", "proxy_arp"), "0");
    }

    #[test]
    fn after_a_restart_a_removal_leaves_the_value() {
        let t = tree(&["eth0"]);
        let on = [("eth0".to_string(), l3(|v| v.proxy_arp = true))];
        L3Sysctl::new(t.path()).apply(&on);
        let fresh = L3Sysctl::new(t.path()); // restart: originals forgotten
        fresh.apply(&on);
        fresh.apply(&[]);
        assert_eq!(get(&t, "eth0", "ipv4", "proxy_arp"), "1");
        assert_eq!(get(&t, "all", "ipv4", "proxy_arp"), "0");
    }

    #[test]
    fn a_missing_device_dir_is_skipped_and_a_dotted_name_is_a_directory() {
        let t = tree(&["eth1.100"]);
        let s = L3Sysctl::new(t.path());
        s.apply(&[
            ("nope".into(), L3Settings::default()),
            ("eth1.100".into(), l3(|v| v.proxy_arp = true)),
        ]);
        assert!(!t.path().join("net/ipv4/conf/nope").exists());
        assert_eq!(get(&t, "eth1.100", "ipv4", "proxy_arp"), "1");
        // The directory vanishing with its link is fine too.
        std::fs::remove_dir_all(t.path().join("net/ipv4/conf/eth1.100")).unwrap();
        s.apply(&[("other".into(), L3Settings::default())]);
        s.apply(&[]);
        assert_eq!(L3Sysctl::default().root, PathBuf::from("/proc/sys"));
    }

    #[test]
    fn an_unwritable_file_is_only_logged() {
        use std::os::unix::fs::PermissionsExt;
        let t = tree(&["eth0"]);
        let f = t.path().join("net/ipv4/conf/eth0/forwarding");
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o444)).unwrap();
        L3Sysctl::new(t.path()).apply(&[("eth0".into(), L3Settings::default())]);
        // (as root the write succeeds; either way nothing panics)
    }
}
