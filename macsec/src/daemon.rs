//! The actor: polls the config every 5 s and keeps one link task per
//! configured MACsec interface, restarting a task whose spec changed.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use nos_proto::schema::Config;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use crate::link::{self, Env, LinkSpec, Shared};
use crate::link_client::{self, LinkTable};

const TICK: Duration = Duration::from_secs(5);

/// What the daemon needs to find its peers.
pub struct Params {
    /// `nos-configd`'s socket.
    pub config_socket: PathBuf,
    /// The watchdog broker.
    pub watchdog_socket: PathBuf,
    /// Test-only (`dev-args`): see `link::Env::rekey_file`.
    pub rekey_file: Option<PathBuf>,
}

/// The links the config asks for. A profile that is incomplete is skipped (commit refuses it).
#[must_use]
pub fn wanted(cfg: &Config) -> Vec<LinkSpec> {
    cfg.interfaces
        .iter()
        .filter_map(|i| {
            let (parent, profile) = i.macsec.get()?;
            let p = cfg.macsec_profiles.iter().find(|p| p.name == profile)?;
            let (cak, ckn) = p.keys(cfg)?;
            (cak.len() == p.cipher_suite.sak_len()).then(|| LinkSpec {
                interface: i.name.clone(),
                parent: parent.to_string(),
                profile: profile.to_string(),
                cak,
                ckn,
                cipher: p.cipher_suite,
                priority: p.priority(),
                key_server: p.macsec_key_server,
            })
        })
        .collect()
}

/// Runs until shutdown.
pub async fn run(p: Params, shared: Shared, mut shutdown: watch::Receiver<bool>) {
    let (link_tx, link_rx) = watch::channel(LinkTable::default());
    tokio::spawn(link_client::run(
        p.watchdog_socket.clone(),
        link_tx,
        shutdown.clone(),
    ));
    let env = Env {
        watchdog: p.watchdog_socket.clone(),
        shared,
        links: link_rx,
        rekey_file: p.rekey_file,
    };
    let mut tasks: BTreeMap<String, (LinkSpec, JoinHandle<()>)> = BTreeMap::new();
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            _ = tick.tick() => {}
        }
        let want = match nos_daemon::config::fetch_config(&p.config_socket).await {
            Ok(c) => wanted(&c),
            Err(e) => {
                debug!(error = %e, "macsec: config fetch failed");
                continue;
            }
        };
        tasks.retain(|name, (spec, h)| {
            let keep = want.iter().any(|w| w == spec) && !h.is_finished();
            if !keep {
                h.abort();
                env.shared.remove(name);
                info!(interface = %name, "macsec link stopped");
            }
            keep
        });
        for spec in want {
            if !tasks.contains_key(&spec.interface) {
                let h = tokio::spawn(link::run(spec.clone(), env.clone(), shutdown.clone()));
                tasks.insert(spec.interface.clone(), (spec, h));
            }
        }
    }
    for (_, (_, h)) in tasks {
        h.abort();
    }
    warn!("macsec actor stopped");
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_proto::schema::{AdminKey, Interface, MacsecAttach, MacsecProfile};

    fn cfg() -> Config {
        let mut c = Config::default();
        c.admin.keys.push(AdminKey {
            label: "k".into(),
            secret: "11".repeat(32),
        });
        c.macsec_profiles.push(MacsecProfile {
            name: "p".into(),
            cak_ref: Some("k".into()),
            ckn: Some("aa".into()),
            key_server_priority: Some(5),
            ..Default::default()
        });
        c.interfaces.push(Interface {
            name: "macsec0".into(),
            macsec: MacsecAttach {
                parent: Some("eth1".into()),
                profile: Some("p".into()),
            },
            ..Default::default()
        });
        c
    }

    /// The actor reads the config, starts a task for the link (its parent is absent in a
    /// test, so it retries quietly) and stops on shutdown.
    #[tokio::test]
    async fn the_actor_starts_a_link_task_and_stops() {
        use nos_proto::ServiceRef;
        use nos_test_support::{FakeConfigd, FakeInterfaced, FakeWatchdog};
        let tmp = tempfile::tempdir().unwrap();
        let wd = FakeWatchdog::new(&tmp.path().join("wd.sock"));
        let cfgd = FakeConfigd::new(&tmp.path().join("c.sock"), cfg());
        let ifd = FakeInterfaced::new(&tmp.path().join("if.sock"));
        wd.set(ServiceRef::Interfaces, ifd.path().to_path_buf());
        let (stop, stopped) = watch::channel(false);
        let task = tokio::spawn(run(
            Params {
                config_socket: cfgd.path().to_path_buf(),
                watchdog_socket: wd.path().to_path_buf(),
                rekey_file: None,
            },
            Shared::default(),
            stopped,
        ));
        while cfgd.gets() == 0 {
            tokio::task::yield_now().await;
        }
        stop.send(true).unwrap();
        task.await.unwrap();
    }

    #[test]
    fn a_complete_profile_becomes_a_link() {
        let w = wanted(&cfg());
        assert_eq!(w.len(), 1);
        assert_eq!(
            (w[0].priority, w[0].cak.len(), w[0].ckn.clone()),
            (5, 32, vec![0xaa])
        );
    }

    #[test]
    fn a_wrong_cak_length_or_a_missing_key_is_skipped() {
        let mut c = cfg();
        c.admin.keys[0].secret = "11".repeat(16);
        assert!(wanted(&c).is_empty());
        let mut c = cfg();
        c.admin.keys.clear();
        assert!(wanted(&c).is_empty());
    }
}
