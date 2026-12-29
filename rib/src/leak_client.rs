//! Route leaking between tables (#1762): one task per `import routing-table
//! <from>` of this table follows `from`'s `nos-ribd` (`RibRequest::
//! SubscribeBest`), runs each route through the import's policy and keeps the
//! survivors as `Leak` candidates of owner `IgpOwner::leak(from)`, each one hop
//! with an unspecified gateway pinned to `from`'s VRF device (the kernel then
//! looks the destination up in `from`'s table). A lost connection keeps the
//! routes (reconnect with backoff); they leave only with the import
//! (`reconcile::resync`'s `retain_igp_owners`).

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use nos_daemon::watchdog;
use nos_proto::{
    BestRoute, Config, IpcCodec, NextHop, RibEvent, RibRequest, Role, RouteImport, ServiceRef,
};
use nos_rpl::CompiledPolicy;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::codec::{FramedRead, FramedWrite};
use tracing::{info, warn};

use crate::rib::{IgpOwner, RibEntry, RouteClass, RouteSource, LEAK_DISTANCE};
use crate::server::{apply_igp_update, Context, IgpUpdate};

const BACKOFF_MIN: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(30);

/// One configured import with its compiled policy.
#[derive(Clone)]
pub struct Import {
    pub rule: RouteImport,
    /// The policy's source text, so a policy edit restarts the import.
    pub policy_source: Option<String>,
    pub policy: Arc<CompiledPolicy>,
}

impl PartialEq for Import {
    fn eq(&self, o: &Self) -> bool {
        self.rule == o.rule && self.policy_source == o.policy_source
    }
}

/// The imports `reconcile::resync` publishes, by source table.
pub type Target = BTreeMap<String, Import>;

/// The imports of `table` in `cfg`.
pub fn target(cfg: &Config, table: &str) -> Target {
    cfg.routing_tables
        .iter()
        .find(|t| t.name == table)
        .map_or_default(|t| t.import_routes.as_slice())
        .iter()
        .map(|rule| {
            let source = rule.policy.as_ref().and_then(|n| {
                cfg.policy_definitions
                    .iter()
                    .find(|p| &p.name == n)
                    .map(|p| p.source.clone())
            });
            let import = Import {
                rule: rule.clone(),
                policy_source: source,
                policy: compile_policy(cfg, rule.policy.as_deref()),
            };
            (rule.from.clone(), import)
        })
        .collect()
}

/// `name`'s policy compiled against `cfg` (`None`: accept all; an unknown
/// name or a compile error, both refused at commit: deny all).
// ponytail: duplicates the `Symbols` building of `nos-ospf`'s
// `resolve_redistribute_policy` (components share only `nos-proto`).
fn compile_policy(cfg: &Config, name: Option<&str>) -> Arc<CompiledPolicy> {
    let Some(name) = name else {
        return Arc::new(nos_rpl::ACCEPT_ALL.clone());
    };
    match name {
        nos_rpl::ACCEPT_ALL_NAME => return Arc::new(nos_rpl::ACCEPT_ALL.clone()),
        nos_rpl::DENY_ALL_NAME => return Arc::new(nos_rpl::DENY_ALL.clone()),
        _ => {}
    }
    let Some(def) = cfg.policy_definitions.iter().find(|p| p.name == name) else {
        return Arc::new(nos_rpl::DENY_ALL.clone());
    };
    let aliases: Vec<(&str, Vec<i64>)> = cfg
        .community_aliases
        .iter()
        .filter_map(|a| nos_rpl::parse_colon_literal(&a.value).map(|v| (a.name.as_str(), v)))
        .collect();
    let alias_refs: Vec<(&str, &[i64])> = aliases.iter().map(|(n, p)| (*n, p.as_slice())).collect();
    let member = |m: &str| {
        cfg.community_aliases
            .iter()
            .find(|a| a.name == m)
            .and_then(|a| nos_rpl::parse_colon_literal(&a.value))
            .or_else(|| nos_rpl::parse_colon_literal(m))
    };
    let groups: Vec<(&str, Vec<Vec<i64>>)> = cfg
        .community_groups
        .iter()
        .map(|g| {
            (
                g.name.as_str(),
                g.members.iter().filter_map(|m| member(m)).collect(),
            )
        })
        .collect();
    let group_slices: Vec<Vec<&[i64]>> = groups
        .iter()
        .map(|(_, m)| m.iter().map(Vec::as_slice).collect())
        .collect();
    let group_refs: Vec<(&str, &[&[i64]])> = groups
        .iter()
        .zip(&group_slices)
        .map(|((n, _), s)| (*n, s.as_slice()))
        .collect();
    let lists: Vec<(&str, Vec<nos_rpl::PrefixListEntry>)> = cfg
        .prefix_lists
        .iter()
        .map(|pl| {
            let e = pl
                .entries
                .iter()
                .map(|e| nos_rpl::PrefixListEntry {
                    cidr: e.cidr,
                    range: e.range,
                })
                .collect();
            (pl.name.as_str(), e)
        })
        .collect();
    let list_refs: Vec<(&str, &[nos_rpl::PrefixListEntry])> =
        lists.iter().map(|(n, e)| (*n, e.as_slice())).collect();
    let paths: Vec<(&str, Vec<&str>)> = cfg
        .as_path_lists
        .iter()
        .map(|l| {
            (
                l.name.as_str(),
                l.patterns.iter().map(String::as_str).collect(),
            )
        })
        .collect();
    let path_refs: Vec<(&str, &[&str])> = paths.iter().map(|(n, p)| (*n, p.as_slice())).collect();
    let policies: Vec<(&str, &str)> = cfg
        .policy_definitions
        .iter()
        .map(|p| (p.name.as_str(), p.source.as_str()))
        .collect();
    let symbols = nos_rpl::Symbols {
        aliases: &alias_refs,
        groups: &group_refs,
        prefix_lists: &list_refs,
        as_path_lists: &path_refs,
        policies: &policies,
    };
    Arc::new(nos_rpl::compile(&def.source, &symbols).unwrap_or_else(|_| nos_rpl::DENY_ALL.clone()))
}

/// The `Leak` candidate `route` of `import` becomes (`None`: the policy
/// rejects it): one hop out of `vrf`, the import's distance and tag (else
/// the tag the policy leaves).
pub fn entry(import: &Import, vrf: &str, route: &BestRoute) -> Option<RibEntry> {
    let input = nos_rpl::Input {
        prefix: route.prefix,
        bgp: nos_rpl::BgpInput {
            tag: route.tag.unwrap_or(0),
            origin: nos_rpl::Origin::Incomplete,
            as_path: &[],
            as_path_segments: &[],
            local_pref: 0,
            med: None,
            next_hop: None,
            learned_via_ibgp: false,
            router_id: None,
            originator_id: None,
            cluster_list: &[],
            peer: None,
            peer_as: 0,
            communities: &[],
            extended_communities: &[],
            large_communities: &[],
            validation_state: nos_rpl::ValidationState::default(),
            aspa_state: nos_rpl::AspaState::default(),
            rd: None,
            local_role: None,
            remote_role: None,
            otc: None,
        },
    };
    let nos_rpl::Verdict::Accept { tag, .. } = nos_rpl::vm::run(&import.policy, &input) else {
        return None;
    };
    let device = if route.prefix.addr().is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    };
    Some(RibEntry {
        prefix: route.prefix,
        next_hops: vec![NextHop {
            gateway: device,
            interface_id: None,
            labels: Vec::new(),
            weight: None,
        }],
        source: RouteSource::Leak,
        backup: None,
        backup_interface_id: None,
        backup_tunnel: false,
        backup_labels: Vec::new(),
        via: Vec::new(),
        colors: std::collections::BTreeMap::new(),
        distance: Some(import.rule.distance.unwrap_or(LEAK_DISTANCE)),
        tag: import.rule.tag.or((tag != 0).then_some(tag)),
        interfaces: BTreeMap::from([(device, vrf.to_string())]),
        class: Some(RouteClass::Leak),
    })
}

pub fn spawn(
    watchdog_socket: PathBuf,
    ctx: Arc<Context>,
    shutdown: watch::Receiver<bool>,
) -> watch::Sender<Target> {
    let (tx, rx) = watch::channel(Target::new());
    tokio::spawn(manage(watchdog_socket, ctx, rx, shutdown));
    tx
}

/// Keeps one `follow` task per import: a changed import restarts its task,
/// a removed one stops it.
async fn manage(
    watchdog_socket: PathBuf,
    ctx: Arc<Context>,
    mut rx: watch::Receiver<Target>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut tasks: HashMap<String, (Import, JoinHandle<()>)> = HashMap::new();
    loop {
        let want = rx.borrow_and_update().clone();
        tasks.retain(|from, (import, task)| {
            let keep = want.get(from) == Some(&*import);
            if !keep {
                task.abort();
            }
            keep
        });
        for (from, import) in want {
            tasks.entry(from).or_insert_with_key(|from| {
                info!(table = %ctx.table(), from = %from, "importing routes from routing table");
                let task =
                    tokio::spawn(follow(watchdog_socket.clone(), ctx.clone(), import.clone()));
                (import, task)
            });
        }
        tokio::select! {
            r = rx.changed() => if r.is_err() { break },
            _ = shutdown.changed() => break,
        }
    }
    for (_, (_, task)) in tasks {
        task.abort();
    }
}

/// Follows one source table for good: reconnects with backoff.
async fn follow(watchdog_socket: PathBuf, ctx: Arc<Context>, import: Import) {
    let mut backoff = BACKOFF_MIN;
    loop {
        let from = &import.rule.from;
        if let Some(socket) =
            watchdog::resolve_once(&watchdog_socket, &ServiceRef::RibTable(from.clone())).await
            && stream(&socket, &ctx, &import).await
        {
            backoff = BACKOFF_MIN;
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(BACKOFF_MAX);
    }
}

/// One connection to the source's socket (see `follow_stream`).
async fn stream(socket: &Path, ctx: &Context, import: &Import) -> bool {
    let Ok(conn) = nos_pki::connect(socket, Role::Ribd, &import.rule.from).await else {
        return false;
    };
    follow_stream(conn, ctx, import).await
}

/// One connection to the source `nos-ribd` (already open): `GetVrfName`,
/// then `SubscribeBest` until it ends. `true` once a snapshot was applied.
pub async fn follow_stream<S>(conn: S, ctx: &Context, import: &Import) -> bool
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite,
{
    let from = &import.rule.from;
    let (r, w) = tokio::io::split(conn);
    let mut reader = FramedRead::new(r, IpcCodec::<RibEvent>::default());
    let mut writer = FramedWrite::new(w, IpcCodec::<RibRequest>::default());
    if writer.send(RibRequest::GetVrfName).await.is_err() {
        return false;
    }
    let Some(Ok(RibEvent::VrfName(Some(vrf)))) = reader.next().await else {
        return false;
    };
    if writer.send(RibRequest::SubscribeBest).await.is_err() {
        return false;
    }
    let owner = IgpOwner::leak(from.clone());
    let mut staged: Vec<BestRoute> = Vec::new();
    let mut applied = false;
    while let Some(Ok(event)) = reader.next().await {
        let updates = match event {
            RibEvent::BestSnapshot { routes, last } => {
                staged.extend(routes);
                if !last {
                    continue;
                }
                let routes = std::mem::take(&mut staged);
                let entries: Vec<(RibEntry, u32)> = routes
                    .iter()
                    .filter_map(|r| entry(import, &vrf, r))
                    .map(|e| (e, 0))
                    .collect();
                info!(table = %ctx.table(), from = %from, vrf = %vrf, offered = routes.len(), leaked = entries.len(), evt = "leaked-routes-snapshot", "leaked routes snapshot");
                applied = true;
                vec![IgpUpdate::Full(entries)]
            }
            RibEvent::BestDelta { upserts, removes } => upserts
                .iter()
                .map(|r| match entry(import, &vrf, r) {
                    Some(e) => IgpUpdate::Add(e, 0),
                    None => IgpUpdate::Remove(r.prefix),
                })
                .chain(removes.into_iter().map(IgpUpdate::Remove))
                .collect(),
            _ => continue,
        };
        apply_igp_update(ctx, &owner, updates).await;
    }
    warn!(table = %ctx.table(), from = %from, "leak source lost, keeping its routes");
    applied
}

#[cfg(test)]
mod tests {
    use super::*;

    fn import(policy: Option<&str>, distance: Option<u8>, tag: Option<u32>) -> Import {
        Import {
            rule: RouteImport {
                from: "src".into(),
                policy: policy.map(String::from),
                distance,
                tag,
            },
            policy_source: policy.map(String::from),
            policy: Arc::new(match policy {
                Some(src) => nos_rpl::compile(src, &nos_rpl::Symbols::EMPTY).unwrap(),
                None => nos_rpl::ACCEPT_ALL.clone(),
            }),
        }
    }

    fn best(p: &str, tag: Option<u32>) -> BestRoute {
        BestRoute {
            prefix: p.parse().unwrap(),
            tag,
        }
    }

    #[test]
    fn an_entry_goes_out_of_the_source_vrf_with_the_import_distance_and_tag() {
        let e = entry(
            &import(None, None, None),
            "vrf-src",
            &best("10.1.0.0/24", Some(7)),
        )
        .unwrap();
        assert_eq!(e.source, RouteSource::Leak);
        assert_eq!(e.distance, Some(LEAK_DISTANCE));
        assert_eq!(e.tag, Some(7));
        assert_eq!(e.next_hops[0].gateway, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert_eq!(e.interfaces[&e.next_hops[0].gateway], "vrf-src");
        let e = entry(
            &import(None, Some(90), Some(5)),
            "v",
            &best("2001:db8::/64", None),
        )
        .unwrap();
        assert_eq!((e.distance, e.tag), (Some(90), Some(5)));
        assert_eq!(e.next_hops[0].gateway, IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        // An untagged route stays untagged.
        assert_eq!(
            entry(&import(None, None, None), "v", &best("10.2.0.0/24", None))
                .unwrap()
                .tag,
            None
        );
    }

    #[test]
    fn the_policy_filters_and_may_set_the_tag() {
        let i = import(
            Some("if this.prefix in 10.1.0.0/16:\n    set this.bgp.tag = 9\n    accept\nreject\n"),
            None,
            None,
        );
        assert!(entry(&i, "v", &best("10.2.0.0/24", None)).is_none());
        assert_eq!(
            entry(&i, "v", &best("10.1.1.0/24", None)).unwrap().tag,
            Some(9)
        );
    }

    #[test]
    fn an_import_changes_with_its_rule_or_its_policy_text() {
        let a = import(Some("accept\n"), None, None);
        let mut b = a.clone();
        assert!(a == b);
        b.policy_source = Some("reject\n".into());
        assert!(a != b);
        assert!(a != import(Some("accept\n"), Some(5), None));
    }

    /// The manager starts a task per import and stops it when the import
    /// leaves; an unresolvable source just retries.
    #[tokio::test]
    async fn the_manager_follows_the_target() {
        let ctx = Arc::new(Context::new(
            "dst".into(),
            Arc::default(),
            Arc::default(),
            Arc::new(crate::NoopRibDriver::default()),
        ));
        let (stop_tx, stop) = watch::channel(false);
        let tx = spawn(PathBuf::from("/nonexistent/watchdog.sock"), ctx, stop);
        tx.send(Target::from([(
            "src".to_string(),
            import(None, None, None),
        )]))
        .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        tx.send(Target::new()).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        stop_tx.send(true).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(tx.is_closed());
    }

    #[test]
    fn target_reads_the_tables_imports() {
        let mut cfg = Config::default();
        cfg.routing_tables.push(nos_proto::RoutingTable {
            name: "dst".into(),
            import_routes: vec![RouteImport {
                from: "src".into(),
                ..Default::default()
            }],
            ..Default::default()
        });
        let t = target(&cfg, "dst");
        assert_eq!(t.keys().collect::<Vec<_>>(), ["src"]);
        assert!(target(&cfg, "other").is_empty());
    }
}
