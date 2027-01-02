//! Keeps one table task per routing table with `multicast-routing enabled`:
//! fetches the config on every relevant diff (and every `TICK`, since links
//! and VRFs appear later than the config), finds each link's device,
//! ifindex and addresses, and hands the result to the table (`Setup`).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures::{SinkExt, StreamExt};
use ipnet::IpNet;
use nos_daemon::config::{fetch_config, subscribe_diff};
use nos_daemon::ipc::one_shot;
use nos_daemon::watchdog::resolve_once;
use nos_proto::{
    DiffScope, InterfaceEvent, InterfaceRequest, IpcCodec, RibEvent, RibRequest, Role, ServiceRef,
};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_util::codec::{FramedRead, FramedWrite};
use tracing::{info, warn};

use crate::config::{plan, Device, TablePlan};
use crate::engine::{Engine, Input, LinkInfo};
use crate::kernel::RealKernel;
use crate::server::Tables;
use crate::table::{self, Lookup, Setup};

/// How often links and VRFs are looked for again.
pub const TICK: Duration = Duration::from_secs(10);

struct Runner {
    setup: watch::Sender<Setup>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Runner {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

/// The kernel device, ifindex and addresses of every link of `p`; links
/// not (yet) in the kernel are left out.
async fn links(watchdog: &Path, p: &TablePlan) -> Vec<LinkInfo> {
    let interfaced = resolve_once(watchdog, &ServiceRef::Interfaces).await;
    let mut out = Vec::new();
    for l in &p.links {
        let name = match &l.device {
            Device::Named(n) => Some(n.clone()),
            Device::Domain(d) => match &interfaced {
                Some(s) => match one_shot(
                    s,
                    Role::Interfaced,
                    InterfaceRequest::GetBroadcastDomain { name: d.clone() },
                )
                .await
                {
                    Some(InterfaceEvent::BroadcastDomain(st)) => st.bridge_name,
                    _ => None,
                },
                None => None,
            },
            Device::Aggregate(pa, tag) => match &interfaced {
                Some(s) => match one_shot(
                    s,
                    Role::Interfaced,
                    InterfaceRequest::GetPortAggregate { name: pa.clone() },
                )
                .await
                {
                    Some(InterfaceEvent::PortAggregate(st)) => {
                        st.bond_name.map(|b| crate::config::sub_device(&b, *tag))
                    }
                    _ => None,
                },
                None => None,
            },
        };
        let Some(device) = name else { continue };
        let ifindex = nos_mroute::ifindex(&device);
        if ifindex == 0 {
            continue;
        }
        let addrs = nos_mroute::addresses(&device)
            .into_iter()
            .filter_map(|(a, len)| IpNet::new(a, len).ok())
            .collect();
        out.push(LinkInfo {
            device,
            ifindex,
            addrs,
            cfg: l.multicast.clone(),
            domain: match &l.device {
                Device::Domain(d) => Some(d.clone()),
                _ => None,
            },
            sbd: l.sbd,
        });
    }
    out
}

fn lookup(watchdog: PathBuf, table: String) -> Lookup {
    Arc::new(move |addr: IpAddr| {
        let (w, t) = (watchdog.clone(), table.clone());
        Box::pin(async move {
            let s = resolve_once(&w, &ServiceRef::RibTable(t)).await?;
            match one_shot(&s, Role::Ribd, RibRequest::Lookup { addr }).await? {
                RibEvent::Match(p) => Some(p),
                _ => None,
            }
        })
    })
}

/// Forwards `nos-ribd`'s route changes as `Input::RoutesChanged`,
/// reconnecting every `TICK`.
async fn route_changes(watchdog: PathBuf, table: String, tx: mpsc::Sender<Input>) {
    loop {
        if let Some(s) = resolve_once(&watchdog, &ServiceRef::RibTable(table.clone())).await
            && let Ok(stream) = nos_pki::connect_role(&s, Role::Ribd).await
        {
            let (r, w) = tokio::io::split(stream);
            let mut reader = FramedRead::new(r, IpcCodec::<RibEvent>::default());
            let mut writer = FramedWrite::new(w, IpcCodec::<RibRequest>::default());
            if writer.send(RibRequest::SubscribeRouteChanges).await.is_ok() {
                while let Some(Ok(RibEvent::RoutesChanged(_))) = reader.next().await {
                    if tx.send(Input::RoutesChanged).await.is_err() {
                        return;
                    }
                }
            }
        }
        tokio::time::sleep(TICK).await;
    }
}

async fn table_id(watchdog: &Path, table: &str) -> Option<u32> {
    let s = resolve_once(watchdog, &ServiceRef::RibTable(table.to_string())).await?;
    match one_shot(&s, Role::Ribd, RibRequest::GetTableId).await? {
        RibEvent::TableId(id) => id,
        _ => None,
    }
}

/// Opens a table's kernel side: `RealKernel::open`, or a fake in tests.
pub trait Opener:
    Fn(u32, &str, &mpsc::Sender<Input>) -> std::io::Result<Self::K> + Send + Sync
{
    /// The kernel it opens.
    type K: crate::table::Kernel + 'static;
}

impl<K, F> Opener for F
where
    K: crate::table::Kernel + 'static,
    F: Fn(u32, &str, &mpsc::Sender<Input>) -> std::io::Result<K> + Send + Sync,
{
    type K = K;
}

async fn start<O: Opener>(
    watchdog: &Path,
    p: &TablePlan,
    tables: &Tables,
    shutdown: &watch::Receiver<bool>,
    open: &O,
) -> Option<Runner> {
    let vrf = nos_daemon::vrf::vrf_device(watchdog, &p.table).await?;
    let id = table_id(watchdog, &p.table).await?;
    let (tx, rx) = mpsc::channel(1024);
    let kernel = match open(id, &vrf, &tx) {
        Ok(k) => k,
        Err(e) => {
            warn!(table = %p.table, vrf = %vrf, error = %e, "cannot open the multicast routing sockets");
            return None;
        }
    };
    info!(table = %p.table, vrf = %vrf, table_id = id, "multicast routing started");
    let seed = u32::try_from(Instant::now().elapsed().as_nanos() & 0xffff_ffff).unwrap_or(0)
        ^ std::process::id();
    let mut e = Engine::new(p.table.clone(), Instant::now(), seed);
    e.feed = Some(tx.clone());
    let engine = Arc::new(Mutex::new(e));
    if let Ok(mut t) = tables.lock() {
        t.insert(p.table.clone(), engine.clone());
    }
    let (setup_tx, setup_rx) = watch::channel(Setup::default());
    let run = table::run(
        engine,
        kernel,
        setup_rx,
        tx.clone(),
        rx,
        lookup(watchdog.to_path_buf(), p.table.clone()),
        shutdown.clone(),
    );
    Some(Runner {
        setup: setup_tx,
        tasks: vec![
            tokio::spawn(run),
            tokio::spawn(route_changes(watchdog.to_path_buf(), p.table.clone(), tx)),
        ],
    })
}

/// Runs until `shutdown` flips.
pub async fn run(
    watchdog: PathBuf,
    config_socket: PathBuf,
    tables: Tables,
    shutdown: watch::Receiver<bool>,
) {
    run_with(watchdog, config_socket, tables, shutdown, RealKernel::open).await;
}

/// `run` with the kernel side given (tests pass a fake).
pub async fn run_with<O: Opener>(
    watchdog: PathBuf,
    config_socket: PathBuf,
    tables: Tables,
    mut shutdown: watch::Receiver<bool>,
    open: O,
) {
    let mut runners: BTreeMap<String, Runner> = BTreeMap::new();
    let scopes = vec![
        DiffScope::RoutingTables,
        DiffScope::Interfaces,
        DiffScope::BroadcastDomains,
        DiffScope::PortAggregates,
    ];
    let mut diffs = subscribe_diff(&config_socket, scopes.clone()).await.ok();
    loop {
        if let Ok(cfg) = fetch_config(&config_socket).await {
            let wanted = plan(&cfg);
            runners.retain(|t, _| {
                let keep = wanted.contains_key(t);
                if !keep {
                    info!(table = %t, "multicast routing stopped");
                    if let Ok(mut m) = tables.lock() {
                        m.remove(t);
                    }
                }
                keep
            });
            for (name, p) in &wanted {
                if !runners.contains_key(name)
                    && let Some(r) = start(&watchdog, p, &tables, &shutdown, &open).await
                {
                    runners.insert(name.clone(), r);
                }
                if let Some(r) = runners.get(name) {
                    let s = Setup {
                        routing: p.routing.clone(),
                        links: links(&watchdog, p).await,
                        locals: p.locals.clone(),
                        l3_device: p.l3_device.clone(),
                    };
                    r.setup.send_if_modified(|old| {
                        let changed = *old != s;
                        *old = s;
                        changed
                    });
                }
            }
        }
        let diff = async {
            match &mut diffs {
                Some(d) => d.next().await.is_some(),
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            _ = shutdown.changed() => return,
            alive = diff => if !alive {
                diffs = subscribe_diff(&config_socket, scopes.clone()).await.ok();
            },
            () = tokio::time::sleep(TICK) => {
                if diffs.is_none() {
                    diffs = subscribe_diff(&config_socket, scopes.clone()).await.ok();
                }
            }
        }
    }
}
