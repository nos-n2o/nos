//! Binds `--listen-socket` and serves `MroutedRequest`s from the engines of
//! every table (`Tables`): one-shot views, and the `SubscribeMembership`
//! push. Roles: `nos_proto::mroute::allowed`.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures::{SinkExt, StreamExt};
use nos_pki::{Identity, Incoming, Listener, Stream};
use nos_proto::mroute::{allowed, MroutedEvent, MroutedRequest};
use nos_proto::{IpcCodec, Role};
use tokio::task::JoinHandle;
use tokio_util::codec::{FramedRead, FramedWrite};
use tracing::{debug, info, warn};

use crate::engine::{Engine, Input};

/// Every running table's engine, by table name. A std mutex: never held
/// over an `.await`.
pub type Tables = Arc<Mutex<BTreeMap<String, Arc<Mutex<Engine>>>>>;

/// How often a membership subscriber's view is compared and re-sent.
const PUSH_PERIOD: Duration = Duration::from_secs(1);

/// Starts the server.
///
/// # Errors
/// The socket could not be bound.
pub fn start(
    listen_socket: &Path,
    tables: Tables,
    identity: &Identity,
) -> std::io::Result<JoinHandle<()>> {
    let listener = identity.listen(listen_socket)?;
    info!(socket = %listen_socket.display(), "mrouted IPC server listening");
    Ok(tokio::spawn(accept_loop(listener, tables)))
}

async fn accept_loop(listener: Listener, tables: Tables) {
    loop {
        let incoming = listener.accept_resilient().await;
        tokio::spawn(serve(incoming, tables.clone()));
    }
}

async fn serve(incoming: Incoming, tables: Tables) {
    match incoming.handshake_as(Role::parse).await {
        Ok((stream, role, _)) => handle_connection(stream, role, tables).await,
        Err(e) => debug!(error = %e, "mrouted IPC handshake refused"),
    }
}

fn engines(tables: &Tables) -> Vec<Arc<Mutex<Engine>>> {
    tables
        .lock()
        .map_or_default(|t| t.values().cloned().collect())
}

fn each<T>(all: &[Arc<Mutex<Engine>>], f: impl Fn(&Engine) -> Vec<T>) -> Vec<T> {
    all.iter()
        .filter_map(|e| e.lock().ok().map(|e| f(&e)))
        .flatten()
        .collect()
}

/// Hands a `PushInterest`/`SetGatewayDr` to its table's task (dropped
/// when the table does not run).
/// `false` when the table does not run (yet): the caller closes the
/// connection, so `nos-fdbd` reconnects and sends its whole state again.
async fn feed(tables: &Tables, table: &str, input: Input) -> bool {
    let tx = tables
        .lock()
        .ok()
        .and_then(|t| t.get(table).cloned())
        .and_then(|e| e.lock().ok().and_then(|e| e.feed.clone()));
    if let Some(tx) = tx {
        tx.send(input).await.is_ok()
    } else {
        debug!(
            table,
            "oism push for a table that runs no multicast routing yet, closing"
        );
        false
    }
}

/// The reply to a one-shot request (`None` for `SubscribeMembership`).
#[must_use]
pub fn answer(tables: &Tables, request: &MroutedRequest) -> Option<MroutedEvent> {
    let now = Instant::now();
    let all = engines(tables);
    Some(match request {
        MroutedRequest::GetMroutes => MroutedEvent::Mroutes(each(&all, |e| e.mroutes(now))),
        MroutedRequest::GetMembership => {
            MroutedEvent::Membership(each(&all, |e| e.membership(now)))
        }
        MroutedRequest::GetInterfaces => {
            MroutedEvent::Interfaces(each(&all, |e| e.interfaces(now)))
        }
        MroutedRequest::GetPimNeighbors => {
            MroutedEvent::PimNeighbors(each(&all, |e| e.neighbors(now)))
        }
        MroutedRequest::GetPimRp => MroutedEvent::PimRp(each(&all, |e| e.rp_set(now))),
        MroutedRequest::GetPimBsr => MroutedEvent::PimBsr(each(&all, |e| e.bsr(now))),
        MroutedRequest::GetPimRpHash { table, group } => {
            let e = tables.lock().ok().and_then(|t| t.get(table).cloned());
            MroutedEvent::PimRpHash(e.and_then(|e| e.lock().ok().map(|e| e.rp_hash(*group))))
        }
        MroutedRequest::SubscribeMembership
        | MroutedRequest::SubscribeSgInterest
        | MroutedRequest::PushInterest { .. }
        | MroutedRequest::SetGatewayDr { .. }
        | MroutedRequest::PushRelaySources { .. } => return None,
    })
}

async fn handle_connection(stream: Stream, role: Role, tables: Tables) {
    let (read_half, write_half) = tokio::io::split(stream);
    let mut reader = FramedRead::new(read_half, IpcCodec::<MroutedRequest>::default());
    let mut writer = FramedWrite::new(write_half, IpcCodec::<MroutedEvent>::default());
    while let Some(msg) = reader.next().await {
        let request = match msg {
            Ok(r) => r,
            Err(e) => {
                warn!(error = %e, "mrouted IPC read error");
                break;
            }
        };
        if !allowed(role, &request) {
            warn!(
                role = role.as_str(),
                "mrouted request refused: this role may not send it"
            );
            break;
        }
        let Some(event) = answer(&tables, &request) else {
            match request {
                MroutedRequest::PushInterest {
                    table,
                    domain,
                    interest,
                } => {
                    let interest = interest.into_iter().collect();
                    if feed(&tables, &table, Input::Interest { domain, interest }).await {
                        continue;
                    }
                    return;
                }
                MroutedRequest::SetGatewayDr { table, domain, dr } => {
                    if feed(&tables, &table, Input::GatewayDr { domain, dr }).await {
                        continue;
                    }
                    return;
                }
                MroutedRequest::PushRelaySources {
                    table,
                    domain,
                    sources,
                } => {
                    let sources = sources.into_iter().collect();
                    if feed(&tables, &table, Input::RelaySources { domain, sources }).await {
                        continue;
                    }
                    return;
                }
                MroutedRequest::SubscribeSgInterest => push_sg_interest(&tables, &mut writer).await,
                _ => push_membership(&tables, &mut writer).await,
            }
            return;
        };
        if writer.send(event).await.is_err() {
            break;
        }
    }
}

/// `SubscribeMembership`: a snapshot now and again whenever it changes.
async fn push_membership<W>(tables: &Tables, writer: &mut W)
where
    W: futures::Sink<MroutedEvent> + Unpin,
{
    let mut last = None;
    loop {
        let now = Instant::now();
        let mut v: Vec<_> = engines(tables)
            .iter()
            .filter_map(|e| e.lock().ok().map(|e| e.membership(now)))
            .flatten()
            .collect();
        // Timers tick every second: only the membership itself counts.
        for m in &mut v {
            m.expires_secs = 0;
        }
        if last.as_ref() != Some(&v) {
            if writer
                .send(MroutedEvent::Membership(v.clone()))
                .await
                .is_err()
            {
                return;
            }
            last = Some(v);
        }
        tokio::time::sleep(PUSH_PERIOD).await;
    }
}

/// `SubscribeSgInterest`: every table's PEG `(S,G)` set now and on change.
async fn push_sg_interest<W>(tables: &Tables, writer: &mut W)
where
    W: futures::Sink<MroutedEvent> + Unpin,
{
    let mut last = None;
    loop {
        let v: Vec<_> = engines(tables)
            .iter()
            .filter_map(|e| e.lock().ok().map(|e| e.sg_interest()))
            .flatten()
            .collect();
        if last.as_ref() != Some(&v) {
            if writer
                .send(MroutedEvent::SgInterest(v.clone()))
                .await
                .is_err()
            {
                return;
            }
            last = Some(v);
        }
        tokio::time::sleep(PUSH_PERIOD).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_pki::PeerId;

    type Reader = FramedRead<tokio::io::ReadHalf<Stream>, IpcCodec<MroutedEvent>>;
    type Writer = FramedWrite<tokio::io::WriteHalf<Stream>, IpcCodec<MroutedRequest>>;

    async fn connect(path: &Path, role: Role) -> (Reader, Writer) {
        let id = nos_pki::testing::shared().identity(role.as_str(), "x");
        let s = id.connect(path, &PeerId::new("mrouted", "")).await.unwrap();
        let (r, w) = tokio::io::split(s);
        (
            FramedRead::new(r, IpcCodec::default()),
            FramedWrite::new(w, IpcCodec::default()),
        )
    }

    fn tables() -> Tables {
        let e = Engine::new("rt1".into(), Instant::now(), 7);
        Arc::new(Mutex::new(BTreeMap::from([(
            "rt1".to_string(),
            Arc::new(Mutex::new(e)),
        )])))
    }

    #[tokio::test]
    async fn serves_queries_refuses_others_and_pushes_membership() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("m.sock");
        let id = nos_pki::testing::shared().identity("mrouted", "");
        let _srv = start(&path, tables(), &id).unwrap();
        let (mut r, mut w) = connect(&path, Role::User).await;
        for req in [
            MroutedRequest::GetMroutes,
            MroutedRequest::GetMembership,
            MroutedRequest::GetInterfaces,
            MroutedRequest::GetPimNeighbors,
            MroutedRequest::GetPimRp,
            MroutedRequest::GetPimBsr,
        ] {
            w.send(req).await.unwrap();
            assert!(r.next().await.unwrap().is_ok());
        }
        w.send(MroutedRequest::GetPimRpHash {
            table: "rt1".into(),
            group: "232.1.1.1".parse().unwrap(),
        })
        .await
        .unwrap();
        match r.next().await.unwrap().unwrap() {
            MroutedEvent::PimRpHash(Some(h)) => assert!(h.ssm && h.rp.is_none()),
            e => panic!("{e:?}"),
        }
        w.send(MroutedRequest::GetPimRpHash {
            table: "nope".into(),
            group: "239.1.1.1".parse().unwrap(),
        })
        .await
        .unwrap();
        assert!(matches!(
            r.next().await.unwrap().unwrap(),
            MroutedEvent::PimRpHash(None)
        ));
        // A user may not subscribe: the connection closes.
        w.send(MroutedRequest::SubscribeMembership).await.unwrap();
        assert!(r.next().await.is_none());
        let (mut r, mut w) = connect(&path, Role::Fdbd).await;
        w.send(MroutedRequest::SubscribeMembership).await.unwrap();
        assert!(
            matches!(r.next().await.unwrap().unwrap(), MroutedEvent::Membership(v) if v.is_empty())
        );
        assert!(answer(&tables(), &MroutedRequest::SubscribeMembership).is_none());
    }

    /// #1834: `nos-fdbd`'s OISM pushes reach the table's input queue; the
    /// PEG subscription answers with the table's `(S,G)` set.
    #[tokio::test]
    async fn oism_pushes_feed_the_table_and_sg_interest_is_pushed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("m.sock");
        let id = nos_pki::testing::shared().identity("mrouted", "");
        let all = tables();
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        all.lock().unwrap()["rt1"].lock().unwrap().feed = Some(tx);
        let _srv = start(&path, all, &id).unwrap();
        let (mut r, mut w) = connect(&path, Role::Fdbd).await;
        let group: std::net::IpAddr = "239.1.1.1".parse().unwrap();
        w.send(MroutedRequest::PushInterest {
            table: "rt1".into(),
            domain: "sbd".into(),
            interest: vec![nos_proto::mroute::InterestEntry {
                source: None,
                group,
            }],
        })
        .await
        .unwrap();
        w.send(MroutedRequest::SetGatewayDr {
            table: "rt1".into(),
            domain: "bd-a".into(),
            dr: true,
        })
        .await
        .unwrap();
        match rx.recv().await.unwrap() {
            Input::Interest { domain, interest } => {
                assert_eq!(domain, "sbd");
                assert_eq!(interest.len(), 1);
            }
            i => panic!("{i:?}"),
        }
        assert!(matches!(
            rx.recv().await.unwrap(),
            Input::GatewayDr { dr: true, .. }
        ));
        w.send(MroutedRequest::SubscribeSgInterest).await.unwrap();
        assert!(
            matches!(r.next().await.unwrap().unwrap(), MroutedEvent::SgInterest(v) if v.is_empty())
        );
        // A table that does not run (yet) closes the push connection: the
        // client reconnects and resends everything.
        let (mut r2, mut w2) = connect(&path, Role::Fdbd).await;
        w2.send(MroutedRequest::SetGatewayDr {
            table: "nope".into(),
            domain: "bd-a".into(),
            dr: true,
        })
        .await
        .unwrap();
        assert!(r2.next().await.is_none());
    }
}
