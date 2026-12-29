//! Binds `--listen-socket`: `show stamp` for people, and the link delays for the
//! IGP daemons.

use std::collections::BTreeMap;
use std::path::Path;

use futures::{SinkExt, StreamExt};
use nos_pki::{Identity, Incoming, Listener, Stream};
use nos_proto::{IpcCodec, LinkDelay, LinkDelayState, Role, StampEvent, StampRequest};
use tokio::io::AsyncWrite;
use tokio::task::JoinHandle;
use tokio_util::codec::{FramedRead, FramedWrite};
use tracing::{debug, info, warn};

use crate::shared::Shared;

/// No wildcard arm: a new request must be classified.
#[must_use]
pub fn allowed(role: Role, request: &StampRequest) -> bool {
    match request {
        StampRequest::GetSessions | StampRequest::GetReflector => {
            matches!(role, Role::User | Role::Restd)
        }
        // It decides what the IGPs flood: only they read it.
        StampRequest::WatchLinkDelay => {
            matches!(role, Role::Ospfd | Role::Ospfv3d | Role::Isisd)
        }
    }
}

/// Starts the listener.
///
/// # Errors
/// The socket cannot be bound.
pub fn start(
    listen_socket: &Path,
    shared: Shared,
    identity: &Identity,
) -> std::io::Result<JoinHandle<()>> {
    let listener = identity.listen(listen_socket)?;
    info!(socket = %listen_socket.display(), "stamp IPC server listening");
    Ok(tokio::spawn(accept_loop(listener, shared)))
}

async fn accept_loop(listener: Listener, shared: Shared) {
    loop {
        let incoming = listener.accept_resilient().await;
        tokio::spawn(serve(incoming, shared.clone()));
    }
}

async fn serve(incoming: Incoming, shared: Shared) {
    match incoming.handshake_as(Role::parse).await {
        Ok((stream, role, _)) => handle(stream, role, shared).await,
        Err(e) => debug!(error = %e, "stamp IPC handshake refused"),
    }
}

type Writer<W> = FramedWrite<W, IpcCodec<StampEvent>>;

async fn handle(stream: Stream, role: Role, shared: Shared) {
    let (r, w) = tokio::io::split(stream);
    let mut reader = FramedRead::new(r, IpcCodec::<StampRequest>::default());
    let mut writer = FramedWrite::new(w, IpcCodec::<StampEvent>::default());
    while let Some(msg) = reader.next().await {
        let request = match msg {
            Ok(r) => r,
            Err(e) => {
                warn!(error = %e, "stamp IPC read error");
                break;
            }
        };
        if !allowed(role, &request) {
            warn!(
                role = role.as_str(),
                "stamp request refused: this role may not send it"
            );
            break;
        }
        let reply = match request {
            StampRequest::GetSessions => StampEvent::Sessions(shared.sessions()),
            StampRequest::GetReflector => StampEvent::Reflector(shared.reflectors()),
            // The connection is the subscription from here on.
            StampRequest::WatchLinkDelay => return watch(&shared, &mut writer).await,
        };
        if writer.send(reply).await.is_err() {
            break;
        }
    }
}

/// The links that differ between two snapshots; one that is gone is `Lost`.
fn changes(old: &BTreeMap<String, LinkDelay>, new: &BTreeMap<String, LinkDelay>) -> Vec<LinkDelay> {
    let gone = old
        .values()
        .filter(|d| !new.contains_key(&d.interface))
        .map(|d| LinkDelay {
            state: LinkDelayState::Lost,
            ..d.clone()
        });
    new.values()
        .filter(|d| old.get(&d.interface) != Some(d))
        .cloned()
        .chain(gone)
        .collect()
}

/// A snapshot as soon as the first config is applied, then every change.
/// ponytail: a watcher that went away is noticed at the next change only.
async fn watch<W: AsyncWrite + Unpin>(shared: &Shared, writer: &mut Writer<W>) {
    let mut rx = shared.delays();
    let mut sent: Option<BTreeMap<String, LinkDelay>> = None;
    loop {
        let now = rx.borrow_and_update().clone();
        if let Some(now) = now {
            let events = match &sent {
                None => vec![StampEvent::LinkDelays(now.values().cloned().collect())],
                Some(old) => changes(old, &now)
                    .into_iter()
                    .map(StampEvent::LinkDelay)
                    .collect(),
            };
            for e in events {
                if writer.send(e).await.is_err() {
                    return;
                }
            }
            sent = Some(now);
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;
    use crate::packet::Auth;
    use crate::session::{Place, Session, Spec};
    use nos_pki::PeerId;
    use nos_proto::schema::StampProfile;

    #[test]
    fn the_role_table() {
        for role in Role::ALL {
            let people = matches!(role, Role::User | Role::Restd);
            assert_eq!(allowed(role, &StampRequest::GetSessions), people);
            assert_eq!(allowed(role, &StampRequest::GetReflector), people);
            assert_eq!(
                allowed(role, &StampRequest::WatchLinkDelay),
                matches!(role, Role::Ospfd | Role::Ospfv3d | Role::Isisd),
                "{role:?}"
            );
        }
    }

    fn session(link: &str) -> Session {
        let spec = Spec {
            name: link.into(),
            place: Place::Link(link.into()),
            destination: "10.0.0.2".parse().unwrap(),
            profile: StampProfile::default(),
            auth: Auth::Open,
        };
        Session::new(spec, Instant::now())
    }

    type Client = (
        FramedRead<tokio::io::ReadHalf<Stream>, IpcCodec<StampEvent>>,
        FramedWrite<tokio::io::WriteHalf<Stream>, IpcCodec<StampRequest>>,
    );

    async fn client(path: &Path, role: Role) -> Client {
        let id = nos_pki::testing::shared().identity(role.as_str(), "x");
        let s = id.connect(path, &PeerId::new("stampd", "")).await.unwrap();
        let (r, w) = tokio::io::split(s);
        (
            FramedRead::new(r, IpcCodec::default()),
            FramedWrite::new(w, IpcCodec::default()),
        )
    }

    async fn next(c: &mut Client) -> Option<StampEvent> {
        tokio::time::timeout(Duration::from_secs(10), c.0.next())
            .await
            .expect("an event or the end of the connection")
            .map(Result::unwrap)
    }

    #[tokio::test]
    async fn show_and_watch() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("stamp.sock");
        let id = nos_pki::testing::shared().identity("stampd", "");
        let shared = Shared::default();
        let _server = start(&path, shared.clone(), &id).unwrap();

        // People do not watch, IGPs do not ask.
        for (role, req) in [
            (Role::User, StampRequest::WatchLinkDelay),
            (Role::Isisd, StampRequest::GetSessions),
        ] {
            let mut c = client(&path, role).await;
            c.1.send(req).await.unwrap();
            assert_eq!(next(&mut c).await, None, "{role:?}");
        }

        // A watcher before the first config waits: an empty snapshot would mean
        // that no link is measured.
        let mut w = client(&path, Role::Ospfd).await;
        w.1.send(StampRequest::WatchLinkDelay).await.unwrap();
        let early = tokio::time::timeout(Duration::from_millis(100), w.0.next()).await;
        assert!(early.is_err(), "{early:?}");

        let mut s = session("eth1.0");
        shared.keep(&["eth1.0"], &["eth1.0"]);
        shared.add(&s);
        // The first snapshot is empty or has the link, then they agree.
        let mut got = Vec::new();
        while got.is_empty() {
            match next(&mut w).await {
                Some(StampEvent::LinkDelays(l)) => got = l,
                Some(StampEvent::LinkDelay(d)) => got = vec![d],
                e => panic!("{e:?}"),
            }
        }
        assert_eq!(got[0].state, LinkDelayState::Pending);

        // The hold time ends without a result.
        s.close_interval(Instant::now() + Duration::from_secs(3600));
        shared.update(&s);
        let Some(StampEvent::LinkDelay(d)) = next(&mut w).await else {
            panic!("no change")
        };
        assert_eq!(
            (&d.interface[..], d.state),
            ("eth1.0", LinkDelayState::Lost)
        );

        let mut c = client(&path, Role::Restd).await;
        c.1.send(StampRequest::GetSessions).await.unwrap();
        let Some(StampEvent::Sessions(all)) = next(&mut c).await else {
            panic!("no sessions")
        };
        assert_eq!(all.len(), 1);
        c.1.send(StampRequest::GetReflector).await.unwrap();
        assert_eq!(next(&mut c).await, Some(StampEvent::Reflector(vec![])));

        // A deleted session: the link is lost, and a late update is ignored.
        shared.add(&session("eth2.0"));
        let Some(StampEvent::LinkDelay(d)) = next(&mut w).await else {
            panic!("no change")
        };
        assert_eq!(&d.interface[..], "eth2.0");
        shared.keep(&["eth1.0"], &["eth1.0"]);
        shared.update(&session("eth2.0"));
        let Some(StampEvent::LinkDelay(d)) = next(&mut w).await else {
            panic!("no change")
        };
        assert_eq!(
            (&d.interface[..], d.state),
            ("eth2.0", LinkDelayState::Lost)
        );
        assert_eq!(shared.sessions().len(), 1);
    }
}
