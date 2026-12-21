//! Binds `--listen-socket` and serves `MacsecRequest::GetStatus`. Only `User`
//! and `Restd` (on a user's behalf) may ask.

use std::path::{Path, PathBuf};

use futures::{SinkExt, StreamExt};
use nos_pki::{Identity, Incoming, Listener, Stream};
use nos_proto::{IpcCodec, MacsecEvent, MacsecRequest, MacsecStatus, Role};
use tokio::task::JoinHandle;
use tokio_util::codec::{FramedRead, FramedWrite};
use tracing::{debug, info, warn};

use crate::interface_client;
use crate::link::Shared;

/// No wildcard arm: a new request must be classified.
#[must_use]
pub fn allowed(role: Role, request: &MacsecRequest) -> bool {
    match request {
        MacsecRequest::GetStatus => matches!(role, Role::User | Role::Restd),
    }
}

/// Starts the listener.
pub fn start(
    listen_socket: &Path,
    shared: Shared,
    watchdog: PathBuf,
    identity: &Identity,
) -> std::io::Result<JoinHandle<()>> {
    let listener = identity.listen(listen_socket)?;
    info!(socket = %listen_socket.display(), "macsec IPC server listening");
    Ok(tokio::spawn(accept_loop(listener, shared, watchdog)))
}

async fn accept_loop(listener: Listener, shared: Shared, watchdog: PathBuf) {
    loop {
        let incoming = listener.accept_resilient().await;
        tokio::spawn(serve(incoming, shared.clone(), watchdog.clone()));
    }
}

async fn serve(incoming: Incoming, shared: Shared, watchdog: PathBuf) {
    match incoming.handshake_as(Role::parse).await {
        Ok((stream, role, _)) => handle(stream, role, shared, watchdog).await,
        Err(e) => debug!(error = %e, "macsec IPC handshake refused"),
    }
}

async fn status(shared: &Shared, watchdog: &Path) -> MacsecStatus {
    let mut links = shared.get();
    for l in &mut links {
        l.sas = interface_client::kernel(watchdog, &l.interface).await.sas;
    }
    MacsecStatus { links }
}

async fn handle(stream: Stream, role: Role, shared: Shared, watchdog: PathBuf) {
    let (r, w) = tokio::io::split(stream);
    let mut reader = FramedRead::new(r, IpcCodec::<MacsecRequest>::default());
    let mut writer = FramedWrite::new(w, IpcCodec::<MacsecEvent>::default());
    while let Some(msg) = reader.next().await {
        let request = match msg {
            Ok(r) => r,
            Err(e) => {
                warn!(error = %e, "macsec IPC read error");
                break;
            }
        };
        if !allowed(role, &request) {
            warn!(
                role = role.as_str(),
                "macsec request refused: this role may not send it"
            );
            break;
        }
        let MacsecRequest::GetStatus = request;
        let s = status(&shared, &watchdog).await;
        if writer.send(MacsecEvent::Status(s)).await.is_err() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use nos_pki::PeerId;

    #[test]
    fn only_users_and_restd_may_ask() {
        for role in Role::ALL {
            assert_eq!(
                allowed(role, &MacsecRequest::GetStatus),
                matches!(role, Role::User | Role::Restd),
                "{role:?}"
            );
        }
    }

    /// `User` and `Restd` are served, every other role gets no reply.
    #[tokio::test]
    async fn only_people_are_served() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("macsec.sock");
        let id = nos_pki::testing::shared().identity("macsecd", "");
        let _server = start(&path, Shared::default(), tmp.path().join("none.sock"), &id).unwrap();
        for role in Role::ALL {
            let id = nos_pki::testing::shared().identity(role.as_str(), "x");
            let s = id
                .connect(&path, &PeerId::new("macsecd", ""))
                .await
                .unwrap();
            let (r, w) = tokio::io::split(s);
            let mut r = FramedRead::new(r, IpcCodec::<MacsecEvent>::default());
            let mut w = FramedWrite::new(w, IpcCodec::<MacsecRequest>::default());
            w.send(MacsecRequest::GetStatus).await.unwrap();
            let reply = tokio::time::timeout(Duration::from_secs(10), r.next())
                .await
                .unwrap_or_else(|_| panic!("{role:?}: connection left open"));
            if matches!(role, Role::User | Role::Restd) {
                assert!(
                    matches!(reply, Some(Ok(MacsecEvent::Status(_)))),
                    "{role:?}"
                );
            } else {
                assert!(reply.is_none(), "{role:?} must get no reply");
            }
        }
    }
}
