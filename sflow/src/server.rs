//! Binds `--listen-socket` and serves `SflowRequest::GetStatus`. Only `User`
//! and `Restd` (on a user's behalf) may ask.

use std::path::Path;

use futures::{SinkExt, StreamExt};
use nos_pki::{Identity, Incoming, Listener, Stream};
use nos_proto::{IpcCodec, Role, SflowEvent, SflowRequest};
use tokio::task::JoinHandle;
use tokio_util::codec::{FramedRead, FramedWrite};
use tracing::{debug, info, warn};

use crate::daemon::Shared;

/// No wildcard arm: a new request must be classified.
pub fn allowed(role: Role, request: &SflowRequest) -> bool {
    match request {
        SflowRequest::GetStatus => matches!(role, Role::User | Role::Restd),
    }
}

pub fn start(
    listen_socket: &Path,
    status: Shared,
    identity: &Identity,
) -> std::io::Result<JoinHandle<()>> {
    let listener = identity.listen(listen_socket)?;
    info!(socket = %listen_socket.display(), "sflow IPC server listening");
    Ok(tokio::spawn(accept_loop(listener, status)))
}

async fn accept_loop(listener: Listener, status: Shared) {
    loop {
        let incoming = listener.accept_resilient().await;
        tokio::spawn(serve(incoming, status.clone()));
    }
}

async fn serve(incoming: Incoming, status: Shared) {
    match incoming.handshake_as(Role::parse).await {
        Ok((stream, role, _)) => handle_connection(stream, role, status).await,
        Err(e) => debug!(error = %e, "sflow IPC handshake refused"),
    }
}

async fn handle_connection(stream: Stream, role: Role, status: Shared) {
    let (read_half, write_half) = tokio::io::split(stream);
    let mut reader = FramedRead::new(read_half, IpcCodec::<SflowRequest>::default());
    let mut writer = FramedWrite::new(write_half, IpcCodec::<SflowEvent>::default());
    while let Some(msg) = reader.next().await {
        let request = match msg {
            Ok(r) => r,
            Err(e) => {
                warn!(error = %e, "sflow IPC read error");
                break;
            }
        };
        if !allowed(role, &request) {
            warn!(
                role = role.as_str(),
                "sflow request refused: this role may not send it"
            );
            break;
        }
        let SflowRequest::GetStatus = request;
        if writer.send(SflowEvent::Status(status.get())).await.is_err() {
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
                allowed(role, &SflowRequest::GetStatus),
                matches!(role, Role::User | Role::Restd),
                "{role:?}"
            );
        }
    }

    /// `User` and `Restd` are served, every other role gets no reply.
    #[tokio::test]
    async fn only_people_are_served() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("sflow.sock");
        let id = nos_pki::testing::shared().identity("sflowd", "");
        let _server = start(&path, Shared::new(), &id).unwrap();
        for role in Role::ALL {
            let id = nos_pki::testing::shared().identity(role.as_str(), "x");
            let s = id.connect(&path, &PeerId::new("sflowd", "")).await.unwrap();
            let (r, w) = tokio::io::split(s);
            let mut r = FramedRead::new(r, IpcCodec::<SflowEvent>::default());
            let mut w = FramedWrite::new(w, IpcCodec::<SflowRequest>::default());
            w.send(SflowRequest::GetStatus).await.unwrap();
            let reply = tokio::time::timeout(Duration::from_secs(5), r.next())
                .await
                .unwrap_or_else(|_| panic!("{role:?}: connection left open"));
            if matches!(role, Role::User | Role::Restd) {
                assert!(matches!(reply, Some(Ok(SflowEvent::Status(_)))), "{role:?}");
            } else {
                assert!(reply.is_none(), "{role:?} must get no reply");
            }
        }
    }
}
