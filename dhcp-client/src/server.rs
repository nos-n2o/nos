//! Binds `--listen-socket` and serves `DhcpClientRequest::Status`. Only `User` and
//! `Restd` (on a user's behalf) may ask.

use std::path::Path;

use futures::{SinkExt, StreamExt};
use nos_pki::{Identity, Incoming, Listener, Stream};
use nos_proto::{DhcpClientEvent, DhcpClientRequest, IpcCodec, Role};
use tokio::task::JoinHandle;
use tokio_util::codec::{FramedRead, FramedWrite};
use tracing::{debug, info, warn};

use crate::state::Shared;

/// No wildcard arm: a new request must be classified.
pub fn allowed(role: Role, request: &DhcpClientRequest) -> bool {
    match request {
        DhcpClientRequest::Status => matches!(role, Role::User | Role::Restd),
    }
}

pub fn start(
    listen_socket: &Path,
    state: Shared,
    identity: &Identity,
) -> std::io::Result<JoinHandle<()>> {
    let listener = identity.listen(listen_socket)?;
    info!(socket = %listen_socket.display(), "dhcp client IPC server listening");
    Ok(tokio::spawn(accept_loop(listener, state)))
}

async fn accept_loop(listener: Listener, state: Shared) {
    loop {
        let incoming = listener.accept_resilient().await;
        tokio::spawn(serve(incoming, state.clone()));
    }
}

async fn serve(incoming: Incoming, state: Shared) {
    match incoming.handshake_as(Role::parse).await {
        Ok((stream, role, _)) => handle_connection(stream, role, state).await,
        Err(e) => debug!(error = %e, "dhcp client IPC handshake refused"),
    }
}

async fn handle_connection(stream: Stream, role: Role, state: Shared) {
    let (read_half, write_half) = tokio::io::split(stream);
    let mut reader = FramedRead::new(read_half, IpcCodec::<DhcpClientRequest>::default());
    let mut writer = FramedWrite::new(write_half, IpcCodec::<DhcpClientEvent>::default());
    while let Some(msg) = reader.next().await {
        let request = match msg {
            Ok(r) => r,
            Err(e) => {
                warn!(error = %e, "dhcp client IPC read error");
                break;
            }
        };
        if !allowed(role, &request) {
            warn!(
                role = role.as_str(),
                "dhcp client request refused: this role may not send it"
            );
            break;
        }
        let DhcpClientRequest::Status = request;
        if writer
            .send(DhcpClientEvent::Status(state.snapshot()))
            .await
            .is_err()
        {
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
                allowed(role, &DhcpClientRequest::Status),
                matches!(role, Role::User | Role::Restd),
                "{role:?}"
            );
        }
    }

    #[tokio::test]
    async fn status_is_served_to_people_only() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("dhcp-client.sock");
        let id = nos_pki::testing::shared().identity("dhcpcd", "");
        let state = Shared::default();
        state.set(("eth1".into(), "v4"), "p", crate::machine::Core::default());
        let _server = start(&path, state, &id).unwrap();
        for role in Role::ALL {
            let id = nos_pki::testing::shared().identity(role.as_str(), "x");
            let s = id.connect(&path, &PeerId::new("dhcpcd", "")).await.unwrap();
            let (r, w) = tokio::io::split(s);
            let mut r = FramedRead::new(r, IpcCodec::<DhcpClientEvent>::default());
            let mut w = FramedWrite::new(w, IpcCodec::<DhcpClientRequest>::default());
            w.send(DhcpClientRequest::Status).await.unwrap();
            let reply = tokio::time::timeout(Duration::from_secs(5), r.next())
                .await
                .unwrap_or_else(|_| panic!("{role:?}: connection left open"));
            if matches!(role, Role::User | Role::Restd) {
                let Some(Ok(DhcpClientEvent::Status(s))) = reply else {
                    panic!("{role:?}: no status")
                };
                assert_eq!(s.clients.len(), 1);
            } else {
                assert!(reply.is_none(), "{role:?} must get no reply");
            }
        }
    }
}
