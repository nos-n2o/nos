//! Binds `--listen-socket` and serves `QosRequest::GetStatus`. Only `User`
//! and `Restd` (on a user's behalf) may ask.

use std::path::Path;
use std::sync::Arc;

use futures::{SinkExt, StreamExt};
use nos_pki::{Identity, Incoming, Listener, Stream};
use nos_proto::{IpcCodec, QosEvent, QosRequest, Role};
use tokio::task::JoinHandle;
use tokio_util::codec::{FramedRead, FramedWrite};
use tracing::{debug, info, warn};

use crate::daemon::Shared;
use crate::kernel::Kernel;
use crate::status;

/// No wildcard arm: a new request must be classified.
pub fn allowed(role: Role, request: &QosRequest) -> bool {
    match request {
        QosRequest::GetStatus => matches!(role, Role::User | Role::Restd),
    }
}

pub fn start(
    listen_socket: &Path,
    shared: Shared,
    kernel: Arc<dyn Kernel>,
    identity: &Identity,
) -> std::io::Result<JoinHandle<()>> {
    let listener = identity.listen(listen_socket)?;
    info!(socket = %listen_socket.display(), "qos IPC server listening");
    Ok(tokio::spawn(accept_loop(listener, shared, kernel)))
}

async fn accept_loop(listener: Listener, shared: Shared, kernel: Arc<dyn Kernel>) {
    loop {
        let incoming = listener.accept_resilient().await;
        tokio::spawn(serve(incoming, shared.clone(), kernel.clone()));
    }
}

async fn serve(incoming: Incoming, shared: Shared, kernel: Arc<dyn Kernel>) {
    match incoming.handshake_as(Role::parse).await {
        Ok((stream, role, _)) => handle_connection(stream, role, shared, kernel).await,
        Err(e) => debug!(error = %e, "qos IPC handshake refused"),
    }
}

async fn handle_connection(stream: Stream, role: Role, shared: Shared, kernel: Arc<dyn Kernel>) {
    let (read_half, write_half) = tokio::io::split(stream);
    let mut reader = FramedRead::new(read_half, IpcCodec::<QosRequest>::default());
    let mut writer = FramedWrite::new(write_half, IpcCodec::<QosEvent>::default());
    while let Some(msg) = reader.next().await {
        let request = match msg {
            Ok(r) => r,
            Err(e) => {
                warn!(error = %e, "qos IPC read error");
                break;
            }
        };
        if !allowed(role, &request) {
            warn!(
                role = role.as_str(),
                "qos request refused: this role may not send it"
            );
            break;
        }
        let QosRequest::GetStatus = request;
        let (att, k) = (shared.get(), kernel.clone());
        let Ok(s) = tokio::task::spawn_blocking(move || {
            status::build(&att, |i| k.classes(i), |i| k.qdiscs(i))
        })
        .await
        else {
            break;
        };
        if writer.send(QosEvent::Status(s)).await.is_err() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::kernel::Noop;
    use nos_pki::PeerId;

    #[test]
    fn only_users_and_restd_may_ask() {
        for role in Role::ALL {
            assert_eq!(
                allowed(role, &QosRequest::GetStatus),
                matches!(role, Role::User | Role::Restd),
                "{role:?}"
            );
        }
    }

    /// `User` and `Restd` are served, every other role gets no reply.
    #[tokio::test]
    async fn only_people_are_served() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("qos.sock");
        let id = nos_pki::testing::shared().identity("qosd", "");
        let _server = start(&path, Shared::new(), Arc::new(Noop::default()), &id).unwrap();
        for role in Role::ALL {
            let id = nos_pki::testing::shared().identity(role.as_str(), "x");
            let s = id.connect(&path, &PeerId::new("qosd", "")).await.unwrap();
            let (r, w) = tokio::io::split(s);
            let mut r = FramedRead::new(r, IpcCodec::<QosEvent>::default());
            let mut w = FramedWrite::new(w, IpcCodec::<QosRequest>::default());
            w.send(QosRequest::GetStatus).await.unwrap();
            let reply = tokio::time::timeout(Duration::from_secs(5), r.next())
                .await
                .unwrap_or_else(|_| panic!("{role:?}: connection left open"));
            if matches!(role, Role::User | Role::Restd) {
                assert!(matches!(reply, Some(Ok(QosEvent::Status(_)))), "{role:?}");
            } else {
                assert!(reply.is_none(), "{role:?} must get no reply");
            }
        }
    }
}
