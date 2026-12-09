//! Binds `--listen-socket` and serves `VrrpRequest::GetRouters` from the live
//! status (`show vrrp`, REST `GET /v1/vrrp`). Mirrors `nos-radvd`'s server.

use std::path::Path;

use futures::{SinkExt, StreamExt};
use nos_pki::{Identity, Incoming, Listener, Stream};
use nos_proto::{IpcCodec, Role, VrrpEvent, VrrpRequest};
use tokio::task::JoinHandle;
use tokio_util::codec::{FramedRead, FramedWrite};
use tracing::{debug, info, warn};

use crate::router::Status;

pub fn start(
    listen_socket: &Path,
    status: Status,
    identity: &Identity,
) -> std::io::Result<JoinHandle<()>> {
    let listener = identity.listen(listen_socket)?;
    info!(socket = %listen_socket.display(), "vrrp IPC server listening");
    Ok(tokio::spawn(accept_loop(listener, status)))
}

async fn accept_loop(listener: Listener, status: Status) {
    loop {
        let incoming = listener.accept_resilient().await;
        tokio::spawn(serve(incoming, status.clone()));
    }
}

async fn serve(incoming: Incoming, status: Status) {
    match incoming.handshake_as(Role::parse).await {
        Ok((stream, role, _)) => handle_connection(stream, role, status).await,
        Err(e) => debug!(error = %e, "vrrp IPC handshake refused"),
    }
}

async fn handle_connection(stream: Stream, role: Role, status: Status) {
    let (r, w) = tokio::io::split(stream);
    let mut reader = FramedRead::new(r, IpcCodec::<VrrpRequest>::default());
    let mut writer = FramedWrite::new(w, IpcCodec::<VrrpEvent>::default());
    while let Some(Ok(req)) = reader.next().await {
        if !nos_proto::vrrp::allowed(role, &req) {
            warn!(
                role = role.as_str(),
                "vrrp request refused: this role may not send it"
            );
            break;
        }
        let event = match req {
            VrrpRequest::GetRouters => VrrpEvent::Routers(status.rows()),
        };
        if writer.send(event).await.is_err() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::router::tests::cfg;

    #[tokio::test]
    async fn serves_people_and_refuses_daemons() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("vrrp.sock");
        let status = Status::default();
        status.update(&cfg(&["10.0.0.1"])[0], |_| {});
        let id = nos_pki::testing::shared().identity("vrrpd", "");
        let task = start(&path, status, &id).unwrap();
        let ev: VrrpEvent = nos_daemon::ipc::request(&path, Role::Vrrpd, VrrpRequest::GetRouters)
            .await
            .unwrap();
        let VrrpEvent::Routers(rows) = ev;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].vrid, 9);
        // A daemon identity is refused: the connection closes, no reply.
        let bgpd = nos_pki::testing::shared().identity("bgpd", "r1");
        let conn = bgpd
            .connect(&path, &nos_pki::PeerId::new("vrrpd", ""))
            .await
            .unwrap();
        let (r, w) = tokio::io::split(conn);
        let mut reader = FramedRead::new(r, IpcCodec::<VrrpEvent>::default());
        let mut writer = FramedWrite::new(w, IpcCodec::<VrrpRequest>::default());
        writer.send(VrrpRequest::GetRouters).await.unwrap();
        assert!(reader.next().await.is_none());
        task.abort();
    }
}
