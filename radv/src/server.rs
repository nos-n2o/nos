//! Binds `--listen-socket` and serves `RadvRequest::GetAdvertisements`/
//! `GetStatistics` from the live per-link state — backs `nos-cli`'s `show ipv6
//! router-advertisements` and the REST API. Mirrors `nos-lldp`'s `server.rs`.

use std::path::Path;
use std::time::Instant;

use futures::{SinkExt, StreamExt};
use nos_pki::{Identity, Incoming, Listener, Stream};
use nos_proto::{IpcCodec, RadvEvent, RadvRequest, Role};
use tokio::task::JoinHandle;
use tokio_util::codec::{FramedRead, FramedWrite};
use tracing::{debug, info, trace, warn};

use crate::state::Shared;

pub fn start(
    listen_socket: &Path,
    state: Shared,
    identity: &Identity,
) -> std::io::Result<JoinHandle<()>> {
    let listener = identity.listen(listen_socket)?;
    info!(socket = %listen_socket.display(), "radv IPC server listening");
    Ok(tokio::spawn(accept_loop(listener, state)))
}

/// Every request is a read-only query: for people, and `Restd` on their
/// behalf.
fn may_query(role: Role) -> bool {
    matches!(role, Role::User | Role::Restd)
}

async fn serve(incoming: Incoming, state: Shared) {
    match incoming.handshake_as(Role::parse).await {
        Ok((stream, role, _)) if may_query(role) => handle_connection(stream, state).await,
        Ok((_, role, name)) => warn!(
            role = role.as_str(), name = %name,
            "radv query refused: this role may not send it"
        ),
        Err(e) => debug!(error = %e, "radv IPC handshake refused"),
    }
}

async fn accept_loop(listener: Listener, state: Shared) {
    loop {
        let incoming = listener.accept_resilient().await;
        tokio::spawn(serve(incoming, state.clone()));
    }
}

async fn handle_connection(stream: Stream, state: Shared) {
    let (read_half, write_half) = tokio::io::split(stream);
    let mut reader = FramedRead::new(read_half, IpcCodec::<RadvRequest>::default());
    let mut writer = FramedWrite::new(write_half, IpcCodec::<RadvEvent>::default());

    while let Some(msg) = reader.next().await {
        let event = match msg {
            Ok(RadvRequest::GetAdvertisements) => {
                trace!("serving radv advertisement query");
                RadvEvent::Advertisements(state.advertisements(Instant::now()))
            }
            Ok(RadvRequest::GetStatistics) => {
                trace!("serving radv statistics query");
                RadvEvent::Statistics(state.statistics())
            }
            Err(e) => {
                warn!(error = %e, "radv IPC read error");
                break;
            }
        };
        if writer.send(event).await.is_err() {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use nos_pki::PeerId;
    use nos_proto::schema::RaProfile;

    type Reader = FramedRead<tokio::io::ReadHalf<Stream>, IpcCodec<RadvEvent>>;
    type Writer = FramedWrite<tokio::io::WriteHalf<Stream>, IpcCodec<RadvRequest>>;

    async fn connect(path: &Path, role: Role) -> (Reader, Writer) {
        let id = nos_pki::testing::shared().identity(role.as_str(), "x");
        let s = id.connect(path, &PeerId::new("radvd", "")).await.unwrap();
        let (r, w) = tokio::io::split(s);
        (
            FramedRead::new(r, IpcCodec::default()),
            FramedWrite::new(w, IpcCodec::default()),
        )
    }

    /// `User`/`Restd` get real replies; any other role has the connection
    /// closed with no frame.
    #[tokio::test]
    async fn only_people_are_served() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("radv.sock");
        let state = Shared::default();
        state.start("eth1", RaProfile::default());
        let id = nos_pki::testing::shared().identity("radvd", "");
        let _server = start(&path, state, &id).unwrap();

        for role in Role::ALL {
            let (mut r, mut w) = connect(&path, role).await;
            w.send(RadvRequest::GetStatistics).await.unwrap();
            let reply = tokio::time::timeout(Duration::from_secs(5), r.next())
                .await
                .unwrap_or_else(|_| panic!("{role:?}: connection left open"));
            if matches!(role, Role::User | Role::Restd) {
                let Some(Ok(RadvEvent::Statistics(s))) = reply else {
                    panic!("{role:?}: no statistics");
                };
                assert_eq!(s[0].interface, "eth1");
                w.send(RadvRequest::GetAdvertisements).await.unwrap();
                let Some(Ok(RadvEvent::Advertisements(a))) = r.next().await else {
                    panic!("{role:?}: no advertisements");
                };
                assert_eq!(a.len(), 1);
            } else {
                assert!(reply.is_none(), "{role:?} must get no reply");
            }
        }
    }
}
