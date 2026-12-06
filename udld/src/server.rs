//! Binds `--listen-socket` and serves `UdldRequest`s: `GetPorts` reads and
//! `Clear` acts on the daemon actor (`daemon::Cmd`). Only `User` and `Restd`
//! (on a user's behalf) may ask.

use std::path::Path;

use futures::{SinkExt, StreamExt};
use nos_pki::{Identity, Incoming, Listener, Stream};
use nos_proto::{IpcCodec, Role, UdldEvent, UdldRequest};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio_util::codec::{FramedRead, FramedWrite};
use tracing::{debug, info, warn};

use crate::daemon::Cmd;

/// No wildcard arm: a new request must be classified.
pub fn allowed(role: Role, request: &UdldRequest) -> bool {
    match request {
        UdldRequest::GetPorts | UdldRequest::Clear { .. } => {
            matches!(role, Role::User | Role::Restd)
        }
    }
}

pub fn start(
    listen_socket: &Path,
    cmds: mpsc::Sender<Cmd>,
    identity: &Identity,
) -> std::io::Result<JoinHandle<()>> {
    let listener = identity.listen(listen_socket)?;
    info!(socket = %listen_socket.display(), "udld IPC server listening");
    Ok(tokio::spawn(accept_loop(listener, cmds)))
}

async fn accept_loop(listener: Listener, cmds: mpsc::Sender<Cmd>) {
    loop {
        let incoming = listener.accept_resilient().await;
        tokio::spawn(serve(incoming, cmds.clone()));
    }
}

async fn serve(incoming: Incoming, cmds: mpsc::Sender<Cmd>) {
    match incoming.handshake_as(Role::parse).await {
        Ok((stream, role, _)) => handle_connection(stream, role, cmds).await,
        Err(e) => debug!(error = %e, "udld IPC handshake refused"),
    }
}

async fn handle_connection(stream: Stream, role: Role, cmds: mpsc::Sender<Cmd>) {
    let (read_half, write_half) = tokio::io::split(stream);
    let mut reader = FramedRead::new(read_half, IpcCodec::<UdldRequest>::default());
    let mut writer = FramedWrite::new(write_half, IpcCodec::<UdldEvent>::default());
    while let Some(msg) = reader.next().await {
        let request = match msg {
            Ok(r) => r,
            Err(e) => {
                warn!(error = %e, "udld IPC read error");
                break;
            }
        };
        if !allowed(role, &request) {
            warn!(
                role = role.as_str(),
                "udld request refused: this role may not send it"
            );
            break;
        }
        let (tx, rx) = oneshot::channel();
        let cmd = match request {
            UdldRequest::GetPorts => Cmd::Get(tx),
            UdldRequest::Clear { interface } => Cmd::Clear(interface, tx),
        };
        if cmds.send(cmd).await.is_err() {
            break;
        }
        let Some(event) = event_of(rx).await else {
            break;
        };
        if writer.send(event).await.is_err() {
            break;
        }
    }
}

type Reply = oneshot::Receiver<Answer>;

/// What the actor answers.
pub enum Answer {
    Ports(Vec<nos_proto::UdldPortStatus>),
    Cleared(bool),
}

async fn event_of(rx: Reply) -> Option<UdldEvent> {
    match rx.await.ok()? {
        Answer::Ports(p) => Some(UdldEvent::Ports(p)),
        Answer::Cleared(c) => Some(UdldEvent::Cleared(c)),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use nos_pki::PeerId;

    type Reader = FramedRead<tokio::io::ReadHalf<Stream>, IpcCodec<UdldEvent>>;
    type Writer = FramedWrite<tokio::io::WriteHalf<Stream>, IpcCodec<UdldRequest>>;

    async fn connect(path: &Path, role: Role) -> (Reader, Writer) {
        let id = nos_pki::testing::shared().identity(role.as_str(), "x");
        let s = id.connect(path, &PeerId::new("udldd", "")).await.unwrap();
        let (r, w) = tokio::io::split(s);
        (
            FramedRead::new(r, IpcCodec::default()),
            FramedWrite::new(w, IpcCodec::default()),
        )
    }

    /// A stand-in for the actor: answers every command from a fixed table.
    fn fake_actor(mut rx: mpsc::Receiver<Cmd>) {
        tokio::spawn(async move {
            while let Some(c) = rx.recv().await {
                match c {
                    Cmd::Get(tx) => {
                        let _ = tx.send(Answer::Ports(Vec::new()));
                    }
                    Cmd::Clear(name, tx) => {
                        let _ = tx.send(Answer::Cleared(name == "eth1"));
                    }
                }
            }
        });
    }

    /// `User` and `Restd` are served, every other role gets no reply.
    #[tokio::test]
    async fn only_people_are_served() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("udld.sock");
        let (tx, rx) = mpsc::channel(4);
        fake_actor(rx);
        let id = nos_pki::testing::shared().identity("udldd", "");
        let _server = start(&path, tx, &id).unwrap();
        for role in Role::ALL {
            let (mut r, mut w) = connect(&path, role).await;
            w.send(UdldRequest::GetPorts).await.unwrap();
            let reply = tokio::time::timeout(Duration::from_secs(5), r.next())
                .await
                .unwrap_or_else(|_| panic!("{role:?}: connection left open"));
            if matches!(role, Role::User | Role::Restd) {
                assert!(matches!(reply, Some(Ok(UdldEvent::Ports(_)))), "{role:?}");
                w.send(UdldRequest::Clear {
                    interface: "eth1".into(),
                })
                .await
                .unwrap();
                assert!(matches!(r.next().await, Some(Ok(UdldEvent::Cleared(true)))));
                w.send(UdldRequest::Clear {
                    interface: "eth9".into(),
                })
                .await
                .unwrap();
                assert!(matches!(
                    r.next().await,
                    Some(Ok(UdldEvent::Cleared(false)))
                ));
            } else {
                assert!(reply.is_none(), "{role:?} must get no reply");
            }
        }
    }

    #[test]
    fn only_users_and_restd_may_ask() {
        let clear = UdldRequest::Clear {
            interface: "eth1".into(),
        };
        for role in Role::ALL {
            let ok = matches!(role, Role::User | Role::Restd);
            assert_eq!(allowed(role, &UdldRequest::GetPorts), ok, "{role:?}");
            assert_eq!(allowed(role, &clear), ok, "{role:?}");
        }
    }
}
