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
    use super::*;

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
