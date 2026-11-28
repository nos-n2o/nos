//! Owns the persistent push connection to `nos-bfdd`
//! (`BfdRequest::PushLacpMembers`, RFC 7130 §3): per aggregate, the members
//! LACP wants probed. Same full-resend shape as `interface_client`: the last
//! set per aggregate is cached and resent on every fresh connection.
//! `route` splits the one `LacpPush` stream `selection_loop` writes to.

use std::collections::HashMap;
use std::path::PathBuf;

use futures::SinkExt;
use nos_proto::{BfdRequest, IpcCodec, Role, ServiceRef};
use tokio::sync::{mpsc, watch};
use tokio_util::codec::FramedWrite;
use tracing::{info, warn};

use crate::interface_client::LacpPush;

const RECONNECT_DELAY: std::time::Duration = std::time::Duration::from_secs(1);

type Writer = FramedWrite<tokio::io::WriteHalf<nos_pki::Stream>, IpcCodec<BfdRequest>>;

/// Hands `BfdMembers` to `bfd`, everything else to `interface`; ends when
/// the sender side is gone.
pub async fn route(
    mut rx: mpsc::Receiver<LacpPush>,
    interface: mpsc::Sender<LacpPush>,
    bfd: mpsc::Sender<(String, Vec<String>)>,
) {
    while let Some(msg) = rx.recv().await {
        let sent = match msg {
            LacpPush::BfdMembers { aggregate, members } => {
                bfd.send((aggregate, members)).await.is_ok()
            }
            other => interface.send(other).await.is_ok(),
        };
        if !sent {
            return;
        }
    }
}

pub async fn run(
    watchdog_socket: PathBuf,
    mut rx: mpsc::Receiver<(String, Vec<String>)>,
    mut shutdown: watch::Receiver<bool>,
) {
    // ponytail: an aggregate removed from config keeps its last set here
    // (resent on reconnect); `nos-bfdd` fails open for a non-`Lacp` aggregate
    // and has no sessions for a removed one, and a re-added aggregate pushes
    // again at once.
    let mut cache: HashMap<String, Vec<String>> = HashMap::new();
    let mut writer: Option<Writer> = None;
    loop {
        if writer.is_none() {
            let Some(socket) = nos_daemon::watchdog::resolve_with_retry(
                &watchdog_socket,
                ServiceRef::Bfd,
                &mut shutdown,
            )
            .await
            else {
                return;
            };
            match nos_pki::connect(&socket, Role::Bfdd, "").await {
                Ok(stream) => {
                    let (_r, w) = tokio::io::split(stream);
                    let mut w = FramedWrite::new(w, IpcCodec::<BfdRequest>::default());
                    let mut ok = true;
                    for (aggregate, members) in &cache {
                        if send_push(&mut w, aggregate.clone(), members.clone())
                            .await
                            .is_err()
                        {
                            ok = false;
                            break;
                        }
                    }
                    if ok {
                        info!("lacp connected to nos-bfdd, resent cached micro-bfd member sets");
                        writer = Some(w);
                    }
                }
                Err(e) => warn!(error = %e, "failed to connect to nos-bfdd, retrying"),
            }
            if writer.is_none() {
                tokio::select! {
                    () = tokio::time::sleep(RECONNECT_DELAY) => {}
                    _ = shutdown.changed() => {
                        if *shutdown.borrow() {
                            return;
                        }
                    }
                }
                continue;
            }
        }
        tokio::select! {
            msg = rx.recv() => {
                let Some((aggregate, members)) = msg else { return };
                cache.insert(aggregate.clone(), members.clone());
                if let Some(w) = writer.as_mut()
                    && send_push(w, aggregate, members).await.is_err() {
                        writer = None;
                    }
            }
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return;
                }
            }
        }
    }
}

async fn send_push(w: &mut Writer, aggregate: String, members: Vec<String>) -> std::io::Result<()> {
    w.send(BfdRequest::PushLacpMembers { aggregate, members })
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_proto::LacpAggregateMembers;

    #[tokio::test]
    async fn route_splits_bfd_from_interface_pushes() {
        let (tx, rx) = mpsc::channel(8);
        let (itx, mut irx) = mpsc::channel(8);
        let (btx, mut brx) = mpsc::channel(8);
        let task = tokio::spawn(route(rx, itx, btx));
        tx.send(LacpPush::BfdMembers {
            aggregate: "bond0".into(),
            members: vec!["eth1".into()],
        })
        .await
        .unwrap();
        let m = LacpPush::Members(LacpAggregateMembers {
            aggregate: "bond0".into(),
            active_members: vec![],
        });
        tx.send(m.clone()).await.unwrap();
        assert_eq!(
            brx.recv().await.unwrap(),
            ("bond0".to_string(), vec!["eth1".to_string()])
        );
        assert_eq!(irx.recv().await.unwrap(), m);
        drop(tx);
        task.await.unwrap();
    }
}
