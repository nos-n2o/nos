use std::path::{Path, PathBuf};

use futures::{SinkExt, StreamExt};
use nos_proto::{IpcCodec, Role, VrrpEvent, VrrpRequest, VrrpRouterStatus};
use thiserror::Error;
use tokio_util::codec::{FramedRead, FramedWrite};

#[derive(Debug, Error)]
pub enum VrrpClientError {
    #[error("could not connect to nos-vrrpd at {path}: {source}")]
    Connect {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("connection to nos-vrrpd closed unexpectedly")]
    ConnectionClosed,
    #[error("i/o error talking to nos-vrrpd: {0}")]
    Io(#[from] std::io::Error),
}

/// Every virtual router `nos-vrrpd` runs (`show vrrp`).
pub async fn get_routers(socket: &Path) -> Result<Vec<VrrpRouterStatus>, VrrpClientError> {
    let stream = nos_pki::connect(socket, Role::Vrrpd, "")
        .await
        .map_err(|source| VrrpClientError::Connect {
            path: socket.to_path_buf(),
            source,
        })?;
    let (r, w) = tokio::io::split(stream);
    let mut reader = FramedRead::new(r, IpcCodec::<VrrpEvent>::default());
    let mut writer = FramedWrite::new(w, IpcCodec::<VrrpRequest>::default());
    writer.send(VrrpRequest::GetRouters).await?;
    match reader.next().await {
        Some(Ok(VrrpEvent::Routers(r))) => Ok(r),
        Some(Err(e)) => Err(VrrpClientError::Io(e)),
        None => Err(VrrpClientError::ConnectionClosed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn asks_once_and_reports_a_closed_connection() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("vrrp.sock");
        assert!(matches!(
            get_routers(&path).await,
            Err(VrrpClientError::Connect { .. })
        ));
        let listener = nos_pki::testing::shared()
            .identity("vrrpd", "")
            .listen(&path)
            .unwrap();
        let server = tokio::spawn(async move {
            for reply in [true, false] {
                let (s, _) = listener.accept().await.unwrap().handshake().await.unwrap();
                let (r, w) = tokio::io::split(s);
                let mut reader = FramedRead::new(r, IpcCodec::<VrrpRequest>::default());
                let mut writer = FramedWrite::new(w, IpcCodec::<VrrpEvent>::default());
                let _ = reader.next().await;
                if reply {
                    writer
                        .send(VrrpEvent::Routers(vec![VrrpRouterStatus::default()]))
                        .await
                        .unwrap();
                }
            }
        });
        assert_eq!(get_routers(&path).await.unwrap().len(), 1);
        assert!(matches!(
            get_routers(&path).await,
            Err(VrrpClientError::ConnectionClosed)
        ));
        server.await.unwrap();
    }
}
