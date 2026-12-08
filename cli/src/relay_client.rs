use std::path::{Path, PathBuf};

use futures::{SinkExt, StreamExt};
use nos_proto::{IpcCodec, RelayEvent, RelayRequest, RelayStatus, Role};
use thiserror::Error;
use tokio_util::codec::{FramedRead, FramedWrite};

#[derive(Debug, Error)]
pub enum RelayClientError {
    #[error("could not connect to nos-relayd at {path}: {source}")]
    Connect {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("connection to nos-relayd closed unexpectedly")]
    ConnectionClosed,
    #[error("i/o error talking to nos-relayd: {0}")]
    Io(#[from] std::io::Error),
}

/// The DHCP relay counters.
pub async fn get_status(relay_socket: &Path) -> Result<RelayStatus, RelayClientError> {
    let stream = nos_pki::connect(relay_socket, Role::Relayd, "")
        .await
        .map_err(|source| RelayClientError::Connect {
            path: relay_socket.to_path_buf(),
            source,
        })?;
    let (r, w) = tokio::io::split(stream);
    let mut reader = FramedRead::new(r, IpcCodec::<RelayEvent>::default());
    let mut writer = FramedWrite::new(w, IpcCodec::<RelayRequest>::default());
    writer.send(RelayRequest::Status).await?;
    match reader.next().await {
        Some(Ok(RelayEvent::Status(s))) => Ok(s),
        Some(Err(e)) => Err(RelayClientError::Io(e)),
        None => Err(RelayClientError::ConnectionClosed),
    }
}
