use std::path::{Path, PathBuf};

use futures::{SinkExt, StreamExt};
use nos_proto::{IpcCodec, QosEvent, QosRequest, QosStatus, Role};
use thiserror::Error;
use tokio_util::codec::{FramedRead, FramedWrite};

#[derive(Debug, Error)]
pub enum QosClientError {
    #[error("could not connect to nos-qosd at {path}: {source}")]
    Connect {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("connection to nos-qosd closed unexpectedly")]
    ConnectionClosed,
    #[error("i/o error talking to nos-qosd: {0}")]
    Io(#[from] std::io::Error),
}

/// The sFlow agent status.
pub async fn get_status(qos_socket: &Path) -> Result<QosStatus, QosClientError> {
    let stream = nos_pki::connect(qos_socket, Role::Qosd, "")
        .await
        .map_err(|source| QosClientError::Connect {
            path: qos_socket.to_path_buf(),
            source,
        })?;
    let (r, w) = tokio::io::split(stream);
    let mut reader = FramedRead::new(r, IpcCodec::<QosEvent>::default());
    let mut writer = FramedWrite::new(w, IpcCodec::<QosRequest>::default());
    writer.send(QosRequest::GetStatus).await?;
    match reader.next().await {
        Some(Ok(QosEvent::Status(s))) => Ok(s),
        Some(Err(e)) => Err(QosClientError::Io(e)),
        None => Err(QosClientError::ConnectionClosed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_missing_socket_is_a_connect_error() {
        let e = get_status(Path::new("/nonexistent/qos.sock"))
            .await
            .unwrap_err();
        assert!(e.to_string().contains("nos-qosd"), "{e}");
    }
}
