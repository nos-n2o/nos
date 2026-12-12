use std::path::{Path, PathBuf};

use futures::{SinkExt, StreamExt};
use nos_proto::{IpcCodec, Role, SflowEvent, SflowRequest, SflowStatus};
use thiserror::Error;
use tokio_util::codec::{FramedRead, FramedWrite};

#[derive(Debug, Error)]
pub enum SflowClientError {
    #[error("could not connect to nos-sflowd at {path}: {source}")]
    Connect {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("connection to nos-sflowd closed unexpectedly")]
    ConnectionClosed,
    #[error("i/o error talking to nos-sflowd: {0}")]
    Io(#[from] std::io::Error),
}

/// The sFlow agent status.
pub async fn get_status(sflow_socket: &Path) -> Result<SflowStatus, SflowClientError> {
    let stream = nos_pki::connect(sflow_socket, Role::Sflowd, "")
        .await
        .map_err(|source| SflowClientError::Connect {
            path: sflow_socket.to_path_buf(),
            source,
        })?;
    let (r, w) = tokio::io::split(stream);
    let mut reader = FramedRead::new(r, IpcCodec::<SflowEvent>::default());
    let mut writer = FramedWrite::new(w, IpcCodec::<SflowRequest>::default());
    writer.send(SflowRequest::GetStatus).await?;
    match reader.next().await {
        Some(Ok(SflowEvent::Status(s))) => Ok(s),
        Some(Err(e)) => Err(SflowClientError::Io(e)),
        None => Err(SflowClientError::ConnectionClosed),
    }
}
