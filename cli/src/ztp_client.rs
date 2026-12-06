use std::path::{Path, PathBuf};

use futures::{SinkExt, StreamExt};
use nos_proto::{IpcCodec, Role, ZtpEvent, ZtpRequest, ZtpStatus};
use thiserror::Error;
use tokio_util::codec::{FramedRead, FramedWrite};

#[derive(Debug, Error)]
pub enum ZtpClientError {
    #[error("could not connect to nos-ztpd at {path}: {source}")]
    Connect {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("connection to nos-ztpd closed unexpectedly")]
    ConnectionClosed,
    #[error("i/o error talking to nos-ztpd: {0}")]
    Io(#[from] std::io::Error),
}

/// The ZTP status.
pub async fn get_status(ztp_socket: &Path) -> Result<ZtpStatus, ZtpClientError> {
    let stream = nos_pki::connect(ztp_socket, Role::Ztpd, "")
        .await
        .map_err(|source| ZtpClientError::Connect {
            path: ztp_socket.to_path_buf(),
            source,
        })?;
    let (r, w) = tokio::io::split(stream);
    let mut reader = FramedRead::new(r, IpcCodec::<ZtpEvent>::default());
    let mut writer = FramedWrite::new(w, IpcCodec::<ZtpRequest>::default());
    writer.send(ZtpRequest::Status).await?;
    match reader.next().await {
        Some(Ok(ZtpEvent::Status(s))) => Ok(s),
        Some(Err(e)) => Err(ZtpClientError::Io(e)),
        None => Err(ZtpClientError::ConnectionClosed),
    }
}
