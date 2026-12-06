use std::path::{Path, PathBuf};

use futures::{SinkExt, StreamExt};
use nos_proto::{IpcCodec, NtpEvent, NtpRequest, NtpStatus, Role};
use thiserror::Error;
use tokio_util::codec::{FramedRead, FramedWrite};

#[derive(Debug, Error)]
pub enum NtpClientError {
    #[error("could not connect to nos-ntpd at {path}: {source}")]
    Connect {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("connection to nos-ntpd closed unexpectedly")]
    ConnectionClosed,
    #[error("i/o error talking to nos-ntpd: {0}")]
    Io(#[from] std::io::Error),
}

/// The ZTP status.
pub async fn get_status(ntp_socket: &Path) -> Result<NtpStatus, NtpClientError> {
    let stream = nos_pki::connect(ntp_socket, Role::Ntpd, "")
        .await
        .map_err(|source| NtpClientError::Connect {
            path: ntp_socket.to_path_buf(),
            source,
        })?;
    let (r, w) = tokio::io::split(stream);
    let mut reader = FramedRead::new(r, IpcCodec::<NtpEvent>::default());
    let mut writer = FramedWrite::new(w, IpcCodec::<NtpRequest>::default());
    writer.send(NtpRequest::Status).await?;
    match reader.next().await {
        Some(Ok(NtpEvent::Status(s))) => Ok(s),
        Some(Err(e)) => Err(NtpClientError::Io(e)),
        None => Err(NtpClientError::ConnectionClosed),
    }
}
