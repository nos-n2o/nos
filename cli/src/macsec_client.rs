use std::path::{Path, PathBuf};

use futures::{SinkExt, StreamExt};
use nos_proto::{IpcCodec, MacsecEvent, MacsecRequest, MacsecStatus, Role};
use thiserror::Error;
use tokio_util::codec::{FramedRead, FramedWrite};

#[derive(Debug, Error)]
pub enum MacsecClientError {
    #[error("could not connect to nos-macsecd at {path}: {source}")]
    Connect {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("connection to nos-macsecd closed unexpectedly")]
    ConnectionClosed,
    #[error("i/o error talking to nos-macsecd: {0}")]
    Io(#[from] std::io::Error),
}

/// The macsec status.
pub async fn get_status(macsec_socket: &Path) -> Result<MacsecStatus, MacsecClientError> {
    let stream = nos_pki::connect(macsec_socket, Role::Macsecd, "")
        .await
        .map_err(|source| MacsecClientError::Connect {
            path: macsec_socket.to_path_buf(),
            source,
        })?;
    let (r, w) = tokio::io::split(stream);
    let mut reader = FramedRead::new(r, IpcCodec::<MacsecEvent>::default());
    let mut writer = FramedWrite::new(w, IpcCodec::<MacsecRequest>::default());
    writer.send(MacsecRequest::GetStatus).await?;
    match reader.next().await {
        Some(Ok(MacsecEvent::Status(s))) => Ok(s),
        Some(Err(e)) => Err(MacsecClientError::Io(e)),
        None => Err(MacsecClientError::ConnectionClosed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_missing_socket_is_a_connect_error() {
        let e = get_status(Path::new("/nonexistent/macsec.sock"))
            .await
            .unwrap_err();
        assert!(e.to_string().contains("nos-macsecd"), "{e}");
    }
}
