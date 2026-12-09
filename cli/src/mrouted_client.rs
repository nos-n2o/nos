//! One-shot queries to `nos-mrouted` (#1827): the multicast `show` commands.

use std::path::{Path, PathBuf};

use futures::{SinkExt, StreamExt};
use nos_proto::mroute::{MroutedEvent, MroutedRequest};
use nos_proto::{IpcCodec, Role};
use thiserror::Error;
use tokio_util::codec::{FramedRead, FramedWrite};

#[derive(Debug, Error)]
pub enum MroutedClientError {
    #[error("could not connect to nos-mrouted at {path}: {source}")]
    Connect {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("connection to nos-mrouted closed unexpectedly")]
    ConnectionClosed,
    #[error("i/o error talking to nos-mrouted: {0}")]
    Io(#[from] std::io::Error),
    #[error("nos-mrouted: {0}")]
    Daemon(String),
}

/// Sends one request and returns the one reply; `MroutedEvent::Error` is an
/// `Err`.
pub async fn query(
    socket: &Path,
    request: MroutedRequest,
) -> Result<MroutedEvent, MroutedClientError> {
    let stream = nos_pki::connect(socket, Role::Mrouted, "")
        .await
        .map_err(|source| MroutedClientError::Connect {
            path: socket.to_path_buf(),
            source,
        })?;
    let (r, w) = tokio::io::split(stream);
    let mut reader = FramedRead::new(r, IpcCodec::<MroutedEvent>::default());
    let mut writer = FramedWrite::new(w, IpcCodec::<MroutedRequest>::default());
    writer.send(request).await?;
    match reader.next().await {
        Some(Ok(MroutedEvent::Error(e))) => Err(MroutedClientError::Daemon(e)),
        Some(Ok(event)) => Ok(event),
        Some(Err(e)) => Err(MroutedClientError::Io(e)),
        None => Err(MroutedClientError::ConnectionClosed),
    }
}
