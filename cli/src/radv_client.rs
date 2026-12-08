use std::path::{Path, PathBuf};

use futures::{SinkExt, StreamExt};
use nos_proto::{IpcCodec, RadvEvent, RadvLinkAdvertisement, RadvLinkStats, RadvRequest, Role};
use thiserror::Error;
use tokio_util::codec::{FramedRead, FramedWrite};

#[derive(Debug, Error)]
pub enum RadvClientError {
    #[error("could not connect to nos-radvd at {path}: {source}")]
    Connect {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("connection to nos-radvd closed unexpectedly")]
    ConnectionClosed,
    #[error("i/o error talking to nos-radvd: {0}")]
    Io(#[from] std::io::Error),
    #[error("nos-radvd sent an unexpected reply: {0}")]
    UnexpectedReply(&'static str),
}

/// Sends one request and returns the one reply.
async fn ask(radv_socket: &Path, request: RadvRequest) -> Result<RadvEvent, RadvClientError> {
    let stream = nos_pki::connect(radv_socket, Role::Radvd, "")
        .await
        .map_err(|source| RadvClientError::Connect {
            path: radv_socket.to_path_buf(),
            source,
        })?;
    let (r, w) = tokio::io::split(stream);
    let mut reader = FramedRead::new(r, IpcCodec::<RadvEvent>::default());
    let mut writer = FramedWrite::new(w, IpcCodec::<RadvRequest>::default());
    writer.send(request).await?;
    match reader.next().await {
        Some(Ok(event)) => Ok(event),
        Some(Err(e)) => Err(RadvClientError::Io(e)),
        None => Err(RadvClientError::ConnectionClosed),
    }
}

/// Fetches what every advertising link sends.
pub async fn get_advertisements(
    radv_socket: &Path,
) -> Result<Vec<RadvLinkAdvertisement>, RadvClientError> {
    match ask(radv_socket, RadvRequest::GetAdvertisements).await? {
        RadvEvent::Advertisements(neighbors) => Ok(neighbors),
        RadvEvent::Statistics(_) | RadvEvent::Neighbours(_) => Err(
            RadvClientError::UnexpectedReply("reply to GetAdvertisements"),
        ),
    }
}

/// Fetches every advertising link's counters.
pub async fn get_statistics(radv_socket: &Path) -> Result<Vec<RadvLinkStats>, RadvClientError> {
    match ask(radv_socket, RadvRequest::GetStatistics).await? {
        RadvEvent::Statistics(stats) => Ok(stats),
        RadvEvent::Advertisements(_) | RadvEvent::Neighbours(_) => {
            Err(RadvClientError::UnexpectedReply("reply to GetStatistics"))
        }
    }
}
