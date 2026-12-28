use std::path::{Path, PathBuf};

use futures::{SinkExt, StreamExt};
use nos_proto::{
    IpcCodec, IsisEvent, IsisInterfaceSummary, IsisNeighborSummary, IsisRequest, IsisSrSummary,
    Role,
};
use thiserror::Error;
use tokio_util::codec::{FramedRead, FramedWrite};

#[derive(Debug, Error)]
pub enum IsisClientError {
    #[error("could not connect to nos-isisd at {path}: {source}")]
    Connect {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("connection to nos-isisd closed unexpectedly")]
    ConnectionClosed,
    #[error("i/o error talking to nos-isisd: {0}")]
    Io(#[from] std::io::Error),
    #[error("nos-isisd sent an unexpected reply: {0}")]
    UnexpectedReply(&'static str),
}

async fn ask(isis_socket: &Path, req: IsisRequest) -> Result<IsisEvent, IsisClientError> {
    let stream = nos_pki::connect_role(isis_socket, Role::Isisd)
        .await
        .map_err(|source| IsisClientError::Connect {
            path: isis_socket.to_path_buf(),
            source,
        })?;
    let (r, w) = tokio::io::split(stream);
    let mut reader = FramedRead::new(r, IpcCodec::<IsisEvent>::default());
    let mut writer = FramedWrite::new(w, IpcCodec::<IsisRequest>::default());
    writer.send(req).await?;
    match reader.next().await {
        Some(Ok(ev)) => Ok(ev),
        Some(Err(e)) => Err(IsisClientError::Io(e)),
        None => Err(IsisClientError::ConnectionClosed),
    }
}

/// Every adjacency of one instance.
pub async fn get_neighbors(
    isis_socket: &Path,
) -> Result<Vec<IsisNeighborSummary>, IsisClientError> {
    match ask(isis_socket, IsisRequest::GetNeighbors).await? {
        IsisEvent::Neighbors(n) => Ok(n),
        _ => Err(IsisClientError::UnexpectedReply("reply to GetNeighbors")),
    }
}

/// Every circuit of one instance.
pub async fn get_interfaces(
    isis_socket: &Path,
) -> Result<Vec<IsisInterfaceSummary>, IsisClientError> {
    match ask(isis_socket, IsisRequest::GetInterfaces).await? {
        IsisEvent::Interfaces(i) => Ok(i),
        _ => Err(IsisClientError::UnexpectedReply("reply to GetInterfaces")),
    }
}

/// The segment routing state of one instance.
pub async fn get_segment_routing(isis_socket: &Path) -> Result<IsisSrSummary, IsisClientError> {
    match ask(isis_socket, IsisRequest::GetSegmentRouting).await? {
        IsisEvent::SegmentRouting(s) => Ok(s),
        _ => Err(IsisClientError::UnexpectedReply(
            "reply to GetSegmentRouting",
        )),
    }
}
