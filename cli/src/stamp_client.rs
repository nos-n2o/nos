use std::path::{Path, PathBuf};

use futures::{SinkExt, StreamExt};
use nos_proto::{
    IpcCodec, Role, StampEvent, StampReflectorStatus, StampRequest, StampSessionStatus,
};
use thiserror::Error;
use tokio_util::codec::{FramedRead, FramedWrite};

#[derive(Debug, Error)]
pub enum StampClientError {
    #[error("could not connect to nos-stampd at {path}: {source}")]
    Connect {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("nos-stampd closed the connection or sent an unexpected answer")]
    BadAnswer,
    #[error("i/o error talking to nos-stampd: {0}")]
    Io(#[from] std::io::Error),
}

async fn ask(socket: &Path, request: StampRequest) -> Result<StampEvent, StampClientError> {
    let stream = nos_pki::connect(socket, Role::Stampd, "")
        .await
        .map_err(|source| StampClientError::Connect {
            path: socket.to_path_buf(),
            source,
        })?;
    let (r, w) = tokio::io::split(stream);
    let mut reader = FramedRead::new(r, IpcCodec::<StampEvent>::default());
    let mut writer = FramedWrite::new(w, IpcCodec::<StampRequest>::default());
    writer.send(request).await?;
    match reader.next().await {
        Some(event) => Ok(event?),
        None => Err(StampClientError::BadAnswer),
    }
}

/// Every session.
pub async fn get_sessions(socket: &Path) -> Result<Vec<StampSessionStatus>, StampClientError> {
    match ask(socket, StampRequest::GetSessions).await? {
        StampEvent::Sessions(s) => Ok(s),
        _ => Err(StampClientError::BadAnswer),
    }
}

/// Every reflector socket.
pub async fn get_reflector(socket: &Path) -> Result<Vec<StampReflectorStatus>, StampClientError> {
    match ask(socket, StampRequest::GetReflector).await? {
        StampEvent::Reflector(r) => Ok(r),
        _ => Err(StampClientError::BadAnswer),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_missing_socket_is_a_connect_error() {
        let e = get_reflector(Path::new("/nonexistent/stamp.sock"))
            .await
            .unwrap_err();
        assert!(e.to_string().contains("nos-stampd"), "{e}");
    }
}
