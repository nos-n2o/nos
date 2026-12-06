use std::path::{Path, PathBuf};

use futures::{SinkExt, StreamExt};
use nos_proto::{IpcCodec, Role, UdldEvent, UdldPortStatus, UdldRequest};
use thiserror::Error;
use tokio_util::codec::{FramedRead, FramedWrite};

#[derive(Debug, Error)]
pub enum UdldClientError {
    #[error("could not connect to nos-udldd at {path}: {source}")]
    Connect {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("connection to nos-udldd closed unexpectedly")]
    ConnectionClosed,
    #[error("i/o error talking to nos-udldd: {0}")]
    Io(#[from] std::io::Error),
    #[error("nos-udldd sent an unexpected reply: {0}")]
    UnexpectedReply(&'static str),
}

/// Sends one request and returns the one reply.
async fn ask(udld_socket: &Path, request: UdldRequest) -> Result<UdldEvent, UdldClientError> {
    let stream = nos_pki::connect(udld_socket, Role::Udldd, "")
        .await
        .map_err(|source| UdldClientError::Connect {
            path: udld_socket.to_path_buf(),
            source,
        })?;
    let (r, w) = tokio::io::split(stream);
    let mut reader = FramedRead::new(r, IpcCodec::<UdldEvent>::default());
    let mut writer = FramedWrite::new(w, IpcCodec::<UdldRequest>::default());
    writer.send(request).await?;
    match reader.next().await {
        Some(Ok(event)) => Ok(event),
        Some(Err(e)) => Err(UdldClientError::Io(e)),
        None => Err(UdldClientError::ConnectionClosed),
    }
}

/// Every UDLD-enabled interface.
pub async fn get_ports(udld_socket: &Path) -> Result<Vec<UdldPortStatus>, UdldClientError> {
    match ask(udld_socket, UdldRequest::GetPorts).await? {
        UdldEvent::Ports(p) => Ok(p),
        UdldEvent::Cleared(_) => Err(UdldClientError::UnexpectedReply("reply to GetPorts")),
    }
}

/// Releases an interface UDLD holds down; `false`: UDLD does not run on it.
pub async fn clear(udld_socket: &Path, interface: String) -> Result<bool, UdldClientError> {
    match ask(udld_socket, UdldRequest::Clear { interface }).await? {
        UdldEvent::Cleared(c) => Ok(c),
        UdldEvent::Ports(_) => Err(UdldClientError::UnexpectedReply("reply to Clear")),
    }
}
