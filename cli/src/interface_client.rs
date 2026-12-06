use std::path::{Path, PathBuf};

use nos_daemon::ipc::{self, IpcError};
use nos_proto::{InterfaceEvent, InterfaceRequest, InterfaceStatus, PortAggregateStatus, Role};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum InterfaceClientError {
    #[error("could not connect to nos-interfaced at {path}: {source}")]
    Connect {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("connection to nos-interfaced closed unexpectedly")]
    ConnectionClosed,
    #[error("i/o error talking to nos-interfaced: {0}")]
    Io(#[from] std::io::Error),
    #[error("nos-interfaced reported an error: {0}")]
    Daemon(String),
}

async fn ask(
    interface_socket: &Path,
    req: InterfaceRequest,
) -> Result<InterfaceEvent, InterfaceClientError> {
    ipc::request(interface_socket, Role::Interfaced, req)
        .await
        .map_err(|e| match e {
            IpcError::Connect { path, source } => InterfaceClientError::Connect { path, source },
            IpcError::Io(e) => InterfaceClientError::Io(e),
            IpcError::Closed => InterfaceClientError::ConnectionClosed,
            IpcError::Timeout(_) => InterfaceClientError::Io(std::io::ErrorKind::TimedOut.into()),
        })
}

/// Fetches every configured interface's reconciled status.
pub async fn get_interfaces(
    interface_socket: &Path,
) -> Result<Vec<InterfaceStatus>, InterfaceClientError> {
    match ask(interface_socket, InterfaceRequest::GetInterfaces).await? {
        InterfaceEvent::Interfaces(statuses) => Ok(statuses),
        _ => Err(InterfaceClientError::Daemon(
            "unexpected event in reply to GetInterfaces".to_string(),
        )),
    }
}

/// Fetches one named interface's reconciled status. `Ok(None)` means no such
/// interface is configured.
pub async fn get_interface(
    interface_socket: &Path,
    name: &str,
) -> Result<Option<InterfaceStatus>, InterfaceClientError> {
    match ask(
        interface_socket,
        InterfaceRequest::GetInterface {
            name: name.to_string(),
        },
    )
    .await?
    {
        InterfaceEvent::Interface(status) => Ok(Some(status)),
        InterfaceEvent::NotFound => Ok(None),
        _ => Err(InterfaceClientError::Daemon(
            "unexpected event in reply to GetInterface".to_string(),
        )),
    }
}

/// Fetches what one broadcast domain's bridge learned (#1577). `Ok(None)`
/// means no such domain is configured.
pub async fn get_mdb(
    interface_socket: &Path,
    domain: &str,
) -> Result<Option<nos_proto::MdbView>, InterfaceClientError> {
    match ask(
        interface_socket,
        InterfaceRequest::GetMdb {
            domain: domain.to_string(),
        },
    )
    .await?
    {
        InterfaceEvent::Mdb(v) => Ok(Some(v)),
        InterfaceEvent::NotFound => Ok(None),
        _ => Err(InterfaceClientError::Daemon(
            "unexpected event in reply to GetMdb".to_string(),
        )),
    }
}

/// A plain domain's bridge FDB (#1738). `Ok(None)`: no such domain.
pub async fn get_fdb(
    interface_socket: &Path,
    domain: &str,
    mac: Option<&str>,
) -> Result<Option<nos_proto::FdbTable>, InterfaceClientError> {
    match ask(
        interface_socket,
        InterfaceRequest::GetFdb {
            domain: domain.to_string(),
            mac: mac.map(str::to_string),
        },
    )
    .await?
    {
        InterfaceEvent::Fdb(t) => Ok(Some(t)),
        InterfaceEvent::NotFound => Ok(None),
        _ => Err(InterfaceClientError::Daemon(
            "unexpected event in reply to GetFdb".to_string(),
        )),
    }
}

/// Deletes a plain domain's dynamic FDB entries (#1738); `Ok(None)`: no such domain.
pub async fn clear_fdb(
    interface_socket: &Path,
    domain: &str,
    mac: Option<String>,
    interface: Option<String>,
) -> Result<Option<u32>, InterfaceClientError> {
    match ask(
        interface_socket,
        InterfaceRequest::ClearFdb {
            domain: domain.to_string(),
            mac,
            interface,
        },
    )
    .await?
    {
        InterfaceEvent::Cleared { count } => Ok(Some(count)),
        InterfaceEvent::NotFound => Ok(None),
        _ => Err(InterfaceClientError::Daemon(
            "unexpected event in reply to ClearFdb".to_string(),
        )),
    }
}

/// The kernel neighbour table (#1737).
pub async fn get_neighbours(
    interface_socket: &Path,
    family: nos_proto::NeighbourFamily,
    routing_table: Option<String>,
    interface: Option<String>,
) -> Result<nos_proto::NeighbourTable, InterfaceClientError> {
    match ask(
        interface_socket,
        InterfaceRequest::GetNeighbours {
            family,
            routing_table,
            interface,
        },
    )
    .await?
    {
        InterfaceEvent::Neighbours(t) => Ok(t),
        _ => Err(InterfaceClientError::Daemon(
            "unexpected event in reply to GetNeighbours".to_string(),
        )),
    }
}

/// Deletes dynamic neighbour entries; returns how many (#1737).
pub async fn clear_neighbours(
    interface_socket: &Path,
    family: nos_proto::NeighbourFamily,
    routing_table: Option<String>,
    interface: Option<String>,
    address: Option<std::net::IpAddr>,
) -> Result<u32, InterfaceClientError> {
    match ask(
        interface_socket,
        InterfaceRequest::ClearNeighbours {
            family,
            routing_table,
            interface,
            address,
        },
    )
    .await?
    {
        InterfaceEvent::Cleared { count } => Ok(count),
        _ => Err(InterfaceClientError::Daemon(
            "unexpected event in reply to ClearNeighbours".to_string(),
        )),
    }
}

/// Fetches every configured port aggregate's reconciled status.
pub async fn get_port_aggregates(
    interface_socket: &Path,
) -> Result<Vec<PortAggregateStatus>, InterfaceClientError> {
    match ask(interface_socket, InterfaceRequest::GetPortAggregates).await? {
        InterfaceEvent::PortAggregates(statuses) => Ok(statuses),
        _ => Err(InterfaceClientError::Daemon(
            "unexpected event in reply to GetPortAggregates".to_string(),
        )),
    }
}

/// Fetches one named port aggregate's reconciled status. `Ok(None)` means no
/// such aggregate is configured.
pub async fn get_port_aggregate(
    interface_socket: &Path,
    name: &str,
) -> Result<Option<PortAggregateStatus>, InterfaceClientError> {
    match ask(
        interface_socket,
        InterfaceRequest::GetPortAggregate {
            name: name.to_string(),
        },
    )
    .await?
    {
        InterfaceEvent::PortAggregate(status) => Ok(Some(status)),
        InterfaceEvent::NotFound => Ok(None),
        _ => Err(InterfaceClientError::Daemon(
            "unexpected event in reply to GetPortAggregate".to_string(),
        )),
    }
}
