//! The Linux VRF device of a routing table, through the table's `nos-ribd`.

use std::path::Path;

use nos_proto::{RibEvent, RibRequest, Role, ServiceRef};

use crate::ipc::one_shot;
use crate::watchdog::resolve_once;

/// The VRF device name of routing table `table`. `None` when the broker does
/// not know the table, its `nos-ribd` is down or has no VRF yet: every case
/// is transient, so callers retry on their next tick.
pub async fn vrf_device(watchdog_socket: &Path, table: &str) -> Option<String> {
    let socket = resolve_once(watchdog_socket, &ServiceRef::RibTable(table.to_string())).await?;
    match one_shot(&socket, Role::Ribd, RibRequest::GetVrfName).await? {
        RibEvent::VrfName(name) => name,
        _ => None,
    }
}
