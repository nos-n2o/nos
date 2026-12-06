//! `action shutdown` of a storm limit (#1778): one fire-and-forget
//! `SetErrDisabled { source: Storm }` to `nos-interfaced`.

use std::path::Path;

use futures::SinkExt;
use nos_proto::{ErrDisableSource, InterfaceRequest, IpcCodec, Role, ServiceRef};
use tokio_util::codec::FramedWrite;
use tracing::{info, warn};

/// Err-disables (`disabled`) or releases `port` (an `Interface` or
/// `PortAggregate` name): the `storm` source only.
pub async fn storm(watchdog_socket: &Path, port: &str, disabled: bool) {
    let Some(socket) =
        nos_daemon::watchdog::resolve_once(watchdog_socket, &ServiceRef::Interfaces).await
    else {
        warn!(port, "storm shutdown not sent: nos-interfaced not resolved");
        return;
    };
    let Ok(conn) = nos_pki::connect(&socket, Role::Interfaced, "").await else {
        warn!(
            port,
            "storm shutdown not sent: cannot connect to nos-interfaced"
        );
        return;
    };
    let mut w = FramedWrite::new(conn, IpcCodec::<InterfaceRequest>::default());
    let request = InterfaceRequest::SetErrDisabled {
        port: port.to_string(),
        disabled,
        source: ErrDisableSource::Storm,
    };
    match w.send(request).await {
        Ok(()) => info!(port, "storm control err-disabled the port"),
        Err(e) => warn!(port, error = %e, "storm shutdown not sent"),
    }
}
