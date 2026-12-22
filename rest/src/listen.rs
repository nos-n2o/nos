//! `nos-restd`'s listener: the shared VRF-bound mTLS acceptor
//! (`nos_daemon::serve`) pinned to the table's `rest_api`.

pub use nos_daemon::serve::{serve, MAX_CONNECTIONS};

use crate::ipc::Daemons;

/// The listener of one routing table: serves `router` on the address its
/// `rest_api` pins, once it is bound in the table's VRF.
pub fn listener(
    table: String,
    daemons: &Daemons,
    router: axum::Router,
) -> nos_daemon::serve::Listener {
    let want: nos_daemon::serve::Want = Box::new(|d, table| {
        Box::pin(async move {
            match d.rest_api(table).await {
                Ok(api) => Some(api.map(|a| (a.address, a.port))),
                Err(e) => {
                    tracing::debug!(error = ?e, "could not read config; keeping current listener");
                    None
                }
            }
        })
    });
    nos_daemon::serve::Listener {
        table,
        daemons: daemons.pool(),
        router,
        noun: "rest api",
        listening_evt: "rest-api-listening",
        want,
    }
}
