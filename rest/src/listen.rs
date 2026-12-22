//! `nos-restd`'s listener: the shared VRF-bound mTLS acceptor
//! (`nos_daemon::serve`) pinned to the table's `rest_api`.

pub use nos_daemon::serve::{serve, MAX_CONNECTIONS};

use crate::ipc::Daemons;

/// Owns the REST listener of one routing table.
pub struct Listener {
    pub table: String,
    pub daemons: Daemons,
    pub router: axum::Router,
}

impl Listener {
    pub async fn run(self, shutdown: tokio::sync::watch::Receiver<bool>) {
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
            table: self.table,
            daemons: self.daemons.pool(),
            router: self.router,
            noun: "rest api",
            listening_evt: "rest-api-listening",
            want,
        }
        .run(shutdown)
        .await;
    }
}
