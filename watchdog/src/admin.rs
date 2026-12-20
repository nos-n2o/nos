//! Console recovery of the `admin` password (#1917): `nos-watchdogd --reset-admin`.
//!
//! The server side is a second broker socket in a `0700` directory: the file
//! system is the access control (root only), so no certificate is needed. It
//! serves `ResetAdminPassword` and nothing else; the normal broker socket
//! refuses that request for every peer (`broker::allowed`).

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use nos_pki::Identity;
use nos_proto::{IpcCodec, WatchdogEvent, WatchdogRequest};
use tokio::io::split;
use tokio::task::JoinHandle;
use tokio_util::codec::{FramedRead, FramedWrite};
use tracing::{info, warn};

use crate::pki::Pki;
use crate::users_client;

/// The user a console reset targets.
const ADMIN: &str = "admin";
/// One request per connection, answered within this time (hashing is ~100 ms).
const CALL_TIMEOUT: Duration = Duration::from_secs(30);

/// Why the client must not run: only root may reset (the socket is root-only too).
pub fn client_refusal(euid: u32) -> Option<&'static str> {
    (euid != 0).then_some("must run as root")
}

/// Binds the admin socket (`0700` directory and `0600` socket owned by the watchdog's uid: only it and root can open it) and serves it.
pub fn start(socket: &Path, pki: Arc<Pki>, config_socket: PathBuf) -> io::Result<JoinHandle<()>> {
    use std::os::unix::fs::PermissionsExt;
    if let Some(dir) = socket.parent() {
        std::fs::create_dir_all(dir)?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    let listener = pki.identity.listen_optional_client_auth(socket)?;
    std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600))?;
    info!(socket = %socket.display(), "admin reset socket listening");
    Ok(tokio::spawn(async move {
        loop {
            let incoming = listener.accept_resilient().await;
            tokio::spawn(connection(incoming, pki.clone(), config_socket.clone()));
        }
    }))
}

async fn connection(incoming: nos_pki::Incoming, pki: Arc<Pki>, config_socket: PathBuf) {
    let Ok((stream, _)) = incoming.handshake().await else {
        return;
    };
    let (r, w) = split(stream);
    let mut reader = FramedRead::new(r, IpcCodec::<WatchdogRequest>::default());
    let mut writer = FramedWrite::new(w, IpcCodec::<WatchdogEvent>::default());
    let event = match tokio::time::timeout(CALL_TIMEOUT, reader.next()).await {
        Ok(Some(Ok(WatchdogRequest::ResetAdminPassword { password }))) => {
            reset(&pki, &config_socket, password).await
        }
        Ok(Some(Ok(_))) => WatchdogEvent::Denied("not permitted".to_string()),
        _ => return,
    };
    let _ = writer.send(event).await;
}

async fn reset(pki: &Pki, config_socket: &Path, password: String) -> WatchdogEvent {
    if let Err(why) = nos_password::check_new_password(&password) {
        return WatchdogEvent::Denied(why.to_string());
    }
    let hash = match tokio::task::spawn_blocking(move || nos_password::hash(&password)).await {
        Ok(h) => h,
        Err(e) => return WatchdogEvent::Denied(format!("hashing failed: {e}")),
    };
    if let Err(e) =
        users_client::reset_user_password(&pki.identity, config_socket, ADMIN, hash).await
    {
        warn!(error = %e, "admin password reset failed");
        return WatchdogEvent::Denied(format!("reset failed: {e}"));
    }
    // A reset must end every session of the old password.
    pki.revoke_user(ADMIN);
    info!(
        evt = "admin-password-reset-audit",
        "admin password reset audit user=\"admin\" actor=\"root\""
    );
    WatchdogEvent::Ok
}

/// The client half: sends `password` to the running watchdog's admin socket.
pub async fn send_reset(ca_pem: &[u8], socket: &Path, password: String) -> io::Result<()> {
    let identity = Identity::anonymous_from_pem(ca_pem)?;
    let call = async {
        let stream = identity
            .connect(
                socket,
                &nos_pki::PeerId::new(nos_proto::Role::Watchdog.as_str(), ""),
            )
            .await?;
        let (r, w) = split(stream);
        let mut writer = FramedWrite::new(w, IpcCodec::<WatchdogRequest>::default());
        let mut reader = FramedRead::new(r, IpcCodec::<WatchdogEvent>::default());
        writer
            .send(WatchdogRequest::ResetAdminPassword { password })
            .await?;
        match reader.next().await {
            Some(Ok(WatchdogEvent::Ok)) => Ok(()),
            Some(Ok(WatchdogEvent::Denied(why))) => Err(io::Error::other(why)),
            Some(Ok(other)) => Err(io::Error::other(format!("{other:?}"))),
            Some(Err(e)) => Err(e),
            None => Err(io::ErrorKind::UnexpectedEof.into()),
        }
    };
    tokio::time::timeout(CALL_TIMEOUT, call)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "nos-watchdogd did not answer"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_root_may_run_the_client() {
        assert!(client_refusal(1000).is_some());
        assert!(client_refusal(0).is_none());
    }
}
