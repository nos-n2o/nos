//! The watchdog as certificate authority: one ephemeral CA per watchdog run,
//! a fresh leaf identity for every child it spawns (`supervisor`), the
//! public trust anchor published as `ca.crt`, and user certificates issued
//! at login (`broker`).
//!
//! There are two CAs, because the two transports have different audiences: the
//! IPC CA (ML-DSA-65, quantum-safe authentication) for daemons and `nos`, and
//! the REST CA (ECDSA P-256, so browsers and stock clients can present a
//! certificate) for `nos-restd`'s TCP listener and its clients. A REST
//! certificate never opens an IPC socket, and vice versa.
//!
//! The CA keys exist only in this process's memory. A watchdog restart
//! re-keys everything, which costs nothing: every child is restarted with it.
//! That is also why there is no CA roll: a child cannot outlive its watchdog
//! (the watchdog is PID 1, and the child's identity pipe goes to it alone).
//!
//! Revocation: the REST CA has no CRL; instead `rest_sessions` is an allowlist
//! of live REST certificates that `nos-restd` consults on every request
//! (`rest_session`), emptied of a user's entries by the same triggers as the
//! IPC CRL, and capping how long renewals can extend one login.
//!
//! The IPC CA keeps a CRL (RFC 5280 §5). A child's certificates
//! are revoked when it exits, a user's when it is deleted or its password
//! changes; every revocation re-signs the CRL, which `supervisor` pushes down
//! every child's stdin and `revoke` applies to the watchdog's own identity.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use futures::StreamExt;
use nos_pki::{Bundle, Ca, Identity, KeyAlg, PeerId, Serial};
use nos_proto::{DiffScope, DiffStatus, Event, Role, SectionDiff};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::{info, warn};

use crate::supervisor::wait_or_shutdown;
use crate::tickets::Tickets;
use crate::users_client;

pub struct Pki {
    ca: Ca,
    rest_ca: Ca,
    /// The watchdog's own identity, for its config subscriptions, log
    /// forwarding and the broker socket. Rotated by `spawn_self_rotation`.
    pub identity: Identity,
    /// How long a daemon's certificate is valid…
    pub leaf_lifetime: Duration,
    /// …and how often a fresh one is pushed down its stdin.
    pub rotate_every: Duration,
    /// How long a logged-in user's certificate is valid.
    pub user_lifetime: Duration,
    /// The IPC CA's current CRL (DER), for every child's identity pusher.
    crl: watch::Sender<Vec<u8>>,
    /// Bumped by `clock_stepped`: every child's pusher rotates its leaf at once.
    rotate_now: watch::Sender<u64>,
    /// Every unexpired IPC certificate issued to each user, so they can be
    /// revoked and counted (#1881).
    // ponytail: a user's entry is never removed (that would reset its
    // revocation counter), so the map grows with distinct user names until
    // the watchdog restarts.
    users: Mutex<HashMap<String, UserCerts>>,
    /// Unexpired IPC certificates one user may hold (`set_cert_limits`).
    user_cert_limit: AtomicUsize,
    /// …and all users together.
    total_cert_limit: AtomicUsize,
    /// Seconds an IPC login may be extended by renewals (`set_ipc_session_max`).
    ipc_session_max: AtomicU64,
    /// Every live REST certificate (hex serial) and the login it belongs to.
    rest_sessions: Mutex<HashMap<String, RestSession>>,
    /// Seconds a REST login may be extended by renewals (`set_rest_session_max`).
    rest_session_max: AtomicU64,
    /// Hashes the broker itself re-hashed at login (user → new hash): that
    /// `Modified` user diff is not a password change and revokes nothing.
    rehashed: Mutex<HashMap<String, String>>,
    /// Outstanding login tickets (#990); `revoke_user` drops a user's.
    pub tickets: Tickets,
}

/// The IPC certificates of one user, and how often it was revoked.
#[derive(Default)]
struct UserCerts {
    /// Bumped by every `revoke_user`: a login or renewal that read an older
    /// value before its checks gets no certificate (#1881).
    revocations: u64,
    /// Each with the time of the password login it descends from (#637);
    /// `None` once revoked. A revoked one still counts until it expires: it
    /// is in the CRL, which the limits keep inside one identity frame.
    certs: Vec<(Serial, Option<Instant>)>,
}

/// Default limit of unexpired IPC certificates per user (`--pki-user-cert-limit`).
pub const USER_CERT_LIMIT: usize = 1024;

/// Limit of unexpired IPC certificates of all users together: its CRL (~39
/// bytes per entry) stays far below the 16 MiB identity frame.
pub const TOTAL_CERT_LIMIT: usize = 100_000;

/// `sign_user`/`sign_rest_user` refused: the user was revoked after the
/// caller read its counter (`revocations`).
pub fn revoked_during(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::PermissionDenied
}

/// One REST certificate: whose, when the password login behind it happened
/// (renewals inherit it), and its expiry for pruning.
struct RestSession {
    user: String,
    started: Instant,
    cert: Serial,
    /// The role RADIUS granted this login (#1360): the authoritative copy,
    /// also in the certificate's SAN. Only ever set by the broker.
    claim: Option<String>,
}

/// Default for `--pki-ipc-session-max`: 24 hours.
pub const IPC_SESSION_MAX: Duration = Duration::from_hours(24);

/// Default for `--pki-rest-session-max`: 7 days.
pub const REST_SESSION_MAX: Duration = Duration::from_hours(168);

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Pki {
    /// Creates both CAs, writes their public certificates to `<dir>/ca.crt`
    /// and `<dir>/rest-ca.crt` (world-readable: they only let a client
    /// recognise the watchdog), and issues the watchdog's own identity.
    pub fn start(
        dir: &Path,
        leaf_lifetime: Duration,
        rotate_every: Duration,
        user_lifetime: Duration,
    ) -> io::Result<Arc<Self>> {
        if rotate_every >= leaf_lifetime {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--pki-rotate-every must be shorter than --pki-leaf-lifetime, or certificates expire before their replacement arrives",
            ));
        }
        let ca = Ca::new(KeyAlg::MlDsa65)?;
        let rest_ca = Ca::new(KeyAlg::EcdsaP256)?;
        std::fs::create_dir_all(dir)?;
        // Public certs and the CRL only: any uid may read them (`nos` clients).
        std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o755))?;
        publish(dir, "ca.crt", &ca.cert_pem())?;
        publish(dir, "rest-ca.crt", &rest_ca.cert_pem())?;

        let mut own = ca.issue(&peer(Role::Watchdog, ""), leaf_lifetime)?;
        own.crl = ca.crl_der()?;
        let identity = Identity::from_bundle(&own)?;
        Ok(Arc::new(Self {
            crl: watch::Sender::new(own.crl),
            rotate_now: watch::Sender::new(0),
            ca,
            rest_ca,
            identity,
            leaf_lifetime,
            rotate_every,
            user_lifetime,
            users: Mutex::default(),
            user_cert_limit: AtomicUsize::new(USER_CERT_LIMIT),
            total_cert_limit: AtomicUsize::new(TOTAL_CERT_LIMIT),
            ipc_session_max: AtomicU64::new(IPC_SESSION_MAX.as_secs()),
            rest_sessions: Mutex::default(),
            rest_session_max: AtomicU64::new(REST_SESSION_MAX.as_secs()),
            rehashed: Mutex::default(),
            tickets: Tickets::default(),
        }))
    }

    /// A fresh keypair and leaf for a daemon about to be (re)started, or due
    /// its next rotation.
    pub fn mint(&self, role: Role, name: &str) -> io::Result<Bundle> {
        self.ca.issue(&peer(role, name), self.leaf_lifetime)
    }

    /// Certifies the public key in a client's CSR as `user`. Returns the leaf
    /// certificate DER; the client keeps its private key.
    /// `started` is the password login behind it; renewals pass it on.
    /// `claim` is the role an external backend (RADIUS) granted a user the
    /// config has no entry for; it rides in the certificate (#1153).
    /// `seen` is `revocations(user)` as the caller read it before its checks.
    /// Refused (`QuotaExceeded`, the limit as message) at the per-user or the
    /// total limit, and (`revoked_during`) when the user was revoked since.
    pub fn sign_user(
        &self,
        csr_der: &[u8],
        user: &str,
        started: Instant,
        claim: Option<&str>,
        seen: u64,
    ) -> io::Result<Vec<u8>> {
        let id = peer(Role::User, user);
        let cert = match claim {
            Some(c) => self
                .ca
                .sign_csr_claiming(csr_der, &id, c, self.user_lifetime)?,
            None => self.ca.sign_csr(csr_der, &id, self.user_lifetime)?,
        };
        let serial = Serial::of(&cert)?;
        let (per_user, total) = (
            self.user_cert_limit.load(Ordering::Relaxed),
            self.total_cert_limit.load(Ordering::Relaxed),
        );
        let mut users = lock(&self.users);
        let counted = |users: &HashMap<String, UserCerts>| -> usize {
            users.values().map(|u| u.certs.len()).sum()
        };
        let at_total = counted(&users) >= total && {
            for u in users.values_mut() {
                u.certs.retain(|(s, _)| !s.expired());
            }
            counted(&users) >= total
        };
        let issued = users.entry(user.to_string()).or_default();
        if issued.revocations != seen {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "revoked"));
        }
        issued.certs.retain(|(s, _)| !s.expired());
        if issued.certs.len() >= per_user {
            return Err(io::Error::new(
                io::ErrorKind::QuotaExceeded,
                per_user.to_string(),
            ));
        }
        if at_total {
            return Err(io::Error::new(
                io::ErrorKind::QuotaExceeded,
                total.to_string(),
            ));
        }
        issued.certs.push((serial, Some(started)));
        Ok(cert)
    }

    /// Sets both certificate limits (`--pki-user-cert-limit`, tests).
    pub fn set_cert_limits(&self, per_user: usize, total: usize) {
        self.user_cert_limit.store(per_user, Ordering::Relaxed);
        self.total_cert_limit.store(total, Ordering::Relaxed);
    }

    /// How often `user` was revoked so far: read it before the checks of a
    /// login or renewal, and hand it to `sign_user`/`sign_rest_user`.
    pub fn revocations(&self, user: &str) -> u64 {
        lock(&self.users).get(user).map_or(0, |u| u.revocations)
    }

    /// Whether an unexpired IPC certificate of the password login that began
    /// at `started` still exists (renewals inherit `started`; a revocation
    /// ends them all). Ends an accounting session (#1153).
    pub fn session_live(&self, user: &str, started: Instant) -> bool {
        lock(&self.users)
            .get(user)
            // `started` first: `expired` reads the clock, and one accounting
            // task per login polls this (O(n) cheap compares, not clock reads).
            .is_some_and(|u| {
                u.certs
                    .iter()
                    .any(|(s, st)| *st == Some(started) && !s.expired())
            })
    }

    /// Caps how long renewals may extend one IPC password login.
    pub fn set_ipc_session_max(&self, max: Duration) {
        self.ipc_session_max.store(max.as_secs(), Ordering::Relaxed);
    }

    /// The login time behind the IPC certificate `serial` of `user`, if it is
    /// still live: issued to that user, not revoked, unexpired and within the
    /// session cap; with `revocations(user)` read under the same lock.
    pub fn ipc_session(&self, serial: &str, user: &str) -> Option<(Instant, u64)> {
        let max = Duration::from_secs(self.ipc_session_max.load(Ordering::Relaxed));
        let users = lock(&self.users);
        let u = users.get(user)?;
        let (s, started) = u.certs.iter().find(|(s, _)| s.to_string() == serial)?;
        let started = started.filter(|st| !s.expired() && st.elapsed() < max)?;
        Some((started, u.revocations))
    }

    /// The current IPC CRL, and every change to it from now on.
    pub fn crl(&self) -> watch::Receiver<Vec<u8>> {
        self.crl.subscribe()
    }

    /// Every change to the forced-rotation counter (`clock_stepped`).
    pub fn rotate_now(&self) -> watch::Receiver<u64> {
        self.rotate_now.subscribe()
    }

    /// `nos-ntpd` moved the clock from `old` to `new` (Unix seconds): the
    /// leaves are valid by the old time, so mint every daemon leaf again now,
    /// re-sign the CRL (its dates follow the clock) and rotate the
    /// watchdog's own identity. The CA is never re-issued: its life is
    /// 10 years and it is ephemeral (a restart re-keys all).
    pub fn clock_stepped(&self, old: i64, new: i64) {
        warn!(
            old,
            new,
            evt = "clock-stepped-rotating-certificates",
            "clock stepped: rotating every IPC certificate"
        );
        match self.ca.crl_der() {
            Ok(crl) => {
                if let Err(e) = self.identity.set_crl(&crl) {
                    warn!(error = %e, "failed to apply the re-signed crl");
                }
                self.crl.send_replace(crl);
            }
            Err(e) => warn!(error = %e, "failed to re-sign the crl"),
        }
        match self
            .mint(Role::Watchdog, "")
            .and_then(|b| self.identity.update(&b))
        {
            Ok(()) => {
                info!(peer = ?self.identity.peer(), evt = "ipc-identity-rotated", "ipc identity rotated");
            }
            Err(e) => warn!(error = %e, "failed to rotate the watchdog's own identity"),
        }
        self.rotate_now.send_modify(|n| *n += 1);
    }

    /// Revokes `serials` (certificates issued to `role`/`name`): re-signs the
    /// CRL, enforces it on the watchdog's own identity at once, and publishes
    /// it for every child's pusher. Already-expired certificates are skipped.
    pub fn revoke(&self, role: Role, name: &str, mut serials: Vec<Serial>) {
        serials.retain(|s| !s.expired());
        if serials.is_empty() {
            return;
        }
        let crl = match self.ca.revoke(&serials) {
            Ok(crl) => crl,
            Err(e) => {
                warn!(role = %role.as_str(), name = %name, error = %e, "failed to sign the crl");
                return;
            }
        };
        if let Err(e) = self.identity.set_crl(&crl) {
            warn!(error = %e, "failed to apply the crl to the watchdog's own identity");
        }
        self.crl.send_replace(crl);
        info!(role = %role.as_str(), name = %name, serials = serials.len(), evt = "certificates-revoked", "certificates revoked");
    }

    /// Revokes every IPC certificate issued to `user` so far, and forgets its
    /// REST ones (which `nos-restd` then refuses). The counter goes up first,
    /// so a login or renewal already past its checks gets no certificate.
    pub fn revoke_user(&self, user: &str) {
        let serials = {
            let mut users = lock(&self.users);
            let u = users.entry(user.to_string()).or_default();
            u.revocations += 1;
            u.certs
                .iter_mut()
                .filter_map(|(s, st)| st.take().map(|_| s.clone()))
                .collect()
        };
        lock(&self.rest_sessions).retain(|_, s| s.user != user);
        self.tickets.forget_user(user);
        self.revoke(Role::User, user, serials);
    }

    /// Records that the broker is about to store `hash` for `user` itself (a
    /// re-hash at login, same password): the resulting diff revokes nothing.
    pub fn note_rehash(&self, user: &str, hash: &str) {
        lock(&self.rehashed).insert(user.to_string(), hash.to_string());
    }

    /// Whether `user` now holds exactly the hash the broker re-hashed to —
    /// consuming the note either way.
    fn was_rehash(&self, user: &str, current: Option<&str>) -> bool {
        lock(&self.rehashed)
            .remove(user)
            .is_some_and(|h| Some(h.as_str()) == current)
    }

    /// Follows the `Users` section of the running config and revokes a user's
    /// IPC and REST certificates when the user is removed or its password
    /// changes. Reconnects on a fixed 1s delay, like every config subscriber.
    pub async fn follow_users(
        self: Arc<Self>,
        config_socket: PathBuf,
        mut shutdown: watch::Receiver<bool>,
    ) {
        while !*shutdown.borrow() {
            match users_client::subscribe_diff(
                &self.identity,
                &config_socket,
                vec![DiffScope::Users],
            )
            .await
            {
                Ok(mut reader) => {
                    let mut first = true;
                    loop {
                        let event = tokio::select! {
                            e = reader.next() => e,
                            _ = shutdown.changed() => return,
                        };
                        let Some(Ok(event)) = event else { break };
                        if let Event::Diff(diff) = event {
                            self.users_changed(&config_socket, &diff.users, first).await;
                            first = false;
                        }
                    }
                    warn!("users diff stream closed, reconnecting");
                }
                Err(e) => warn!(error = %e, "failed to subscribe to users"),
            }
            if wait_or_shutdown(Duration::from_secs(1), &mut shutdown).await {
                return;
            }
        }
    }

    /// One users diff. The `initial` one on a connection is all-`Added`, the
    /// full user list: anyone we issued to who is missing from it was removed
    /// while we were away.
    async fn users_changed(&self, config_socket: &Path, users: &[SectionDiff], initial: bool) {
        if initial {
            let mut gone: Vec<String> = lock(&self.users).keys().cloned().collect();
            gone.extend(lock(&self.rest_sessions).values().map(|s| s.user.clone()));
            gone.retain(|u| !users.iter().any(|s| &s.name == u));
            gone.dedup();
            for u in &gone {
                self.revoke_user(u);
            }
            return;
        }
        for s in users {
            match s.status {
                DiffStatus::Added => {}
                DiffStatus::Removed => self.revoke_user(&s.name),
                DiffStatus::Modified => self.password_changed(config_socket, &s.name).await,
            }
        }
    }

    /// A `Modified` user is a new password hash: revoke, unless the broker
    /// re-hashed the same password itself.
    async fn password_changed(&self, config_socket: &Path, user: &str) {
        let noted = lock(&self.rehashed).contains_key(user);
        if noted {
            let current = users_client::fetch_users(&self.identity, config_socket)
                .await
                .ok()
                .and_then(|us| us.into_iter().find(|u| u.name == user))
                .map(|u| u.password);
            if self.was_rehash(user, current.as_deref()) {
                return;
            }
        }
        self.revoke_user(user);
    }

    /// `sign_user`, from the REST CA: the certificate a REST client presents
    /// to `nos-restd` (a different trust domain from IPC). `started` is when
    /// the password login behind it happened; the serial is allowlisted.
    /// `claim` as on `sign_user` (#1360): kept in the session and the SAN.
    /// `seen` as on `sign_user`; the same per-user and total limits apply to
    /// the live sessions (`QuotaExceeded`, the limit as message, #1887).
    pub fn sign_rest_user(
        &self,
        csr_der: &[u8],
        user: &str,
        started: Instant,
        claim: Option<&str>,
        seen: u64,
    ) -> io::Result<Vec<u8>> {
        let id = peer(Role::User, user);
        let cert = match claim {
            Some(c) => self
                .rest_ca
                .sign_csr_claiming(csr_der, &id, c, self.user_lifetime)?,
            None => self.rest_ca.sign_csr(csr_der, &id, self.user_lifetime)?,
        };
        let serial = Serial::of(&cert)?;
        // Lock order: REST sessions, then users (`revoke_user` holds one at a time).
        let mut sessions = lock(&self.rest_sessions);
        if self.revocations(user) != seen {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "revoked"));
        }
        let (per_user, total) = (
            self.user_cert_limit.load(Ordering::Relaxed),
            self.total_cert_limit.load(Ordering::Relaxed),
        );
        // Full scan only when the total is reached; expired entries do not count.
        if sessions.len() >= total {
            sessions.retain(|_, s| !s.cert.expired());
            if sessions.len() >= total {
                return Err(io::Error::new(
                    io::ErrorKind::QuotaExceeded,
                    total.to_string(),
                ));
            }
        }
        let live = sessions
            .values()
            .filter(|s| s.user == user && !s.cert.expired())
            .count();
        if live >= per_user {
            return Err(io::Error::new(
                io::ErrorKind::QuotaExceeded,
                per_user.to_string(),
            ));
        }
        sessions.insert(
            serial.to_string(),
            RestSession {
                user: user.to_string(),
                started,
                cert: serial,
                claim: claim.map(str::to_string),
            },
        );
        Ok(cert)
    }

    /// Caps how long renewals may extend one password login.
    pub fn set_rest_session_max(&self, max: Duration) {
        self.rest_session_max
            .store(max.as_secs(), Ordering::Relaxed);
    }

    /// The login time behind the REST certificate `serial` of `user`, if it is
    /// still live: allowlisted, unexpired and within the session cap.
    pub fn rest_session(&self, serial: &str, user: &str) -> Option<Instant> {
        self.rest_session_claim(serial, user)
            .map(|(started, _)| started)
    }

    /// Whether a REST certificate of the login that began at `started` is
    /// still usable (unexpired, allowlisted, within the session cap):
    /// renewals inherit `started`, so a Stop (#1361) fires only once none is.
    pub fn rest_session_live(&self, user: &str, started: Instant) -> bool {
        let max = Duration::from_secs(self.rest_session_max.load(Ordering::Relaxed));
        started.elapsed() < max
            && lock(&self.rest_sessions)
                .values()
                .any(|s| s.user == user && s.started == started && !s.cert.expired())
    }

    /// `rest_session` plus the stored role claim (#1360): what a renewal and
    /// `RestCertCheck` use, never anything the client sent.
    pub fn rest_session_claim(
        &self,
        serial: &str,
        user: &str,
    ) -> Option<(Instant, Option<String>)> {
        let max = Duration::from_secs(self.rest_session_max.load(Ordering::Relaxed));
        lock(&self.rest_sessions)
            .get(serial)
            .filter(|s| s.user == user && !s.cert.expired() && s.started.elapsed() < max)
            .map(|s| (s.started, s.claim.clone()))
    }

    /// The listener certificate for `nos-restd`, and the REST CA's own
    /// certificate — the trust anchor it verifies client certificates against.
    pub fn sign_rest_server(
        &self,
        csr_der: &[u8],
        addresses: &[IpAddr],
    ) -> io::Result<(Vec<u8>, Vec<u8>)> {
        let cert = self
            .rest_ca
            .sign_server_csr(csr_der, addresses, self.leaf_lifetime)?;
        Ok((cert, self.rest_ca.cert_der().to_vec()))
    }

    /// Keeps the watchdog's own identity from expiring, the way
    /// `supervisor` does for each child.
    pub fn spawn_self_rotation(
        self: &Arc<Self>,
        mut shutdown: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        let pki = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    () = tokio::time::sleep(pki.rotate_every) => {}
                    _ = shutdown.changed() => return,
                }
                match pki
                    .mint(Role::Watchdog, "")
                    .and_then(|b| pki.identity.update(&b))
                {
                    Ok(()) => {
                        info!(peer = ?pki.identity.peer(), evt = "ipc-identity-rotated", "ipc identity rotated");
                    }
                    Err(e) => warn!(error = %e, "failed to rotate the watchdog's own identity"),
                }
            }
        })
    }
}

/// Write-then-rename so a client never reads half a certificate.
fn publish(dir: &Path, name: &str, pem: &str) -> io::Result<()> {
    let (tmp, dest) = (dir.join(format!(".{name}.tmp")), dir.join(name));
    std::fs::write(&tmp, pem)?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))?;
    std::fs::rename(&tmp, &dest)
}

fn peer(role: Role, name: &str) -> PeerId {
    PeerId::new(role.as_str(), name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_pki::{generate_csr, generate_csr_for};
    use x509_parser::prelude::*;

    fn pki() -> (tempfile::TempDir, Arc<Pki>) {
        let tmp = tempfile::tempdir().unwrap();
        let pki = Pki::start(
            tmp.path(),
            Duration::from_secs(60),
            Duration::from_secs(10),
            Duration::from_secs(60),
        )
        .unwrap();
        (tmp, pki)
    }

    fn sign(pki: &Pki, user: &str) -> io::Result<Vec<u8>> {
        let seen = pki.revocations(user);
        pki.sign_user(&generate_csr().unwrap().0, user, Instant::now(), None, seen)
    }

    fn issue(pki: &Pki, user: &str) {
        sign(pki, user).unwrap();
    }

    fn diff(name: &str, status: DiffStatus) -> SectionDiff {
        SectionDiff {
            header: format!("user {name}"),
            name: name.to_string(),
            status,
            fields: vec![],
            subsections: vec![],
        }
    }

    /// Whether `user` holds a live (unrevoked) IPC certificate.
    fn issued(pki: &Pki, user: &str) -> bool {
        lock(&pki.users)
            .get(user)
            .is_some_and(|u| u.certs.iter().any(|(s, st)| st.is_some() && !s.expired()))
    }

    fn limit_hit(r: io::Result<Vec<u8>>) -> String {
        let e = r.unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::QuotaExceeded);
        e.to_string()
    }

    #[test]
    fn the_per_user_limit_counts_revoked_certificates_too() {
        let (_tmp, pki) = pki();
        pki.set_cert_limits(2, 100);
        issue(&pki, "alice");
        issue(&pki, "alice");
        assert_eq!(limit_hit(sign(&pki, "alice")), "2");
        issue(&pki, "bob");
        let crl = pki.crl();
        pki.revoke_user("alice");
        assert!(crl.has_changed().unwrap());
        assert_eq!(
            limit_hit(sign(&pki, "alice")),
            "2",
            "a revocation frees nothing"
        );
        // A second revocation finds no live certificate: no CRL change.
        let mut crl = pki.crl();
        crl.mark_unchanged();
        pki.revoke_user("alice");
        assert!(!crl.has_changed().unwrap());
    }

    #[test]
    fn the_total_limit_spans_users() {
        let (_tmp, pki) = pki();
        pki.set_cert_limits(10, 3);
        issue(&pki, "alice");
        issue(&pki, "alice");
        issue(&pki, "bob");
        assert_eq!(limit_hit(sign(&pki, "carol")), "3");
        assert_eq!(limit_hit(sign(&pki, "alice")), "3");
    }

    #[test]
    fn a_counter_read_before_a_revocation_is_refused() {
        let (_tmp, pki) = pki();
        for user in ["alice", "nobody-yet"] {
            if user == "alice" {
                issue(&pki, user);
            }
            let seen = pki.revocations(user);
            pki.revoke_user(user);
            let e = pki
                .sign_user(&generate_csr().unwrap().0, user, Instant::now(), None, seen)
                .unwrap_err();
            assert!(revoked_during(&e), "{user}: {e}");
            let (csr, _) = generate_csr_for(KeyAlg::EcdsaP256).unwrap();
            let e = pki
                .sign_rest_user(&csr, user, Instant::now(), None, seen)
                .unwrap_err();
            assert!(revoked_during(&e), "{user}: {e}");
            assert!(!issued(&pki, user));
            issue(&pki, user); // a fresh read works
        }
    }

    /// D9 (#1881): a CRL of `TOTAL_CERT_LIMIT` entries fits one identity frame;
    /// one past the 16 MiB cap (~430k entries) does not.
    #[test]
    fn a_crl_at_the_total_limit_fits_an_identity_frame() {
        let (_tmp, pki) = pki();
        for _ in 0..3 {
            issue(&pki, "alice");
        }
        let serials: Vec<Serial> = lock(&pki.users)["alice"]
            .certs
            .iter()
            .map(|(s, _)| s.clone())
            .collect();
        let one = pki.ca.revoke(&serials[..1]).unwrap().len();
        let three = pki.ca.revoke(&serials[1..]).unwrap().len();
        let entry = (three - one) / 2;
        assert!((38..=40).contains(&entry), "{entry} bytes per entry");
        let frame = |entries: usize| {
            let mut b = pki.mint(Role::Bgpd, "r1").unwrap();
            b.crl = vec![0u8; one + entry * (entries - 1)];
            nos_pki::Bundle::read_from(&mut b.encode().as_slice())
        };
        assert!(frame(TOTAL_CERT_LIMIT).unwrap().is_some());
        assert!(frame(431_000).is_err());
    }

    #[tokio::test]
    async fn initial_diff_revokes_only_users_missing_from_the_list() {
        let (_tmp, pki) = pki();
        issue(&pki, "alice");
        issue(&pki, "bob");
        let crl = pki.crl();
        let none = Path::new("/nonexistent");

        // Everyone listed: nobody revoked, CRL untouched.
        let all = [
            diff("alice", DiffStatus::Added),
            diff("bob", DiffStatus::Added),
        ];
        pki.users_changed(none, &all, true).await;
        assert!(issued(&pki, "alice") && issued(&pki, "bob"));
        assert!(!crl.has_changed().unwrap());

        // alice missing: she is revoked, bob kept.
        pki.users_changed(none, &all[1..], true).await;
        assert!(!issued(&pki, "alice"));
        assert!(issued(&pki, "bob"));
        assert!(crl.has_changed().unwrap());
    }

    #[tokio::test]
    async fn non_initial_diff_revokes_removed_users_only() {
        let (_tmp, pki) = pki();
        issue(&pki, "alice");
        issue(&pki, "bob");
        let crl = pki.crl();
        let none = Path::new("/nonexistent");

        // A non-initial diff must not apply the "missing from the list" rule.
        pki.users_changed(none, &[diff("bob", DiffStatus::Added)], false)
            .await;
        assert!(issued(&pki, "alice") && issued(&pki, "bob"));
        assert!(!crl.has_changed().unwrap());

        pki.users_changed(none, &[diff("alice", DiffStatus::Removed)], false)
            .await;
        assert!(!issued(&pki, "alice"));
        assert!(issued(&pki, "bob"));
        assert!(crl.has_changed().unwrap());
    }

    #[test]
    fn rest_sessions_follow_revocation_and_the_cap() {
        let (_tmp, pki) = pki();
        let sign = |user: &str| {
            let (csr, _) = generate_csr_for(KeyAlg::EcdsaP256).unwrap();
            let cert = pki
                .sign_rest_user(&csr, user, Instant::now(), None, 0)
                .unwrap();
            Serial::of(&cert).unwrap().to_string()
        };
        let (a, b) = (sign("alice"), sign("bob"));
        assert!(pki.rest_session(&a, "alice").is_some());
        assert!(pki.rest_session(&a, "bob").is_none(), "wrong user");
        assert!(
            pki.rest_session("nope", "alice").is_none(),
            "unknown serial"
        );

        pki.revoke_user("alice");
        assert!(pki.rest_session(&a, "alice").is_none());
        assert!(pki.rest_session(&b, "bob").is_some());

        pki.set_rest_session_max(Duration::ZERO);
        assert!(pki.rest_session(&b, "bob").is_none(), "past the cap");
    }

    fn rest_sign(pki: &Pki, user: &str) -> io::Result<Vec<u8>> {
        let (csr, _) = generate_csr_for(KeyAlg::EcdsaP256).unwrap();
        pki.sign_rest_user(&csr, user, Instant::now(), None, pki.revocations(user))
    }

    #[test]
    fn rest_per_user_limit_refuses_without_inserting_and_revoke_frees_room() {
        let (_tmp, pki) = pki();
        pki.set_cert_limits(2, 100);
        rest_sign(&pki, "alice").unwrap();
        rest_sign(&pki, "alice").unwrap();
        assert_eq!(limit_hit(rest_sign(&pki, "alice")), "2");
        assert_eq!(lock(&pki.rest_sessions).len(), 2);
        rest_sign(&pki, "bob").unwrap();
        pki.revoke_user("alice");
        rest_sign(&pki, "alice").unwrap();
    }

    #[test]
    fn rest_total_limit_spans_users() {
        let (_tmp, pki) = pki();
        pki.set_cert_limits(5, 2);
        rest_sign(&pki, "alice").unwrap();
        rest_sign(&pki, "bob").unwrap();
        assert_eq!(limit_hit(rest_sign(&pki, "carol")), "2");
    }

    #[test]
    fn rest_session_live_spans_renewals_until_revoked_or_capped() {
        let (_tmp, pki) = pki();
        let t0 = Instant::now();
        let sign = |started| {
            let (csr, _) = generate_csr_for(KeyAlg::EcdsaP256).unwrap();
            let seen = pki.revocations("alice");
            pki.sign_rest_user(&csr, "alice", started, None, seen)
                .unwrap();
        };
        assert!(!pki.rest_session_live("alice", t0));
        sign(t0);
        sign(t0); // a renewal inherits `started`
        assert!(pki.rest_session_live("alice", t0));
        assert!(!pki.rest_session_live("bob", t0));
        pki.revoke_user("alice");
        assert!(!pki.rest_session_live("alice", t0), "revoked");
        sign(t0);
        pki.set_rest_session_max(Duration::ZERO);
        assert!(!pki.rest_session_live("alice", t0), "past the cap");
    }

    #[test]
    fn rest_session_keeps_its_claim_server_side() {
        let (_tmp, pki) = pki();
        let (csr, _) = generate_csr_for(KeyAlg::EcdsaP256).unwrap();
        let cert = pki
            .sign_rest_user(&csr, "rad", Instant::now(), Some("operator"), 0)
            .unwrap();
        let serial = Serial::of(&cert).unwrap().to_string();
        let (_, claim) = pki.rest_session_claim(&serial, "rad").unwrap();
        assert_eq!(claim.as_deref(), Some("operator"));
        assert!(pki.rest_session_claim(&serial, "other").is_none());
    }

    #[test]
    fn ipc_sessions_follow_revocation_and_the_cap() {
        let (_tmp, pki) = pki();
        let sign = |user: &str, started| {
            let cert = pki
                .sign_user(&generate_csr().unwrap().0, user, started, None, 0)
                .unwrap();
            Serial::of(&cert).unwrap().to_string()
        };
        let t0 = Instant::now();
        let (a, b) = (sign("alice", t0), sign("bob", Instant::now()));
        assert_eq!(pki.ipc_session(&a, "alice"), Some((t0, 0)));
        assert!(pki.ipc_session(&a, "bob").is_none(), "wrong user");
        assert!(pki.ipc_session("nope", "alice").is_none());
        // A renewed certificate inherits the login time.
        let a2 = sign("alice", t0);
        assert_eq!(pki.ipc_session(&a2, "alice"), Some((t0, 0)));

        pki.revoke_user("alice");
        assert!(pki.ipc_session(&a, "alice").is_none());
        assert!(pki.ipc_session(&b, "bob").is_some());
        pki.set_ipc_session_max(Duration::ZERO);
        assert!(pki.ipc_session(&b, "bob").is_none(), "past the cap");
    }

    #[tokio::test]
    async fn initial_diff_also_drops_rest_only_users_that_vanished() {
        let (_tmp, pki) = pki();
        let (csr, _) = generate_csr_for(KeyAlg::EcdsaP256).unwrap();
        let cert = pki
            .sign_rest_user(&csr, "alice", Instant::now(), None, 0)
            .unwrap();
        let serial = Serial::of(&cert).unwrap().to_string();
        let none = Path::new("/nonexistent");
        pki.users_changed(none, &[diff("alice", DiffStatus::Added)], true)
            .await;
        assert!(pki.rest_session(&serial, "alice").is_some());
        pki.users_changed(none, &[], true).await;
        assert!(pki.rest_session(&serial, "alice").is_none());
    }

    #[test]
    fn a_noted_rehash_is_recognised_once() {
        let (_tmp, pki) = pki();
        assert!(!pki.was_rehash("u", Some("h")));
        pki.note_rehash("u", "h");
        assert!(pki.was_rehash("u", Some("h")));
        assert!(!pki.was_rehash("u", Some("h")), "consumed");
        pki.note_rehash("u", "h");
        assert!(!pki.was_rehash("u", Some("other")));
        pki.note_rehash("u", "h");
        assert!(!pki.was_rehash("u", None));
    }

    #[test]
    fn rest_server_cert_has_the_addresses_and_chains_to_the_rest_ca() {
        let (tmp, pki) = pki();
        let (csr, _key) = generate_csr_for(KeyAlg::EcdsaP256).unwrap();
        let addrs: [IpAddr; 2] = ["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()];
        let (cert_der, ca_der) = pki.sign_rest_server(&csr, &addrs).unwrap();

        let pem = std::fs::read(tmp.path().join("rest-ca.crt")).unwrap();
        let (_, on_disk) = x509_parser::pem::parse_x509_pem(&pem).unwrap();
        assert_eq!(ca_der, on_disk.contents);

        let (_, cert) = parse_x509_certificate(&cert_der).unwrap();
        let (_, ca) = parse_x509_certificate(&ca_der).unwrap();
        cert.verify_signature(Some(ca.public_key())).unwrap();
        let san = cert.subject_alternative_name().unwrap().unwrap();
        let names = &san.value.general_names;
        let mut v6 = [0u8; 16];
        v6[15] = 1;
        assert!(names.contains(&GeneralName::DNSName("nos.internal")));
        assert!(names.contains(&GeneralName::IPAddress(&[127, 0, 0, 1])));
        assert!(names.contains(&GeneralName::IPAddress(&v6)));

        assert!(pki.sign_rest_server(b"garbage", &addrs).is_err());
    }
}
