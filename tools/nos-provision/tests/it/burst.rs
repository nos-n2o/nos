#![cfg(feature = "dev-args")]
#![allow(
    clippy::disallowed_types,
    reason = "test code spawns the built binaries (#228)"
)]
//! `--renew-burst` (#677, #1754) against an in-process fake broker: one login,
//! then N-1 `RenewCert` requests over the login certificate. Any other reply
//! to a renewal fails the tool.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use nos_pki::PeerId;
use nos_proto::{IpcCodec, WatchdogEvent, WatchdogRequest};
use tokio_util::codec::{FramedRead, FramedWrite};

#[derive(Default)]
struct Seen {
    logins: AtomicUsize,
    renewals: AtomicUsize,
}

/// Serves until aborted: signs the login CSR and, while `renewals_ok`, every
/// renewal CSR; otherwise refuses renewals.
async fn broker(
    listener: nos_pki::Listener,
    pki: &'static nos_pki::testing::TestPki,
    seen: Arc<Seen>,
    renewals_ok: bool,
) {
    loop {
        let Ok(conn) = listener.accept().await else {
            continue;
        };
        let (pki, seen) = (pki, seen.clone());
        tokio::spawn(async move {
            let Ok((stream, _)) = conn.handshake().await else {
                return;
            };
            let (r, w) = tokio::io::split(stream);
            let mut reader = FramedRead::new(r, IpcCodec::<WatchdogRequest>::default());
            let mut writer = FramedWrite::new(w, IpcCodec::<WatchdogEvent>::default());
            let peer = PeerId {
                role: "user".into(),
                name: "burster".into(),
            };
            while let Some(Ok(req)) = reader.next().await {
                let csr = match req {
                    WatchdogRequest::Login { user, csr_der, .. } => {
                        assert_eq!(user, "burster");
                        seen.logins.fetch_add(1, Ordering::SeqCst);
                        csr_der
                    }
                    WatchdogRequest::RenewCert { csr_der } => {
                        seen.renewals.fetch_add(1, Ordering::SeqCst);
                        if !renewals_ok {
                            let _ = writer
                                .send(WatchdogEvent::Denied("session over".into()))
                                .await;
                            continue;
                        }
                        csr_der
                    }
                    other => panic!("unexpected request {other:?}"),
                };
                let cert_der = pki
                    .ca()
                    .sign_csr(&csr, &peer, Duration::from_secs(3600))
                    .unwrap();
                let _ = writer
                    .send(WatchdogEvent::Issued {
                        cert_der,
                        lifetime_secs: 3600,
                    })
                    .await;
            }
        });
    }
}

async fn run_burst(renewals_ok: bool, n: &str) -> (bool, String, Arc<Seen>) {
    let pki = nos_pki::testing::shared();
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("watchdog.sock");
    let ca = dir.path().join("ca.crt");
    std::fs::write(&ca, pki.ca().cert_pem()).unwrap();
    let listener = pki
        .identity("watchdog", "")
        .listen_optional_client_auth(&sock)
        .unwrap();
    let seen = Arc::new(Seen::default());
    let server = tokio::spawn(broker(listener, pki, seen.clone(), renewals_ok));
    let (sock, ca, n) = (sock.clone(), ca.clone(), n.to_string());
    let out = tokio::task::spawn_blocking(move || {
        std::process::Command::new(env!("CARGO_BIN_EXE_nos-provision"))
            .args(["--address", "10.0.0.1/24", "--asn", "1", "--router-id"])
            .args(["1.1.1.1", "--remote-as", "2", "--peer", "10.0.0.2"])
            .args(["--login-user", "burster", "--login-password", "pw"])
            .args(["--renew-burst", &n])
            .arg("--watchdog-socket")
            .arg(&sock)
            .arg("--pki-ca")
            .arg(&ca)
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    server.abort();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr),
        seen,
    )
}

/// 7 is not a multiple of the 4 connections, so the shares differ (2, 2, 1, 1).
#[tokio::test(flavor = "multi_thread")]
async fn a_burst_is_one_login_and_n_minus_one_renewals() {
    let (ok, out, seen) = run_burst(true, "7").await;
    assert!(ok, "{out}");
    assert!(out.contains("burst complete certificates=7"), "{out}");
    assert_eq!(seen.logins.load(Ordering::SeqCst), 1);
    assert_eq!(seen.renewals.load(Ordering::SeqCst), 6);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_renewal_fails_the_tool() {
    let (ok, out, _) = run_burst(false, "3").await;
    assert!(!ok);
    assert!(out.contains("renew refused: session over"), "{out}");
}
