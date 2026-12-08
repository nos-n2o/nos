#![allow(
    clippy::disallowed_types,
    reason = "test code spawns the built binary (#228)"
)]
//! The built `nos-relayd` against a fake watchdog and configd: it takes its
//! identity from stdin, listens, and stops cleanly on SIGINT.

use std::io::Write;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use nos_proto::ServiceRef;
use nos_test_support::{FakeConfigd, FakeWatchdog};

#[tokio::test(flavor = "multi_thread")]
async fn starts_listens_and_stops_on_sigint() {
    let tmp = tempfile::tempdir().unwrap();
    let (wd, cs, listen) = (
        tmp.path().join("wd.sock"),
        tmp.path().join("cs.sock"),
        tmp.path().join("relayd.sock"),
    );
    let _configd = FakeConfigd::new(&cs, nos_proto::Config::default());
    let watchdog = FakeWatchdog::new(&wd);
    watchdog.set(ServiceRef::Config, cs.clone());
    let bundle = nos_pki::testing::shared()
        .ca()
        .issue(
            &nos_pki::PeerId::new("relayd", ""),
            Duration::from_secs(3600),
        )
        .unwrap()
        .encode();
    let mut child = Command::new(env!("CARGO_BIN_EXE_nos-relayd"))
        .arg("--watchdog-socket")
        .arg(&wd)
        .arg("--listen-socket")
        .arg(&listen)
        .arg("--log-socket")
        .arg(tmp.path().join("log.sock"))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    // Held open: a closed pipe makes the daemon think the watchdog died.
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(&bundle).unwrap();
    stdin.flush().unwrap();
    let up = Instant::now();
    while !listen.exists() && up.elapsed() < Duration::from_secs(20) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(listen.exists(), "the daemon never opened its socket");
    // SAFETY: kill(2) on our own child with a plain signal.
    #[allow(unsafe_code, reason = "test-only SIGINT to the spawned daemon")]
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage -- test-only SIGINT to the child
    unsafe {
        libc::kill(i32::try_from(child.id()).unwrap(), libc::SIGINT);
    }
    let down = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if down.elapsed() > Duration::from_secs(15) {
            child.kill().unwrap();
            panic!("the daemon ignored SIGINT");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    drop(stdin);
    assert!(status.success(), "{status:?}");
}
