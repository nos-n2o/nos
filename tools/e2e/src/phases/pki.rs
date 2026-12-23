//! IPC transport security: every daemon connection is mutually authenticated
//! post-quantum TLS (ML-KEM key exchange, ML-DSA certificates), `nos-watchdogd`
//! is the certificate authority, and humans log in.
//!
//! Every other phase is already an implicit test of the happy path — none of
//! them could pass if a daemon couldn't authenticate to another — so these
//! only assert what they can't: who each daemon believes it is, that login
//! accepts the right password and refuses the wrong one, that revocation (a
//! CRL pushed down every daemon's stdin) locks out a deleted user, a changed
//! password and a restarted daemon at once, and that hot rotation really keeps
//! long-lived daemons connectable after their first certificate has expired.

use anyhow::{bail, Context};
use base64::Engine as _;
use reqwest::Method;

use super::bgp;
use crate::consts::*;
use crate::router::{log, A};
use crate::world::World;

/// The `peer` field of a daemon's start milestone: `role` is what its certificate
/// asserts, `name` the instance/table (empty for singletons; `None` = any).
fn identity(role: &str, name: Option<&str>) -> (String, String) {
    let peer = match name {
        Some(n) => format!("Some(PeerId {{ role: \"{role}\", name: \"{n}\" }})"),
        None => format!("~role: \"{role}\""),
    };
    ("peer".to_string(), peer)
}

/// `user` as a `?user` field renders it.
fn q(user: &str) -> (String, String) {
    ("user".to_string(), format!("\"{user}\""))
}
use crate::events::{kv1 as kv, pat};

/// Runs `nos-provision` on router-a as `password`, the way an operator or the
/// bench would: it must log in before it may touch `nos-configd`.
async fn provision_as(w: &World, password: &str) -> anyhow::Result<(i64, String)> {
    run_provision(w, &["--login-user", E2E_USER, "--login-password", password]).await
}

/// `nos-provision` on router-a with `auth` (how it gets a certificate) and
/// router-a's own base flags — an idempotent re-apply of its config.
pub(super) async fn run_provision(w: &World, auth: &[&str]) -> anyhow::Result<(i64, String)> {
    let mut cmd = vec![
        "nos-provision".to_string(),
        "--config-socket".to_string(),
        "/run/nos/config.sock".to_string(),
    ];
    cmd.extend(auth.iter().map(ToString::to_string));
    cmd.extend(A.base_flags());
    let cmd: Vec<&str> = cmd.iter().map(String::as_str).collect();
    w.dock.exec("router-a", &cmd).await
}

/// `run_provision`, which must succeed.
pub(super) async fn run_provision_ok(w: &World, auth: &[&str]) -> anyhow::Result<()> {
    let (code, out) = run_provision(w, auth).await?;
    if code != 0 || !out.contains("provisioning complete") {
        bail!("login {auth:?} should provision, got exit {code}: {out}");
    }
    Ok(())
}

/// Each daemon holds the identity the watchdog minted for it, login works, and
/// a wrong password is refused. Requires `up` (and `established`) to have run.
pub async fn pki(w: &mut World) -> anyhow::Result<()> {
    let a = w.a()?;
    a.wait_ms(
        crate::events::Cursor::START,
        "ipc-certificate-authority-ready",
        &[],
        90,
    )
    .await?;
    let start = crate::events::Cursor::START;
    a.wait_ms(
        start,
        "ipc-identity-loaded",
        &[identity("configd", Some(""))],
        90,
    )
    .await?;
    a.wait_ms(
        start,
        "nos-ribd-starting",
        &[
            identity("ribd", Some("rt1")),
            ("table".into(), "rt1".into()),
        ],
        90,
    )
    .await?;
    // Whatever the instance is called, its certificate must carry that name.
    a.wait_ms(start, "nos-bgpd-starting", &[identity("bgpd", None)], 90)
        .await?;

    check_uids(w).await?;

    // Every IPC handshake is hybrid ML-KEM key exchange with ML-DSA-65
    // certificates — and none, on any daemon, negotiated anything else.
    let handshake = |needles: &[&str]| {
        crate::events::RouteQ::keys(
            "ipc-tls-handshake-ok",
            needles.iter().map(ToString::to_string),
        )
    };
    a.wait_n_route(
        &handshake(&["side=server", "kx=X25519MLKEM768", "peer_key=ML-DSA-65"]),
        0,
        90,
    )
    .await?;
    let classical =
        a.count_route(&handshake(&["side="])) - a.count_route(&handshake(&["kx=X25519MLKEM768"]));
    if classical != 0 {
        bail!("{classical} IPC handshakes negotiated a key exchange other than X25519MLKEM768");
    }
    // The REST listener is certified separately, by the REST CA.
    a.wait_ms(
        crate::events::Cursor::START,
        "issued-a-rest-listener-certificate",
        &[],
        90,
    )
    .await?;

    log("logging in with the wrong password (must be refused)");
    let rejected = a.events.cursor();
    let (code, out) = provision_as(w, "not-the-password").await?;
    if code == 0 || !out.contains("login refused") {
        bail!("a wrong password must be refused, got exit {code}: {out}");
    }
    a.wait_ms(rejected, "login-rejected", &[q(E2E_USER)], 15)
        .await?;

    log("logging in with the right password, then editing config as that user");
    let accepted = a.events.cursor();
    let (code, out) = provision_as(w, E2E_PASSWORD).await?;
    if code != 0 || !out.contains("provisioning complete") {
        bail!("login with the right password should provision, got exit {code}: {out}");
    }
    a.wait_ms(accepted, "login-accepted", &[q(E2E_USER)], 15)
        .await?;

    login_policy(w).await?;
    revoke_user(w).await?;
    user_roles(w).await?;
    revoke_restarted_daemon(w).await?;
    admin_reset(w).await
}

/// `sh -c` text running `bin --reset-admin` with `password` on stdin.
fn reset_script(bin: &str, password: &str) -> String {
    format!("printf '{password}\\n' | {bin} --reset-admin")
}

const WATCHDOGD: &str = "/usr/local/bin/nos-watchdogd";
const CONFIGD: &str = "/usr/local/bin/nos-configd";
const SAVED_CONFIG_FILE: &str = "/var/lib/nos/configd/config.yaml";
/// The watchdog's and `nos-configd`'s audit line (never the password).
const RESET_AUDIT: &str = "admin-password-reset-audit";

/// #1917: `admin` may log in as `password`, or is refused.
async fn admin_login(w: &World, password: &str) -> anyhow::Result<bool> {
    let (code, out) =
        run_provision(w, &["--login-user", "admin", "--login-password", password]).await?;
    if code == 0 && !out.contains("provisioning complete") {
        bail!("admin login exited 0 without provisioning: {out}");
    }
    Ok(code == 0)
}

/// #1917: the console password reset, online (`nos-watchdogd --reset-admin`)
/// and offline (`nos-configd --reset-admin`, router stopped).
async fn admin_reset(w: &mut World) -> anyhow::Result<()> {
    log("admin reset: a non-root user is refused");
    let (code, out) = w
        .dock
        .exec(
            "router-a",
            &["sh", "-c", &reset_script(WATCHDOGD, "nope-pw")],
        )
        .await?;
    if code == 0 || !out.contains("must run as root") {
        bail!("--reset-admin as a non-root user must be refused, got exit {code}: {out}");
    }
    if admin_login(w, "nope-pw").await? {
        bail!("a refused reset still changed the admin password");
    }

    log("admin reset: root resets the password through the running watchdog");
    let a = w.a()?;
    let audits = a.events.cursor();
    let (code, out) = w
        .dock
        .exec_root(
            "router-a",
            &["sh", "-c", &reset_script(WATCHDOGD, "reset-pw")],
        )
        .await?;
    if code != 0 {
        bail!("--reset-admin as root failed: exit {code}: {out}");
    }
    a.wait_ms(audits, RESET_AUDIT, &[], 15).await?;
    if !admin_login(w, "reset-pw").await? {
        bail!("admin cannot log in with the reset password");
    }
    if admin_login(w, "admin").await? {
        bail!("the old default password still logs in after a reset");
    }
    // The rest of the config and its users are intact, and the reset is on disk.
    let (code, out) = provision_as(w, E2E_PASSWORD).await?;
    if code != 0 {
        bail!("{E2E_USER} cannot log in after the admin reset: exit {code}: {out}");
    }
    let (_, saved) = w
        .dock
        .exec_root("router-a", &["cat", SAVED_CONFIG_FILE])
        .await?;
    if !saved.contains("name: admin") {
        bail!("the reset admin is not in the saved config");
    }
    if w.a()?.count("reset-pw") != 0 {
        bail!("the new password reached the logs");
    }

    log("admin reset: the offline command refuses while the router runs");
    let (code, out) = w
        .dock
        .exec_root("router-a", &["sh", "-c", &reset_script(CONFIGD, "x-pw")])
        .await?;
    if code == 0 || !out.contains("running") {
        bail!("nos-configd --reset-admin must refuse on a running router, got exit {code}: {out}");
    }

    log("admin reset: offline, on the stopped router's state volume");
    let (code, out) = w
        .offline(crate::router::A, &reset_script(CONFIGD, "off-pw"))
        .await?;
    if code != 0 {
        bail!("nos-configd --reset-admin on a stopped router failed: exit {code}: {out}");
    }
    // The offline boot gave a fresh `Router`: its stream starts at this boot's first event.
    w.a()?
        .wait_ms(crate::events::Cursor::START, "ipc-identity-loaded", &[], 90)
        .await?;
    if !admin_login(w, "off-pw").await? {
        bail!("admin cannot log in with the offline-reset password");
    }
    if admin_login(w, "reset-pw").await? {
        bail!("the previous password still logs in after the offline reset");
    }
    let (code, out) = provision_as(w, E2E_PASSWORD).await?;
    if code != 0 {
        bail!("{E2E_USER} cannot log in after the offline reset: exit {code}: {out}");
    }
    w.a()?
        .edit(|config| {
            config.users.retain(|u| u.name != "admin");
            Ok(())
        })
        .await
        .map(drop)
}

/// Starts the RADIUS stub with `users` (`name:password:role`), points `aaa` at it with
/// `login-order radius local` and accounting on. `radius_down` undoes the config.
pub(super) async fn radius_up(w: &World, users: &[&str]) -> anyhow::Result<()> {
    let mut args = vec!["nos-radius-stub", "--secret", RADIUS_SECRET];
    for u in users {
        args.extend(["--user", u]);
    }
    w.dock
        .start_nos_tool(RADIUS_STUB, NET, IP_RADIUS_STUB.s(), &args, &[])
        .await?;
    log("login-order radius local, one server");
    w.a()?
        .edit(|c| {
            c.admin.keys.push(nos_proto::AdminKey {
                label: "radius".into(),
                secret: RADIUS_SECRET.into(),
            });
            c.aaa.servers = vec![nos_proto::RadiusServer {
                name: "stub".into(),
                address: IP_RADIUS_STUB.s().parse()?,
                port: None,
                accounting_port: Some(1812),
                routing_table: Some("rt1".into()),
                secret_ref: "radius".into(),
                timeout_secs: Some(1),
                retries: Some(0),
                require_message_authenticator: None,
            }];
            c.aaa.accounting = true;
            c.aaa.login_order = vec![
                nos_proto::LoginBackend::Radius,
                nos_proto::LoginBackend::Local,
            ];
            Ok(())
        })
        .await
        .map(drop)
}

/// Removes the stub container and the `aaa` config `radius_up` added.
pub(super) async fn radius_down(w: &World) -> anyhow::Result<()> {
    w.dock.container_remove(RADIUS_STUB).await;
    w.dock.container_remove(TACACS_STUB).await;
    w.a()?
        .edit(|c| {
            c.aaa = nos_proto::Aaa::default();
            c.admin
                .keys
                .retain(|k| k.label != "radius" && k.label != "tacacs");
            Ok(())
        })
        .await
        .map(drop)
}

/// #1153: RADIUS login. A scripted server (`nos-radius-stub`) knows an admin
/// and a read-only user; `login-order radius local` makes the watchdog ask it
/// first. Checks the role carried in the certificate (admin edits, read-only
/// is refused), that a reject never falls back to the local user of the same
/// name, and that a silent server does.
pub async fn aaa(w: &mut World) -> anyhow::Result<()> {
    radius_up(
        w,
        &[
            "rad-admin:pw-admin:admin",
            "rad-ro:pw-ro:read-only",
            "rad-ext:pw-ext:read-only",
            "Rad-Upper:pw-up:read-only",
        ],
    )
    .await?;
    let a = w.a()?;

    log("a RADIUS admin (no local entry) provisions the router");
    let accepted = a.events.cursor();
    let (code, out) = run_provision(
        w,
        &["--login-user", "rad-admin", "--login-password", "pw-admin"],
    )
    .await?;
    if code != 0 || !out.contains("provisioning complete") {
        bail!("a RADIUS admin should provision, got exit {code}: {out}");
    }
    a.wait_pat(
        accepted,
        pat("login-accepted-by-radius", &[q("rad-admin")]),
        15,
    )
    .await?;

    log("accounting: a Start for the login and a Start then Stop for its commit reach the server");
    for needle in [
        "accounting status=1 user=rad-admin",
        "accounting status=2 user=rad-admin session=commit:",
    ] {
        let mut seen = false;
        for _ in 0..15 {
            if w.dock.logs(RADIUS_STUB).await?.contains(needle) {
                seen = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
        if !seen {
            bail!("the RADIUS stub never saw '{needle}'");
        }
    }

    log("a RADIUS read-only user logs in but its role refuses the edits");
    let refused = a.events.cursor();
    let (code, _) =
        run_provision(w, &["--login-user", "rad-ro", "--login-password", "pw-ro"]).await?;
    if code == 0 {
        bail!("a read-only RADIUS user must not be able to provision");
    }
    a.wait_pat(refused, pat("config-request-refused-role", &[]), 15)
        .await?;

    log("a RADIUS reject never falls back to a local user with that password");
    let rejected = a.events.cursor();
    let (code, out) = provision_as(w, E2E_PASSWORD).await?;
    if code == 0 || !out.contains("login refused") {
        bail!("a RADIUS reject must end the login, got exit {code}: {out}");
    }
    a.wait_pat(rejected, pat("radius-login-rejected", &[q(E2E_USER)]), 15)
        .await?;

    log("#1360: REST logins honour login-order: rad-admin over REST, same RADIUS role");
    rest_radius(w).await?;

    log("#1376: a RADIUS accept allocates the ssh account, a reject or unsafe name none");
    external_users(w).await?;

    log("#1860: a server that sends no Message-Authenticator is ignored, unless opted out");
    w.dock.container_remove(RADIUS_STUB).await;
    w.dock
        .start_nos_tool(
            RADIUS_STUB,
            NET,
            IP_RADIUS_STUB.s(),
            &[
                "nos-radius-stub",
                "--secret",
                RADIUS_SECRET,
                "--omit-reply-ma",
                "--user",
                "rad-admin:pw-admin:admin",
            ],
            &[],
        )
        .await?;
    let silent = a.events.cursor();
    let (code, out) = run_provision(
        w,
        &["--login-user", "rad-admin", "--login-password", "pw-admin"],
    )
    .await?;
    if code == 0 {
        bail!("a reply without Message-Authenticator must fail the login: {out}");
    }
    a.wait_ms(silent, "no-radius-server-answered", &[], 15)
        .await?;
    a.edit(|c| {
        c.aaa.servers[0].require_message_authenticator = Some(false);
        Ok(())
    })
    .await?;
    let (code, out) = run_provision(
        w,
        &["--login-user", "rad-admin", "--login-password", "pw-admin"],
    )
    .await?;
    if code != 0 || !out.contains("provisioning complete") {
        bail!("the opt-out must accept a reply without MA, got exit {code}: {out}");
    }

    log("with the server gone the local user logs in");
    w.dock.container_remove(RADIUS_STUB).await;
    let silent = a.events.cursor();
    let (code, out) = provision_as(w, E2E_PASSWORD).await?;
    if code != 0 || !out.contains("provisioning complete") {
        bail!("a silent RADIUS server must fall back to local, got exit {code}: {out}");
    }
    a.wait_ms(silent, "no-radius-server-answered", &[], 15)
        .await?;

    log("#1155: TACACS+ login, authorization and accounting");
    tacacs(w).await?;

    log("back to local-only login");
    a.edit(|c| {
        c.aaa = nos_proto::Aaa::default();
        c.admin
            .keys
            .retain(|k| k.label != "radius" && k.label != "tacacs");
        Ok(())
    })
    .await?;
    let (code, out) = provision_as(w, E2E_PASSWORD).await?;
    if code != 0 {
        bail!("local login after removing aaa failed: {code}: {out}");
    }
    Ok(())
}

/// #1155: `login-order tacacs local` against `nos-tacacs-stub` (through the
/// VRF of `rt1`): PAP login, `role` AV pair in the certificate, START/STOP
/// accounting, and a reject that never falls back to the local user.
async fn tacacs(w: &World) -> anyhow::Result<()> {
    w.dock
        .start_nos_tool(
            TACACS_STUB,
            NET,
            IP_TACACS_STUB.s(),
            &[
                "nos-tacacs-stub",
                "--listen",
                &format!("0.0.0.0:{TACACS_PORT}"),
                "--key",
                TACACS_KEY,
                "--user",
                "tac-admin:pw-admin:admin",
                "--user",
                "tac-ro:pw-ro:read-only",
            ],
            &[],
        )
        .await?;
    let a = w.a()?;
    a.edit(|c| {
        c.aaa = nos_proto::Aaa::default();
        c.admin.keys.push(nos_proto::AdminKey {
            label: "tacacs".into(),
            secret: TACACS_KEY.into(),
        });
        c.aaa.tacacs_servers = vec![nos_proto::TacacsServer {
            name: "stub".into(),
            address: IP_TACACS_STUB.s().parse()?,
            port: Some(TACACS_PORT),
            routing_table: Some("rt1".into()),
            key_ref: "tacacs".into(),
            timeout_secs: Some(2),
            ..Default::default()
        }];
        c.aaa.accounting = true;
        c.aaa.login_order = vec![
            nos_proto::LoginBackend::Tacacs,
            nos_proto::LoginBackend::Local,
        ];
        Ok(())
    })
    .await?;

    log("a TACACS+ admin (no local entry) provisions the router");
    let needle = pat("login-accepted-by-tacacs", &[q("tac-admin")]);
    let accepted = a.events.cursor();
    let (code, out) = run_provision(
        w,
        &[
            "--login-user",
            "tac-admin",
            "--login-password",
            "pw-admin",
            "--save",
        ],
    )
    .await?;
    if code != 0 || !out.contains("provisioning complete") {
        bail!("a TACACS+ admin should provision, got exit {code}: {out}");
    }
    a.wait_pat(accepted, &needle, 15).await?;

    log("the server saw the authorization and the START and commit records");
    for needle in [
        "authen pass user=tac-admin",
        "author pass user=tac-admin role=admin",
        "accounting flags=2 user=tac-admin",
        "accounting flags=4 user=tac-admin service=nos task_id=commit:",
        // #1155: the REST `save` is accounted by nos-configd as a command record
        "accounting flags=4 user=tac-admin service=nos task_id=cmd:",
    ] {
        let mut seen = false;
        for _ in 0..15 {
            if w.dock.logs(TACACS_STUB).await?.contains(needle) {
                seen = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
        if !seen {
            bail!("the TACACS+ stub never saw '{needle}'");
        }
    }

    log("a TACACS+ read-only user logs in but its role refuses the edits");
    let refused = a.events.cursor();
    let (code, _) =
        run_provision(w, &["--login-user", "tac-ro", "--login-password", "pw-ro"]).await?;
    if code == 0 {
        bail!("a read-only TACACS+ user must not be able to provision");
    }
    a.wait_pat(refused, pat("config-request-refused-role", &[]), 15)
        .await?;

    log("a TACACS+ reject never falls back to a local user with that password");
    let rejected = pat("tacacs-login-rejected", &[q(E2E_USER)]);
    let before = a.events.cursor();
    let (code, out) = provision_as(w, E2E_PASSWORD).await?;
    if code == 0 || !out.contains("login refused") {
        bail!("a TACACS+ reject must end the login, got exit {code}: {out}");
    }
    a.wait_pat(before, &rejected, 15).await?;

    tacacs_ascii_single_connect(w).await?;
    tacacs_follow(w).await?;
    w.dock.container_remove(TACACS_STUB).await;
    Ok(())
}

/// #1828: a server that answers FOLLOW did answer and did not accept the user:
/// the login ends in a reject, the local user with that password does not log in.
async fn tacacs_follow(w: &World) -> anyhow::Result<()> {
    w.dock.container_remove(TACACS_STUB).await;
    w.dock
        .start_nos_tool(
            TACACS_STUB,
            NET,
            IP_TACACS_STUB.s(),
            &[
                "nos-tacacs-stub",
                "--listen",
                &format!("0.0.0.0:{TACACS_PORT}"),
                "--key",
                TACACS_KEY,
                "--user",
                &format!("{E2E_USER}:{E2E_PASSWORD}:admin:follow"),
            ],
            &[],
        )
        .await?;
    let a = w.a()?;
    let rejected = pat("tacacs-login-rejected", &[q(E2E_USER)]);
    let before = a.events.cursor();
    let (code, out) = provision_as(w, E2E_PASSWORD).await?;
    if code == 0 || !out.contains("login refused") {
        bail!("FOLLOW must end the login (no local fallback), got exit {code}: {out}");
    }
    a.wait_pat(before, &rejected, 15).await
}

/// Occurrences of `needle` in the stub's log.
async fn stub_count(w: &World, needle: &str) -> anyhow::Result<usize> {
    Ok(w.dock.logs(TACACS_STUB).await?.matches(needle).count())
}

/// Authentication, authorization and accounting sessions the stub has served.
fn stub_sessions(logs: &str) -> usize {
    [
        "tacacs-stub: authen pass",
        "tacacs-stub: author",
        "tacacs-stub: accounting",
    ]
    .iter()
    .map(|n| logs.matches(n).count())
    .sum()
}

/// #1155: the same server switched to ASCII authentication and single-connect:
/// the login is prompted (GETPASS, CONTINUE) and the exchanges of a whole
/// provisioning run (authentication, authorization, accounting) share fewer
/// TCP connections than sessions.
async fn tacacs_ascii_single_connect(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;
    a.edit(|c| {
        let s = &mut c.aaa.tacacs_servers[0];
        s.authentication = nos_proto::TacacsAuthentication::Ascii;
        s.single_connect = true;
        Ok(())
    })
    .await?;
    log("ASCII login over single-connect: prompted, and sessions share connections");
    let opened = stub_count(w, "connection opened").await?;
    let before = stub_sessions(&w.dock.logs(TACACS_STUB).await?);
    let prompts = stub_count(w, "authen getpass").await?;
    let needle = pat("login-accepted-by-tacacs", &[q("tac-admin")]);
    let accepted = a.events.cursor();
    let (code, out) = run_provision(
        w,
        &["--login-user", "tac-admin", "--login-password", "pw-admin"],
    )
    .await?;
    if code != 0 || !out.contains("provisioning complete") {
        bail!("an ASCII TACACS+ admin should provision, got exit {code}: {out}");
    }
    a.wait_pat(accepted, &needle, 15).await?;
    // The commit and START records are sent by a worker: let them land.
    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    if stub_count(w, "authen pass user=tac-admin type=ascii").await? == 0 {
        bail!("the stub never saw an ASCII authentication");
    }
    if stub_count(w, "authen getpass").await? <= prompts {
        bail!("the ASCII login was never prompted for a password");
    }
    let logs = w.dock.logs(TACACS_STUB).await?;
    let sessions = stub_sessions(&logs) - before;
    let conns = logs.matches("connection opened").count() - opened;
    log(format!("{sessions} sessions over {conns} connection(s)"));
    if sessions < 3 || conns >= sessions {
        bail!("single-connect should share connections: {sessions} sessions, {conns} connections");
    }
    Ok(())
}

/// #1376: allocation at the first RADIUS accept, and the PAM ticket path for a RADIUS user.
async fn external_users(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;
    let getent = |name: &'static str| async move {
        w.dock.exec("router-a", &["getent", "passwd", name]).await
    };
    let uid_of = |out: &str| -> anyhow::Result<u32> {
        let uid: u32 = out
            .trim()
            .split(':')
            .nth(2)
            .context("no uid field")?
            .parse()?;
        if !(20_000..=59_999).contains(&uid) {
            bail!("uid {uid} outside 20000-59999");
        }
        Ok(uid)
    };
    if getent("rad-ext").await?.0 == 0 {
        bail!("rad-ext resolves before any login");
    }
    let n = a.events.cursor();
    if a.rest.login("rad-ext", "pw-ext").await?.is_err() {
        bail!("rad-ext could not log in over REST");
    }
    a.wait_pat(n, pat("external-user-allocated", &[q("rad-ext")]), 15)
        .await?;
    let (code, out) = getent("rad-ext").await?;
    if code != 0 {
        bail!("getent passwd rad-ext failed after the accept: {out}");
    }
    let uid = uid_of(&out)?;

    log("a second login keeps the uid");
    if a.rest.login("rad-ext", "pw-ext").await?.is_err() {
        bail!("rad-ext second login failed");
    }
    let (_, out) = getent("rad-ext").await?;
    if uid_of(&out)? != uid {
        bail!("uid changed across logins: {uid} -> {out}");
    }

    log("a rejected user and an unsafe name allocate nothing");
    let allocs = a.count_pat(
        crate::events::Cursor::START,
        pat("external-user-allocated", &[]),
    );
    if a.rest.login("rad-ext", "wrong").await?.is_ok() {
        bail!("a wrong RADIUS password logged in");
    }
    let accepted = a.events.cursor();
    if a.rest.login("Rad-Upper", "pw-up").await?.is_err() {
        bail!("an unsafe name is still a valid RADIUS login over REST");
    }
    a.wait_pat(
        accepted,
        pat("login-accepted-by-radius", &[q("Rad-Upper")]),
        15,
    )
    .await?;
    // quiet: no marker follows an allocation that never happens
    a.assert_quiet("external user allocated", allocs, 3).await?;
    if getent("Rad-Upper").await?.0 == 0 {
        bail!("an unsafe name got a passwd entry");
    }

    log("pamtester: the allocated RADIUS user gets a login ticket");
    let n = a.events.cursor();
    let (code, out) =
        super::pam::pamtester(w, PAM_SERVICE, "rad-ext", "pw-ext", "authenticate").await?;
    if code != 0 {
        bail!("rad-ext must authenticate through pam, got exit {code}: {out}");
    }
    a.wait_pat(n, pat("login-ticket-issued", &[q("rad-ext")]), 15)
        .await
}

/// #1360: the REST half of `aaa`. An admin with no local entry logs in over
/// REST (`POST /v1/login` through the watchdog's `login-order`), edits and
/// commits as that user; a read-only one is refused by its role; a renewal
/// keeps the role (taken from the session, not the client); a RADIUS reject of
/// a local user's name never falls back. Accounting (#1361): the REST login
/// puts its own Start and its commit an Interim-Update in the stub's log, and
/// a reject sends nothing.
async fn rest_radius(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;
    let starts = |logs: &str| logs.matches("accounting status=1 user=rad-admin").count();
    let starts_before = starts(&w.dock.logs(RADIUS_STUB).await?);
    let accepted = a.events.cursor();
    let Ok(admin) = a.rest.login("rad-admin", "pw-admin").await? else {
        bail!("rad-admin could not log in over REST");
    };
    a.wait_pat(
        accepted,
        pat("login-accepted-by-radius", &[q("rad-admin")]),
        15,
    )
    .await?;
    let client = a.rest.with_identity(&admin)?;
    let tx = "/v1/transactions/rad-rest";
    let open = format!("{tx}?base=current");
    let host = format!("{tx}/hostname");
    let (s, _) = a.rest_with(&client, Method::POST, &open, None).await?;
    let (put, _) = a
        .rest_with(&client, Method::PUT, &host, Some("\"rad-e2e\""))
        .await?;
    let (commit, _) = a
        .rest_with(&client, Method::POST, &format!("{tx}/commit"), None)
        .await?;
    if (s, put, commit) != (201, 200, 200) {
        bail!("rad-admin over REST: open {s}, edit {put}, commit {commit}, want 201/200/200");
    }
    log("accounting: the REST login has its own Start, its commit a Start and a Stop");
    let interim = "accounting status=2 user=rad-admin session=commit:rad-rest";
    for _ in 0..15 {
        let logs = w.dock.logs(RADIUS_STUB).await?;
        if starts(&logs) > starts_before && logs.contains(interim) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    let logs = w.dock.logs(RADIUS_STUB).await?;
    if starts(&logs) <= starts_before || !logs.contains(interim) {
        bail!("the stub saw no REST Start/Interim-Update for rad-admin");
    }
    a.wait_ms(accepted, "rest-request", &[q("rad-admin")], 30)
        .await?;
    a.wait_ms(
        accepted,
        "config-commit-audit",
        &crate::events::kv(&[
            ("transaction", "\"rad-rest\""),
            ("actor", "\"rad-admin\""),
            ("claim", "Some(Admin)"),
        ]),
        30,
    )
    .await?;

    log("a renewal keeps the claimed role");
    let (csr, key) = nos_pki::generate_csr_for(nos_pki::KeyAlg::EcdsaP256)?;
    let b64 = base64::engine::general_purpose::STANDARD;
    let resp = client
        .post(format!("{}/v1/renew", a.rest.base()))
        .json(&serde_json::json!({ "csr": b64.encode(csr) }))
        .send()
        .await?;
    if resp.status() != 200 {
        bail!("renewal of a RADIUS REST session -> {}", resp.status());
    }
    let body: serde_json::Value = resp.json().await?;
    let cert = b64.decode(body["certificate"].as_str().context("no certificate")?)?;
    let renewed = a
        .rest
        .with_identity(&crate::rest::Identity::new(cert, key))?;
    let (s, _) = a.rest_with(&renewed, Method::POST, &open, None).await?;
    let (put, _) = a
        .rest_with(&renewed, Method::PUT, &host, Some("\"rad-e2e2\""))
        .await?;
    let _ = a.rest(Method::DELETE, tx, None).await;
    if (s, put) != (201, 200) {
        bail!("renewed rad-admin: open {s}, edit {put}, want 201/200");
    }

    log("a RADIUS read-only user over REST reads but its role refuses the edit");
    let refused = a.events.cursor();
    let Ok(ro) = a.rest.login("rad-ro", "pw-ro").await? else {
        bail!("rad-ro could not log in over REST");
    };
    let client = a.rest.with_identity(&ro)?;
    let (get, _) = a
        .rest_with(&client, Method::GET, "/v1/config", None)
        .await?;
    let (opened, _) = a.rest_with(&client, Method::POST, &open, None).await?;
    let (put, _) = a
        .rest_with(&client, Method::PUT, &host, Some("\"x\""))
        .await?;
    let _ = a.rest(Method::DELETE, tx, None).await;
    if get != 200 || put != 403 {
        bail!("rad-ro over REST: read {get} (want 200), open {opened}, edit {put} (want 403)");
    }
    a.wait_pat(refused, pat("config-request-refused-role", &[]), 15)
        .await?;

    log("a RADIUS reject of the local user's name over REST never falls back");
    if a.rest.login(E2E_USER, E2E_PASSWORD).await?.err() != Some(401) {
        bail!("a RADIUS reject over REST must end the login with 401");
    }
    tokio::time::sleep(std::time::Duration::from_secs(6)).await;
    // A commit by that user is a Start too (#1842): only a login Start counts.
    let want = format!("accounting status=1 user={E2E_USER} session=");
    if (w.dock.logs(RADIUS_STUB).await?)
        .lines()
        .any(|l| l.contains(&want) && !l.contains("session=commit:"))
    {
        bail!("a rejected REST login must not be accounted");
    }
    Ok(())
}

/// #1148: `login-policy max-failures 2` is applied live by `nos-restd` and
/// `nos-watchdogd` (both log it), two bad logins then lock a user out (429,
/// `login lockout started`), and restoring the defaults is applied too.
async fn login_policy(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;
    let set = |max: u8, window: u32| {
        move |c: &mut nos_proto::Config| {
            c.login_policy.max_failures = max;
            c.login_policy.lockout_window_secs = window;
            Ok(())
        }
    };
    log("login-policy max-failures 2 is applied live by nos-restd and nos-watchdogd");
    let (rest, broker) = (a.events.cursor(), a.events.cursor());
    a.edit(set(2, 30)).await?;
    a.wait_pat(
        rest,
        pat(
            "login-policy-applied",
            &[kv("max_failures", "2"), kv("window_secs", "30")],
        ),
        30,
    )
    .await?;
    a.wait_ms(
        broker,
        "broker-login-policy-applied",
        &[("max_failures".to_string(), "2".to_string())],
        30,
    )
    .await?;

    log("two failed logins lock the user out");
    let locked = a.events.cursor();
    for _ in 0..2 {
        if a.rest.login("lockme", "wrong").await?.err() != Some(401) {
            bail!("a bad login must be answered 401");
        }
    }
    if a.rest.login("lockme", "wrong").await?.err() != Some(429) {
        bail!("the third login after max-failures 2 must be answered 429");
    }
    a.wait_pat(locked, pat("login-lockout-started", &[q("lockme")]), 10)
        .await?;

    log("restoring the default policy");
    let rest = a.events.cursor();
    a.edit(set(5, 60)).await?;
    a.wait_pat(
        rest,
        pat(
            "login-policy-applied",
            &[kv("max_failures", "5"), kv("window_secs", "60")],
        ),
        30,
    )
    .await
}

/// The watchdog (the CA) runs on its own uid and every role on its own
/// (#512, #513): the `starting` lines carry the ids, `/proc` agrees, and a
/// daemon cannot unlink another's 0660 `group nos` socket in the sticky
/// `/run/nos`.
async fn check_uids(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;
    // log-allow: nos-watchdogd starts nos-configd before nos-logd exists, so this line
    // cannot be a typed event.
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "process-starting",
            [
                "starting process=nos-configd program=/usr/local/bin/nos-configd".to_string(),
                "uid=10001 gid=991".to_string(),
            ],
        ),
        0,
        60,
    )
    .await?;
    // `/proc/<pid>/status` is world-readable; the runtime image has no `ps`.
    let uid_of = |comm: &'static str| async move {
        let script = format!(
            "for p in /proc/[0-9]*; do [ \"$(cat $p/comm 2>/dev/null)\" = {comm} ] && \
             awk '/^Uid:/ {{print $2}}' $p/status && break; done"
        );
        let (_, out) = w.dock.exec("router-a", &["sh", "-c", &script]).await?;
        anyhow::Ok(out.trim().to_string())
    };
    let want = [
        ("nos-watchdogd", "990"),
        ("nos-configd", "10001"),
        ("nos-logd", "10002"),
        ("nos-bgpd", "10003"),
        ("nos-ribd", "10004"),
    ];
    for (comm, uid) in want {
        let got = uid_of(comm).await?;
        if got != uid {
            bail!("expected {comm} uid {uid}, got {got:?}");
        }
    }
    // nos-bgpd (10003) cannot remove nos-logd's socket: /run/nos is sticky.
    let (code, out) = w
        .dock
        .exec_as("router-a", Some("10003"), &["rm", "/run/nos/log.sock"])
        .await?;
    if code == 0 {
        bail!("nos-bgpd's uid unlinked nos-logd's socket: {out}");
    }
    let (code, out) = w
        .dock
        .exec("router-a", &["stat", "-c", "%a %U %G", "/run/nos/log.sock"])
        .await?;
    if code != 0 || out.trim() != "660 nos-logd nos" {
        bail!("log.sock should be 660 nos-logd nos after the refused rm, got {code}: {out:?}");
    }
    Ok(())
}

/// A throwaway user for the revocation checks (router-a only).
const REVOKED_USER: &str = "revoked";
/// Where `nos-provision` keeps that user's certificate between two runs.
const REVOKED_CERT: &str = "/tmp/revoked-user.identity";

/// Logs `REVOKED_USER` in with `password`, keeping the certificate.
async fn login_keeping_cert(w: &World, password: &str) -> anyhow::Result<()> {
    let (code, out) = run_provision(
        w,
        &[
            "--login-user",
            REVOKED_USER,
            "--login-password",
            password,
            "--pki-cert-out",
            REVOKED_CERT,
        ],
    )
    .await?;
    if code != 0 {
        bail!("{REVOKED_USER} could not log in with {password}: exit {code}: {out}");
    }
    Ok(())
}

/// Whether the certificate `login_keeping_cert` saved still opens `nos-configd`.
async fn saved_cert_works(w: &World) -> anyhow::Result<bool> {
    let (code, _) = run_provision(w, &["--pki-cert-in", REVOKED_CERT]).await?;
    Ok(code == 0)
}

/// A user's shell certificates are revoked the moment its password changes or
/// it is deleted — over IPC, where no server re-checks the user per request.
async fn revoke_user(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;
    let revoked = pat(
        "certificates-revoked",
        &[kv("role", "user"), kv("name", REVOKED_USER)],
    );

    log("a throwaway user logs in; its certificate works for a second connection");
    a.provision(&["--user", &format!("{REVOKED_USER}=first-password")])
        .await?;
    login_keeping_cert(w, "first-password").await?;
    if !saved_cert_works(w).await? {
        bail!("a fresh user certificate was refused");
    }
    // The same user's REST certificate: the REST CA has no CRL, so the
    // watchdog's allowlist (checked by nos-restd on every request) revokes it.
    let Ok(rest_id) = a.rest.login(REVOKED_USER, "first-password").await? else {
        bail!("{REVOKED_USER} could not log in over REST");
    };
    let rest_client = a.rest.with_identity(&rest_id)?;
    let config = |client: reqwest::Client| async move {
        a.rest_with(&client, Method::GET, "/v1/config", None)
            .await
            .map(|(status, _)| status)
    };
    if config(rest_client.clone()).await? != 200 {
        bail!("a fresh REST certificate was refused");
    }

    log("changing its password revokes that certificate");
    let (revocations, refusals) = (a.events.cursor(), a.events.cursor());
    let refused = pat("ipc-tls-handshake-failed", &[kv("error", "~evoked")]);
    a.provision(&["--user", &format!("{REVOKED_USER}=second-password")])
        .await?;
    a.wait_pat(revocations, &revoked, 30).await?;
    if saved_cert_works(w).await? {
        bail!("a certificate issued before the password change still opens nos-configd");
    }
    a.wait_pat(refusals, &refused, 15).await?;
    if config(rest_client).await? != 401 {
        bail!("a REST certificate issued before the password change still works");
    }
    let Ok(fresh) = a.rest.login(REVOKED_USER, "second-password").await? else {
        bail!("{REVOKED_USER} could not log in over REST with the new password");
    };
    if config(a.rest.with_identity(&fresh)?).await? != 200 {
        bail!("a REST certificate issued after the password change was refused");
    }
    login_keeping_cert(w, "second-password").await?;
    if !saved_cert_works(w).await? {
        bail!("a certificate issued after the password change was refused");
    }

    log("deleting the user revokes its certificate");
    let revocations = a.events.cursor();
    a.edit(|config| {
        config.users.retain(|u| u.name != REVOKED_USER);
        Ok(())
    })
    .await?;
    a.wait_pat(revocations, &revoked, 30).await?;
    if saved_cert_works(w).await? {
        bail!("a deleted user's certificate still opens nos-configd");
    }
    login_burst(w).await
}

/// #1147: `User.role` is enforced by `nos-configd` per request. A read-only
/// and an operator user read the config but get 403 on every edit and on
/// `save`; after promoting the user, a fresh login edits.
async fn user_roles(w: &World) -> anyhow::Result<()> {
    use nos_proto::UserRole;
    let a = w.a()?;
    let users = [
        ("ro-user", UserRole::ReadOnly),
        ("op-user", UserRole::Operator),
    ];
    for (name, role) in users {
        a.add_user(name, "role-password", role).await?;
    }
    let mut clients = Vec::new();
    for (name, _) in users {
        let Ok(id) = a.rest.login(name, "role-password").await? else {
            bail!("{name} could not log in over REST");
        };
        clients.push((name, a.rest.with_identity(&id)?));
    }
    for (name, client) in &clients {
        log(format!(
            "{name} reads the config but cannot edit or save it"
        ));
        let get = |m: Method, path: &'static str, body: Option<&'static str>| {
            let client = client.clone();
            async move { a.rest_with(&client, m, path, body).await.map(|(s, _)| s) }
        };
        let tx = "/v1/transactions/roles";
        if get(Method::GET, "/v1/config", None).await? != 200 {
            bail!("{name} should read the config");
        }
        if get(Method::POST, "/v1/transactions/roles?base=current", None).await? != 201 {
            bail!("{name} may open a transaction");
        }
        let put = get(
            Method::PUT,
            "/v1/transactions/roles/hostname",
            Some("\"x\""),
        )
        .await?;
        let save = get(Method::POST, "/v1/config/save", None).await?;
        let _ = a.rest(Method::DELETE, tx, None).await;
        if put != 403 || save != 403 {
            bail!("{name}: edit -> {put}, save -> {save}, both should be 403");
        }
    }

    log(
        "promoting a user revokes its old certificate (the user record changed); a new login edits",
    );
    a.edit(|config| {
        let u = config.users.iter_mut().find(|u| u.name == "ro-user");
        u.context("ro-user vanished")?.role = UserRole::Admin;
        Ok(())
    })
    .await?;
    // The revocation lands after the commit reply: wait for it, or the new login races it.
    let mut status = 0;
    for _ in 0..30 {
        (status, _) = a
            .rest_with(&clients[0].1, Method::GET, "/v1/config", None)
            .await?;
        if status == 401 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    if status != 401 {
        bail!("ro-user's certificate still works after the promotion: {status}");
    }
    let Ok(id) = a.rest.login("ro-user", "role-password").await? else {
        bail!("ro-user could not log in again");
    };
    let client = &a.rest.with_identity(&id)?;
    let (s, _) = a
        .rest_with(
            client,
            Method::POST,
            "/v1/transactions/roles?base=current",
            None,
        )
        .await?;
    let (put, _) = a
        .rest_with(
            client,
            Method::PUT,
            "/v1/transactions/roles/hostname",
            Some("\"x\""),
        )
        .await?;
    let _ = a.rest(Method::DELETE, "/v1/transactions/roles", None).await;
    if s != 201 || put == 403 {
        bail!("a promoted user is still refused (open {s}, edit {put})");
    }
    a.edit(|config| {
        config
            .users
            .retain(|u| u.name != "ro-user" && u.name != "op-user");
        Ok(())
    })
    .await?;
    Ok(())
}

/// #381: 200 unauthenticated logins on made-up usernames at once. Every reply
/// is 401 (checked) or 429 (refused for load); the watchdog survives the
/// burst (it would log `broker IPC listening` again if restarted) and a good
/// login still works.
async fn login_burst(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;
    log("a burst of 200 logins on distinct usernames is bounded, not fatal");
    let starts = a.events.cursor();
    let replies = futures::future::join_all((0..200).map(|i| {
        let rest = &a.rest;
        async move { rest.login(&format!("nobody-{i}"), "wrong").await }
    }))
    .await;
    for r in replies {
        match r?.err() {
            Some(401 | 429) => {}
            other => bail!("burst login answered {other:?}, want 401 or 429"),
        }
    }
    // The in-flight cap turned most of the burst away before it could fail,
    // so top the failures up one at a time (no contention: a 429 now is the
    // per-address limit, 20 failures in 60s).
    let mut locked = false;
    for i in 0..60 {
        match a.rest.login(&format!("topup-{i}"), "wrong").await?.err() {
            Some(401) => {}
            Some(429) => {
                locked = true;
                break;
            }
            other => bail!("login answered {other:?}, want 401 or 429"),
        }
    }
    if !locked {
        bail!("60 failed logins from one address were never rate limited");
    }
    a.assert_no_ms(starts, "broker-ipc-listening", &[])
        .context("nos-watchdogd restarted during the login burst")?;
    // The harness's address is locked out for the rest of the 60s window,
    // even with the right password; it must recover once the window ends.
    if a.rest.login(E2E_USER, E2E_PASSWORD).await?.err() != Some(429) {
        bail!("a locked-out address was not answered 429");
    }
    let mut recovered = false;
    for _ in 0..70 {
        if a.rest.login(E2E_USER, E2E_PASSWORD).await?.is_ok() {
            recovered = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    if !recovered {
        bail!("a good login still failed 70s after the burst");
    }
    a.established().await
}

/// A daemon's certificate dies with its process: the watchdog revokes it on
/// exit and every other daemon applies the new CRL, while the replacement —
/// a fresh certificate — is trusted as before.
async fn revoke_restarted_daemon(w: &World) -> anyhow::Result<()> {
    // A learned route, so the restarted nos-ribd has something to be re-told.
    let a = w.a()?;
    let learned_before = a.events.cursor();
    w.b()?.provision(&bgp::redistribute()).await?;
    a.wait_ev(learned_before, &bgp::learned_pat(), 60).await?;
    // The kill below only starts a startup hold when the route is already in the kernel.
    let kernel = crate::events::RoutePat {
        prefix: crate::consts::REDISTRIBUTE_PREFIX,
        installed: true,
        source: Some("Bgp"),
        next_hops: None,
        backup: None,
        discard: None,
    };
    a.wait_route_pat(learned_before, &kernel, 60).await?;
    let revoked = pat(
        "certificates-revoked",
        &[kv("role", "ribd"), kv("name", "rt1")],
    );
    let snapshot = "sent-initial-bgp-route-snapshot";
    let (revocations, updates, ribds, snapshots, released, removed) = (
        a.events.cursor(),
        a.events.cursor(),
        a.events.cursor(),
        a.events.cursor(),
        a.events.cursor(),
        a.events.cursor(),
    );
    log("killing router-a's nos-ribd; its certificate must be revoked");
    w.dock
        .kill_process("router-a", "nos-ribd")
        .await
        .context("killing nos-ribd")?;
    a.wait_pat(revocations, &revoked, 30).await?;
    a.wait_ms(
        updates,
        "ipc-crl-updated",
        &[("entries".to_string(), String::new())],
        30,
    )
    .await?;
    a.wait_ms(ribds, "nos-ribd-starting", &[], 30).await?;
    // #718: with no route change at all, nos-bgpd notices the closed push
    // connection, reconnects and re-sends its snapshot; the startup hold
    // (#654) kept the kernel route, so nothing is re-added, and the hold is
    // released once the producer has re-pushed.
    a.wait_ms(snapshots, snapshot, &[], 30).await?;
    a.wait_ms(released, HOLD_RELEASED, &[], 30).await?;
    a.assert_no_removed_route(removed)?;
    // nos-restd (holding the new CRL) dials the new nos-ribd: still trusted.
    // nos-restd lives in rt1's VRF, which the new nos-ribd recreates: its
    // listener may take a moment to come back, so a refused connect is retried.
    for _ in 0..60 {
        if matches!(
            a.rest(Method::GET, "/v1/routes/rt1", None).await,
            Ok((200, body)) if body.contains(crate::consts::REDISTRIBUTE_PREFIX)
        ) {
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    }
    bail!("the restarted nos-ribd never answered a route query")
}

/// #654: a restarted nos-ribd keeps the kernel routes until producers re-push.
const HOLD_RELEASED: &str = "startup-hold-released";

/// Hot rotation: with certificates that expire in seconds, wait past a whole
/// lifetime, then force fresh handshakes between long-lived processes. Each
/// only succeeds if the dialing daemon had rotated to a certificate that isn't
/// the (long expired) one it was started with.
pub async fn pki_rotation(w: &mut World) -> anyhow::Result<()> {
    let lifetime = format!("--pki-leaf-lifetime={PKI_LEAF_LIFETIME_SECS}");
    let rotate = format!("--pki-rotate-every={PKI_ROTATE_EVERY_SECS}");
    let cap = format!("--pki-ipc-session-max={PKI_IPC_SESSION_MAX_SECS}");
    let limit = format!("--pki-user-cert-limit={PKI_USER_CERT_LIMIT}");
    w.up(&[&lifetime, &rotate, &cap, &limit]).await?;
    bgp::established(w).await?;
    let logged_in = std::time::Instant::now();
    ipc_session_cap_start(w).await?;
    user_cert_limit(w).await?;

    let a = w.a()?;
    a.wait_ms(
        crate::events::Cursor::START,
        "ipc-identity-rotated",
        &[],
        PKI_ROTATE_EVERY_SECS * 3,
    )
    .await?;
    // #858: a rotation frame omits the CRL (empty = keep the one held).
    a.wait_identity_pushed(crate::events::Cursor::START, 0, 0, 90)
        .await?;

    let wait = PKI_LEAF_LIFETIME_SECS + 10;
    log(format!(
        "waiting {wait}s: every certificate the daemons started with expires in {PKI_LEAF_LIFETIME_SECS}s"
    ));
    tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
    ipc_session_cap_end(w, logged_in).await?;

    // nos-bgpd is long-lived, so its handshake with the *restarted* nos-ribd
    // uses whatever certificate it holds now — which is only valid if the
    // rotation reached it. Router-b advertises a prefix to router-a first;
    // after the kill nos-bgpd notices the closed push connection by itself.
    // #839: `wait` (baseline 0) matched the earlier `pki` phase's learn of the
    // same prefix, so the kill raced the real learn; take a baseline first.
    let learned_before = w.a()?.events.cursor();
    w.b()?.provision(&bgp::redistribute()).await?;
    w.a()?
        .wait_ev(learned_before, &bgp::learned_pat(), 60)
        .await?;
    let a = w.a()?;
    // The kill below only starts a startup hold when the route is already in the kernel.
    let kernel = crate::events::RoutePat {
        prefix: crate::consts::REDISTRIBUTE_PREFIX,
        installed: true,
        source: Some("Bgp"),
        next_hops: None,
        backup: None,
        discard: None,
    };
    a.wait_route_pat(learned_before, &kernel, 60).await?;
    let snapshot = "sent-initial-bgp-route-snapshot";
    let (pushed, empty, updates) = (a.events.cursor(), a.events.cursor(), a.events.cursor());
    let (snapshots, released, removed, ribds) = (
        a.events.cursor(),
        a.events.cursor(),
        a.events.cursor(),
        a.events.cursor(),
    );
    log("killing router-a's nos-ribd; the watchdog restarts it with a fresh identity");
    w.dock
        .kill_process("router-a", "nos-ribd")
        .await
        .context("killing nos-ribd")?;
    a.wait_ms(ribds, "nos-ribd-starting", &[], 30).await?;
    // The revocation reaches the children as a CRL-carrying frame, and the
    // rotations after it go back to empty frames (#858).
    a.wait_identity_pushed(pushed, 1, u64::MAX, 30).await?;
    a.wait_ms(
        updates,
        "ipc-crl-updated",
        &[("entries".to_string(), String::new())],
        30,
    )
    .await?;
    a.wait_identity_pushed(empty, 0, 0, PKI_ROTATE_EVERY_SECS * 3)
        .await?;

    // Router-a's long-lived nos-bgpd sees the old socket close, reconnects to
    // the new nos-ribd with its rotated identity, and the route lands in the
    // kernel (kept by the startup hold, released on the re-push) — the whole
    // path, on rotated identities.
    let a = w.a()?;
    a.wait_ms(snapshots, snapshot, &[], 60).await?;
    a.wait_ms(released, HOLD_RELEASED, &[], 60).await?;
    a.assert_no_removed_route(removed)
}

/// A throwaway user for the certificate limit check (router-a only).
const LIMITED_USER: &str = "limited";
/// Where that check keeps the user's last certificate.
const LIMITED_CERT: &str = "/tmp/limited-user.identity";

/// #1881: with `--pki-user-cert-limit=5`, a user's sixth login and a renewal
/// are refused (`certificate limit reached`); a password change revokes the
/// certificates but frees nothing (they stay in the CRL until they expire).
async fn user_cert_limit(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;
    let user = |pw: &str| format!("{LIMITED_USER}={pw}");
    a.provision(&["--user", &user("first-password")]).await?;
    let login = |pw: &'static str, keep: bool| {
        let mut auth = vec!["--login-user", LIMITED_USER, "--login-password", pw];
        if keep {
            auth.extend(["--pki-cert-out", LIMITED_CERT]);
        }
        async move { run_provision(w, &auth).await }
    };
    log(format!(
        "{LIMITED_USER} logs in {PKI_USER_CERT_LIMIT} times, up to its certificate limit"
    ));
    for i in 1..=PKI_USER_CERT_LIMIT {
        let (code, out) = login("first-password", i == PKI_USER_CERT_LIMIT).await?;
        if code != 0 {
            bail!("login {i} of {LIMITED_USER} under the limit failed: exit {code}: {out}");
        }
    }
    let refused = pat("certificate-refused-limit-reached", &[q(LIMITED_USER)]);
    let before = a.events.cursor();
    let limited = |what: &str, (code, out): (i64, String)| {
        if code == 0 || !out.contains("certificate limit reached") {
            bail!("{what} past the limit must be refused, got exit {code}: {out}");
        }
        Ok(())
    };
    limited("a login", login("first-password", false).await?)?;
    a.wait_pat(before, &refused, 15).await?;
    // Inside the 15 s session cap, so only the limit can refuse it.
    let probe = run_provision(w, &["--pki-cert-in", LIMITED_CERT, "--renew-probe"]).await?;
    limited("a renewal", probe)?;

    rest_cert_limit(w).await?;

    log("a password change revokes those certificates but frees no room");
    let revoked = pat(
        "certificates-revoked",
        &[kv("role", "user"), kv("name", LIMITED_USER)],
    );
    let revocations = a.events.cursor();
    a.provision(&["--user", &user("second-password")]).await?;
    a.wait_pat(revocations, &revoked, 30).await?;
    limited(
        "a login after the password change",
        login("second-password", false).await?,
    )?;
    a.edit(|config| {
        config.users.retain(|u| u.name != LIMITED_USER);
        Ok(())
    })
    .await?;
    Ok(())
}

/// #1887: REST sessions have the same per-user limit; IPC certificates of
/// other users are unaffected. Its own list: the user's IPC certificates are
/// already at the limit here.
async fn rest_cert_limit(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;
    log(format!(
        "{LIMITED_USER} logs in over REST {PKI_USER_CERT_LIMIT} times, up to its limit"
    ));
    let mut last = None;
    for i in 1..=PKI_USER_CERT_LIMIT {
        match a.rest.login(LIMITED_USER, "first-password").await? {
            Ok(identity) => last = Some(identity),
            Err(status) => bail!("REST login {i} under the limit -> {status}"),
        }
    }
    let refused = pat("certificate-refused-limit-reached", &[q(LIMITED_USER)]);
    // timer: the broker's limit warning is rate limited to one per second
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let before = a.events.cursor();
    match a.rest.login(LIMITED_USER, "first-password").await? {
        Err(503) => {}
        Err(status) => bail!("a REST login past the limit -> {status}, want 503"),
        Ok(_) => bail!("a REST login past the limit must be refused"),
    }
    a.wait_pat(before, &refused, 15).await?;

    // timer: the broker's limit warning is rate limited to one per second
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let before = a.events.cursor();
    let (csr, _key) = nos_pki::generate_csr_for(nos_pki::KeyAlg::EcdsaP256)?;
    let resp = a
        .rest
        .with_identity(&last.context("no REST identity")?)?
        .post(format!("{}/v1/renew", a.rest.base()))
        .json(&serde_json::json!({
            "csr": base64::engine::general_purpose::STANDARD.encode(csr),
        }))
        .send()
        .await?;
    if resp.status() != 503 {
        bail!(
            "a REST renewal past the limit -> {}, want 503",
            resp.status()
        );
    }
    a.wait_pat(before, &refused, 15).await?;

    let (code, out) = provision_as(w, E2E_PASSWORD).await?;
    if code != 0 {
        bail!("{E2E_USER}'s IPC login failed beside the limited user: exit {code}: {out}");
    }
    Ok(())
}

/// Where the cap check keeps the shell user's certificate.
const CAPPED_CERT: &str = "/tmp/capped-user.identity";
const CAP_REFUSED: &str = "renewal-refused";

/// #637: log in, and renew inside the cap (the renewed certificate inherits
/// the login time).
async fn ipc_session_cap_start(w: &World) -> anyhow::Result<()> {
    let (code, out) = run_provision(
        w,
        &[
            "--login-user",
            E2E_USER,
            "--login-password",
            E2E_PASSWORD,
            "--pki-cert-out",
            CAPPED_CERT,
        ],
    )
    .await?;
    if code != 0 {
        bail!("login for the session-cap check failed: exit {code}: {out}");
    }
    let (code, out) = run_provision(w, &["--pki-cert-in", CAPPED_CERT, "--renew-probe"]).await?;
    if code != 0 || !out.contains("renewed") {
        bail!("a renewal inside the session cap was refused: exit {code}: {out}");
    }
    Ok(())
}

/// #637: once the cap since the login has passed, renewing the (already
/// renewed) certificate is refused, and a fresh login starts a new session.
async fn ipc_session_cap_end(w: &World, logged_in: std::time::Instant) -> anyhow::Result<()> {
    let cap = std::time::Duration::from_secs(PKI_IPC_SESSION_MAX_SECS + 2);
    if let Some(left) = cap.checked_sub(logged_in.elapsed()) {
        tokio::time::sleep(left).await;
    }
    let a = w.a()?;
    let refused = a.events.cursor();
    let (code, out) = run_provision(w, &["--pki-cert-in", CAPPED_CERT, "--renew-probe"]).await?;
    if code == 0 || !out.contains("renew refused") {
        bail!("a renewal past the IPC session cap must be refused, got exit {code}: {out}");
    }
    a.wait_ms(refused, CAP_REFUSED, &[], 15).await?;
    let (code, out) = provision_as(w, E2E_PASSWORD).await?;
    if code != 0 {
        bail!("a fresh login after the cap must work: exit {code}: {out}");
    }
    Ok(())
}

/// A throwaway user for `pki_crl` (router-a only).
const CRL_USER: &str = "crl-user";
/// Certificates `pki_crl` makes: 12% above the ~26.4k serials that filled the
/// old 1 MiB identity frame (~39 bytes per CRL entry), so the CRL is ~1.17 MB.
const CRL_BURST: usize = 30_000;
/// One login, then renewals over its certificate (no argon2): a few minutes.
/// The 900 s phase limit covers the whole phase and starts earlier, so a slow
/// run fails on that limit first; this deadline fires only when
/// `NOS_E2E_PHASE_TIMEOUT_SECS` raises it.
const CRL_BURST_DEADLINE_SECS: u64 = 15 * 60;

/// #677: a CRL bigger than the old 1 MiB frame cap still reaches every daemon.
/// One login of one user and 29,999 renewals of its certificate (#1754), then a password change revokes all of them in
/// one CRL; every child must apply it and keep reading its identity pipe
/// (before the fix the first oversize frame silently ended rotation). Needs the
/// default 24 h IPC session cap: the renewals stop at it, so run it on a fresh
/// `up` (the `pki-crl` group).
pub async fn pki_crl(w: &mut World) -> anyhow::Result<()> {
    // #1881: one user may hold 1024 certificates by default; lift it.
    w.up(&[&format!("--pki-user-cert-limit={PKI_CRL_USER_CERT_LIMIT}")])
        .await?;
    bgp::established(w).await?;
    let a = w.a()?;
    a.provision(&["--user", &format!("{CRL_USER}=first-password")])
        .await?;
    let revoked = pat(
        "certificates-revoked",
        &[
            kv("role", "user"),
            kv("name", CRL_USER),
            kv("serials", &CRL_BURST.to_string()),
        ],
    );
    // At least 1,100,000 bytes (the old frame cap was 1 MiB): written out,
    // since `bre()` turns `\{5\}` into literal braces.
    let (revocations, updates, pushed, broken) = (
        a.events.cursor(),
        a.events.cursor(),
        a.events.cursor(),
        a.events.cursor(),
    );

    log(format!(
        "{CRL_BURST} certificates for {CRL_USER}: 1 login and {} renewals",
        CRL_BURST - 1
    ));
    let started = std::time::Instant::now();
    let count = CRL_BURST.to_string();
    let auth = [
        "--login-user",
        CRL_USER,
        "--login-password",
        "first-password",
        "--renew-burst",
        &count,
    ];
    let (code, out) = tokio::time::timeout(
        std::time::Duration::from_secs(CRL_BURST_DEADLINE_SECS),
        run_provision(w, &auth),
    )
    .await
    .context("the renewal burst did not finish in time")??;
    log(format!("burst took {}s", started.elapsed().as_secs()));
    if code != 0 {
        let tail: String = out.lines().rev().take(10).collect::<Vec<_>>().join("\n");
        bail!("renewal burst failed: exit {code}: {tail}");
    }

    log("changing the password revokes every one of those certificates in one CRL");
    let a = w.a()?;
    a.provision(&["--user", &format!("{CRL_USER}=second-password")])
        .await?;
    a.wait_pat(revocations, &revoked, 120).await?;
    a.events
        .next(updates, "ipc crl updated, 30000+ entries", 120, |e| {
            matches!(&e.kind, nos_proto::EventKind::Milestone { name, fields }
                if name == "ipc-crl-updated"
                    && fields.iter().any(|(k, v)| k == "entries" && v.parse::<u64>().is_ok_and(|n| (30_000..40_000).contains(&n))))
        })
        .await?;
    a.wait_identity_pushed(pushed, 1_100_000, 1_999_999, 120)
        .await?;
    a.assert_no_ms(broken, "identity-pipe-broke", &[])?;
    a.established().await?;
    let (status, _) = a.rest(Method::GET, "/v1/config", None).await?;
    if status != 200 {
        bail!("REST read after the large CRL answered {status}");
    }

    a.edit(|config| {
        config.users.retain(|u| u.name != CRL_USER);
        Ok(())
    })
    .await?;
    Ok(())
}
