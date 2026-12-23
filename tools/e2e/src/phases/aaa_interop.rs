//! `aaa-freeradius` and `aaa-tacplus` (#1849): NOS's RADIUS and TACACS+ clients
//! against servers it did not write, group `interop`. The `aaa` phase (group
//! `pki-suite`) still uses the NOS stubs, which share the client's author and
//! RFC reading.
//!
//! - FreeRADIUS 3.2 (`router-q`, official image, digest-pinned), default site,
//!   `clients.conf` and the `users` file replaced, `-X` debug on.
//! - tac_plus-ng (`router-t`, built from a pinned commit tarball, `sha256sum -c`,
//!   like mstpd). Its config syntax moves between releases: this one is for the
//!   commit in `TACPLUS_COMMIT`.

use std::time::Duration;

use nos_proto::{LoginBackend, RadiusServer, TacacsAuthentication, TacacsServer};

use super::pki::{run_provision, run_provision_ok};
use super::thirdparty::{tp_dump_on_err, tp_logs, tp_occurrences, tp_start, tp_until, Image};
use crate::consts::*;
use crate::events::{kv1 as kv, pat};
use crate::router::{log, Router};
use crate::world::World;

const Q: &str = "router-q";
const T: &str = "router-t";

// ---------------------------------------------------------------- FreeRADIUS

/// `clients.conf`: router-a's subnet, and the RFC 3579 Message-Authenticator
/// required: FreeRADIUS then drops a request that has none (or a wrong one).
fn clients_conf() -> String {
    format!(
        "client nos {{\n\tipaddr = {}\n\tsecret = {RADIUS_SECRET}\n\t\
         require_message_authenticator = yes\n\tlimit_proxy_state = yes\n}}\n",
        SUBNET.s()
    )
}

const USERS: &str = "rad-admin Cleartext-Password := \"pw-admin\"\n\tFilter-Id = \"admin\"\n\n\
                     rad-ro Cleartext-Password := \"pw-ro\"\n\tFilter-Id = \"read-only\"\n";

async fn freeradius_up(w: &World) -> anyhow::Result<()> {
    tp_start(
        w,
        Q,
        Image::Pull(FREERADIUS_IMAGE),
        NET,
        IP_Q.s(),
        &[],
        &["freeradius", "-X"],
        &[
            ("/etc/freeradius", "clients.conf", clients_conf().as_bytes()),
            (
                "/etc/freeradius/mods-config/files",
                "authorize",
                USERS.as_bytes(),
            ),
        ],
    )
    .await?;
    tp_until(w, Q, &["cat", "/proc/net/udp"], 60, |o| {
        o.contains(":0714 ")
    })
    .await
    .map_err(|e| anyhow::anyhow!("FreeRADIUS never listened on 1812: {e:#}"))
}

/// `login-order radius local`, FreeRADIUS as the only server.
async fn radius_config(a: &Router, timeout: u8, retries: u8) -> anyhow::Result<()> {
    a.edit(|c| {
        c.admin.keys.retain(|k| k.label != "radius");
        c.admin.keys.push(nos_proto::AdminKey {
            label: "radius".into(),
            secret: RADIUS_SECRET.into(),
        });
        c.aaa.servers = vec![RadiusServer {
            name: "freeradius".into(),
            address: IP_Q.s().parse()?,
            port: None,
            accounting_port: Some(1813),
            routing_table: Some("rt1".into()),
            secret_ref: "radius".into(),
            timeout_secs: Some(timeout),
            retries: Some(retries),
            require_message_authenticator: None,
        }];
        c.aaa.accounting = true;
        c.aaa.login_order = vec![LoginBackend::Radius, LoginBackend::Local];
        Ok(())
    })
    .await
    .map(drop)
}

async fn detail(w: &World) -> anyhow::Result<String> {
    Ok(w.dock
        .exec(
            Q,
            &[
                "sh",
                "-c",
                "cat /var/log/freeradius/radacct/*/detail-* 2>/dev/null || true",
            ],
        )
        .await?
        .1)
}

pub async fn aaa_freeradius(w: &mut World) -> anyhow::Result<()> {
    w.up(&[]).await?;
    freeradius_up(w).await?;
    match freeradius_steps(w).await {
        Ok(()) => Ok(()),
        Err(e) => {
            let a = w.a()?;
            Err(tp_dump_on_err(w, e, Q, &[], &[(a, "login\\|radius")]).await)
        }
    }
}

async fn freeradius_steps(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;
    radius_config(a, 3, 0).await?;

    log("login: rad-admin gets Filter-Id admin and provisions the router");
    let accepted = pat(
        "login-accepted-by-radius",
        &[kv("user", "\"rad-admin\""), kv("role", "\"admin\"")],
    );
    let base = a.events.cursor();
    run_provision_ok(
        w,
        &["--login-user", "rad-admin", "--login-password", "pw-admin"],
    )
    .await?;
    a.wait_pat(base, &accepted, 15).await?;

    log("accounting: Start for the login, Start then Stop for its commit");
    let last = crate::poll::until(30, "FreeRADIUS detail file: Start and Stop", || async {
        let d = detail(w).await?;
        let ok = d.contains("Acct-Status-Type = Start")
            && d.contains("Acct-Status-Type = Stop")
            && d.contains("Acct-Session-Id");
        Ok(ok.then_some(d))
    })
    .await?;
    // #1842 AAA-7: a commit is a Start then a Stop under `commit:<id>`.
    anyhow::ensure!(
        last.contains("Acct-Status-Type = Start")
            && last.contains("Acct-Status-Type = Stop")
            && last.contains("Acct-Session-Id = \"commit:"),
        "FreeRADIUS detail file lacks the commit Start/Stop:\n{last}"
    );

    log("reject: a wrong password and a read-only role, no local fallback");
    let rejected = a.events.cursor();
    let (code, out) = run_provision(
        w,
        &["--login-user", "rad-admin", "--login-password", "wrong"],
    )
    .await?;
    anyhow::ensure!(
        code != 0 && out.contains("login refused"),
        "wrong password: {code} {out}"
    );
    a.wait_pat(
        rejected,
        pat("radius-login-rejected", &[kv("user", "\"rad-admin\"")]),
        15,
    )
    .await?;
    let refused = a.events.cursor();
    let (code, _) =
        run_provision(w, &["--login-user", "rad-ro", "--login-password", "pw-ro"]).await?;
    anyhow::ensure!(code != 0, "a read-only RADIUS user must not provision");
    a.wait_pat(refused, pat("config-request-refused-role", &[]), 15)
        .await?;
    let logs = tp_logs(w, Q).await?;
    anyhow::ensure!(
        logs.contains("Failed to authenticate the user") && logs.contains("Sent Access-Reject"),
        "FreeRADIUS never rejected a login"
    );

    log("strictness: FreeRADIUS saw valid Message-Authenticators and no attribute complaints");
    for bad in [
        "without Message-Authenticator",
        "invalid Message-Authenticator",
        "ropping",
    ] {
        anyhow::ensure!(!logs.contains(bad), "FreeRADIUS complained: {bad}");
    }
    anyhow::ensure!(
        logs.contains("Message-Authenticator = 0x"),
        "no Message-Authenticator in FreeRADIUS's packet dump"
    );

    log("#1826: a retransmission is the same request: same Identifier, same authenticator");
    radius_config(a, 1, 2).await?;
    let before = tp_logs(w, Q).await?;
    let dups0 =
        tp_occurrences(&before, "duplicate request") + tp_occurrences(&before, "duplicate reply");
    let conflicts0 = tp_occurrences(&before, "conflicting packet");
    w.dock.pause(Q).await?;
    let login = run_provision_ok(
        w,
        &["--login-user", "rad-admin", "--login-password", "pw-admin"],
    );
    let thaw = async {
        // timer: radius timeout 1s (the first retransmission leaves after 1s)
        tokio::time::sleep(Duration::from_millis(1500)).await;
        w.dock.unpause(Q).await
    };
    let (l, t) = tokio::join!(login, thaw);
    t?;
    l?;
    let after = tp_logs(w, Q).await?;
    let dups =
        tp_occurrences(&after, "duplicate request") + tp_occurrences(&after, "duplicate reply");
    anyhow::ensure!(
        tp_occurrences(&after, "conflicting packet") == conflicts0,
        "FreeRADIUS saw the same Identifier with another authenticator"
    );
    anyhow::ensure!(
        dups > dups0,
        "FreeRADIUS saw no retransmission (login too fast?):\n{}",
        after.lines().rev().take(40).collect::<Vec<_>>().join("\n")
    );
    Ok(())
}

// ---------------------------------------------------------------- tac_plus-ng

/// tac_plus-ng from the pinned tarball (no tag exists upstream).
pub(super) fn tacplus_dockerfile() -> String {
    format!(
        "FROM {DEBIAN_BASE} AS build\n\
         RUN for i in 1 2 3; do apt-get -o Acquire::Retries=5 update && \
         apt-get -o Acquire::Retries=5 install -y --no-install-recommends ca-certificates curl build-essential perl libpcre2-dev libc-ares-dev libssl-dev zlib1g-dev && break; sleep 5; done; rm -rf /var/lib/apt/lists/*\n\
         RUN curl --retry 5 -fsSL -o /eds.tgz https://github.com/tacplus-ng/event-driven-servers/archive/{TACPLUS_COMMIT}.tar.gz \\\n \
         && echo \"{TACPLUS_SHA256}  /eds.tgz\" | sha256sum -c - \\\n \
         && mkdir /src && tar -xzf /eds.tgz -C /src --strip-components=1\n\
         WORKDIR /src\n\
         RUN ./configure tac_plus-ng > /dev/null && make > /dev/null && cp -a build/*/fakeroot/usr/local /out\n\
         FROM {DEBIAN_BASE}\n\
         RUN for i in 1 2 3; do apt-get -o Acquire::Retries=5 update && \
         apt-get -o Acquire::Retries=5 install -y --no-install-recommends libpcre2-8-0 libssl3t64 libc-ares2 zlib1g && break; sleep 5; done; rm -rf /var/lib/apt/lists/*\n\
         COPY --from=build /out /usr/local\n\
         RUN ldconfig && mkdir -p /var/log/tac\n"
    )
}

fn tacplus_conf() -> String {
    format!(
        "id = spawnd {{\n\tbackground = no\n\tlisten {{ port = {TACACS_PORT} }}\n}}\n\n\
         id = tac_plus-ng {{\n\
         \tlog acctlog {{ destination = \">/var/log/tac/acct.log\" }}\n\
         \tlog authlog {{ destination = \">/var/log/tac/auth.log\" }}\n\
         \tlog connlog {{ destination = \">/var/log/tac/conn.log\" }}\n\
         \taccounting log = acctlog\n\tauthentication log = authlog\n\tauthorization log = authlog\n\
         \tconnection log = connlog\n\
         \thost world {{\n\t\taddress = 0.0.0.0/0\n\t\tkey = {TACACS_KEY}\n\t\tsingle-connection = yes\n\t}}\n\
         \tprofile p_admin {{ script {{ if (service == \"nos\") {{ set role = admin permit }} }} }}\n\
         \tprofile p_ro {{ script {{ if (service == \"nos\") {{ set role = read-only permit }} }} }}\n\
         \tprofile p_bad {{ script {{ if (service == \"nos\") {{ set role = admin set foo = bar permit }} }} }}\n\
         \tprofile p_opt {{ script {{ if (service == \"nos\") {{ set role = admin add foo = bar permit }} }} }}\n\
         \tuser tac-admin {{ password login = clear pw-admin password pap = login profile = p_admin }}\n\
         \tuser tac-ro {{ password login = clear pw-ro password pap = login profile = p_ro }}\n\
         \tuser tac-bad {{ password login = clear pw-bad password pap = login profile = p_bad }}\n\
         \tuser tac-opt {{ password login = clear pw-opt password pap = login profile = p_opt }}\n\
         }}\n"
    )
}

async fn tacplus_log(w: &World, file: &str) -> anyhow::Result<String> {
    Ok(w.dock
        .exec(
            T,
            &[
                "sh",
                "-c",
                &format!("cat /var/log/tac/{file} 2>/dev/null || true"),
            ],
        )
        .await?
        .1)
}

async fn tacacs_config(a: &Router, f: impl Fn(&mut TacacsServer) + Send) -> anyhow::Result<()> {
    a.edit(|c| {
        c.admin.keys.retain(|k| k.label != "tacacs");
        c.admin.keys.push(nos_proto::AdminKey {
            label: "tacacs".into(),
            secret: TACACS_KEY.into(),
        });
        let mut s = TacacsServer {
            name: "tacplus".into(),
            address: IP_T.s().parse()?,
            port: Some(TACACS_PORT),
            routing_table: Some("rt1".into()),
            key_ref: "tacacs".into(),
            timeout_secs: Some(3),
            ..Default::default()
        };
        f(&mut s);
        c.aaa.tacacs_servers = vec![s];
        c.aaa.accounting = true;
        c.aaa.login_order = vec![LoginBackend::Tacacs, LoginBackend::Local];
        Ok(())
    })
    .await
    .map(drop)
}

pub async fn aaa_tacplus(w: &mut World) -> anyhow::Result<()> {
    w.up(&[]).await?;
    tp_start(
        w,
        T,
        Image::Build(TACPLUS_IMAGE, &tacplus_dockerfile()),
        NET,
        IP_T.s(),
        &[],
        &["tac_plus-ng", "/etc/tac_plus-ng.cfg"],
        &[("/etc", "tac_plus-ng.cfg", tacplus_conf().as_bytes())],
    )
    .await?;
    tp_until(
        w,
        T,
        &["sh", "-c", "cat /proc/net/tcp /proc/net/tcp6"],
        60,
        |o| o.contains(":1355 "),
    )
    .await
    .map_err(|e| anyhow::anyhow!("tac_plus-ng never listened on {TACACS_PORT}: {e:#}"))?;
    match tacplus_steps(w).await {
        Ok(()) => Ok(()),
        Err(e) => {
            let a = w.a()?;
            Err(tp_dump_on_err(
                w,
                e,
                T,
                &[&["sh", "-c", "tail -n 20 /var/log/tac/*.log"]],
                &[(a, "login\\|tacacs")],
            )
            .await)
        }
    }
}

async fn login_ok(w: &World, user: &str, pw: &str, role: &str) -> anyhow::Result<()> {
    let a = w.a()?;
    let needle = pat(
        "login-accepted-by-tacacs",
        &[
            kv("user", &format!("\"{user}\"")),
            kv("role", &format!("\"{role}\"")),
        ],
    );
    let base = a.events.cursor();
    run_provision_ok(w, &["--login-user", user, "--login-password", pw]).await?;
    a.wait_pat(base, &needle, 15).await
}

async fn login_refused(w: &World, user: &str, pw: &str) -> anyhow::Result<()> {
    let a = w.a()?;
    let needle = pat(
        "tacacs-login-rejected",
        &[kv("user", &format!("\"{user}\""))],
    );
    let base = a.events.cursor();
    let (code, out) = run_provision(w, &["--login-user", user, "--login-password", pw]).await?;
    anyhow::ensure!(
        code != 0 && out.contains("login refused"),
        "{user} should be refused: {code} {out}"
    );
    a.wait_pat(base, &needle, 15).await
}

async fn tacplus_steps(w: &World) -> anyhow::Result<()> {
    let a = w.a()?;
    tacacs_config(a, |_| {}).await?;

    log("PAP login with authorization: role in the AV pair");
    login_ok(w, "tac-admin", "pw-admin", "admin").await?;
    log("a wrong password is refused, no local fallback");
    login_refused(w, "tac-admin", "wrong").await?;

    log("ASCII login");
    tacacs_config(a, |s| s.authentication = TacacsAuthentication::Ascii).await?;
    login_ok(w, "tac-admin", "pw-admin", "admin").await?;
    login_refused(w, "tac-admin", "wrong").await?;

    log("a read-only user is refused by role");
    tacacs_config(a, |_| {}).await?;
    let refused = a.events.cursor();
    let (code, _) =
        run_provision(w, &["--login-user", "tac-ro", "--login-password", "pw-ro"]).await?;
    anyhow::ensure!(code != 0, "a read-only TACACS+ user must not provision");
    a.wait_pat(refused, pat("config-request-refused-role", &[]), 15)
        .await?;

    log("#1829: an unknown mandatory AV pair refuses the login, an optional one does not");
    login_refused(w, "tac-bad", "pw-bad").await?;
    login_ok(w, "tac-opt", "pw-opt", "admin").await?;

    log("accounting: START for the login, STOP for a commit");
    let acct = crate::poll::until(
        30,
        "tac_plus-ng accounting: start, stop, commit",
        || async {
            let l = tacplus_log(w, "acct.log").await?;
            let ok = l.contains("start") && l.contains("stop") && l.contains("commit:");
            Ok(ok.then_some(l))
        },
    )
    .await?;
    anyhow::ensure!(
        acct.contains("tac-admin") && acct.contains("start") && acct.contains("stop"),
        "tac_plus-ng accounting file:\n{acct}"
    );

    log("single-connect: two logins share one connection");
    let before = tp_occurrences(&tacplus_log(w, "conn.log").await?, "\n");
    tacacs_config(a, |s| s.single_connect = true).await?;
    login_ok(w, "tac-admin", "pw-admin", "admin").await?;
    login_ok(w, "tac-admin", "pw-admin", "admin").await?;
    let after = tp_occurrences(&tacplus_log(w, "conn.log").await?, "\n");
    log(format!(
        "tac_plus-ng connection log: {before} -> {after} lines"
    ));
    anyhow::ensure!(
        after > before && after - before <= 2,
        "single-connect: the connection log grew by {} lines (16 without it)",
        after - before
    );
    Ok(())
}
