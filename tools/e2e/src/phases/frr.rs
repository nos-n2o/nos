//! Shared helpers for phases that run an FRR container (`router-f`) next to
//! the NOS routers (#1845, #1846).

use std::fmt::Write as _;
use std::time::Duration;

use anyhow::bail;

use crate::consts::FRR_IMAGE;
use crate::router::Router;
use crate::world::World;

/// Removes any old `name`, pulls FRR and starts it on `net` at `ip` with
/// `daemons` switched on. `setup_sh` runs first (`"&&"`-chained by the helper,
/// empty for none), e.g. an `ip link add` for a VLAN sub-interface.
pub(super) async fn frr_start(
    w: &World,
    name: &str,
    net: &str,
    ip: &str,
    daemons: &[&str],
    setup_sh: &str,
    conf: &str,
) -> anyhow::Result<()> {
    w.dock.container_remove(name).await;
    w.dock.ensure_pulled(FRR_IMAGE).await?;
    let mut script = String::new();
    if !setup_sh.is_empty() {
        script.push_str(setup_sh);
        script.push_str(" && ");
    }
    for d in daemons {
        let _ = write!(script, "sed -i 's/^{d}=no/{d}=yes/' /etc/frr/daemons && ");
    }
    script.push_str("exec /usr/lib/frr/docker-start");
    w.dock
        .start_plain_caps(
            name,
            FRR_IMAGE,
            net,
            ip,
            &["sh", "-c", &script],
            ("/etc/frr", "frr.conf", conf.as_bytes()),
            &["NET_ADMIN", "NET_RAW", "SYS_ADMIN"],
        )
        .await
}

/// Polls `vtysh -c <cmd>` on router-f every second until `ok` holds.
pub(super) async fn frr_until(
    w: &World,
    cmd: &str,
    secs: u64,
    ok: impl Fn(&str) -> bool,
) -> anyhow::Result<()> {
    let mut out = String::new();
    for _ in 0..secs {
        out = w.dock.exec("router-f", &["vtysh", "-c", cmd]).await?.1;
        if ok(&out) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    bail!("FRR `{cmd}` never matched within {secs}s:\n{out}")
}

/// One `vtysh -c <cmd>` on router-f, parsed as JSON (`... json` commands).
pub(super) async fn frr_vtysh_json(w: &World, cmd: &str) -> anyhow::Result<serde_json::Value> {
    let out = w.dock.exec("router-f", &["vtysh", "-c", cmd]).await?.1;
    // vtysh may print a warning line before the JSON.
    let json = out
        .match_indices(['{', '['])
        .map(|(i, _)| i)
        .find(|&i| i == 0 || out.as_bytes()[i - 1] == b'\n')
        .map_or("", |i| &out[i..]);
    serde_json::from_str(json).map_err(|e| anyhow::anyhow!("FRR `{cmd}` is not JSON ({e}): {out}"))
}

/// Failure dump: FRR `show` output plus the log tail of each router.
pub(super) async fn frr_dump_on_err(
    w: &World,
    err: anyhow::Error,
    cmds: &[&str],
    routers: &[(&Router, &str)],
) -> anyhow::Error {
    let mut dump: Vec<String> = Vec::new();
    for c in cmds {
        let out = w.dock.exec("router-f", &["vtysh", "-c", c]).await;
        dump.push(format!(
            "\n--- FRR `{c}`:\n{}",
            out.map_or_else(|e| e.to_string(), |o| o.1)
        ));
    }
    for (r, pat) in routers {
        dump.push(format!(
            "\n--- {} last lines:\n{}",
            r.name(),
            r.tail(pat, 15).join("\n")
        ));
    }
    anyhow::anyhow!("{err:#}{}", dump.join(""))
}
