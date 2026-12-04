//! Shared helpers for phases that run an FRR container (`router-f`) next to
//! the NOS routers (#1845, #1846). Thin wrappers over `thirdparty.rs` (#1848).

use std::fmt::Write as _;

use super::thirdparty::{tp_dump_on_err, tp_json, tp_start, tp_until, Image};
use crate::consts::FRR_IMAGE;
use crate::router::Router;
use crate::world::World;

const F: &str = "router-f";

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
    let mut script = String::new();
    if !setup_sh.is_empty() {
        script.push_str(setup_sh);
        script.push_str(" && ");
    }
    for d in daemons {
        let _ = write!(script, "sed -i 's/^{d}=no/{d}=yes/' /etc/frr/daemons && ");
    }
    script.push_str("exec /usr/lib/frr/docker-start");
    tp_start(
        w,
        name,
        Image::Pull(FRR_IMAGE),
        net,
        ip,
        &["NET_ADMIN", "NET_RAW", "SYS_ADMIN"],
        &["sh", "-c", &script],
        &[("/etc/frr", "frr.conf", conf.as_bytes())],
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
    tp_until(w, F, &["vtysh", "-c", cmd], secs, ok)
        .await
        .map_err(|e| anyhow::anyhow!("FRR `{cmd}` never matched within {secs}s:\n{e:#}"))
}

/// One `vtysh -c <cmd>` on router-f, parsed as JSON (`... json` commands).
pub(super) async fn frr_vtysh_json(w: &World, cmd: &str) -> anyhow::Result<serde_json::Value> {
    tp_json(w, F, &["vtysh", "-c", cmd]).await
}

/// Failure dump: FRR `show` output plus the log tail of each router.
pub(super) async fn frr_dump_on_err(
    w: &World,
    err: anyhow::Error,
    cmds: &[&str],
    routers: &[(&Router, &str)],
) -> anyhow::Error {
    let argvs: Vec<Vec<&str>> = cmds.iter().map(|c| vec!["vtysh", "-c", *c]).collect();
    let refs: Vec<&[&str]> = argvs.iter().map(Vec::as_slice).collect();
    tp_dump_on_err(w, err, F, &refs, routers).await
}
