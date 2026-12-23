//! Shared helpers for phases that run a third-party container next to the NOS
//! routers: FRR (`router-f`), lldpd and the Linux bond (`router-l`), FreeRADIUS
//! (`router-q`), tac_plus-ng (`router-t`), SR Linux (`router-s`) (#1848, #1849,
//! #1850). `frr.rs` keeps the old `frr_*` names as one-line wrappers.
//!
//! Every container name is a parameter; its name must be in
//! `consts::THIRD_PARTY` (no `nos` user for `Dock::exec`).

use crate::router::Router;
use crate::world::World;

/// Where a third-party image comes from: a registry (`ensure_pulled`, retried
/// three times, pinned by digest) or an inline Dockerfile (`ensure_image`).
#[derive(Clone, Copy)]
pub(super) enum Image<'a> {
    Pull(&'a str),
    Build(&'a str, &'a str),
}

impl<'a> Image<'a> {
    fn name(self) -> &'a str {
        match self {
            Image::Pull(n) | Image::Build(n, _) => n,
        }
    }
}

/// One file seeded into the container before it starts: `(dir, file, bytes)`.
pub(super) type Seed<'a> = (&'a str, &'a str, &'a [u8]);

/// Removes any old `name`, gets `image` and starts it on `net` at `ip` running
/// `cmd`, with `seed` uploaded first and `caps` added.
#[allow(clippy::too_many_arguments)]
pub(super) async fn tp_start(
    w: &World,
    name: &str,
    image: Image<'_>,
    net: &str,
    ip: &str,
    caps: &[&str],
    cmd: &[&str],
    seed: &[Seed<'_>],
) -> anyhow::Result<()> {
    tp_start_with(w, name, image, net, ip, caps, cmd, seed, None).await
}

/// `tp_start` for a container that needs `privileged` and sysctls (SR Linux).
#[allow(clippy::too_many_arguments)]
pub(super) async fn tp_start_with(
    w: &World,
    name: &str,
    image: Image<'_>,
    net: &str,
    ip: &str,
    caps: &[&str],
    cmd: &[&str],
    seed: &[Seed<'_>],
    priv_sysctls: Option<&[(&str, &str)]>,
) -> anyhow::Result<()> {
    w.dock.container_remove(name).await;
    match image {
        Image::Pull(r) => w.dock.ensure_pulled(r).await?,
        Image::Build(tag, dockerfile) => w.dock.ensure_image(tag, dockerfile).await?,
    }
    w.dock
        .start_third_party(name, image.name(), net, ip, cmd, seed, caps, priv_sysctls)
        .await
}

/// Polls `argv` in `name` every second until `ok(output)` holds.
pub(super) async fn tp_until(
    w: &World,
    name: &str,
    argv: &[&str],
    secs: u64,
    ok: impl Fn(&str) -> bool,
) -> anyhow::Result<()> {
    let what = format!("{name} `{}` matches", argv.join(" "));
    crate::poll::until(secs, &what, || async {
        let out = w.dock.exec(name, argv).await?.1;
        Ok(ok(&out).then_some(()))
    })
    .await
}

/// The JSON document in `out`: vtysh and friends may print a warning line first.
pub(super) fn json_after_prefix(out: &str) -> Option<&str> {
    out.match_indices(['{', '['])
        .map(|(i, _)| i)
        .find(|&i| i == 0 || out.as_bytes()[i - 1] == b'\n')
        .map(|i| &out[i..])
}

/// One `argv` in `name`, its output parsed as JSON.
pub(super) async fn tp_json(
    w: &World,
    name: &str,
    argv: &[&str],
) -> anyhow::Result<serde_json::Value> {
    let out = w.dock.exec(name, argv).await?.1;
    serde_json::from_str(json_after_prefix(&out).unwrap_or(""))
        .map_err(|e| anyhow::anyhow!("{name} `{}` is not JSON ({e}): {out}", argv.join(" ")))
}

/// Occurrences of `needle` in `logs` of a third-party or stub container (the oracle's
/// own output, not a NOS daemon log).
pub(super) fn tp_occurrences(logs: &str, needle: &str) -> usize {
    logs.matches(needle).count()
}

/// Waits until the container's `docker logs` hold `needle` (state of the oracle, `secs` is a bound).
pub(super) async fn tp_wait_log(
    w: &World,
    name: &str,
    needle: &str,
    secs: u64,
) -> anyhow::Result<String> {
    crate::poll::until(secs, &format!("{name}: '{needle}' in its logs"), || async {
        let logs = w.dock.logs(name).await?;
        Ok(logs.contains(needle).then_some(logs))
    })
    .await
}

/// The container's `docker logs`.
pub(super) async fn tp_logs(w: &World, name: &str) -> anyhow::Result<String> {
    w.dock.logs(name).await
}

/// Failure dump: `cmds` (each an argv run in `name`), the container's log tail
/// and the log tail of each router.
pub(super) async fn tp_dump_on_err(
    w: &World,
    err: anyhow::Error,
    name: &str,
    cmds: &[&[&str]],
    routers: &[(&Router, &str)],
) -> anyhow::Error {
    let mut dump: Vec<String> = Vec::new();
    for c in cmds {
        let out = w.dock.exec(name, c).await;
        dump.push(format!(
            "\n--- {name} `{}`:\n{}",
            c.join(" "),
            out.map_or_else(|e| e.to_string(), |o| o.1)
        ));
    }
    let logs = tp_logs(w, name).await.unwrap_or_default();
    let tail: Vec<&str> = logs.lines().rev().take(25).collect();
    dump.push(format!(
        "\n--- {name} docker logs (last {}):\n{}",
        tail.len(),
        tail.into_iter().rev().collect::<Vec<_>>().join("\n")
    ));
    for (r, pat) in routers {
        dump.push(format!(
            "\n--- {} last lines:\n{}",
            r.name(),
            r.tail(pat, 15).join("\n")
        ));
    }
    anyhow::anyhow!("{err:#}{}", dump.join(""))
}

#[cfg(test)]
mod tests {
    use crate::consts::{PULLED_IMAGES, THIRD_PARTY};

    #[test]
    fn every_pulled_image_is_pinned_by_digest() {
        for i in PULLED_IMAGES {
            assert!(i.contains("@sha256:"), "{i} has no digest");
        }
    }

    #[test]
    fn third_party_names_are_routers_and_unique() {
        let nos = [
            "router-a", "router-b", "router-c", "router-r", "router-d", "router-e",
        ];
        for (i, n) in THIRD_PARTY.iter().enumerate() {
            assert!(n.starts_with("router-"), "{n}");
            assert!(!nos.contains(n), "{n} is a NOS router");
            assert!(!THIRD_PARTY[..i].contains(n), "{n} twice");
        }
    }

    #[test]
    fn json_skips_a_warning_line() {
        assert_eq!(
            super::json_after_prefix("warn [x]\n{\"a\":1}"),
            Some("{\"a\":1}")
        );
        assert_eq!(super::json_after_prefix("[1]"), Some("[1]"));
        assert_eq!(super::json_after_prefix("nothing"), None);
    }
}
