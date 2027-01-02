#[cfg(feature = "shared")]
use nos_dylib as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use clap::Parser;
use nos_log_client::ForwardingLayer;
use nos_proto::diff::SSH_SERVER_LABEL;
use nos_proto::diff::VNI_LABEL;
use nos_proto::diff::{GNMI_API_LABEL, REST_API_LABEL};
use nos_proto::{
    ConfigDiff, DiffScope, Role, SectionDiff, DEFAULT_CONFIG_SOCKET, DEFAULT_LOG_SOCKET,
    DEFAULT_PKI_DIR, DEFAULT_WATCHDOG_SOCKET,
};
use nos_watchdog::{
    broker::{self, Sockets},
    instances, supervise_one,
    uids::NSCD_UID,
    BackoffPolicy, Endpoint, EndpointKind, EndpointRegistry, Managed, Pki, ProcessSpec,
};
use tokio::signal::unix::{signal, SignalKind};
use tokio::sync::watch;
use tracing::{error, info};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

/// Test-only inputs (#1214): the flags exist only in a `dev-args` build.
#[derive(Default)]
#[cfg_attr(feature = "dev-args", derive(clap::Args))]
struct DevArgs {
    /// Never restart a daemon whose heartbeat stopped (debugging a hang with a
    /// debugger attached; see `docs/architecture/supervision.md`).
    #[cfg_attr(feature = "dev-args", arg(long))]
    no_heartbeat_kill: bool,

    /// Exec daemons directly, not through `nos-sandbox-exec` (#1211): the
    /// unprivileged system test runs them from a target dir, outside the
    /// trampoline's `/usr/local/bin`.
    #[cfg_attr(feature = "dev-args", arg(long))]
    no_sandbox: bool,

    /// Unexpired IPC certificates one user may hold (default 1024, #1881);
    /// `nos-e2e pki-rotation` reaches a small limit, `pki-crl` lifts it.
    #[cfg_attr(feature = "dev-args", arg(long))]
    pki_user_cert_limit: Option<usize>,
}

#[derive(Parser)]
#[command(name = "nos-watchdogd", about = "NOS process supervisor")]
struct Args {
    /// Path to the nos-configd binary to supervise.
    #[arg(long, default_value = "/usr/local/bin/nos-configd")]
    configd_bin: PathBuf,

    /// Extra arguments forwarded to nos-configd (e.g. --listen, --config-file).
    #[arg(long = "configd-arg", allow_hyphen_values = true)]
    configd_flags: Vec<String>,

    /// Path to the nos-bgpd binary to supervise (one instance is spawned per
    /// BGP instance in the running config).
    #[arg(long, default_value = "/usr/local/bin/nos-bgpd")]
    bgpd_bin: PathBuf,

    /// Extra arguments forwarded to every nos-bgpd instance.
    #[arg(long = "bgpd-arg", allow_hyphen_values = true)]
    bgpd_flags: Vec<String>,

    /// Path to the nos-ribd binary to supervise (one instance is spawned per
    /// routing table in the running config).
    #[arg(long, default_value = "/usr/local/bin/nos-ribd")]
    ribd_bin: PathBuf,

    /// Extra arguments forwarded to every nos-ribd instance.
    #[arg(long = "ribd-arg", allow_hyphen_values = true)]
    ribd_flags: Vec<String>,

    /// Path to the nos-fdbd binary to supervise (one instance is spawned per
    /// broadcast domain that has a `vni`).
    #[arg(long, default_value = "/usr/local/bin/nos-fdbd")]
    fdbd_bin: PathBuf,

    /// Extra arguments forwarded to every nos-fdbd instance.
    #[arg(long = "fdbd-arg", allow_hyphen_values = true)]
    fdbd_flags: Vec<String>,

    /// Path to the nos-ospfd binary to supervise (one instance is spawned
    /// per OSPF instance in the running config).
    #[arg(long, default_value = "/usr/local/bin/nos-ospfd")]
    ospfd_bin: PathBuf,

    /// Extra arguments forwarded to every nos-ospfd instance.
    #[arg(long = "ospfd-arg", allow_hyphen_values = true)]
    ospfd_flags: Vec<String>,

    /// Path to the nos-ospfv3d binary to supervise (one instance is spawned
    /// per `OSPFv3` instance in the running config) — the RFC 5340 (IPv6)
    /// counterpart of nos-ospfd, a fully independent daemon family.
    #[arg(long, default_value = "/usr/local/bin/nos-ospfv3d")]
    ospfv3d_bin: PathBuf,

    /// Extra arguments forwarded to every nos-ospfv3d instance.
    #[arg(long = "ospfv3d-arg", allow_hyphen_values = true)]
    ospfv3d_flags: Vec<String>,

    /// Path to the nos-isisd binary to supervise (one instance is spawned
    /// per configured IS-IS instance).
    #[arg(long, default_value = "/usr/local/bin/nos-isisd")]
    isisd_bin: PathBuf,

    /// Extra arguments forwarded to every nos-isisd instance.
    #[arg(long = "isisd-arg", allow_hyphen_values = true)]
    isisd_flags: Vec<String>,

    /// Path to the nos-restd binary to supervise (one instance is spawned
    /// per routing table that has `rest-api` pinned to it).
    #[arg(long, default_value = "/usr/local/bin/nos-restd")]
    restd_bin: PathBuf,

    /// Extra arguments forwarded to every nos-restd instance; a literal
    /// `{name}` is replaced by the table name.
    #[arg(long = "restd-arg", allow_hyphen_values = true)]
    restd_flags: Vec<String>,

    /// Path to the nos-gnmid binary to supervise (one instance is spawned
    /// per routing table that has `gnmi` pinned to it).
    #[arg(long, default_value = "/usr/local/bin/nos-gnmid")]
    gnmid_bin: PathBuf,

    /// Extra arguments forwarded to every nos-gnmid instance; a literal
    /// `{name}` is replaced by the table name.
    #[arg(long = "gnmid-arg", allow_hyphen_values = true)]
    gnmid_flags: Vec<String>,

    /// Path to the nos-sshd binary to supervise (one instance is spawned
    /// per routing table that has `ssh-server` pinned to it).
    #[arg(long, default_value = "/usr/local/bin/nos-sshd")]
    sshd_bin: PathBuf,

    /// Extra arguments forwarded to every nos-sshd instance; a literal
    /// `{name}` is replaced by the table name.
    #[arg(long = "sshd-arg", allow_hyphen_values = true)]
    sshd_flags: Vec<String>,

    /// Path to the nos-interfaced binary to supervise. Unlike nos-bgpd/
    /// nos-ribd, exactly one instance is always supervised regardless of how
    /// many interfaces are configured — see `interface/CLAUDE.md`.
    #[arg(long, default_value = "/usr/local/bin/nos-interfaced")]
    interfaced_bin: PathBuf,

    /// Extra arguments forwarded to nos-interfaced.
    #[arg(long = "interfaced-arg", allow_hyphen_values = true)]
    interfaced_flags: Vec<String>,

    /// Unix socket nos-interfaced listens on for interface queries (e.g.
    /// from `nos show interface`). Also served out as the resolved address
    /// for `ServiceRef::Interfaces` broker queries, the same way
    /// `--config-socket` is for `ServiceRef::Config`.
    #[arg(long, default_value = "/run/nos/interface.sock")]
    interfaced_listen_socket: PathBuf,

    /// Path to the nos-logd binary to supervise. Like nos-interfaced, exactly
    /// one instance is always supervised regardless of how many other
    /// daemons are running.
    #[arg(long, default_value = "/usr/local/bin/nos-logd")]
    logd_bin: PathBuf,

    /// Extra arguments forwarded to nos-logd.
    #[arg(long = "logd-arg", allow_hyphen_values = true)]
    logd_flags: Vec<String>,

    /// Unix socket nos-logd listens on for pushed log entries and queries
    /// (e.g. from `nos show log`). Also served out as the resolved address
    /// for `ServiceRef::Log` broker queries, the same way
    /// `--interfaced-listen-socket` is for `ServiceRef::Interfaces` — and
    /// passed via `--log-socket` to every other supervised process so it can
    /// forward its own logs here.
    #[arg(long, default_value = DEFAULT_LOG_SOCKET)]
    log_socket: PathBuf,

    /// Path to the nos-lacpd binary to supervise. Like nos-interfaced/
    /// nos-logd, exactly one instance is always supervised regardless of how
    /// many `Lacp`-mode port aggregates are configured — see
    /// `lacp/CLAUDE.md`.
    #[arg(long, default_value = "/usr/local/bin/nos-lacpd")]
    lacpd_bin: PathBuf,

    /// Extra arguments forwarded to nos-lacpd.
    #[arg(long = "lacpd-arg", allow_hyphen_values = true)]
    lacpd_flags: Vec<String>,

    /// Unix socket nos-lacpd listens on for LACP status queries (e.g. from
    /// `nos show lacp`). Also served out as the resolved address for
    /// `ServiceRef::Lacp` broker queries, the same way
    /// `--interfaced-listen-socket` is for `ServiceRef::Interfaces`.
    #[arg(long, default_value = "/run/nos/lacp.sock")]
    lacpd_listen_socket: PathBuf,

    /// Path to the nos-lldpd binary to supervise. Like nos-lacpd, exactly
    /// one instance is always supervised regardless of how many interfaces
    /// have LLDP enabled — see `lldp/CLAUDE.md`.
    #[arg(long, default_value = "/usr/local/bin/nos-lldpd")]
    lldpd_bin: PathBuf,

    /// Extra arguments forwarded to nos-lldpd.
    #[arg(long = "lldpd-arg", allow_hyphen_values = true)]
    lldpd_flags: Vec<String>,

    /// Unix socket nos-lldpd listens on for LLDP neighbor queries (e.g. from
    /// `nos show lldp neighbors`). Also served out as the resolved address
    /// for `ServiceRef::Lldp` broker queries, the same way
    /// `--lacpd-listen-socket` is for `ServiceRef::Lacp`.
    #[arg(long, default_value = "/run/nos/lldp.sock")]
    lldpd_listen_socket: PathBuf,

    /// Path to the nos-bfdd binary to supervise. Like nos-lldpd, exactly one
    /// instance is always supervised — see `bfd/CLAUDE.md`.
    #[arg(long, default_value = "/usr/local/bin/nos-bfdd")]
    bfdd_bin: PathBuf,

    /// Extra arguments forwarded to nos-bfdd.
    #[arg(long = "bfdd-arg", allow_hyphen_values = true)]
    bfdd_flags: Vec<String>,

    /// Unix socket nos-bfdd listens on. Also served out as the resolved
    /// address for `ServiceRef::Bfd` broker queries.
    #[arg(long, default_value = "/run/nos/bfd.sock")]
    bfdd_listen_socket: PathBuf,

    /// Path to the nos-stpd binary to supervise. Like nos-lldpd, exactly one
    /// instance is always supervised — see `stp/CLAUDE.md`.
    #[arg(long, default_value = "/usr/local/bin/nos-stpd")]
    stpd_bin: PathBuf,

    /// Extra arguments forwarded to nos-stpd.
    #[arg(long = "stpd-arg", allow_hyphen_values = true)]
    stpd_flags: Vec<String>,

    /// Unix socket nos-stpd listens on. Also served out as the resolved
    /// address for `ServiceRef::Stp` broker queries.
    #[arg(long, default_value = "/run/nos/stp.sock")]
    stpd_listen_socket: PathBuf,

    /// Unix socket nos-acld listens on. Also served out as the resolved
    /// address for `ServiceRef::Acl` broker queries.
    #[arg(long, default_value = "/run/nos/acl.sock")]
    acld_listen_socket: PathBuf,

    /// Path to the nos-acld binary to supervise. Like nos-stpd, exactly one
    /// instance is always supervised — see `acl/CLAUDE.md`.
    #[arg(long, default_value = "/usr/local/bin/nos-acld")]
    acld_bin: PathBuf,

    /// Extra arguments forwarded to nos-acld.
    #[arg(long = "acld-arg", allow_hyphen_values = true)]
    acld_flags: Vec<String>,

    /// Path to the nos-radvd binary to supervise. One fixed instance, like
    /// nos-lldpd -- see `radv/CLAUDE.md`.
    #[arg(long, default_value = "/usr/local/bin/nos-radvd")]
    radvd_bin: PathBuf,

    /// Extra arguments forwarded to nos-radvd.
    #[arg(long = "radvd-arg", allow_hyphen_values = true)]
    radvd_flags: Vec<String>,

    /// Unix socket nos-radvd listens on. Also served out as the resolved
    /// address for `ServiceRef::Radv` broker queries (nothing listens until
    /// the show/REST surface of #1585).
    #[arg(long, default_value = "/run/nos/radv.sock")]
    radvd_listen_socket: PathBuf,

    /// Path to the nos-udldd binary to supervise. One fixed instance, like
    /// nos-lldpd -- see `udld/CLAUDE.md`.
    #[arg(long, default_value = "/usr/local/bin/nos-udldd")]
    udldd_bin: PathBuf,

    /// Extra arguments forwarded to nos-udldd.
    #[arg(long = "udldd-arg", allow_hyphen_values = true)]
    udldd_flags: Vec<String>,

    /// Unix socket nos-udldd listens on; served out for `ServiceRef::Udld`.
    #[arg(long, default_value = "/run/nos/udld.sock")]
    udldd_listen_socket: PathBuf,

    /// Path to the nos-ztpd binary to supervise. One fixed instance, like
    /// nos-lldpd -- see `ztp/CLAUDE.md`.
    #[arg(long, default_value = "/usr/local/bin/nos-ztpd")]
    ztpd_bin: PathBuf,

    /// Extra arguments forwarded to nos-ztpd.
    #[arg(long = "ztpd-arg", allow_hyphen_values = true)]
    ztpd_flags: Vec<String>,

    /// Unix socket nos-ztpd listens on; served out for `ServiceRef::Ztp`.
    #[arg(long, default_value = "/run/nos/ztp.sock")]
    ztpd_listen_socket: PathBuf,

    /// Path to the nos-ntpd binary to supervise. One fixed instance, like
    /// nos-ztpd -- see `ntp/CLAUDE.md`.
    #[arg(long, default_value = "/usr/local/bin/nos-ntpd")]
    ntpd_bin: PathBuf,

    /// Extra arguments forwarded to nos-ntpd.
    #[arg(long = "ntpd-arg", allow_hyphen_values = true)]
    ntpd_flags: Vec<String>,

    /// Unix socket nos-ntpd listens on; served out for `ServiceRef::Ntp`.
    #[arg(long, default_value = "/run/nos/ntp.sock")]
    ntpd_listen_socket: PathBuf,

    /// Path to the nos-probed binary to supervise (ping/traceroute/mtr, #1735).
    #[arg(long, default_value = "/usr/local/bin/nos-probed")]
    probed_bin: PathBuf,

    /// Extra arguments forwarded to nos-probed.
    #[arg(long = "probed-arg", allow_hyphen_values = true)]
    probed_flags: Vec<String>,

    /// Unix socket nos-probed listens on; served out for `ServiceRef::Probe`.
    #[arg(long, default_value = "/run/nos/probe.sock")]
    probed_listen_socket: PathBuf,

    /// Path to the nos-nscd binary (#2010): the NOS users for musl, supervised
    /// only by a musl build.
    #[arg(long, default_value = "/usr/local/bin/nos-nscd")]
    nscd_bin: PathBuf,

    /// Path to the nos-vrrpd binary to supervise (`VRRPv3`, #1766).
    #[arg(long, default_value = "/usr/local/bin/nos-vrrpd")]
    vrrpd_bin: PathBuf,

    /// Extra arguments forwarded to nos-vrrpd.
    #[arg(long = "vrrpd-arg", allow_hyphen_values = true)]
    vrrpd_flags: Vec<String>,

    /// Unix socket nos-vrrpd listens on; served out for `ServiceRef::Vrrp`.
    #[arg(long, default_value = "/run/nos/vrrp.sock")]
    vrrpd_listen_socket: PathBuf,

    /// Path to the nos-relayd binary to supervise (DHCP relay, #1743).
    #[arg(long, default_value = "/usr/local/bin/nos-relayd")]
    relayd_bin: PathBuf,

    /// Extra arguments forwarded to nos-relayd.
    #[arg(long = "relayd-arg", allow_hyphen_values = true)]
    relayd_flags: Vec<String>,

    /// Unix socket nos-relayd listens on; served out for `ServiceRef::Relay`.
    #[arg(long, default_value = "/run/nos/relay.sock")]
    relayd_listen_socket: PathBuf,

    /// Path to the nos-mrouted binary to supervise (routed multicast, #1827).
    #[arg(long, default_value = "/usr/local/bin/nos-mrouted")]
    mrouted_bin: PathBuf,

    /// Extra arguments forwarded to nos-mrouted.
    #[arg(long = "mrouted-arg", allow_hyphen_values = true)]
    mrouted_flags: Vec<String>,

    /// Unix socket nos-mrouted listens on; served out for `ServiceRef::Mrouted`.
    #[arg(long, default_value = "/run/nos/mrouted.sock")]
    mrouted_listen_socket: PathBuf,

    /// Path to the nos-sflowd binary to supervise (sFlow v5 agent, #1800).
    #[arg(long, default_value = "/usr/local/bin/nos-sflowd")]
    sflowd_bin: PathBuf,

    /// Extra arguments forwarded to nos-sflowd.
    #[arg(long = "sflowd-arg", allow_hyphen_values = true)]
    sflowd_flags: Vec<String>,

    /// Unix socket nos-sflowd listens on; served out for `ServiceRef::Sflow`.
    #[arg(long, default_value = "/run/nos/sflow.sock")]
    sflowd_listen_socket: PathBuf,

    /// Path to the nos-qosd binary to supervise (egress `QoS`, #1804).
    #[arg(long, default_value = "/usr/local/bin/nos-qosd")]
    qosd_bin: PathBuf,

    /// Extra arguments forwarded to nos-qosd.
    #[arg(long = "qosd-arg", allow_hyphen_values = true)]
    qosd_flags: Vec<String>,

    /// Unix socket nos-qosd listens on; served out for `ServiceRef::Qos`.
    #[arg(long, default_value = "/run/nos/qos.sock")]
    qosd_listen_socket: PathBuf,

    /// Path to the nos-macsecd binary to supervise (MACsec/MKA, #1847).
    #[arg(long, default_value = "/usr/local/bin/nos-macsecd")]
    macsecd_bin: PathBuf,

    /// Extra arguments forwarded to nos-macsecd.
    #[arg(long = "macsecd-arg", allow_hyphen_values = true)]
    macsecd_flags: Vec<String>,

    /// Unix socket nos-macsecd listens on; served out for `ServiceRef::Macsec`.
    #[arg(long, default_value = "/run/nos/macsec.sock")]
    macsecd_listen_socket: PathBuf,

    /// Path to the nos-stampd binary to supervise (STAMP measurement, #2065).
    #[arg(long, default_value = "/usr/local/bin/nos-stampd")]
    stampd_bin: PathBuf,

    /// Extra arguments forwarded to nos-stampd.
    #[arg(long = "stampd-arg", allow_hyphen_values = true)]
    stampd_flags: Vec<String>,

    /// Unix socket nos-stampd listens on; served out for `ServiceRef::Stamp`.
    #[arg(long, default_value = "/run/nos/stamp.sock")]
    stampd_listen_socket: PathBuf,

    /// Path to the nos-dhcpcd binary to supervise (DHCP client, #2068).
    #[arg(long, default_value = "/usr/local/bin/nos-dhcpcd")]
    dhcpcd_bin: PathBuf,

    /// Extra arguments forwarded to nos-dhcpcd.
    #[arg(long = "dhcpcd-arg", allow_hyphen_values = true)]
    dhcpcd_flags: Vec<String>,

    /// Unix socket nos-dhcpcd listens on; served out for `ServiceRef::DhcpClient`.
    #[arg(long, default_value = "/run/nos/dhcp-client.sock")]
    dhcpcd_listen_socket: PathBuf,

    /// Path to nos-configd's IPC Unix socket, used by the watchdog itself to
    /// subscribe to BGP instance and routing table changes. Independent of
    /// `--configd-arg`, which is an opaque pass-through to the child — if
    /// the child's actual listen address is overridden via `--configd-arg
    /// --listen=...`, this must be updated to match. Also served out as the
    /// resolved address for `ServiceRef::Config` broker queries, since the
    /// watchdog itself is the one process every other client asks instead of
    /// assuming this default.
    #[arg(long, default_value = DEFAULT_CONFIG_SOCKET)]
    config_socket: PathBuf,

    /// Directory the per-instance daemon sockets (`bgp-<name>.sock`,
    /// `rib-<name>.sock`, …) are created in. The fixed sockets have their
    /// own flags.
    #[arg(long, default_value = "/run/nos")]
    run_dir: PathBuf,

    /// Unix socket the endpoint-resolution broker listens on. Every other
    /// daemon/CLI dials this first to learn where to reach nos-configd or a
    /// specific nos-ribd instance, instead of assuming a hardcoded default.
    #[arg(long, default_value = DEFAULT_WATCHDOG_SOCKET)]
    listen_socket: PathBuf,

    /// Console recovery: set the `admin` password through a running
    /// nos-watchdogd (root only). Reads the password from stdin (one line), or
    /// prompts twice without echo on a terminal; never from argv.
    #[arg(long)]
    reset_admin: bool,

    /// Socket in a `0700` directory (watchdog uid and root only) serving `--reset-admin`.
    /// Default: `admin/reset.sock` next to `--listen-socket`.
    #[arg(long)]
    admin_socket: Option<PathBuf>,

    /// Directory the watchdog publishes `ca.crt` in — the public trust
    /// anchor every IPC client (including `nos-cli`, from another container
    /// sharing this volume) bootstraps from.
    #[arg(long, default_value = DEFAULT_PKI_DIR)]
    pki_dir: PathBuf,

    /// The `nos-sandbox-exec` trampoline every daemon is exec'd through (#1211):
    /// it sets `NO_NEW_PRIVS` and keeps the target's file capabilities. A path
    /// override, not an off switch; a missing file fails the spawn (fail closed).
    #[arg(long, default_value = "/usr/local/bin/nos-sandbox-exec")]
    sandbox_exec: PathBuf,

    /// Group every supervised child runs in, and the switch for per-role uids:
    /// each child gets its role's own uid (`uids::role_uid`, set before exec,
    /// so file capabilities still apply) and its `--state-dir/<role>` is
    /// created. The image passes `nos`'s gid; unset (tests, non-container
    /// runs) children inherit the watchdog's ids.
    #[arg(long)]
    child_gid: Option<u32>,

    /// Parent of the per-role state directories (`<dir>/<role>`, `0700`
    /// `nos-<role>`), created at startup when `--child-gid` is set.
    #[arg(long, default_value = "/var/lib/nos")]
    state_dir: PathBuf,

    /// Directory `nos-configd` writes the NSS passwd file into (#999); created for it
    /// at startup in privileged mode.
    #[arg(long, default_value = "/run/nos-users")]
    users_dir: PathBuf,

    /// Seconds a daemon's IPC certificate is valid for.
    #[arg(long, default_value_t = 24 * 3600)]
    pki_leaf_lifetime: u64,

    /// Seconds between fresh certificates pushed to every running daemon.
    /// Must be shorter than `--pki-leaf-lifetime`. (Short values let
    /// `nos-e2e` exercise rotation in seconds.)
    #[arg(long, default_value_t = 8 * 3600)]
    pki_rotate_every: u64,

    /// Seconds a logged-in user's certificate (`nos` shell, `nos-provision`)
    /// is valid for; the client renews it at half-life.
    #[arg(long, default_value_t = 8 * 3600)]
    pki_user_lifetime: u64,

    /// Seconds a REST login (`nos-restd`) may be extended by certificate
    /// renewals; after that the client logs in with its password again.
    #[arg(long, default_value_t = 7 * 24 * 3600)]
    pki_rest_session_max: u64,

    /// Seconds an IPC login (`nos` shell, `nos-provision`) may be extended by
    /// certificate renewals; after that the client logs in with its password.
    #[arg(long, default_value_t = 24 * 3600)]
    pki_ipc_session_max: u64,

    #[cfg_attr(feature = "dev-args", command(flatten))]
    #[cfg_attr(not(feature = "dev-args"), arg(skip))]
    dev: DevArgs,
}

/// `--reset-admin`: the client half; nothing is supervised or started.
async fn reset_admin(args: &Args) -> anyhow::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let euid = std::fs::metadata("/proc/self")?.uid();
    if let Some(why) = nos_watchdog::admin::client_refusal(euid) {
        anyhow::bail!("--reset-admin refused: {why}");
    }
    let ca_path = args.pki_dir.join("ca.crt");
    let ca = std::fs::read(&ca_path).with_context(|| {
        format!(
            "cannot read {}: is nos-watchdogd running?",
            ca_path.display()
        )
    })?;
    let password = nos_password::read_new_password().context("reading the new password")?;
    nos_watchdog::admin::send_reset(&ca, &args.admin_socket(), password)
        .await
        .context("the running nos-watchdogd refused or did not answer")?;
    eprintln!("admin password reset");
    Ok(())
}

impl Args {
    fn admin_socket(&self) -> PathBuf {
        self.admin_socket.clone().unwrap_or_else(|| {
            let dir = self.listen_socket.parent().unwrap_or(Path::new("."));
            dir.join("admin/reset.sock")
        })
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    if args.reset_admin {
        return reset_admin(&args).await;
    }
    // W^X for the watchdog and, by inheritance, every daemon (#1210): fail
    // closed, nothing starts without it.
    nos_watchdog::supervisor::enable_mdwe()
        .context("PR_SET_MDWE failed: nos-watchdogd needs Linux >= 6.3")?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    // Before tracing: the log forwarder itself needs an identity to reach
    // nos-logd, so the CA has to exist first.
    let pki = Pki::start(
        &args.pki_dir,
        Duration::from_secs(args.pki_leaf_lifetime),
        Duration::from_secs(args.pki_rotate_every),
        Duration::from_secs(args.pki_user_lifetime),
    )
    .context("starting the ipc certificate authority")?;
    pki.set_rest_session_max(Duration::from_secs(args.pki_rest_session_max));
    pki.set_ipc_session_max(Duration::from_secs(args.pki_ipc_session_max));
    if let Some(n) = args.dev.pki_user_cert_limit {
        pki.set_cert_limits(n, nos_watchdog::pki::TOTAL_CERT_LIMIT);
    }
    tracing_subscriber::registry()
        // `RUST_LOG` support: defaults to `trace`, i.e. exactly the
        // unfiltered behavior this process had before, so an unset
        // `RUST_LOG` changes nothing. Added so `tools/bench-bgp.sh` can run
        // the stack quietly enough to measure BGP rather than logging.
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("trace")),
        )
        .with(tracing_subscriber::fmt::layer())
        .with(ForwardingLayer::install(
            "nos-watchdogd",
            args.log_socket.clone(),
            pki.identity.clone(),
            shutdown_rx.clone(),
        ))
        .init();
    nos_log_client::install_panic_hook();

    info!(ca = %args.pki_dir.join("ca.crt").display(),
        leaf_lifetime_secs = args.pki_leaf_lifetime,
        rotate_every_secs = args.pki_rotate_every,
        evt = "ipc-certificate-authority-ready", "ipc certificate authority ready"
    );
    let mut policy = BackoffPolicy::default();
    if args.dev.no_heartbeat_kill {
        policy.liveness_timeout = None;
    }
    let registry = EndpointRegistry::default();
    let managed = managed_families(&args, &pki, policy, &registry);
    let mut tasks = vec![
        pki.spawn_self_rotation(shutdown_rx.clone()),
        tokio::spawn(
            pki.clone()
                .follow_users(args.config_socket.clone(), shutdown_rx.clone()),
        ),
    ];

    // nos-logd is spawned first (still just one more supervised process,
    // with no ordering guarantee enforced) so the window in which every
    // other process's own forwarder has nothing to connect to is as short
    // as possible — a fixed 1s retry (see `nos_log_client`) covers the
    // rest.
    let logd_args = std::iter::once("--listen-socket".to_string())
        .chain(std::iter::once(args.log_socket.display().to_string()))
        .chain(std::iter::once("--watchdog-socket".to_string()))
        .chain(std::iter::once(args.listen_socket.display().to_string()))
        .chain(args.logd_flags.iter().cloned())
        .collect();
    let child_gid = args.child_gid;
    if let Some(gid) = child_gid {
        // `/proc/self` is owned by our effective ids (std has no `geteuid`).
        use std::os::unix::fs::MetadataExt;
        let me = std::fs::metadata("/proc/self").context("reading our own ids")?;
        nos_watchdog::uids::ensure_state_dirs(&args.state_dir, (me.uid(), me.gid()), gid)?;
        nos_watchdog::uids::ensure_users_dir(&args.users_dir, (me.uid(), me.gid()), gid)?;
        // Before any daemon starts: several read it through `/etc/machine-id`.
        nos_watchdog::uids::ensure_machine_id(&args.state_dir)?;
    }
    let logd_spec = ProcessSpec::new("nos-logd", args.logd_bin.clone(), logd_args)
        .with_identity(pki.clone(), Role::Logd, "")
        .with_role_uid(child_gid)
        .with_sandbox(args.sandbox())
        // #756: glibc per-thread arenas fragment nos-logd's churn into
        // 7-17x its live heap; one arena keeps RSS flat (measured, #757).
        .with_env("MALLOC_ARENA_MAX", "1");
    tasks.push(tokio::spawn(supervise_one(
        logd_spec,
        policy,
        shutdown_rx.clone(),
    )));

    tasks.push(tokio::spawn(supervise_one(
        configd_spec(&args, &pki),
        policy,
        shutdown_rx.clone(),
    )));
    if let Some(spec) = nscd_spec(&args, cfg!(target_env = "musl")) {
        tasks.push(tokio::spawn(supervise_one(
            spec,
            policy,
            shutdown_rx.clone(),
        )));
    }
    for m in managed {
        tasks.push(tokio::spawn(instances::manage(m, shutdown_rx.clone())));
    }

    let sup = FixedSupervision {
        pki: &pki,
        policy,
        shutdown_rx: &shutdown_rx,
        child_gid,
        sandbox_exec: args.sandbox(),
        watchdog_socket: &args.listen_socket,
        log_socket: &args.log_socket,
    };
    tasks.extend(sup.spawn_all(&args));

    let admin_socket = args.admin_socket();
    let broker_task = broker::start(
        &args.listen_socket,
        registry,
        Sockets {
            config: args.config_socket.clone(),
            interfaces: args.interfaced_listen_socket,
            log: args.log_socket,
            lacp: args.lacpd_listen_socket,
            lldp: args.lldpd_listen_socket,
            bfd: args.bfdd_listen_socket,
            stp: args.stpd_listen_socket,
            acl: args.acld_listen_socket,
            radv: args.radvd_listen_socket,
            udld: args.udldd_listen_socket,
            ztp: args.ztpd_listen_socket,
            ntp: args.ntpd_listen_socket,
            probe: args.probed_listen_socket,
            relay: args.relayd_listen_socket,
            vrrp: args.vrrpd_listen_socket.clone(),
            mrouted: args.mrouted_listen_socket,
            sflow: args.sflowd_listen_socket.clone(),
            qos: args.qosd_listen_socket.clone(),
            macsec: args.macsecd_listen_socket.clone(),
            stamp: args.stampd_listen_socket.clone(),
            dhcp_client: args.dhcpcd_listen_socket.clone(),
        },
        pki.clone(),
    )
    .inspect_err(|e| tracing::error!(error = %e, "failed to start broker IPC server"))
    .context("starting broker IPC server")?;
    let admin_task =
        nos_watchdog::admin::start(&admin_socket, pki.clone(), args.config_socket.clone())
            .context("starting the admin reset socket")?;

    info!(task_count = tasks.len(), "nos-watchdogd supervising tasks");

    wait_for_shutdown_signal().await?;
    info!("shutdown signal received, stopping supervised processes");

    let _ = shutdown_tx.send(true);
    for task in tasks {
        if let Err(e) = task.await {
            error!(error = %e, "supervisor task panicked");
        }
    }
    // The broker's accept loop has no shutdown signal of its own (it never
    // needs to drain in-flight state the way a supervised process does) —
    // aborting it directly avoids blocking shutdown on a loop that would
    // otherwise run forever.
    broker_task.abort();
    admin_task.abort();

    info!("shutting down");
    Ok(())
}

/// What every fixed daemon (`nos-interfaced`, `nos-lacpd`, `nos-lldpd`,
/// `nos-bfdd`, `nos-stpd`, `nos-acld`) is spawned with besides its own binary, role and
/// socket; split out of `main` for length (#425).
struct FixedSupervision<'a> {
    pki: &'a Arc<Pki>,
    policy: BackoffPolicy,
    shutdown_rx: &'a watch::Receiver<bool>,
    child_gid: Option<u32>,
    sandbox_exec: Option<&'a Path>,
    watchdog_socket: &'a Path,
    log_socket: &'a Path,
}

impl FixedSupervision<'_> {
    /// Every fixed daemon, each under its own supervisor.
    fn spawn_all(&self, args: &Args) -> Vec<tokio::task::JoinHandle<()>> {
        let fixed = [
            (
                "nos-interfaced",
                args.interfaced_bin.clone(),
                Role::Interfaced,
                Some(&args.interfaced_listen_socket),
                args.interfaced_flags.clone(),
            ),
            (
                "nos-lacpd",
                args.lacpd_bin.clone(),
                Role::Lacpd,
                Some(&args.lacpd_listen_socket),
                args.lacpd_flags.clone(),
            ),
            (
                "nos-lldpd",
                args.lldpd_bin.clone(),
                Role::Lldpd,
                Some(&args.lldpd_listen_socket),
                args.lldpd_flags.clone(),
            ),
            (
                "nos-bfdd",
                args.bfdd_bin.clone(),
                Role::Bfdd,
                Some(&args.bfdd_listen_socket),
                args.bfdd_flags.clone(),
            ),
            (
                "nos-stpd",
                args.stpd_bin.clone(),
                Role::Stpd,
                Some(&args.stpd_listen_socket),
                args.stpd_flags.clone(),
            ),
            (
                "nos-acld",
                args.acld_bin.clone(),
                Role::Acld,
                Some(&args.acld_listen_socket),
                args.acld_flags.clone(),
            ),
            (
                "nos-radvd",
                args.radvd_bin.clone(),
                Role::Radvd,
                Some(&args.radvd_listen_socket),
                args.radvd_flags.clone(),
            ),
            (
                "nos-udldd",
                args.udldd_bin.clone(),
                Role::Udldd,
                Some(&args.udldd_listen_socket),
                args.udldd_flags.clone(),
            ),
            (
                "nos-ztpd",
                args.ztpd_bin.clone(),
                Role::Ztpd,
                Some(&args.ztpd_listen_socket),
                args.ztpd_flags.clone(),
            ),
            (
                "nos-ntpd",
                args.ntpd_bin.clone(),
                Role::Ntpd,
                Some(&args.ntpd_listen_socket),
                args.ntpd_flags.clone(),
            ),
            (
                "nos-probed",
                args.probed_bin.clone(),
                Role::Probed,
                Some(&args.probed_listen_socket),
                args.probed_flags.clone(),
            ),
            (
                "nos-relayd",
                args.relayd_bin.clone(),
                Role::Relayd,
                Some(&args.relayd_listen_socket),
                args.relayd_flags.clone(),
            ),
            (
                "nos-vrrpd",
                args.vrrpd_bin.clone(),
                Role::Vrrpd,
                Some(&args.vrrpd_listen_socket),
                args.vrrpd_flags.clone(),
            ),
            (
                "nos-mrouted",
                args.mrouted_bin.clone(),
                Role::Mrouted,
                Some(&args.mrouted_listen_socket),
                args.mrouted_flags.clone(),
            ),
            (
                "nos-sflowd",
                args.sflowd_bin.clone(),
                Role::Sflowd,
                Some(&args.sflowd_listen_socket),
                args.sflowd_flags.clone(),
            ),
            (
                "nos-qosd",
                args.qosd_bin.clone(),
                Role::Qosd,
                Some(&args.qosd_listen_socket),
                args.qosd_flags.clone(),
            ),
            (
                "nos-macsecd",
                args.macsecd_bin.clone(),
                Role::Macsecd,
                Some(&args.macsecd_listen_socket),
                args.macsecd_flags.clone(),
            ),
            (
                "nos-stampd",
                args.stampd_bin.clone(),
                Role::Stampd,
                Some(&args.stampd_listen_socket),
                args.stampd_flags.clone(),
            ),
            (
                "nos-dhcpcd",
                args.dhcpcd_bin.clone(),
                Role::Dhcpcd,
                Some(&args.dhcpcd_listen_socket),
                args.dhcpcd_flags.clone(),
            ),
        ];
        fixed
            .into_iter()
            .map(|(name, bin, role, listen, flags)| {
                self.spawn(name, bin, role, listen.map(PathBuf::as_path), flags)
            })
            .collect()
    }

    fn spawn(
        &self,
        name: &'static str,
        bin: PathBuf,
        role: Role,
        listen: Option<&Path>,
        flags: Vec<String>,
    ) -> tokio::task::JoinHandle<()> {
        let args = fixed_args(listen, self.watchdog_socket, self.log_socket, flags);
        let spec = ProcessSpec::new(name, bin, args)
            .with_identity(self.pki.clone(), role, "")
            .with_role_uid(self.child_gid)
            .with_sandbox(self.sandbox_exec);
        tokio::spawn(supervise_one(spec, self.policy, self.shutdown_rx.clone()))
    }
}

/// The argument vector of a single fixed daemon (`nos-interfaced`,
/// `nos-lacpd`, `nos-lldpd`, `nos-bfdd`, `nos-stpd`, `nos-acld`): its own
/// listen socket if it serves one, the broker and log sockets, then the
/// operator's pass-through flags.
fn fixed_args(
    listen: Option<&Path>,
    watchdog: &Path,
    log: &Path,
    extra: Vec<String>,
) -> Vec<String> {
    let mut v = Vec::new();
    if let Some(listen) = listen {
        v.extend(["--listen-socket".to_string(), listen.display().to_string()]);
    }
    v.extend([
        "--watchdog-socket".to_string(),
        watchdog.display().to_string(),
        "--log-socket".to_string(),
        log.display().to_string(),
    ]);
    v.extend(extra);
    v
}

/// The dynamically-spawned daemon families: one process per named config
/// object, all supervised by the same `instances::manage`.
fn managed_families(
    args: &Args,
    pki: &Arc<Pki>,
    policy: BackoffPolicy,
    registry: &EndpointRegistry,
) -> Vec<Managed> {
    let family = |scope,
                  section: fn(&ConfigDiff) -> &[SectionDiff],
                  bin: &PathBuf,
                  flags: &Vec<String>,
                  name_flag,
                  daemon,
                  role,
                  noun,
                  endpoint,
                  claim_label| Managed {
        scope,
        section,
        bin: bin.clone(),
        flags: flags.clone(),
        name_flag,
        daemon,
        role,
        pki: pki.clone(),
        noun,
        endpoint,
        claim_label,
        config_socket: args.config_socket.clone(),
        log_socket: args.log_socket.clone(),
        watchdog_listen_socket: args.listen_socket.clone(),
        run_dir: args.run_dir.clone(),
        policy,
        registry: registry.clone(),
        child_gid: args.child_gid,
        sandbox_exec: args.sandbox().map(Path::to_path_buf),
    };
    let ep = |kind, socket_prefix| {
        Some(Endpoint {
            kind,
            socket_prefix,
        })
    };
    vec![
        family(
            DiffScope::BgpInstances,
            |d| &d.bgp_instances,
            &args.bgpd_bin,
            &args.bgpd_flags,
            "--instance",
            "nos-bgpd",
            Role::Bgpd,
            "BGP instance",
            ep(EndpointKind::BgpInstance, "bgp"),
            None,
        ),
        family(
            DiffScope::RoutingTables,
            |d| &d.routing_tables,
            &args.ribd_bin,
            &args.ribd_flags,
            "--table",
            "nos-ribd",
            Role::Ribd,
            "routing table",
            ep(EndpointKind::RibTable, "rib"),
            None,
        ),
        family(
            DiffScope::OspfInstances,
            |d| &d.ospf_instances,
            &args.ospfd_bin,
            &args.ospfd_flags,
            "--instance",
            "nos-ospfd",
            Role::Ospfd,
            "OSPF instance",
            ep(EndpointKind::OspfInstance, "ospf"),
            None,
        ),
        family(
            DiffScope::Ospfv3Instances,
            |d| &d.ospfv3_instances,
            &args.ospfv3d_bin,
            &args.ospfv3d_flags,
            "--instance",
            "nos-ospfv3d",
            Role::Ospfv3d,
            "OSPFv3 instance",
            ep(EndpointKind::Ospfv3Instance, "ospfv3"),
            None,
        ),
        family(
            DiffScope::IsisInstances,
            |d| &d.isis_instances,
            &args.isisd_bin,
            &args.isisd_flags,
            "--instance",
            "nos-isisd",
            Role::Isisd,
            "IS-IS instance",
            ep(EndpointKind::IsisInstance, "isis"),
            None,
        ),
        // One `nos-fdbd` per broadcast domain, but only while the domain has a
        // `vni` (`claim_label`, like `nos-restd` on `rest-api`) - a plain L2
        // domain has no EVPN/VXLAN state for a daemon to own.
        family(
            DiffScope::BroadcastDomains,
            |d| &d.broadcast_domains,
            &args.fdbd_bin,
            &args.fdbd_flags,
            "--domain",
            "nos-fdbd",
            Role::Fdbd,
            "broadcast domain",
            ep(EndpointKind::FdbDomain, "fdb"),
            Some(VNI_LABEL),
        ),
        // Opt-in per routing table (its `rest_api` field), not one per
        // table - hence `claim_label`. No IPC query listener of its own, so
        // no endpoint registration.
        family(
            DiffScope::RoutingTables,
            |d| &d.routing_tables,
            &args.restd_bin,
            &args.restd_flags,
            "--table",
            "nos-restd",
            Role::Restd,
            "REST API",
            None,
            Some(REST_API_LABEL),
        ),
        // Same opt-in shape on the `gnmi` field (#1776). Runs under the `Restd`
        // role (same certificate role, same allow-lists, same uid): it is the
        // REST API's twin and asks the same daemons the same questions.
        family(
            DiffScope::RoutingTables,
            |d| &d.routing_tables,
            &args.gnmid_bin,
            &args.gnmid_flags,
            "--table",
            "nos-gnmid",
            Role::Restd,
            "gNMI API",
            None,
            Some(GNMI_API_LABEL),
        ),
        // Same opt-in shape on the `ssh-server` field; runs as root (uid 0).
        family(
            DiffScope::RoutingTables,
            |d| &d.routing_tables,
            &args.sshd_bin,
            &args.sshd_flags,
            "--table",
            "nos-sshd",
            Role::Sshd,
            "SSH server",
            None,
            Some(SSH_SERVER_LABEL),
        ),
    ]
}

impl Args {
    /// The trampoline to route daemons through (`None` only with `--no-sandbox`, dev builds).
    fn sandbox(&self) -> Option<&Path> {
        (!self.dev.no_sandbox).then_some(self.sandbox_exec.as_path())
    }
}

/// Waits for either SIGTERM (the signal `docker stop` sends) or SIGINT
/// (Ctrl-C, for interactive/local runs).
async fn wait_for_shutdown_signal() -> anyhow::Result<()> {
    let mut sigterm = signal(SignalKind::terminate()).context("installing SIGTERM handler")?;
    let mut sigint = signal(SignalKind::interrupt()).context("installing SIGINT handler")?;

    tokio::select! {
        _ = sigterm.recv() => {}
        _ = sigint.recv() => {}
    }
    Ok(())
}

/// `nos-nscd`'s spec, on musl only: glibc reads the same socket and would take
/// "no such group" as the answer. No identity (it speaks no NOS IPC) and, with
/// `--child-gid`, its own uid and group instead of `nos`. No trampoline: it is
/// `0750 root:nos` and `Command` drops the supplementary groups (we hold
/// `CAP_SETGID`), so `nos-nscd` sandboxes itself.
fn nscd_spec(args: &Args, musl: bool) -> Option<ProcessSpec> {
    musl.then(|| {
        let mut spec = ProcessSpec::new("nos-nscd", args.nscd_bin.clone(), Vec::new());
        spec.uid = args.child_gid.map(|_| (NSCD_UID, NSCD_UID));
        spec
    })
}

/// `nos-configd`'s spec. `MALLOC_ARENA_MAX=1` (#776): glibc per-thread arenas
/// doubled its `VmHWM` under route-PUT churn (1232 -> 616 MB at 66k routes
/// with one arena, #766; same net as nos-logd's #756).
fn configd_spec(args: &Args, pki: &Arc<Pki>) -> ProcessSpec {
    let configd_args = [
        "--log-socket".to_string(),
        args.log_socket.display().to_string(),
    ]
    .into_iter()
    .chain([
        "--watchdog-socket".to_string(),
        args.listen_socket.display().to_string(),
    ])
    .chain(args.configd_flags.iter().cloned())
    .collect();
    ProcessSpec::new("nos-configd", args.configd_bin.clone(), configd_args)
        .with_identity(pki.clone(), Role::Configd, "")
        .with_role_uid(args.child_gid)
        .with_sandbox(args.sandbox())
        .with_env("MALLOC_ARENA_MAX", "1")
        // #796: a fixed trim threshold also pins the mmap threshold at 128 KiB
        // (glibc turns off its dynamic raise), so big freed buffers go back to
        // the kernel: 66k-route RSS 57.0 -> 42.4 MB in config-mem.
        .with_env("MALLOC_TRIM_THRESHOLD_", "131072")
        .with_env("MALLOC_TOP_PAD_", "0")
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn args_parse() {
        Args::command().debug_assert();
        let args = Args::try_parse_from(["nos-watchdogd", "--bgpd-arg", "--profile-memory-out=x"])
            .unwrap();
        assert_eq!(args.bgpd_flags, ["--profile-memory-out=x"]);
    }

    #[test]
    fn defaults_name_the_installed_binaries_and_sockets() {
        let a = Args::try_parse_from(["x"]).unwrap();
        assert_eq!(a.configd_bin, PathBuf::from("/usr/local/bin/nos-configd"));
        assert_eq!(a.stpd_bin, PathBuf::from("/usr/local/bin/nos-stpd"));
        assert_eq!(a.stpd_listen_socket, PathBuf::from("/run/nos/stp.sock"));
        assert_eq!(a.acld_listen_socket, PathBuf::from("/run/nos/acl.sock"));
        assert_eq!(a.acld_bin, PathBuf::from("/usr/local/bin/nos-acld"));
        assert_eq!(a.run_dir, PathBuf::from("/run/nos"));
        assert_eq!(a.log_socket, PathBuf::from(DEFAULT_LOG_SOCKET));
        assert_eq!(a.listen_socket, PathBuf::from(DEFAULT_WATCHDOG_SOCKET));
        assert_eq!(a.config_socket, PathBuf::from(DEFAULT_CONFIG_SOCKET));
        assert_eq!(a.pki_dir, PathBuf::from(DEFAULT_PKI_DIR));
        assert_eq!(
            (a.pki_leaf_lifetime, a.pki_rotate_every, a.pki_user_lifetime),
            (86_400, 28_800, 28_800)
        );
        assert_eq!(a.pki_rest_session_max, 604_800);
        assert_eq!(a.pki_ipc_session_max, 86_400);
        assert_eq!(a.child_gid, None);
        assert_eq!(a.state_dir, PathBuf::from("/var/lib/nos"));
        let a = Args::try_parse_from(["x", "--child-gid", "992"]).unwrap();
        assert_eq!(a.child_gid, Some(992));
        assert!(a.logd_flags.is_empty() && a.restd_flags.is_empty() && a.sshd_flags.is_empty());
        assert_eq!(a.sshd_bin, PathBuf::from("/usr/local/bin/nos-sshd"));
        assert_eq!(
            a.sandbox_exec,
            PathBuf::from("/usr/local/bin/nos-sandbox-exec")
        );
    }

    #[test]
    fn fixed_args_orders_sockets_then_extra_flags() {
        let (l, w, g) = (
            Path::new("/l.sock"),
            Path::new("/w.sock"),
            Path::new("/g.sock"),
        );
        let base = [
            "--listen-socket",
            "/l.sock",
            "--watchdog-socket",
            "/w.sock",
            "--log-socket",
            "/g.sock",
        ];
        assert_eq!(fixed_args(Some(l), w, g, vec![]), base);
        assert_eq!(
            fixed_args(Some(l), w, g, vec!["--driver".into(), "noop".into()]),
            [&base[..], &["--driver", "noop"]].concat()
        );
        // A daemon without a socket gets none.
        assert_eq!(fixed_args(None, w, g, vec![]), base[2..]);
    }

    #[test]
    fn nscd_runs_on_musl_only_without_identity_or_group_nos() {
        let args = Args::try_parse_from(["x", "--child-gid", "991"]).unwrap();
        assert!(nscd_spec(&args, false).is_none());
        let spec = nscd_spec(&args, true).unwrap();
        assert_eq!(spec.program, PathBuf::from("/usr/local/bin/nos-nscd"));
        assert_eq!(spec.uid, Some((989, 989)));
        assert!(spec.identity.is_none());
        assert!(spec.sandbox.is_none(), "it cannot exec the 0750 trampoline");
        // Without --child-gid (tests, non-container runs) it inherits our ids.
        let args = Args::try_parse_from(["x"]).unwrap();
        assert_eq!(nscd_spec(&args, true).unwrap().uid, None);
    }

    #[test]
    fn configd_runs_with_one_trimmed_malloc_arena() {
        let dir = tempfile::tempdir().unwrap();
        let pki = Pki::start(
            dir.path(),
            Duration::from_secs(3600),
            Duration::from_secs(60),
            Duration::from_secs(60),
        )
        .unwrap();
        let args = Args::try_parse_from(["x", "--configd-arg", "--listen"]).unwrap();
        let spec = configd_spec(&args, &pki);
        assert_eq!(spec.name, "nos-configd");
        assert_eq!(spec.args.last().map(String::as_str), Some("--listen"));
        let env: Vec<(&str, &str)> = spec
            .env
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(
            env,
            [
                ("MALLOC_ARENA_MAX", "1"),
                ("MALLOC_TRIM_THRESHOLD_", "131072"),
                ("MALLOC_TOP_PAD_", "0"),
            ]
        );
    }

    #[test]
    fn managed_families_wire_each_family_to_its_own_flags() {
        let dir = tempfile::tempdir().unwrap();
        let pki = Pki::start(
            dir.path(),
            Duration::from_secs(3600),
            Duration::from_secs(60),
            Duration::from_secs(60),
        )
        .unwrap();
        let mut cli_args = vec!["x".to_string()];
        for f in [
            "bgpd", "ribd", "ospfd", "ospfv3d", "isisd", "fdbd", "restd", "gnmid", "sshd",
        ] {
            cli_args.push(format!("--{f}-bin"));
            cli_args.push(format!("/bin/{f}"));
            cli_args.push(format!("--{f}-arg"));
            cli_args.push(format!("--{f}-flag"));
        }
        let args = Args::try_parse_from(cli_args).unwrap();
        let ms = managed_families(
            &args,
            &pki,
            BackoffPolicy::default(),
            &EndpointRegistry::default(),
        );
        assert_eq!(ms.len(), 9);
        // (daemon, name_flag, role, scope, noun, endpoint prefix, claim label)
        let want = [
            (
                "nos-bgpd",
                "--instance",
                Role::Bgpd,
                DiffScope::BgpInstances,
                "BGP instance",
                Some("bgp"),
                None,
            ),
            (
                "nos-ribd",
                "--table",
                Role::Ribd,
                DiffScope::RoutingTables,
                "routing table",
                Some("rib"),
                None,
            ),
            (
                "nos-ospfd",
                "--instance",
                Role::Ospfd,
                DiffScope::OspfInstances,
                "OSPF instance",
                Some("ospf"),
                None,
            ),
            (
                "nos-ospfv3d",
                "--instance",
                Role::Ospfv3d,
                DiffScope::Ospfv3Instances,
                "OSPFv3 instance",
                Some("ospfv3"),
                None,
            ),
            (
                "nos-isisd",
                "--instance",
                Role::Isisd,
                DiffScope::IsisInstances,
                "IS-IS instance",
                Some("isis"),
                None,
            ),
            (
                "nos-fdbd",
                "--domain",
                Role::Fdbd,
                DiffScope::BroadcastDomains,
                "broadcast domain",
                Some("fdb"),
                Some(VNI_LABEL),
            ),
            (
                "nos-restd",
                "--table",
                Role::Restd,
                DiffScope::RoutingTables,
                "REST API",
                None,
                Some(REST_API_LABEL),
            ),
            (
                "nos-gnmid",
                "--table",
                Role::Restd,
                DiffScope::RoutingTables,
                "gNMI API",
                None,
                Some(GNMI_API_LABEL),
            ),
            (
                "nos-sshd",
                "--table",
                Role::Sshd,
                DiffScope::RoutingTables,
                "SSH server",
                None,
                Some(SSH_SERVER_LABEL),
            ),
        ];
        for (m, (daemon, name_flag, role, scope, noun, prefix, label)) in ms.iter().zip(want) {
            assert_eq!(m.daemon, daemon);
            assert_eq!(m.name_flag, name_flag);
            assert_eq!(m.role, role);
            assert_eq!(m.scope, scope);
            assert_eq!(m.noun, noun);
            assert_eq!(m.endpoint.as_ref().map(|e| e.socket_prefix), prefix);
            assert_eq!(m.claim_label, label);
            let short = daemon.trim_start_matches("nos-");
            assert_eq!(m.bin, PathBuf::from(format!("/bin/{short}")));
            assert_eq!(m.flags, [format!("--{short}-flag")]);
            assert_eq!(m.config_socket, args.config_socket);
            assert_eq!(m.watchdog_listen_socket, args.listen_socket);
            assert_eq!(m.run_dir, args.run_dir);
        }
    }

    #[test]
    fn managed_sections_select_the_matching_diff_field() {
        // The `section` fn pointers are the one thing a literal can swap
        // silently (ribd vs restd share RoutingTables).
        let dir = tempfile::tempdir().unwrap();
        let pki = Pki::start(
            dir.path(),
            Duration::from_secs(3600),
            Duration::from_secs(60),
            Duration::from_secs(60),
        )
        .unwrap();
        let args = Args::try_parse_from(["x"]).unwrap();
        let ms = managed_families(
            &args,
            &pki,
            BackoffPolicy::default(),
            &EndpointRegistry::default(),
        );
        let sec = |name: &str| SectionDiff {
            header: String::new(),
            name: name.into(),
            status: nos_proto::DiffStatus::Added,
            fields: vec![],
            subsections: vec![],
        };
        let diff = ConfigDiff {
            bgp_instances: vec![sec("bgp")],
            routing_tables: vec![sec("rt")],
            ospf_instances: vec![sec("ospf")],
            ospfv3_instances: vec![sec("ospfv3")],
            isis_instances: vec![sec("isis")],
            broadcast_domains: vec![sec("bd")],
            ..ConfigDiff::default()
        };
        let got: Vec<_> = ms
            .iter()
            .map(|m| (m.section)(&diff)[0].name.clone())
            .collect();
        assert_eq!(
            got,
            ["bgp", "rt", "ospf", "ospfv3", "isis", "bd", "rt", "rt", "rt"]
        );
    }

    /// #1279: nos-ospfv3d is driven by the `ospfv3_instances` sections, so two
    /// instances claimed by one table are two spawns, and a change to the
    /// table's claim list alone (a `routing_tables` diff) spawns none.
    #[test]
    fn ospfv3_spawns_follow_instance_sections_not_the_claiming_table() {
        let dir = tempfile::tempdir().unwrap();
        let pki = Pki::start(
            dir.path(),
            Duration::from_secs(3600),
            Duration::from_secs(60),
            Duration::from_secs(60),
        )
        .unwrap();
        let args = Args::try_parse_from(["x"]).unwrap();
        let ms = managed_families(
            &args,
            &pki,
            BackoffPolicy::default(),
            &EndpointRegistry::default(),
        );
        // Index 3: the ospfv3 family (see the sibling selector test).
        let v3 = &ms[3];
        let sec = |name: &str| SectionDiff {
            header: String::new(),
            name: name.into(),
            status: nos_proto::DiffStatus::Added,
            fields: vec![],
            subsections: vec![],
        };
        let two = ConfigDiff {
            ospfv3_instances: vec![sec("a"), sec("b")],
            routing_tables: vec![sec("rt")],
            ..ConfigDiff::default()
        };
        let names: Vec<_> = (v3.section)(&two).iter().map(|s| s.name.clone()).collect();
        assert_eq!(names, ["a", "b"]);
        let table_only = ConfigDiff {
            routing_tables: vec![sec("rt")],
            ..ConfigDiff::default()
        };
        assert_eq!((v3.section)(&table_only).len(), 0);
    }

    #[test]
    fn pki_rejects_rotation_slower_than_the_leaf_lifetime() {
        let dir = tempfile::tempdir().unwrap();
        let err = Pki::start(
            dir.path(),
            Duration::from_secs(60),
            Duration::from_secs(60),
            Duration::from_secs(60),
        )
        .err()
        .expect("rotate_every >= leaf_lifetime");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }
}
