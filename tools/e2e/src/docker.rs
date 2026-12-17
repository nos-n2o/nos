//! The Docker daemon, driven through `bollard` — no `docker` CLI.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use anyhow::{bail, Context};
use bollard::models::{
    ContainerCreateBody, EndpointIpamConfig, EndpointSettings, HostConfig, Ipam, IpamConfig,
    NetworkConnectRequest, NetworkCreateRequest, NetworkDisconnectRequest, NetworkingConfig,
    VolumeCreateRequest,
};
use bollard::query_parameters::{
    BuildImageOptionsBuilder, CreateContainerOptionsBuilder, ListContainersOptionsBuilder,
    ListNetworksOptionsBuilder, ListVolumesOptionsBuilder, LogsOptionsBuilder,
    RemoveContainerOptionsBuilder, RemoveVolumeOptionsBuilder, RestartContainerOptionsBuilder,
    UploadToContainerOptionsBuilder,
};
use bollard::{body_full, Docker};
use futures::StreamExt;

use crate::consts::{ETHTOOL_HELPER_IMAGE, HOST_IMAGE, NETNS_HELPER_IMAGE, PYTHON_HELPER_IMAGE};
use crate::lab::{cpuset_env, lab_env, prefixed, LAB_LABEL};
use crate::oom::{Ledger, Reading, ROUTER_LABEL};

/// The nos image every router container runs: `NOS_E2E_IMAGE`, default `nos:local`
/// (CI). A per-worktree tag (`make docker-build IMAGE=nos:issue-N`) lets two labs
/// run two builds without sharing the mutable `nos:local` tag (#1048).
pub fn image() -> String {
    image_from(std::env::var("NOS_E2E_IMAGE").ok())
}

fn image_from(v: Option<String>) -> String {
    v.filter(|s| !s.is_empty())
        .unwrap_or_else(|| "nos:local".to_string())
}

/// Docker's default masked paths (`systempaths` unset).
const DEFAULT_MASKED_PATHS: [&str; 12] = [
    "/proc/asound",
    "/proc/acpi",
    "/proc/interrupts",
    "/proc/kcore",
    "/proc/keys",
    "/proc/latency_stats",
    "/proc/timer_list",
    "/proc/timer_stats",
    "/proc/sched_debug",
    "/proc/scsi",
    "/sys/firmware",
    "/sys/devices/virtual/powercap",
];

/// Docker's default read-only paths, with `/proc/sys` replaced by every
/// entry except `net` (#1872).
const READONLY_PATHS: [&str; 11] = [
    "/proc/bus",
    "/proc/fs",
    "/proc/irq",
    "/proc/sysrq-trigger",
    "/proc/sys/abi",
    "/proc/sys/debug",
    "/proc/sys/dev",
    "/proc/sys/fs",
    "/proc/sys/kernel",
    "/proc/sys/user",
    "/proc/sys/vm",
];

/// Daemons default to `trace`, which includes `mio`/`hyper`/rtnetlink packet
/// dumps. Over REST that is self-amplifying — serving the log stream makes
/// `nos-restd` log poller activity, which is forwarded and streamed again — and
/// the forwarding layer drops entries under backpressure. `debug` keeps every
/// message the phases assert on and silences that noise.
const RUST_LOG: &str = "debug,mio=info,hyper=info,hyper_util=info,h2=info,rtnetlink=info,netlink_proto=info,netlink_sys=info,tokio_util=info,tower_http=info,reqwest=info";

/// Memory cap of a router container: a hard cap keeps a runaway daemon from
/// taking down the host instead of just its own container.
pub const ROUTER_MEMORY: i64 = 2 << 30;

/// Everything `Dock::start` needs to launch one router container.
pub struct ContainerSpec<'a> {
    pub name: &'a str,
    pub network: &'a str,
    pub ip: &'a str,
    /// Arguments handed to the image's entrypoint (`nos-watchdogd`).
    pub cmd: Vec<String>,
    /// `(path inside /var/lib/nos, contents)`, uploaded before the container starts.
    pub seed: Option<(&'a str, Vec<u8>)>,
    /// Memory cap in bytes, no swap on top. Set at creation only, and every
    /// start creates a new container, so a cap never carries over to a later one.
    pub memory: i64,
}

pub struct Dock {
    pub docker: Docker,
    /// The lab id (#1049): every name below is mapped through it, so callers
    /// keep using the lab-0 names (`router-a`, `nos-verify-net`).
    lab: u8,
    /// The OOM counters seen so far (#1886).
    oom: Mutex<Ledger>,
    /// `NOS_E2E_CPUSET` (#1770): the cores every container of this lab is
    /// pinned to (router, fixture, end host, helper); `None` = not pinned.
    pub cpuset: Option<String>,
    /// Set by every call that changes the lab outside the routers' config
    /// (#1763): a container, network or volume, a root exec, a helper, a
    /// restart. The runner then resets with a fresh lab, not over REST.
    tainted: std::sync::atomic::AtomicBool,
}

/// One read of a router's `memory.events` gives up after this long (#1886).
const OOM_READ_LIMIT: Duration = Duration::from_secs(30);

impl Dock {
    pub fn connect() -> anyhow::Result<Self> {
        let docker = Docker::connect_with_local_defaults().context("connecting to docker")?;
        let lab = lab_env().map_err(anyhow::Error::msg)?;
        let cpuset = cpuset_env().map_err(anyhow::Error::msg)?;
        Ok(Self {
            cpuset,
            ..Self::with_docker(docker, lab)
        })
    }

    pub fn with_docker(docker: Docker, lab: u8) -> Self {
        Self {
            docker,
            lab,
            oom: Mutex::new(Ledger::default()),
            cpuset: None,
            tainted: std::sync::atomic::AtomicBool::new(false),
        }
    }

    fn taint(&self) {
        self.tainted
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Marks the lab as changed outside its config (a failed or timed-out phase).
    pub fn set_tainted(&self) {
        self.taint();
    }

    /// Whether the lab was tainted since the last call; clears the mark.
    pub fn take_taint(&self) -> bool {
        self.tainted
            .swap(false, std::sync::atomic::Ordering::SeqCst)
    }

    /// `name` (container, network or volume) as docker knows it in this lab.
    fn n(&self, name: &str) -> String {
        prefixed(self.lab, name)
    }

    /// The label every object of this lab carries.
    fn labels(&self) -> HashMap<String, String> {
        HashMap::from([(LAB_LABEL.to_string(), self.lab.to_string())])
    }

    /// `label=nos-e2e.lab=<k>` as a docker list filter.
    fn lab_filter(&self) -> HashMap<String, Vec<String>> {
        HashMap::from([(
            "label".to_string(),
            vec![format!("{LAB_LABEL}={}", self.lab)],
        )])
    }

    /// Whether `name` is a running container (a router `up` left behind).
    pub async fn running(&self, name: &str) -> bool {
        self.docker
            .inspect_container(&self.n(name), None)
            .await
            .ok()
            .and_then(|i| i.state)
            .and_then(|s| s.running)
            .unwrap_or(false)
    }

    pub async fn network_ipv6(&self, name: &str) -> anyhow::Result<bool> {
        let net = self.docker.inspect_network(&self.n(name), None).await?;
        Ok(net.enable_ipv6 == Some(true))
    }

    /// Removes every container, volume and network of this lab, by label: one
    /// lab's `down` never touches the other's.
    pub async fn teardown_lab(&self) {
        let filters = self.lab_filter();
        let opts = ListContainersOptionsBuilder::default()
            .all(true)
            .filters(&filters)
            .build();
        // All at once: a lab holds up to 19 containers and each force removal waits
        // for its own kill (#2035: a fresh lab per unit makes this the reset's cost).
        let ids: Vec<String> = self
            .docker
            .list_containers(Some(opts))
            .await
            .unwrap_or_default()
            .into_iter()
            .filter_map(|c| c.id)
            .collect();
        futures::future::join_all(ids.iter().map(|id| self.container_remove_raw(id))).await;
        let opts = ListVolumesOptionsBuilder::default()
            .filters(&filters)
            .build();
        let vols: Vec<String> = self
            .docker
            .list_volumes(Some(opts))
            .await
            .map_or_default(|r| r.volumes.unwrap_or_default())
            .into_iter()
            .map(|v| v.name)
            .collect();
        futures::future::join_all(vols.iter().map(|v| self.volume_remove_raw(v))).await;
        let opts = ListNetworksOptionsBuilder::default()
            .filters(&filters)
            .build();
        for n in self
            .docker
            .list_networks(Some(opts))
            .await
            .unwrap_or_default()
        {
            if let Some(id) = n.id {
                let _ = self.docker.remove_network(&id).await;
            }
        }
    }

    /// The harness never builds the image (that needs BuildKit); fail fast instead.
    pub async fn require_image(&self, image: &str) -> anyhow::Result<()> {
        if self.docker.inspect_image(image).await.is_err() {
            bail!("docker image {image} not found — run `make docker-build` first");
        }
        Ok(())
    }

    // --- networks ---

    pub async fn network_exists(&self, name: &str) -> bool {
        self.docker
            .inspect_network(&self.n(name), None)
            .await
            .is_ok()
    }

    /// `subnets` are all put in the network's IPAM config; `ipv6` turns on IPv6.
    pub async fn network_create(
        &self,
        name: &str,
        subnets: &[&str],
        ipv6: bool,
    ) -> anyhow::Result<()> {
        let config = subnets
            .iter()
            .map(|s| IpamConfig {
                subnet: Some((*s).to_string()),
                ..Default::default()
            })
            .collect::<Vec<_>>();
        let req = NetworkCreateRequest {
            name: self.n(name),
            labels: Some(self.labels()),
            enable_ipv6: Some(ipv6),
            ipam: (!config.is_empty()).then(|| Ipam {
                config: Some(config),
                ..Default::default()
            }),
            ..Default::default()
        };
        self.docker
            .create_network(req)
            .await
            .with_context(|| format!("creating network {name}"))?;
        Ok(())
    }

    pub async fn network_remove(&self, name: &str) {
        let _ = self.docker.remove_network(&self.n(name)).await;
    }

    pub async fn network_connect(&self, network: &str, container: &str) {
        self.taint();
        let req = NetworkConnectRequest {
            container: self.n(container),
            ..Default::default()
        };
        let _ = self.docker.connect_network(&self.n(network), req).await;
    }

    /// `network_connect` at a fixed address, so nos's config can name it.
    pub async fn network_connect_ip(
        &self,
        network: &str,
        container: &str,
        ip: &str,
    ) -> anyhow::Result<()> {
        self.taint();
        let req = NetworkConnectRequest {
            container: self.n(container),
            endpoint_config: Some(EndpointSettings {
                ipam_config: Some(EndpointIpamConfig {
                    ipv4_address: Some(ip.to_string()),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        };
        self.docker
            .connect_network(&self.n(network), req)
            .await
            .with_context(|| format!("connecting {container} to {network}"))
    }

    pub async fn network_disconnect(&self, network: &str, container: &str) {
        self.taint();
        let req = NetworkDisconnectRequest {
            container: self.n(container),
            force: Some(true),
        };
        let _ = self.docker.disconnect_network(&self.n(network), req).await;
    }

    // --- volumes / containers ---

    async fn volume_recreate(&self, name: &str) -> anyhow::Result<()> {
        let opts = RemoveVolumeOptionsBuilder::default().force(true).build();
        let _ = self.docker.remove_volume(name, Some(opts)).await;
        self.docker
            .create_volume(VolumeCreateRequest {
                name: Some(name.to_string()),
                labels: Some(self.labels()),
                ..Default::default()
            })
            .await
            .with_context(|| format!("creating volume {name}"))?;
        Ok(())
    }

    pub async fn container_remove(&self, name: &str) {
        self.taint();
        self.container_remove_raw(&self.n(name)).await;
    }

    /// By docker's own name or id (no lab prefix). A router's OOM counter goes
    /// away with its cgroup, so it is read first (#1886).
    async fn container_remove_raw(&self, name: &str) {
        self.note_oom(name).await;
        let opts = RemoveContainerOptionsBuilder::default().force(true).build();
        let _ = self.docker.remove_container(name, Some(opts)).await;
    }

    pub async fn volume_remove(&self, name: &str) {
        self.taint();
        self.volume_remove_raw(&self.n(name)).await;
    }

    async fn volume_remove_raw(&self, name: &str) {
        let opts = RemoveVolumeOptionsBuilder::default().force(true).build();
        let _ = self.docker.remove_volume(name, Some(opts)).await;
    }

    /// Replaces any existing container of that name (with fresh volumes, so no
    /// state — registries, log buffer — leaks between runs), seeds it, starts it.
    pub async fn start(&self, spec: &ContainerSpec<'_>) -> anyhow::Result<()> {
        self.taint();
        let (name, network) = (self.n(spec.name), self.n(spec.network));
        let (name, network) = (name.as_str(), network.as_str());
        self.container_remove_raw(name).await;
        let run_vol = format!("{name}-run");
        let data_vol = format!("{name}-data");
        self.volume_recreate(&run_vol).await?;
        self.volume_recreate(&data_vol).await?;

        let endpoint = EndpointSettings {
            ipam_config: Some(EndpointIpamConfig {
                ipv4_address: Some(spec.ip.to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut labels = self.labels();
        labels.insert(ROUTER_LABEL.to_string(), spec.name.to_string());
        let body = ContainerCreateBody {
            image: Some(image()),
            labels: Some(labels),
            cmd: Some(spec.cmd.clone()),
            // Short 802.1AX churn-detection time so the `lacp` phase needn't wait 60s.
            env: Some(vec![
                format!("RUST_LOG={RUST_LOG}"),
                "NOS_LACP_CHURN_SECS=8".to_string(),
            ]),
            host_config: Some(HostConfig {
                cpuset_cpus: self.cpuset.clone(),
                binds: Some(vec![
                    format!("{run_vol}:/run/nos"),
                    format!("{data_vol}:/var/lib/nos"),
                ]),
                cap_add: Some(
                    ["NET_ADMIN", "NET_RAW", "NET_BIND_SERVICE", "SYS_TIME"]
                        .map(String::from)
                        .to_vec(),
                ),
                memory: Some(spec.memory),
                memory_swap: Some(spec.memory),
                // Mirrors docker-compose.yml: read-only rootfs, writable /tmp and
                // /run/nos-users (the NSS passwd file nos-configd writes, #999), /run/nos-sshd (nos-sshd's sshd_config, #995);
                // no `no-new-privileges` (it ignores file capabilities, the
                // watchdog's cap_setuid/cap_setgid/cap_chown included).
                readonly_rootfs: Some(true),
                tmpfs: Some(HashMap::from([
                    ("/tmp".to_string(), String::new()),
                    ("/run/nos-users".to_string(), String::new()),
                    ("/run/nos-sshd".to_string(), String::new()),
                    // nos-nscd (#2010), musl images only.
                    (
                        "/run/nscd".to_string(),
                        "uid=989,gid=989,mode=0755".to_string(),
                    ),
                ])),
                // /proc/sys/net writable for the daemons (#1536, #1869), the rest of
                // /proc/sys read-only (#1872). Not `systempaths=unconfined` (two empty
                // lists, the compose spelling): Docker's default lists, except that
                // `/proc/sys` is split per entry, because the read-only bind is
                // recursive and one `/proc/sys` entry would lock `net` too.
                // Residual: init-namespace-global files under /proc/sys/net (`tcp_mem`).
                masked_paths: Some(DEFAULT_MASKED_PATHS.map(String::from).to_vec()),
                readonly_paths: Some(READONLY_PATHS.map(String::from).to_vec()),
                security_opt: Some(vec!["apparmor=unconfined".to_string()]),
                network_mode: Some(network.to_string()),
                ..Default::default()
            }),
            networking_config: Some(NetworkingConfig {
                endpoints_config: Some(HashMap::from([(network.to_string(), endpoint)])),
            }),
            ..Default::default()
        };
        let opts = CreateContainerOptionsBuilder::default().name(name).build();
        self.docker
            .create_container(Some(opts), body)
            .await
            .with_context(|| format!("creating container {name}"))?;

        if let Some((file, contents)) = &spec.seed {
            let opts = UploadToContainerOptionsBuilder::default()
                .path("/var/lib/nos")
                .build();
            self.docker
                .upload_to_container(name, Some(opts), body_full(tar_one(file, contents)?.into()))
                .await
                .with_context(|| format!("seeding {file} into {name}"))?;
        }
        self.docker
            .start_container(name, None)
            .await
            .with_context(|| format!("starting container {name}"))?;
        Ok(())
    }

    /// Starts a plain (non-nos) container: `image` on `network` at `ip`, with
    /// one file `(dir, name, contents)` uploaded before it starts. No volumes,
    /// no capabilities — for a third-party BGP speaker acting as a test peer.
    pub async fn start_plain(
        &self,
        name: &str,
        image: &str,
        network: &str,
        ip: &str,
        cmd: &[&str],
        seed: (&str, &str, &[u8]),
    ) -> anyhow::Result<()> {
        self.start_plain_caps(name, image, network, ip, cmd, seed, &[])
            .await
    }

    /// A container with no seeded file, for images that run as they are
    /// (`FROM scratch` GoBMP).
    pub async fn start_plain_unseeded(
        &self,
        name: &str,
        image: &str,
        network: &str,
        ip: &str,
        cmd: &[&str],
    ) -> anyhow::Result<()> {
        self.start_plain_inner(name, image, network, ip, None, cmd, &[], &[], None)
            .await
    }

    /// `start_plain` with extra capabilities (FRR's daemons need
    /// `NET_ADMIN`/`NET_RAW`/`SYS_ADMIN` to start at all).
    #[allow(clippy::too_many_arguments)]
    pub async fn start_plain_caps(
        &self,
        name: &str,
        image: &str,
        network: &str,
        ip: &str,
        cmd: &[&str],
        seed: (&str, &str, &[u8]),
        caps: &[&str],
    ) -> anyhow::Result<()> {
        self.start_plain_inner(name, image, network, ip, None, cmd, &[seed], caps, None)
            .await
    }

    /// A third-party container (#1848): several seeded files, and optionally
    /// `privileged` plus sysctls (SR Linux needs both).
    #[allow(clippy::too_many_arguments)]
    pub async fn start_third_party(
        &self,
        name: &str,
        image: &str,
        network: &str,
        ip: &str,
        cmd: &[&str],
        seeds: &[(&str, &str, &[u8])],
        caps: &[&str],
        priv_sysctls: Option<&[(&str, &str)]>,
    ) -> anyhow::Result<()> {
        self.start_plain_inner(
            name,
            image,
            network,
            ip,
            None,
            cmd,
            seeds,
            caps,
            priv_sysctls,
        )
        .await
    }

    /// A tool shipped in the nos image (`image()`) run in place of its
    /// `nos-watchdogd` entrypoint, e.g. `nos-rtr-stub`.
    pub async fn start_nos_tool(
        &self,
        name: &str,
        network: &str,
        ip: &str,
        argv: &[&str],
        caps: &[&str],
    ) -> anyhow::Result<()> {
        self.start_plain_inner(
            name,
            &image(),
            network,
            ip,
            Some(argv),
            &[],
            &[],
            caps,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_plain_inner(
        &self,
        name: &str,
        image: &str,
        network: &str,
        ip: &str,
        entrypoint: Option<&[&str]>,
        cmd: &[&str],
        seeds: &[(&str, &str, &[u8])],
        caps: &[&str],
        priv_sysctls: Option<&[(&str, &str)]>,
    ) -> anyhow::Result<()> {
        self.taint();
        // router-f (FRR) and router-g (ExaBGP) share `IP_G`: a leftover of
        // either clashes (403 "Address already in use", #1468). Clear both,
        // and retry once if the daemon still reports the clash. Only for that
        // address: an FRR PE elsewhere (`evpn-esi`) must leave router-g (GoBGP) up.
        let clash = ["router-f", "router-g"].contains(&name) && ip == crate::consts::IP_G.s();
        if clash {
            self.container_remove("router-f").await;
            self.container_remove("router-g").await;
        }
        let run = || {
            self.start_plain_once(
                name,
                image,
                network,
                ip,
                entrypoint,
                cmd,
                seeds,
                caps,
                priv_sysctls,
            )
        };
        match run().await {
            Err(e) if clash && format!("{e:#}").contains("Address already in use") => {
                self.container_remove("router-f").await;
                self.container_remove("router-g").await;
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                run().await
            }
            r => r,
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_plain_once(
        &self,
        name: &str,
        image: &str,
        network: &str,
        ip: &str,
        entrypoint: Option<&[&str]>,
        cmd: &[&str],
        seeds: &[(&str, &str, &[u8])],
        caps: &[&str],
        priv_sysctls: Option<&[(&str, &str)]>,
    ) -> anyhow::Result<()> {
        self.container_remove(name).await;
        let (full, network) = (self.n(name), self.n(network));
        let network = network.as_str();
        let endpoint = EndpointSettings {
            ipam_config: Some(EndpointIpamConfig {
                ipv4_address: Some(ip.to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let body = ContainerCreateBody {
            image: Some(image.to_string()),
            labels: Some(self.labels()),
            entrypoint: entrypoint.map(|e| e.iter().map(|s| (*s).to_string()).collect()),
            cmd: Some(cmd.iter().map(|s| (*s).to_string()).collect()),
            host_config: Some(HostConfig {
                cpuset_cpus: self.cpuset.clone(),
                network_mode: Some(network.to_string()),
                cap_add: Some(caps.iter().map(|c| (*c).to_string()).collect()),
                privileged: priv_sysctls.map(|_| true),
                sysctls: priv_sysctls.map(|l| {
                    l.iter()
                        .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                        .collect()
                }),
                ..Default::default()
            }),
            networking_config: Some(NetworkingConfig {
                endpoints_config: Some(HashMap::from([(network.to_string(), endpoint)])),
            }),
            ..Default::default()
        };
        let opts = CreateContainerOptionsBuilder::default().name(&full).build();
        self.docker
            .create_container(Some(opts), body)
            .await
            .with_context(|| format!("creating container {name}"))?;
        for (dir, file, contents) in seeds {
            self.upload(name, dir, file, contents).await?;
        }
        self.docker
            .start_container(&full, None)
            .await
            .with_context(|| format!("starting container {name}"))?;
        Ok(())
    }

    /// Writes `dir/file` into a container, created or running.
    pub async fn upload(
        &self,
        name: &str,
        dir: &str,
        file: &str,
        contents: &[u8],
    ) -> anyhow::Result<()> {
        self.taint();
        let opts = UploadToContainerOptionsBuilder::default().path(dir).build();
        self.docker
            .upload_to_container(
                &self.n(name),
                Some(opts),
                body_full(tar_one(file, contents)?.into()),
            )
            .await
            .with_context(|| format!("writing {dir}/{file} into {name}"))
    }

    /// Starts an end-host container: `image` on `network` with `NET_ADMIN`/
    /// `NET_RAW` (its own bonds, addresses, `tcpdump`), idling. Further
    /// networks are attached with `network_connect`.
    pub async fn start_host(&self, name: &str, image: &str, network: &str) -> anyhow::Result<()> {
        self.taint();
        self.container_remove(name).await;
        let (full, network) = (self.n(name), self.n(network));
        let body = ContainerCreateBody {
            image: Some(image.to_string()),
            labels: Some(self.labels()),
            cmd: Some(vec!["sleep".to_string(), "infinity".to_string()]),
            host_config: Some(HostConfig {
                cpuset_cpus: self.cpuset.clone(),
                cap_add: Some(["NET_ADMIN", "NET_RAW"].map(String::from).to_vec()),
                network_mode: Some(network),
                ..Default::default()
            }),
            ..Default::default()
        };
        let opts = CreateContainerOptionsBuilder::default().name(&full).build();
        self.docker
            .create_container(Some(opts), body)
            .await
            .with_context(|| format!("creating container {name}"))?;
        self.docker
            .start_container(&full, None)
            .await
            .with_context(|| format!("starting container {name}"))?;
        Ok(())
    }

    /// Runs `cmd` inside a running container; `(exit code, stdout+stderr)`.
    /// A NOS router (`router-*`) is exec'd as `nos`, the shared client user
    /// (group `nos` reaches the sockets): the image's default user is the
    /// watchdog's `nos-wd` (#512), and each daemon has its own uid (#513), so
    /// `nos` can neither `kill` them nor read their state (`exec_root` does).
    /// Other containers keep their own.
    pub async fn exec(&self, container: &str, cmd: &[&str]) -> anyhow::Result<(i64, String)> {
        // Third-party images (`consts::THIRD_PARTY`) have no `nos` user.
        let user = (container.starts_with("router-")
            && !crate::consts::THIRD_PARTY.contains(&container))
        .then_some("nos");
        self.exec_as(container, user, cmd).await
    }

    /// `exec` as root (it holds `CAP_KILL`/`DAC_OVERRIDE` in Docker's default
    /// set): to signal or read files of any daemon uid.
    pub async fn exec_root(&self, container: &str, cmd: &[&str]) -> anyhow::Result<(i64, String)> {
        self.taint();
        self.exec_as(container, Some("root"), cmd).await
    }

    /// `exec` as `user` (the container's default when `None`).
    pub async fn exec_as(
        &self,
        container: &str,
        user: Option<&str>,
        cmd: &[&str],
    ) -> anyhow::Result<(i64, String)> {
        self.exec_raw(&self.n(container), user, cmd).await
    }

    /// `exec_as` by docker's own name or id (no lab prefix).
    async fn exec_raw(
        &self,
        container: &str,
        user: Option<&str>,
        cmd: &[&str],
    ) -> anyhow::Result<(i64, String)> {
        use bollard::exec::StartExecResults;
        use bollard::models::ExecConfig;
        let created = self
            .docker
            .create_exec(
                container,
                ExecConfig {
                    cmd: Some(cmd.iter().map(|s| (*s).to_string()).collect()),
                    user: user.map(String::from),
                    attach_stdout: Some(true),
                    attach_stderr: Some(true),
                    ..Default::default()
                },
            )
            .await?;
        let mut out = String::new();
        if let StartExecResults::Attached { mut output, .. } =
            self.docker.start_exec(&created.id, None).await?
        {
            while let Some(chunk) = output.next().await {
                out.push_str(&chunk?.to_string());
            }
        }
        let code = self.docker.inspect_exec(&created.id).await?.exit_code;
        Ok((code.unwrap_or(-1), out))
    }

    /// Stops `container` (SIGINT, then SIGKILL after 15 s) and leaves it stopped.
    pub async fn stop(&self, container: &str) -> anyhow::Result<()> {
        self.taint();
        let opts = bollard::query_parameters::StopContainerOptionsBuilder::default()
            .t(15)
            .build();
        self.docker
            .stop_container(&self.n(container), Some(opts))
            .await
            .with_context(|| format!("stopping {container}"))
    }

    /// Starts a container that `stop` left behind (same volumes, new tmpfs).
    pub async fn start_stopped(&self, container: &str) -> anyhow::Result<()> {
        self.taint();
        self.docker
            .start_container(&self.n(container), None)
            .await
            .with_context(|| format!("starting {container}"))
    }

    /// Runs `script` (`sh -c`) as root in a throwaway container of the nos image
    /// on `container`'s data volume (`/var/lib/nos`), with no network: the router
    /// itself is stopped. `(exit code, stdout+stderr)`.
    pub async fn run_once(&self, container: &str, script: &str) -> anyhow::Result<(i64, String)> {
        self.taint();
        let name = format!("{}-once", self.n(container));
        self.container_remove_raw(&name).await;
        let body = ContainerCreateBody {
            image: Some(image()),
            labels: Some(self.labels()),
            user: Some("root".to_string()),
            entrypoint: Some(vec!["sh".to_string(), "-c".to_string()]),
            cmd: Some(vec![script.to_string()]),
            host_config: Some(HostConfig {
                binds: Some(vec![format!("{}-data:/var/lib/nos", self.n(container))]),
                network_mode: Some("none".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let opts = CreateContainerOptionsBuilder::default().name(&name).build();
        self.docker
            .create_container(Some(opts), body)
            .await
            .context("creating the one-shot container")?;
        self.docker.start_container(&name, None).await?;
        let mut wait = self.docker.wait_container(
            &name,
            None::<bollard::query_parameters::WaitContainerOptions>,
        );
        let mut code = -1;
        while let Some(r) = wait.next().await {
            code = match r {
                Ok(r) => r.status_code,
                // bollard reports a non-zero exit as an error carrying the code.
                Err(bollard::errors::Error::DockerContainerWaitError { code, .. }) => code,
                Err(e) => return Err(e.into()),
            };
        }
        let out = self.logs_raw(&name).await.unwrap_or_default();
        self.container_remove_raw(&name).await;
        Ok((code, out))
    }

    /// Stops and starts the container (same volumes, new tmpfs): a full reboot of the router.
    pub async fn restart(&self, container: &str) -> anyhow::Result<()> {
        self.taint();
        let full = self.n(container);
        let id = self.note_oom(&full).await;
        let opts = RestartContainerOptionsBuilder::default().t(15).build();
        let r = self
            .docker
            .restart_container(&full, Some(opts))
            .await
            .with_context(|| format!("restarting {container}"));
        // The new cgroup counts from 0 again.
        if let Some(id) = id {
            self.oom.lock().unwrap().forget(&id);
        }
        r
    }

    // --- OOM check (#1886) ---

    /// Reads the OOM counter of the NOS router `name_or_id` (docker's own name
    /// or id) into the ledger; nothing for a container that is absent or not a
    /// router. Returns the container id when it was read.
    async fn note_oom(&self, name_or_id: &str) -> Option<String> {
        let info = match self.docker.inspect_container(name_or_id, None).await {
            Ok(i) => i,
            Err(bollard::errors::Error::DockerResponseServerError {
                status_code: 404, ..
            }) => return None,
            Err(e) => {
                let mut l = self.oom.lock().unwrap();
                l.note(format!(
                    "{name_or_id}: inspect failed, OOM kills not checked: {e}"
                ));
                return None;
            }
        };
        let router = info.config?.labels?.get(ROUTER_LABEL)?.clone();
        let id = info.id?;
        let state = info.state.unwrap_or_default();
        let reading = if state.running == Some(true) {
            match tokio::time::timeout(
                OOM_READ_LIMIT,
                Box::pin(self.exec_raw(
                    &id,
                    Some("root"),
                    &["cat", "/sys/fs/cgroup/memory.events"],
                )),
            )
            .await
            {
                Ok(Ok((0, text))) => Reading::Events(text),
                Ok(Ok((code, text))) => {
                    Reading::Unreadable(format!("exit {code}: {}", text.trim()))
                }
                Ok(Err(e)) => Reading::Unreadable(format!("{e:#}")),
                Err(_) => {
                    Reading::Unreadable(format!("no answer within {}s", OOM_READ_LIMIT.as_secs()))
                }
            }
        } else {
            Reading::Stopped {
                oom_killed: state.oom_killed == Some(true),
            }
        };
        self.oom.lock().unwrap().record(&router, &id, &reading);
        Some(id)
    }

    /// Reads every router of this lab (running or not); returns the findings
    /// since the last check and the names of the routers that were read.
    pub async fn check_oom(&self) -> (Vec<String>, Vec<String>) {
        let mut filters = self.lab_filter();
        filters
            .get_mut("label")
            .expect("lab_filter has label")
            .push(ROUTER_LABEL.to_string());
        let opts = ListContainersOptionsBuilder::default()
            .all(true)
            .filters(&filters)
            .build();
        let mut read = Vec::new();
        match self.docker.list_containers(Some(opts)).await {
            Ok(list) => {
                for c in list {
                    let router = c.labels.as_ref().and_then(|l| l.get(ROUTER_LABEL)).cloned();
                    let (Some(id), Some(router)) = (c.id, router) else {
                        continue;
                    };
                    if self.note_oom(&id).await.is_some() {
                        read.push(router);
                    }
                }
            }
            Err(e) => self.oom.lock().unwrap().note(format!(
                "docker: listing the routers failed, OOM kills not checked: {e}"
            )),
        }
        (self.take_oom(), read)
    }

    /// The findings recorded so far (a removal or restart records one); clears them.
    pub fn take_oom(&self) -> Vec<String> {
        self.oom.lock().unwrap().take()
    }

    /// SIGKILL: the process gets no chance to shut down cleanly.
    pub async fn kill_process(&self, container: &str, comm: &str) -> anyhow::Result<()> {
        self.signal_process(container, comm, "-9").await
    }

    /// Sends `signal` (a `kill` flag, e.g. `-TERM`) to every process named
    /// `comm`. The runtime image has no `ps`/`pgrep`, so scan `/proc/*/comm`
    /// (POSIX sh only).
    pub async fn signal_process(
        &self,
        container: &str,
        comm: &str,
        signal: &str,
    ) -> anyhow::Result<()> {
        let script = format!(
            "for p in /proc/[0-9]*; do [ -r \"$p/comm\" ] || continue; \
             if [ \"$(cat \"$p/comm\" 2>/dev/null)\" = \"{comm}\" ]; then kill {signal} \"${{p#/proc/}}\"; fi; done"
        );
        self.exec_root(container, &["sh", "-c", &script]).await?;
        Ok(())
    }

    /// `kill_process` for only the `comm` processes whose command line holds
    /// `needle` (one `nos-ribd` among several: `--table <name>`).
    pub async fn kill_process_matching(
        &self,
        container: &str,
        comm: &str,
        needle: &str,
    ) -> anyhow::Result<()> {
        let script = format!(
            "for p in /proc/[0-9]*; do [ \"$(cat \"$p/comm\" 2>/dev/null)\" = \"{comm}\" ] || continue; \
             case \"$(tr '\\0' ' ' < \"$p/cmdline\")\" in *\"{needle}\"*) kill -9 \"${{p#/proc/}}\";; esac; done"
        );
        self.exec_root(container, &["sh", "-c", &script]).await?;
        Ok(())
    }

    pub async fn pid(&self, container: &str) -> anyhow::Result<i64> {
        let info = self
            .docker
            .inspect_container(&self.n(container), None)
            .await?;
        info.state
            .and_then(|s| s.pid)
            .with_context(|| format!("no pid for {container}"))
    }

    /// The MAC address docker gave `container`'s interface on `network`.
    pub async fn mac(&self, container: &str, network: &str) -> anyhow::Result<String> {
        let info = self
            .docker
            .inspect_container(&self.n(container), None)
            .await?;
        let network = self.n(network);
        info.network_settings
            .and_then(|s| s.networks)
            .and_then(|mut n| n.remove(&network))
            .and_then(|e| e.mac_address)
            .filter(|m| !m.is_empty())
            .with_context(|| format!("{container} has no MAC address on {network}"))
    }

    /// Whole stdout+stderr of a container (only used where REST itself is what
    /// the check kills, so its own log stream is gone).
    pub async fn logs(&self, container: &str) -> anyhow::Result<String> {
        self.logs_raw(&self.n(container)).await
    }

    /// `logs` limited to lines since unix time `since` (0 = everything).
    pub async fn logs_since(&self, container: &str, since: i32) -> anyhow::Result<String> {
        self.logs_raw_since(&self.n(container), since).await
    }

    async fn logs_raw(&self, container: &str) -> anyhow::Result<String> {
        self.logs_raw_since(container, 0).await
    }

    async fn logs_raw_since(&self, container: &str, since: i32) -> anyhow::Result<String> {
        let opts = LogsOptionsBuilder::default()
            .stdout(true)
            .stderr(true)
            .since(since)
            .build();
        let mut stream = self.docker.logs(container, Some(opts));
        let mut out = String::new();
        while let Some(chunk) = stream.next().await {
            out.push_str(&chunk?.to_string());
        }
        Ok(out)
    }

    // --- helper containers (iproute2, python3, tcpdump) ---

    /// Builds the helper image `tag` (a [`helper_dockerfile`] row) once.
    pub async fn ensure_helper_image(&self, tag: &str) -> anyhow::Result<()> {
        let dockerfile = helper_dockerfile(tag)
            .with_context(|| format!("{tag} is not a helper image: add it to helper_dockerfile"))?;
        self.ensure_image(tag, dockerfile).await
    }

    /// Pulls `image` (a `repo:tag`) unless it is already present.
    pub async fn ensure_pulled(&self, image: &str) -> anyhow::Result<()> {
        if self.docker.inspect_image(image).await.is_ok() {
            return Ok(());
        }
        let _lock = helper_build_lock().await?;
        if self.docker.inspect_image(image).await.is_ok() {
            return Ok(());
        }
        // #1848: a registry hiccup must not fail a run: 3 tries, 5 s and 15 s apart.
        let mut last = None;
        for wait in [0, 5, 15] {
            tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
            let opts = bollard::query_parameters::CreateImageOptionsBuilder::default()
                .from_image(image)
                .build();
            let mut stream = self.docker.create_image(Some(opts), None, None);
            let mut res = Ok(());
            while let Some(step) = stream.next().await {
                if let Err(e) = step.with_context(|| format!("pulling image {image}")) {
                    res = Err(e);
                    break;
                }
            }
            match res {
                Ok(()) => return Ok(()),
                Err(e) => last = Some(e),
            }
        }
        Err(last.expect("three attempts ran"))
    }

    /// `docker pause` / `unpause` (SIGSTOP of the whole cgroup): a server that
    /// is up but silent.
    pub async fn pause(&self, container: &str) -> anyhow::Result<()> {
        self.taint();
        self.docker.pause_container(&self.n(container)).await?;
        Ok(())
    }

    pub async fn unpause(&self, container: &str) -> anyhow::Result<()> {
        self.docker.unpause_container(&self.n(container)).await?;
        Ok(())
    }

    /// Builds `tag` from an inline Dockerfile, once.
    pub async fn ensure_image(&self, tag: &str, dockerfile: &str) -> anyhow::Result<()> {
        if self.docker.inspect_image(tag).await.is_ok() {
            return Ok(());
        }
        // Two labs share these tags: the second waits, then finds it built.
        let _lock = helper_build_lock().await?;
        if self.docker.inspect_image(tag).await.is_ok() {
            return Ok(());
        }
        let opts = BuildImageOptionsBuilder::default()
            .dockerfile("Dockerfile")
            .t(tag)
            .rm(true)
            .build();
        let mut stream = self.docker.build_image(
            opts,
            None,
            Some(body_full(
                tar_one("Dockerfile", dockerfile.as_bytes())?.into(),
            )),
        );
        while let Some(step) = stream.next().await {
            let step = step.with_context(|| format!("building image {tag}"))?;
            if let Some(err) = step.error_detail.and_then(|e| e.message) {
                bail!("building image {tag}: {err}");
            }
        }
        Ok(())
    }

    /// Runs `ip <args>` in a throwaway privileged container joined to
    /// `container`'s network namespace (or the host pid namespace when
    /// `host_pid`), returning its output; errors on a non-zero exit.
    pub async fn ip(
        &self,
        helper_image: &str,
        netns_of: Option<&str>,
        host_pid: bool,
        args: &[&str],
    ) -> anyhow::Result<String> {
        let mut cmd = vec!["ip"];
        cmd.extend_from_slice(args);
        self.helper(helper_image, netns_of, host_pid, &cmd).await
    }

    /// Runs any iproute2 command (`bridge fdb ...`) in `container`'s network
    /// namespace — the runtime image has no iproute2, so the helper image
    /// does it, exactly like `ip`.
    pub async fn in_netns(
        &self,
        helper_image: &str,
        container: &str,
        cmd: &[&str],
    ) -> anyhow::Result<String> {
        self.helper(helper_image, Some(container), false, cmd).await
    }

    async fn helper(
        &self,
        helper_image: &str,
        netns_of: Option<&str>,
        host_pid: bool,
        cmd: &[&str],
    ) -> anyhow::Result<String> {
        self.taint();
        // Here, not in the callers: no phase can run a helper it never built (#1746).
        self.ensure_helper_image(helper_image).await?;
        let body = ContainerCreateBody {
            image: Some(helper_image.to_string()),
            labels: Some(self.labels()),
            cmd: Some(cmd.iter().map(|s| (*s).to_string()).collect()),
            host_config: Some(HostConfig {
                cpuset_cpus: self.cpuset.clone(),
                privileged: Some(true),
                network_mode: netns_of.map(|c| format!("container:{}", self.n(c))),
                pid_mode: host_pid.then(|| "host".to_string()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let created = self.docker.create_container(None, body).await?;
        let id = created.id;
        self.docker.start_container(&id, None).await?;
        let mut wait = self.docker.wait_container(&id, None);
        let code = match wait.next().await {
            Some(Ok(r)) => r.status_code,
            Some(Err(bollard::errors::Error::DockerContainerWaitError { code, .. })) => code,
            Some(Err(e)) => return Err(e.into()),
            None => -1,
        };
        let out = self.logs_raw(&id).await.unwrap_or_default();
        self.container_remove_raw(&id).await;
        if code != 0 {
            bail!("{}: exit {code}: {}", cmd.join(" "), out.trim());
        }
        Ok(out)
    }
}

/// The Dockerfile of each image [`Dock::helper`] can run.
fn helper_dockerfile(tag: &str) -> Option<&'static str> {
    match tag {
        NETNS_HELPER_IMAGE => Some(
            "FROM debian:trixie-slim\n\
            RUN apt-get update && apt-get install -y --no-install-recommends iproute2 \\\n \
            && rm -rf /var/lib/apt/lists/*\n",
        ),
        ETHTOOL_HELPER_IMAGE => Some(
            "FROM debian:trixie-slim\n\
            RUN apt-get update && apt-get install -y --no-install-recommends iproute2 ethtool \\\n \
            && rm -rf /var/lib/apt/lists/*\n",
        ),
        PYTHON_HELPER_IMAGE => Some(
            "FROM debian:trixie-slim\n\
            RUN apt-get update && apt-get install -y --no-install-recommends python3-minimal \\\n \
            && rm -rf /var/lib/apt/lists/*\n",
        ),
        HOST_IMAGE => Some(
            "FROM debian:trixie-slim\n\
             RUN apt-get update && apt-get install -y --no-install-recommends \\\n \
             iproute2 iputils-ping iputils-arping tcpdump && rm -rf /var/lib/apt/lists/*\n",
        ),
        _ => None,
    }
}

/// The host-wide lock that serialises building/pulling the shared helper images
/// (`nos-e2e-gobgp:local`, FRR, the netns helper) across labs; an `flock`, so a
/// killed run never leaves it held.
async fn helper_build_lock() -> anyhow::Result<std::fs::File> {
    tokio::task::spawn_blocking(|| {
        let dir = lock_dir(std::env::var_os("XDG_CACHE_HOME"), std::env::var_os("HOME"));
        std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        let f = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(dir.join("helper-build.lock"))
            .context("opening the helper-image build lock")?;
        f.lock().context("taking the helper-image build lock")?;
        Ok(f)
    })
    .await?
}

/// The host-wide nos-e2e lock directory, shared with `tools/ci/e2e-lab.sh`:
/// `${XDG_CACHE_HOME:-$HOME/.cache}/nos-e2e`, on disk, never `/tmp` (#1772);
/// the temp dir only when neither variable is set.
fn lock_dir(
    xdg: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
) -> std::path::PathBuf {
    let non_empty = |v: Option<std::ffi::OsString>| v.filter(|s| !s.is_empty());
    let base = non_empty(xdg)
        .map(std::path::PathBuf::from)
        .or_else(|| non_empty(home).map(|h| std::path::PathBuf::from(h).join(".cache")))
        .unwrap_or_else(std::env::temp_dir);
    base.join("nos-e2e")
}

/// A tar archive holding one regular file (mode 0644).
fn tar_one(path: &str, contents: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut builder = tar::Builder::new(Vec::new());
    let mut header = tar::Header::new_gnu();
    header.set_size(contents.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    builder.append_data(&mut header, path, contents)?;
    Ok(builder.into_inner()?)
}

#[cfg(test)]
mod image_tests {
    use super::{
        helper_dockerfile, image_from, lock_dir, Dock, ETHTOOL_HELPER_IMAGE, HOST_IMAGE,
        NETNS_HELPER_IMAGE, PYTHON_HELPER_IMAGE,
    };
    use std::path::PathBuf;

    #[test]
    fn the_lock_dir_is_on_disk_under_the_cache_dir() {
        let x = |s: &str| Some(s.into());
        assert_eq!(lock_dir(x("/c"), x("/h")), PathBuf::from("/c/nos-e2e"));
        assert_eq!(lock_dir(None, x("/h")), PathBuf::from("/h/.cache/nos-e2e"));
        assert_eq!(lock_dir(x(""), x("/h")), PathBuf::from("/h/.cache/nos-e2e"));
        assert_eq!(lock_dir(None, None), std::env::temp_dir().join("nos-e2e"));
    }

    #[test]
    fn each_helper_image_installs_its_tool() {
        for (tag, tool) in [
            (NETNS_HELPER_IMAGE, "iproute2"),
            (ETHTOOL_HELPER_IMAGE, "ethtool"),
            (PYTHON_HELPER_IMAGE, "python3-minimal"),
            (HOST_IMAGE, "tcpdump"),
        ] {
            let dockerfile = helper_dockerfile(tag).unwrap();
            let (from, run) = dockerfile.split_once('\n').unwrap();
            assert_eq!(from, "FROM debian:trixie-slim", "{tag}");
            // One `RUN` instruction: its backslash continues it onto the next line.
            let run = run.replace("\\\n", "");
            assert_eq!(run.lines().count(), 1, "{tag}: {run}");
            assert!(run.starts_with("RUN apt-get update && "), "{tag}: {run}");
            assert!(run.contains(tool), "{tag}: {run}");
        }
        assert_eq!(helper_dockerfile("nos:local"), None);
    }

    /// The refusal comes before any docker call, so nothing listens on the address.
    #[tokio::test]
    async fn a_helper_run_ensures_its_image_first() {
        let docker = bollard::Docker::connect_with_http(
            "http://127.0.0.1:1",
            1,
            bollard::API_DEFAULT_VERSION,
        )
        .unwrap();
        let dock = Dock::with_docker(docker, 0);
        let err = dock
            .in_netns("nos:local", "router-a", &["true"])
            .await
            .unwrap_err();
        assert!(err.to_string().contains("helper_dockerfile"), "{err:#}");
    }

    #[test]
    fn image_env_override() {
        assert_eq!(image_from(None), "nos:local");
        assert_eq!(image_from(Some(String::new())), "nos:local");
        assert_eq!(image_from(Some("nos:issue-7".into())), "nos:issue-7");
    }
}
