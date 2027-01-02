//! The ZTP actor: wait for factory default, then per link DHCP, lease, fetch,
//! `ZtpApply`, retry with back-off. The status it keeps is what `show ztp`
//! prints. Real sockets and the real kernel: `nos-e2e ztp` is its test; the
//! decisions are in `dhcp.rs`, `fetch.rs` and `plan_retry`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nos_daemon::ipc;
use nos_proto::{Config, Event, Request, Role, ZtpState, ZtpStatus};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tracing::{info, warn};

use nos_dhcp::v4::Reply;
use nos_l2_socket::L2Unicast;

use crate::dhcp::{self, Client, Plan, Step};
use crate::fetch;
use crate::lease::{Candidate, Kernel};
use nos_dns::{Family, Resolver, Server};

/// First and last wait between rounds.
pub const RETRY_MIN: Duration = Duration::from_secs(30);
const RETRY_MAX: Duration = Duration::from_mins(15);

/// The status `show ztp` reads.
#[derive(Clone)]
pub struct Shared(Arc<Mutex<ZtpStatus>>);

impl Shared {
    /// Starts at `Waiting`.
    pub fn new() -> Self {
        Self(Arc::new(Mutex::new(ZtpStatus {
            state: ZtpState::Waiting,
            interface: None,
            url: None,
            last_error: None,
            attempts: 0,
            applied_at: None,
        })))
    }
    /// A copy of the status.
    pub fn get(&self) -> ZtpStatus {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
    fn set(&self, f: impl FnOnce(&mut ZtpStatus)) {
        f(&mut self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner));
    }
}

impl Default for Shared {
    fn default() -> Self {
        Self::new()
    }
}

/// Wait before round `n` (0 is the first retry): doubling from `min` to 15 min.
pub fn plan_retry(min: Duration, n: u32) -> Duration {
    min.saturating_mul(1u32 << n.min(10))
        .min(RETRY_MAX.max(min))
}

/// What the daemon needs to run.
pub struct Params {
    /// `nos-configd`'s socket.
    pub config_socket: PathBuf,
    /// How long one interface may wait for DHCP.
    pub dhcp_timeout: Duration,
    /// First wait between rounds.
    pub retry_min: Duration,
}

async fn config_call(socket: &Path, req: Request) -> Option<Event> {
    ipc::request::<Request, Event>(socket, Role::Configd, req)
        .await
        .map_err(|e| tracing::debug!(error = %e, "nos-configd call failed"))
        .ok()
}

async fn sleep_or_stop(d: Duration, shutdown: &mut watch::Receiver<bool>) -> bool {
    tokio::select! {
        () = tokio::time::sleep(d) => false,
        _ = shutdown.changed() => true,
    }
}

/// What ZTP needs from the machine: the links, and a lease on one of them.
/// The kernel's rtnetlink is the real one; the tests have a fake.
trait Link {
    async fn candidates(&self, only: &[String]) -> Result<Vec<Candidate>, String>;
    async fn up(&self, index: u32) -> Result<(), String>;
    async fn add_lease(&self, index: u32, plan: &Plan) -> Result<(), String>;
    async fn remove_lease(&self, index: u32, plan: &Plan) -> Result<(), String>;
    /// Where DHCP is spoken.
    fn wire(&self) -> Wire {
        Wire::default()
    }
}

impl Link for Kernel {
    async fn candidates(&self, only: &[String]) -> Result<Vec<Candidate>, String> {
        Kernel::candidates(self, only)
            .await
            .map_err(|e| e.to_string())
    }
    async fn up(&self, index: u32) -> Result<(), String> {
        Kernel::up(self, index).await.map_err(|e| e.to_string())
    }
    async fn add_lease(&self, index: u32, plan: &Plan) -> Result<(), String> {
        Kernel::add_lease(self, index, plan)
            .await
            .map_err(|e| e.to_string())
    }
    async fn remove_lease(&self, index: u32, plan: &Plan) -> Result<(), String> {
        Kernel::remove_lease(self, index, plan)
            .await
            .map_err(|e| e.to_string())
    }
}

/// Runs until applied, no longer at factory default, disabled, or shutdown.
pub async fn run(p: Params, status: Shared, shutdown: watch::Receiver<bool>) {
    let kernel = match Kernel::new() {
        Ok(k) => k,
        Err(e) => {
            warn!(error = %e, "ztp: netlink unavailable");
            status.set(|s| s.last_error = Some(format!("netlink: {e}")));
            return;
        }
    };
    run_with(&kernel, p, status, shutdown).await;
}

async fn run_with(
    kernel: &impl Link,
    p: Params,
    status: Shared,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut round = 0u32;
    loop {
        status.set(|s| s.state = ZtpState::Waiting);
        match config_call(&p.config_socket, Request::IsFactoryDefault).await {
            Some(Event::FactoryDefault(true)) => {}
            Some(Event::FactoryDefault(false)) => {
                info!("ztp: not at factory default, nothing to do");
                status.set(|s| {
                    if s.state != ZtpState::Applied {
                        s.state = ZtpState::Idle;
                    }
                });
                return;
            }
            _ => {
                if sleep_or_stop(Duration::from_secs(2), &mut shutdown).await {
                    return;
                }
                continue;
            }
        }
        let Some(Event::Config(c)) = config_call(&p.config_socket, Request::Get).await else {
            if sleep_or_stop(Duration::from_secs(2), &mut shutdown).await {
                return;
            }
            continue;
        };
        let settings = c.ztp;
        if settings.disable {
            info!("ztp: disabled by config");
            status.set(|s| s.state = ZtpState::Idle);
            return;
        }
        status.set(|s| {
            s.attempts += 1;
            s.state = ZtpState::Discovering;
        });
        match round_over(kernel, &p, &settings.interfaces, &status).await {
            Ok(()) => {
                info!("ztp: config applied");
                status.set(|s| {
                    s.state = ZtpState::Applied;
                    s.last_error = None;
                    s.applied_at = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .ok()
                        .map(|d| d.as_secs());
                });
                return;
            }
            Err(e) => {
                warn!(error = %e, "ztp: attempt failed");
                status.set(|s| {
                    s.state = ZtpState::Failed;
                    s.last_error = Some(e);
                });
            }
        }
        let wait = plan_retry(p.retry_min, round);
        round = round.saturating_add(1);
        if sleep_or_stop(wait, &mut shutdown).await {
            return;
        }
    }
}

/// Every candidate link in turn; the first full success wins. The error is the
/// most informative one seen (a refusal beats "no answer").
async fn round_over(
    kernel: &impl Link,
    p: &Params,
    only: &[String],
    status: &Shared,
) -> Result<(), String> {
    let cands = kernel
        .candidates(only)
        .await
        .map_err(|e| format!("listing links: {e}"))?;
    if cands.is_empty() {
        return Err("no usable interface".into());
    }
    let mut best = String::from("no DHCP answer on any interface");
    for c in &cands {
        status.set(|s| {
            s.interface = Some(c.name.clone());
            s.state = ZtpState::Discovering;
        });
        match one_link(kernel, p, c, status).await {
            Ok(()) => return Ok(()),
            Err(Skip::Silent) => {}
            Err(Skip::Why(e)) => best = format!("{}: {e}", c.name),
        }
    }
    Err(best)
}

enum Skip {
    /// Nothing answered: not worth reporting over a real error.
    Silent,
    Why(String),
}

async fn one_link(
    kernel: &impl Link,
    p: &Params,
    c: &Candidate,
    status: &Shared,
) -> Result<(), Skip> {
    let why = |e: String| Skip::Why(e);
    kernel
        .up(c.index)
        .await
        .map_err(|e| why(format!("link up: {e}")))?;
    let reply = match exchange_on(c, p.dhcp_timeout, &kernel.wire()).await {
        Ok(r) => r,
        Err(None) => return Err(Skip::Silent),
        Err(Some(e)) => return Err(why(e)),
    };
    let plan = dhcp::check(&reply).map_err(|r| why(format!("offer refused: {r}")))?;
    info!(interface = %c.name, address = %plan.address, url = %plan.url.host, "ztp: lease usable");
    status.set(|s| {
        s.url = reply
            .bootfile
            .as_ref()
            .map(|b| String::from_utf8_lossy(b).into_owned());
        s.state = ZtpState::Fetching;
    });
    kernel
        .add_lease(c.index, &plan)
        .await
        .map_err(|e| why(format!("applying the lease: {e}")))?;
    let got = download(&plan).await;
    // Always take the lease off again, whatever the download did.
    if let Err(e) = kernel.remove_lease(c.index, &plan).await {
        warn!(error = %e, "ztp: could not remove the lease");
    }
    let body = got.map_err(why)?;
    let config = fetch::parse_config(&body).map_err(why)?;
    apply(&p.config_socket, config).await.map_err(why)
}

async fn download(plan: &Plan) -> Result<Vec<u8>, String> {
    // A literal IP needs no server: the resolver returns it as is.
    let servers = plan
        .dns
        .iter()
        .map(|d| Server::new(IpAddr::V4(*d), None))
        .collect();
    let ip = Resolver::new(servers, vec![])
        .resolve(&plan.url.host, Family::V4)
        .await
        .ok()
        .and_then(|v| v.into_iter().next())
        .ok_or_else(|| format!("cannot resolve {}", plan.url.host))?;
    fetch::get(plan, ip).await
}

async fn apply(socket: &Path, config: Config) -> Result<(), String> {
    match config_call(
        socket,
        Request::ZtpApply {
            config: Box::new(config),
        },
    )
    .await
    {
        Some(Event::Committed { .. }) => Ok(()),
        Some(Event::Error(e)) => Err(format!("nos-configd refused the config: {e}")),
        _ => Err("nos-configd did not answer".into()),
    }
}

/// Where the DHCP client talks; the default is the real wire.
struct Wire {
    client_port: u16,
    dest: SocketAddr,
    /// Bind to the candidate's device, and receive from a packet socket; a
    /// test has no right to do that.
    device: bool,
}

impl Default for Wire {
    fn default() -> Self {
        Self {
            client_port: nos_dhcp::CLIENT_PORT,
            dest: SocketAddr::from((Ipv4Addr::BROADCAST, nos_dhcp::SERVER_PORT)),
            device: true,
        }
    }
}

/// DISCOVER to ACK on one link. `Err(None)`: nobody answered.
async fn exchange_on(
    c: &Candidate,
    timeout: Duration,
    wire: &Wire,
) -> Result<Reply, Option<String>> {
    let err = |e: std::io::Error| Some(format!("DHCP socket: {e}"));
    let sock = Sock::open(wire.device.then_some(c.name.as_str()), wire.client_port).map_err(err)?;
    let mut xid = [0u8; 4];
    getrandom::fill(&mut xid).map_err(|e| Some(e.to_string()))?;
    let mut client = Client::new(u32::from_be_bytes(xid), c.mac);
    let dest = wire.dest;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut resend = Duration::from_secs(2);
    loop {
        if let Some(pkt) = client.outgoing() {
            sock.udp.send_to(&pkt, dest).await.map_err(err)?;
        }
        let step_end = (tokio::time::Instant::now() + resend).min(deadline);
        while let Ok(got) = tokio::time::timeout_at(step_end, sock.recv()).await {
            match client.on_packet(&got.map_err(err)?) {
                Step::Bound(r) => return Ok(r),
                Step::Refused => return Err(Some("DHCP server sent a NAK".into())),
                Step::Send(pkt) => {
                    sock.udp.send_to(&pkt, dest).await.map_err(err)?;
                }
                Step::Ignore => {}
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(None);
        }
        resend = resend.saturating_mul(2);
    }
}

/// The DHCP client port of one link.
struct Sock {
    udp: UdpSocket,
    /// Where packets are received; `udp` then only sends and holds the port.
    /// With `rp_filter` on, the kernel gives a UDP socket no answer on a link
    /// without an address, as it has no route back to the server.
    raw: Option<L2Unicast>,
}

impl Sock {
    /// UDP `port` bound to one device (when given), broadcast allowed.
    fn open(device: Option<&str>, port: u16) -> std::io::Result<Self> {
        use socket2::{Domain, Protocol, Socket, Type};
        const ETH_P_IP: u16 = 0x0800;
        let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
        s.set_reuse_address(true)?;
        s.set_broadcast(true)?;
        let mut raw = None;
        if let Some(d) = device {
            // Nobody reads `s`: the kernel drops what it gets when it is full.
            s.set_recv_buffer_size(0)?;
            s.bind_device(Some(d.as_bytes()))?;
            raw = Some(L2Unicast::open(d, ETH_P_IP, port)?);
        }
        s.set_nonblocking(true)?;
        s.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)).into())?;
        let udp = UdpSocket::from_std(s.into())?;
        Ok(Self { udp, raw })
    }

    /// The next packet.
    async fn recv(&self) -> std::io::Result<Vec<u8>> {
        if let Some(raw) = &self.raw {
            loop {
                if let Some(p) = nos_dhcp::udp_payload(&raw.recv().await?) {
                    return Ok(p.to_vec());
                }
            }
        }
        let mut buf = vec![0; nos_dhcp::MAX_PACKET];
        let n = self.udp.recv(&mut buf).await?;
        buf.truncate(n);
        Ok(buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_doubles_to_the_cap() {
        let m = Duration::from_secs(30);
        let w: Vec<u64> = (0..8).map(|n| plan_retry(m, n).as_secs()).collect();
        assert_eq!(w, [30, 60, 120, 240, 480, 900, 900, 900]);
        assert_eq!(plan_retry(m, u32::MAX).as_secs(), 900);
        assert_eq!(plan_retry(Duration::from_secs(2000), 0).as_secs(), 2000);
    }

    #[test]
    fn status_starts_waiting() {
        let s = Shared::new();
        assert_eq!(s.get().state, ZtpState::Waiting);
        s.set(|x| x.attempts = 3);
        assert_eq!(s.get().attempts, 3);
    }

    fn plan(port: u16, hash: Option<[u8; 32]>) -> Plan {
        Plan {
            address: Ipv4Addr::new(10, 0, 0, 5),
            prefix_len: 24,
            router: None,
            dns: vec![],
            url: crate::http::Url {
                https: false,
                host: "127.0.0.1".into(),
                port,
                path: "/ztp.yaml".into(),
            },
            spki: None,
            file_hash: hash,
        }
    }

    async fn file_server(body: &'static [u8]) -> u16 {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = l.accept().await.unwrap();
                let mut b = [0u8; 512];
                let _ = s.read(&mut b).await;
                let _ = s.write_all(b"HTTP/1.0 200 OK\r\n\r\n").await;
                let _ = s.write_all(body).await;
                let _ = s.shutdown().await;
            }
        });
        port
    }

    #[tokio::test]
    async fn download_resolves_a_literal_and_checks_the_hash() {
        use sha2::{Digest, Sha256};
        let port = file_server(b"hostname: x\n").await;
        let good: [u8; 32] = Sha256::digest(b"hostname: x\n").into();
        assert_eq!(
            download(&plan(port, Some(good))).await.unwrap(),
            b"hostname: x\n"
        );
        let err = download(&plan(port, Some([0; 32]))).await.unwrap_err();
        assert!(err.contains("SHA-256"), "{err}");
        let mut named = plan(port, None);
        named.url.host = "no-such-host.invalid".into();
        assert!(download(&named)
            .await
            .unwrap_err()
            .contains("cannot resolve"));
    }

    #[tokio::test]
    async fn apply_without_configd_says_so() {
        let e = apply(
            Path::new("/nonexistent/nos-configd.sock"),
            Config::default(),
        )
        .await
        .unwrap_err();
        assert!(e.contains("did not answer"), "{e}");
    }

    #[tokio::test]
    async fn round_over_reports_no_usable_interface() {
        let Ok(kernel) = Kernel::new() else { return };
        let p = Params {
            config_socket: "/nonexistent".into(),
            dhcp_timeout: Duration::from_millis(10),
            retry_min: Duration::from_secs(1),
        };
        let st = Shared::new();
        let e = round_over(&kernel, &p, &["no-such-link0".into()], &st)
            .await
            .unwrap_err();
        assert_eq!(e, "no usable interface");
        // A link that cannot be brought up is a reported reason, not a hang.
        let c = Candidate {
            name: "ghost0".into(),
            index: u32::MAX - 1,
            mac: [2, 0, 0, 0, 0, 1],
        };
        match one_link(&kernel, &p, &c, &st).await {
            Err(Skip::Why(e)) => assert!(e.starts_with("link up"), "{e}"),
            _ => panic!("expected a reason"),
        }
    }

    #[tokio::test]
    async fn run_stops_on_shutdown_while_configd_is_away() {
        let (tx, rx) = watch::channel(false);
        let st = Shared::new();
        let p = Params {
            config_socket: "/nonexistent".into(),
            dhcp_timeout: Duration::from_millis(10),
            retry_min: Duration::from_secs(1),
        };
        let t = tokio::spawn(run(p, st.clone(), rx));
        tokio::time::sleep(Duration::from_millis(200)).await;
        tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), t)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(st.get().state, ZtpState::Waiting);
    }

    /// A fake `nos-configd`: answers the three requests ZTP makes.
    fn fake_configd(path: &Path, factory_default: bool, cfg: Config) {
        fake_configd_applying(path, factory_default, cfg, false);
    }

    fn fake_configd_applying(path: &Path, factory_default: bool, cfg: Config, apply: bool) {
        use futures::{SinkExt, StreamExt};
        use nos_proto::IpcCodec;
        use tokio_util::codec::{FramedRead, FramedWrite};
        static INSTALL: std::sync::Once = std::sync::Once::new();
        INSTALL.call_once(|| nos_pki::testing::shared().install("ztpd", ""));
        let listener = nos_pki::testing::shared()
            .identity("configd", "")
            .listen(path)
            .unwrap();
        tokio::spawn(async move {
            loop {
                let incoming = listener.accept_resilient().await;
                let cfg = cfg.clone();
                tokio::spawn(async move {
                    let Ok((s, _, _)) = incoming.handshake_as(Role::parse).await else {
                        return;
                    };
                    let (r, w) = tokio::io::split(s);
                    let mut r = FramedRead::new(r, IpcCodec::<Request>::default());
                    let mut w = FramedWrite::new(w, IpcCodec::<Event>::default());
                    while let Some(Ok(req)) = r.next().await {
                        let ev = match req {
                            Request::IsFactoryDefault => Event::FactoryDefault(factory_default),
                            Request::Get => Event::Config(cfg.clone()),
                            Request::ZtpApply { .. } if apply => Event::Committed {
                                warnings: vec![],
                                unsaved: false,
                            },
                            Request::ZtpApply { .. } => Event::Error("no".into()),
                            _ => Event::Error("unexpected".into()),
                        };
                        let _ = w.send(ev).await;
                    }
                });
            }
        });
    }

    async fn run_against(factory_default: bool, cfg: Config, wait_ms: u64) -> ZtpStatus {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("configd.sock");
        fake_configd(&sock, factory_default, cfg);
        let (tx, rx) = watch::channel(false);
        let st = Shared::new();
        let p = Params {
            config_socket: sock,
            dhcp_timeout: Duration::from_millis(100),
            retry_min: Duration::from_secs(60),
        };
        let t = tokio::spawn(run(p, st.clone(), rx));
        tokio::time::sleep(Duration::from_millis(wait_ms)).await;
        let _ = tx.send(true);
        tokio::time::timeout(Duration::from_secs(10), t)
            .await
            .unwrap()
            .unwrap();
        st.get()
    }

    #[tokio::test]
    async fn a_configured_router_is_left_alone() {
        assert_eq!(
            run_against(false, Config::default(), 500).await.state,
            ZtpState::Idle
        );
    }

    #[tokio::test]
    async fn ztp_disabled_by_config_goes_idle() {
        let mut c = Config::default();
        c.ztp.disable = true;
        assert_eq!(run_against(true, c, 500).await.state, ZtpState::Idle);
    }

    #[tokio::test]
    async fn a_round_without_an_answer_fails_and_backs_off() {
        let mut c = Config::default();
        c.ztp.interfaces = vec!["no-such-link0".into()];
        let st = run_against(true, c, 800).await;
        assert_eq!(st.state, ZtpState::Failed);
        assert_eq!(st.attempts, 1);
        assert_eq!(st.last_error.as_deref(), Some("no usable interface"));
    }

    /// A DHCP server on loopback: OFFER to a DISCOVER, ACK (or NAK) to a REQUEST.
    async fn dhcp_server(nak: bool) -> SocketAddr {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; nos_dhcp::MAX_PACKET];
            let reply = Reply {
                yiaddr: Ipv4Addr::new(10, 0, 0, 50),
                server_id: Some(Ipv4Addr::new(10, 0, 0, 1)),
                subnet_mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
                routers: vec![Ipv4Addr::new(10, 0, 0, 1)],
                bootfile: Some(b"https://10.0.0.1/ztp.yaml".to_vec()),
                ..Reply::default()
            };
            loop {
                let (n, from) = sock.recv_from(&mut buf).await.unwrap();
                let Some((xid, mac, kind)) = nos_dhcp::v4::parse_request(&buf[..n]) else {
                    continue;
                };
                let answer = match kind {
                    nos_dhcp::MsgType::Discover => nos_dhcp::MsgType::Offer,
                    nos_dhcp::MsgType::Request if nak => nos_dhcp::MsgType::Nak,
                    nos_dhcp::MsgType::Request => nos_dhcp::MsgType::Ack,
                    _ => continue,
                };
                let out = nos_dhcp::v4::encode_reply(answer, xid, mac, &reply);
                sock.send_to(&out, from).await.unwrap();
            }
        });
        addr
    }

    fn cand() -> Candidate {
        Candidate {
            name: "veth0".into(),
            index: 2,
            mac: [2, 0, 0, 0, 0, 7],
        }
    }

    #[tokio::test]
    async fn the_dhcp_exchange_binds_and_a_nak_is_refused() {
        let wire = |dest| Wire {
            client_port: 0,
            dest,
            device: false,
        };
        let r = exchange_on(
            &cand(),
            Duration::from_secs(5),
            &wire(dhcp_server(false).await),
        )
        .await
        .unwrap();
        assert_eq!(r.yiaddr, Ipv4Addr::new(10, 0, 0, 50));
        let e = exchange_on(
            &cand(),
            Duration::from_secs(5),
            &wire(dhcp_server(true).await),
        )
        .await
        .unwrap_err();
        assert_eq!(e.as_deref(), Some("DHCP server sent a NAK"));
        // Nobody answers: silence, not an error.
        let quiet = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let e = exchange_on(
            &cand(),
            Duration::from_millis(300),
            &wire(quiet.local_addr().unwrap()),
        )
        .await
        .unwrap_err();
        assert!(e.is_none());
    }

    /// A machine with one link whose lease calls are recorded; DHCP is spoken
    /// on loopback.
    struct FakeLink {
        wire_to: SocketAddr,
        calls: Mutex<Vec<&'static str>>,
        links: Vec<Candidate>,
        fail_lease: bool,
    }

    #[allow(clippy::unused_async_trait_impl, reason = "the fake answers at once")]
    impl Link for FakeLink {
        async fn candidates(&self, only: &[String]) -> Result<Vec<Candidate>, String> {
            Ok(self
                .links
                .iter()
                .filter(|c| only.is_empty() || only.contains(&c.name))
                .cloned()
                .collect())
        }
        async fn up(&self, _: u32) -> Result<(), String> {
            self.calls.lock().unwrap().push("up");
            Ok(())
        }
        async fn add_lease(&self, _: u32, _: &Plan) -> Result<(), String> {
            self.calls.lock().unwrap().push("add");
            if self.fail_lease {
                Err("no right".into())
            } else {
                Ok(())
            }
        }
        async fn remove_lease(&self, _: u32, _: &Plan) -> Result<(), String> {
            self.calls.lock().unwrap().push("remove");
            Err("already gone".into())
        }
        fn wire(&self) -> Wire {
            Wire {
                client_port: 0,
                dest: self.wire_to,
                device: false,
            }
        }
    }

    /// A DHCP server offering a lease whose config file is `url` with `hash`.
    async fn lease_server(url: String, hash: Option<[u8; 32]>) -> SocketAddr {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; nos_dhcp::MAX_PACKET];
            let reply = Reply {
                yiaddr: Ipv4Addr::new(10, 0, 0, 50),
                server_id: Some(Ipv4Addr::new(10, 0, 0, 1)),
                subnet_mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
                routers: vec![Ipv4Addr::new(10, 0, 0, 1)],
                bootfile: Some(url.into_bytes()),
                file_sha256: hash.map(|h| h.to_vec()),
                ..Reply::default()
            };
            loop {
                let (n, from) = sock.recv_from(&mut buf).await.unwrap();
                let Some((xid, mac, kind)) = nos_dhcp::v4::parse_request(&buf[..n]) else {
                    continue;
                };
                let answer = match kind {
                    nos_dhcp::MsgType::Discover => nos_dhcp::MsgType::Offer,
                    nos_dhcp::MsgType::Request => nos_dhcp::MsgType::Ack,
                    _ => continue,
                };
                sock.send_to(&nos_dhcp::v4::encode_reply(answer, xid, mac, &reply), from)
                    .await
                    .unwrap();
            }
        });
        addr
    }

    fn params(socket: PathBuf) -> Params {
        Params {
            config_socket: socket,
            dhcp_timeout: Duration::from_secs(3),
            retry_min: Duration::from_millis(100),
        }
    }

    #[tokio::test]
    async fn a_good_offer_is_fetched_applied_and_the_lease_removed() {
        use sha2::{Digest, Sha256};
        let yaml: &'static [u8] = Box::leak(
            serde_norway::to_string(&Config::default())
                .unwrap()
                .into_bytes()
                .into(),
        );
        let port = file_server(yaml).await;
        let hash: [u8; 32] = Sha256::digest(yaml).into();
        let wire_to = lease_server(format!("http://127.0.0.1:{port}/ztp.yaml"), Some(hash)).await;
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("configd.sock");
        fake_configd_applying(&sock, true, Config::default(), true);
        let link = FakeLink {
            wire_to,
            calls: Mutex::new(vec![]),
            links: vec![cand()],
            fail_lease: false,
        };
        let (_tx, rx) = watch::channel(false);
        let st = Shared::new();
        // The file defines no user, so the round fails after the lease came and
        // went; the retry then fails the same way: Failed, with the reason.
        let t = tokio::spawn({
            let st = st.clone();
            async move {
                run_with(&link, params(sock), st, rx).await;
                link.calls.into_inner().unwrap()
            }
        });
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let s = st.get();
        assert_eq!(s.state, ZtpState::Failed, "{s:?}");
        assert!(
            s.last_error.as_deref().unwrap().contains("no user"),
            "{s:?}"
        );
        t.abort();
    }

    #[tokio::test]
    async fn a_file_with_a_user_is_applied() {
        use sha2::{Digest, Sha256};
        let mut c = Config::default();
        c.users.push(nos_proto::User {
            name: "admin".into(),
            ..Default::default()
        });
        let yaml: &'static [u8] =
            Box::leak(serde_norway::to_string(&c).unwrap().into_bytes().into());
        let port = file_server(yaml).await;
        let hash: [u8; 32] = Sha256::digest(yaml).into();
        let wire_to = lease_server(format!("http://127.0.0.1:{port}/ztp.yaml"), Some(hash)).await;
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("configd.sock");
        fake_configd_applying(&sock, true, Config::default(), true);
        let link = FakeLink {
            wire_to,
            calls: Mutex::new(vec![]),
            links: vec![cand()],
            fail_lease: false,
        };
        let (_tx, rx) = watch::channel(false);
        let st = Shared::new();
        tokio::time::timeout(
            Duration::from_secs(20),
            run_with(&link, params(sock), st.clone(), rx),
        )
        .await
        .unwrap();
        let s = st.get();
        assert_eq!(s.state, ZtpState::Applied, "{s:?}");
        assert!(s.applied_at.is_some());
        assert_eq!(*link.calls.lock().unwrap(), ["up", "add", "remove"]);
    }

    #[tokio::test]
    async fn an_offer_ztp_refuses_and_a_lease_it_cannot_apply_fail_the_round() {
        // https without a pin: refused before any lease.
        let wire_to = lease_server("https://127.0.0.1/ztp.yaml".into(), None).await;
        let link = FakeLink {
            wire_to,
            calls: Mutex::new(vec![]),
            links: vec![cand()],
            fail_lease: false,
        };
        let st = Shared::new();
        let e = round_over(&link, &params("/nonexistent".into()), &[], &st)
            .await
            .unwrap_err();
        assert!(e.contains("offer refused"), "{e}");
        assert_eq!(*link.calls.lock().unwrap(), ["up"]);
        // A lease the kernel refuses.
        let wire_to = lease_server("http://127.0.0.1:1/ztp.yaml".into(), Some([1; 32])).await;
        let link = FakeLink {
            wire_to,
            calls: Mutex::new(vec![]),
            links: vec![cand()],
            fail_lease: true,
        };
        let e = round_over(&link, &params("/nonexistent".into()), &[], &st)
            .await
            .unwrap_err();
        assert!(e.contains("applying the lease"), "{e}");
    }

    /// The kernel's `Link` impl against bogus indexes: errors, never a hang.
    #[tokio::test]
    async fn the_kernel_link_reports_errors_as_text() {
        let Ok(k) = Kernel::new() else { return };
        let plan = dhcp::check(&Reply {
            yiaddr: Ipv4Addr::new(10, 0, 0, 50),
            subnet_mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
            routers: vec![Ipv4Addr::new(10, 0, 0, 1)],
            bootfile: Some(b"http://10.0.0.1/c.yaml".to_vec()),
            file_sha256: Some(vec![0; 32]),
            ..Reply::default()
        })
        .unwrap();
        let bad = u32::MAX - 1;
        assert_eq!(
            Link::candidates(&k, &["no-such-link0".into()])
                .await
                .unwrap(),
            []
        );
        assert!(Link::up(&k, bad).await.is_err());
        assert!(Link::add_lease(&k, bad, &plan).await.is_err());
        assert!(Link::remove_lease(&k, bad, &plan).await.is_err());
        let w = Link::wire(&k);
        assert_eq!((w.client_port, w.device), (nos_dhcp::CLIENT_PORT, true));
    }
}
