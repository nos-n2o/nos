//! The NTP actor: poll every configured server, filter, select, discipline
//! the clock, keep the status `show ntp` prints. `Core` holds the decisions
//! (unit-tested with the `Noop` clock); `run` and `query` do the real
//! sockets (`nos-e2e ntp` is their test).

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nos_dns::Family;
use nos_proto::schema::{Host, NtpServer};
use nos_proto::{NtpServerStatus, NtpStatus, Role, WatchdogEvent, WatchdogRequest};
use rustls::pki_types::ServerName;
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::time::Instant;
use tracing::{error, info, warn};

use crate::clock::Clock;
use crate::discipline::{decide, needs_pki_refresh, Action};
use crate::ke::{self, Egress, Trust};
use crate::nts::{NtsError, Session};
use crate::packet::{measure, Header, PacketError, Sample, Ts, HEADER_LEN};
use crate::select::{select, Candidate, Filter};

const MAX_POLL_EXP: i8 = 10;
const BURST: u8 = 4;
const REPLY_TIMEOUT: Duration = Duration::from_secs(2);
/// Wait before retrying a failed NTS-KE (rate limit).
const KE_RETRY: Duration = Duration::from_secs(60);
const CONFIG_EVERY: Duration = Duration::from_secs(10);
const RESOLVE_EVERY: Duration = Duration::from_mins(5);

/// What the daemon needs to run.
pub struct Params {
    /// `nos-configd`'s socket.
    pub config_socket: PathBuf,
    /// `nos-watchdogd`'s broker socket.
    pub watchdog_socket: PathBuf,
    /// The clock to discipline.
    pub clock: Arc<dyn Clock>,
    /// Smallest poll exponent (6 = 64 s).
    pub min_poll_exp: i8,
    /// Seconds between the packets of the first burst.
    pub burst_secs: u64,
}

/// The status `show ntp` reads.
#[derive(Clone)]
pub struct Shared(Arc<Mutex<NtpStatus>>);

impl Shared {
    /// Not synchronised, no server.
    pub fn new(driver: &str) -> Self {
        Self(Arc::new(Mutex::new(NtpStatus {
            synchronized: false,
            clock_driver: driver.to_string(),
            last_step: None,
            last_slew: None,
            panic: None,
            servers: Vec::new(),
        })))
    }
    /// A copy.
    pub fn get(&self) -> NtpStatus {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
    fn put(&self, s: NtpStatus) {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = s;
    }
}

/// One server's state.
pub struct Srv {
    cfg: NtpServer,
    filter: Filter,
    poll_exp: i8,
    next: Instant,
    burst_left: u8,
    reach: u8,
    stopped: bool,
    fresh: bool,
    last_sync: Option<u64>,
    last_best: Option<Sample>,
    last_jitter: u64,
    last_error: Option<String>,
    nts: Option<Session>,
    ke_ok_at: Option<Instant>,
    addr: Option<(IpAddr, Instant)>,
    ntp_port: Option<u16>,
}

impl Srv {
    fn new(cfg: NtpServer, min_exp: i8) -> Srv {
        Srv {
            cfg,
            filter: Filter::default(),
            poll_exp: min_exp,
            next: Instant::now(),
            burst_left: BURST,
            reach: 0,
            stopped: false,
            fresh: false,
            last_sync: None,
            last_best: None,
            last_jitter: 0,
            last_error: None,
            nts: None,
            ke_ok_at: None,
            addr: None,
            ntp_port: None,
        }
    }

    /// A good sample at Unix second `now`.
    pub fn record(&mut self, s: Sample, now: u64) {
        self.filter.push(s);
        self.last_best = self.filter.best();
        self.last_jitter = self.filter.jitter_ns();
        self.reach = (self.reach << 1) | 1;
        self.fresh = true;
        self.last_sync = Some(now);
        self.last_error = None;
    }

    fn fail(&mut self, why: &str) {
        self.reach <<= 1;
        self.last_error = Some(why.to_string());
    }

    fn schedule(&mut self, min_exp: i8, burst: Duration) {
        let after = if self.burst_left > 0 {
            self.burst_left -= 1;
            burst
        } else {
            Duration::from_secs(1 << self.poll_exp.clamp(min_exp, MAX_POLL_EXP))
        };
        self.next = Instant::now() + after;
    }

    fn view(&self, selected: bool) -> NtpServerStatus {
        NtpServerStatus {
            name: self.cfg.name.clone(),
            reachable: self.reach != 0,
            selected,
            stratum: self.last_best.map(|b| b.stratum),
            offset_us: self.last_best.map(|b| b.offset_ns / 1000),
            delay_us: self.last_best.map(|b| (b.delay_ns / 1000).unsigned_abs()),
            jitter_us: self.last_best.map(|_| self.last_jitter / 1000),
            poll_secs: 1 << self.poll_exp,
            last_sync: self.last_sync,
            nts_cookies: self
                .cfg
                .nts
                .then(|| self.nts.as_ref().map_or(0, |n| n.cookies() as u32)),
            stopped: self.stopped,
            last_error: self.last_error.clone(),
        }
    }
}

/// What `Core::discipline` asks the caller to do after it.
#[derive(Debug, PartialEq, Eq)]
pub enum Notice {
    /// The clock stepped over a minute: tell the watchdog (Unix seconds).
    ClockStepped {
        /// Before.
        old: i64,
        /// After.
        new: i64,
    },
}

/// Servers plus the discipline state.
pub struct Core {
    /// Every configured server.
    pub servers: Vec<Srv>,
    synced: bool,
    last_step: Option<u64>,
    last_slew: Option<u64>,
    panic: Option<String>,
    selected: Option<usize>,
}

impl Core {
    /// Nothing configured.
    pub fn new() -> Core {
        Core {
            servers: Vec::new(),
            synced: false,
            last_step: None,
            last_slew: None,
            panic: None,
            selected: None,
        }
    }

    /// Keep the state of unchanged servers, drop removed ones, add new ones.
    pub fn reconfigure(&mut self, cfgs: &[NtpServer], min_exp: i8) {
        let mut old = std::mem::take(&mut self.servers);
        for c in cfgs {
            match old.iter().position(|s| s.cfg == *c) {
                Some(i) => self.servers.push(old.swap_remove(i)),
                None => self.servers.push(Srv::new(c.clone(), min_exp)),
            }
        }
        self.selected = None;
    }

    /// Select, then follow the policy once per new sample of the selected
    /// server. `now` is Unix seconds.
    pub fn discipline(&mut self, clock: &dyn Clock, now: u64) -> Vec<Notice> {
        let cands: Vec<Candidate> = self
            .servers
            .iter()
            .enumerate()
            .filter(|(_, s)| !s.stopped && s.reach != 0)
            .filter_map(|(id, s)| {
                s.last_best.map(|b| Candidate {
                    id,
                    offset_ns: b.offset_ns,
                    delay_ns: b.delay_ns,
                    prefer: s.cfg.prefer,
                })
            })
            .collect();
        let sel = select(&cands);
        self.selected = sel.selected;
        let mut notices = Vec::new();
        let Some(id) = sel.selected else {
            if self.servers.iter().all(|s| s.reach == 0) {
                self.synced = false;
            }
            return notices;
        };
        if !self.servers[id].fresh {
            return notices;
        }
        for s in &mut self.servers {
            s.fresh = false;
        }
        // The best sample of the selected server, not a stale one.
        let Some(best) = self.servers[id].last_best else {
            return notices;
        };
        let name = self.servers[id].cfg.name.clone();
        let offset = best.offset_ns;
        let first = !self.synced && self.last_step.is_none() && self.last_slew.is_none();
        match decide(offset, first) {
            Action::Slew(o) => {
                if let Err(e) = clock.slew(o) {
                    warn!(error = %e, "ntp slew failed");
                    return notices;
                }
                self.last_slew = Some(now);
                self.panic = None;
                self.synced = true;
                info!(server = %name, offset_us = o / 1000, "ntp synchronized");
            }
            Action::Step { offset_ns, warn } => {
                let before = clock.now_ns();
                if let Err(e) = clock.step(offset_ns) {
                    warn!(error = %e, "ntp step failed");
                    return notices;
                }
                self.last_step = Some(now);
                self.panic = None;
                self.synced = true;
                if warn {
                    warn!(server = %name, offset_ms = offset_ns / 1_000_000, "ntp step");
                } else {
                    info!(server = %name, offset_ms = offset_ns / 1_000_000, "ntp step");
                }
                info!(server = %name, "ntp synchronized");
                if needs_pki_refresh(offset_ns) {
                    let old = i64::try_from(before / 1_000_000_000).unwrap_or(0);
                    let new = i64::try_from((before + i128::from(offset_ns)) / 1_000_000_000)
                        .unwrap_or(0);
                    notices.push(Notice::ClockStepped { old, new });
                }
            }
            Action::Refuse => {
                let why = format!(
                    "offset {} s from {name} above the limit; clock unchanged",
                    offset / 1_000_000_000
                );
                error!(server = %name, offset_s = offset / 1_000_000_000, "ntp panic");
                self.panic = Some(why);
                // The refused sample must not linger as the best one.
                self.servers[id].filter.clear();
                return notices;
            }
        }
        // Offsets measured before the adjustment are stale.
        for s in &mut self.servers {
            s.filter.clear();
        }
        notices
    }

    /// The status for `show ntp`.
    pub fn status(&self, driver: &str) -> NtpStatus {
        NtpStatus {
            synchronized: self.synced,
            clock_driver: driver.to_string(),
            last_step: self.last_step,
            last_slew: self.last_slew,
            panic: self.panic.clone(),
            servers: self
                .servers
                .iter()
                .enumerate()
                .map(|(i, s)| s.view(self.selected == Some(i)))
                .collect(),
        }
    }
}

impl Default for Core {
    fn default() -> Self {
        Self::new()
    }
}

fn unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Runs until shutdown.
pub async fn run(p: Params, shared: Shared, mut shutdown: watch::Receiver<bool>) {
    let mut core = Core::new();
    let (mut cfg, mut resolver) = (None, None);
    let mut loaded = Instant::now() - CONFIG_EVERY;
    loop {
        if loaded.elapsed() >= CONFIG_EVERY {
            match nos_daemon::config::fetch_config(&p.config_socket).await {
                Ok(c) => {
                    resolver = Some(nos_daemon::dns::resolver(&p.watchdog_socket, &c.dns).await);
                    core.reconfigure(&c.ntp.servers, p.min_poll_exp);
                    cfg = Some(c);
                    loaded = Instant::now();
                }
                Err(e) => tracing::debug!(error = %e, "ntp: config fetch failed"),
            }
        }
        if let (Some(c), Some(r)) = (&cfg, &resolver) {
            let env = Env {
                watchdog: &p.watchdog_socket,
                resolver: r,
                source: c.ntp.source_address,
            };
            let due = Instant::now();
            let tasks = core
                .servers
                .iter_mut()
                .filter(|s| s.next <= due && !s.stopped)
                .map(|s| poll_one(s, &env, &*p.clock, p.min_poll_exp, p.burst_secs));
            futures::future::join_all(tasks).await;
            for n in core.discipline(&*p.clock, unix_secs()) {
                let Notice::ClockStepped { old, new } = n;
                notify_watchdog(&p.watchdog_socket, old, new).await;
            }
        }
        shared.put(core.status(p.clock.name()));
        tokio::select! {
            () = tokio::time::sleep(Duration::from_millis(500)) => {}
            _ = shutdown.changed() => return,
        }
    }
}

async fn notify_watchdog(socket: &Path, old: i64, new: i64) {
    let r: Option<WatchdogEvent> = nos_daemon::ipc::one_shot(
        socket,
        Role::Watchdog,
        WatchdogRequest::ClockStepped { old, new },
    )
    .await;
    if !matches!(r, Some(WatchdogEvent::Ok)) {
        warn!("ntp: watchdog did not take the clock step notice");
    }
}

struct Env<'a> {
    watchdog: &'a Path,
    resolver: &'a nos_dns::Resolver,
    source: Option<IpAddr>,
}

async fn poll_one(s: &mut Srv, env: &Env<'_>, clock: &dyn Clock, min_exp: i8, burst: u64) {
    match query(s, env, clock).await {
        Ok(sample) => s.record(sample, unix_secs()),
        Err(Fail::Kod(code)) => match code.as_str() {
            "DENY" | "RSTR" => {
                warn!(server = %s.cfg.name, code, "ntp server told us to stop");
                s.stopped = true;
                s.fail(&format!("kiss-o'-death {code}"));
            }
            "RATE" => {
                s.poll_exp = (s.poll_exp + 1).min(MAX_POLL_EXP);
                s.burst_left = 0;
                s.fail("kiss-o'-death RATE");
            }
            _ => s.fail(&format!("kiss-o'-death {code}")),
        },
        Err(Fail::Other(why)) => {
            if why.starts_with("nts") {
                warn!(server = %s.cfg.name, error = %why, "ntp nts failure");
            }
            s.fail(&why);
        }
    }
    s.schedule(min_exp, Duration::from_secs(burst));
}

enum Fail {
    Kod(String),
    Other(String),
}

impl<E: std::fmt::Display> From<E> for Fail {
    fn from(e: E) -> Fail {
        Fail::Other(e.to_string())
    }
}

fn trust_of(c: &NtpServer) -> Result<Trust, String> {
    Ok(match &c.tls {
        None => Trust::Roots,
        Some(t) => match (&t.ca, &t.fingerprint) {
            (Some(pem), _) => Trust::CaPem(pem.clone()),
            (_, Some(f)) => {
                Trust::Fingerprint(nos_proto::parse_fingerprint(f).ok_or("bad fingerprint")?)
            }
            _ => Trust::Roots,
        },
    })
}

async fn resolve(s: &mut Srv, env: &Env<'_>) -> Result<IpAddr, Fail> {
    if let Some((ip, at)) = s.addr
        && at.elapsed() < RESOLVE_EVERY
    {
        return Ok(ip);
    }
    let ips = nos_daemon::dns::resolve_host(env.resolver, &s.cfg.address, Family::Any).await?;
    let ip = *ips.first().ok_or("no address")?;
    s.addr = Some((ip, Instant::now()));
    Ok(ip)
}

async fn query(s: &mut Srv, env: &Env<'_>, clock: &dyn Clock) -> Result<Sample, Fail> {
    let ip = resolve(s, env).await?;
    let device = match &s.cfg.routing_table {
        Some(t) => Some(
            nos_daemon::vrf::vrf_device(env.watchdog, t)
                .await
                .ok_or("routing table has no VRF yet")?,
        ),
        None => None,
    };
    let egress = Egress {
        device,
        source: env.source,
    };
    if s.cfg.nts && s.nts.as_ref().is_none_or(|n| n.cookies() == 0) {
        if s.ke_ok_at.is_some_and(|t| t.elapsed() < KE_RETRY) {
            return Err(Fail::Other(
                "nts: waiting before the next key exchange".into(),
            ));
        }
        s.ke_ok_at = Some(Instant::now());
        let name: ServerName<'static> = match &s.cfg.address {
            Host::Name(n) => {
                ServerName::try_from(n.clone()).map_err(|e| format!("nts: bad name: {e}"))?
            }
            Host::Ip(i) => ServerName::IpAddress((*i).into()),
        };
        let ke_addr = SocketAddr::new(ip, ke::KE_PORT);
        let out = ke::run(ke_addr, name, &trust_of(&s.cfg)?, &egress)
            .await
            .map_err(|e| format!("nts-ke: {e}"))?;
        s.ntp_port = out.response.port;
        s.nts = Some(Session::new(
            out.keys.c2s,
            out.keys.s2c,
            out.response.cookies,
        ));
    }
    let port = s
        .cfg
        .port
        .or(if s.cfg.nts { s.ntp_port } else { None })
        .unwrap_or(nos_proto::schema::ntp::NTP_PORT_DEFAULT);
    let sock = udp_socket(SocketAddr::new(ip, port), &egress)?;
    let mut t1 = Ts::from_unix_nanos(clock.now_ns());
    let mut r = [0u8; 2];
    getrandom::getrandom(&mut r).map_err(|e| e.to_string())?;
    t1.0 = (t1.0 & !0xFFFF) | u64::from(u16::from_be_bytes(r));
    let header = Header::client(t1, s.poll_exp);
    let (packet, pending) = match s.nts.as_mut() {
        Some(n) if s.cfg.nts => {
            let (p, pend) = n.build_request(&header).map_err(|e| format!("nts: {e}"))?;
            (p, Some(pend))
        }
        _ => (header.encode().to_vec(), None),
    };
    sock.send(&packet).await?;
    let mut buf = [0u8; 1500];
    let n = tokio::time::timeout(REPLY_TIMEOUT, sock.recv(&mut buf))
        .await
        .map_err(|_| "no reply")??;
    let t4 = clock.now_ns();
    let reply = &buf[..n];
    let hdr = Header::decode(reply).map_err(|e| e.to_string())?;
    if let (Some(p), Some(nts)) = (&pending, s.nts.as_mut())
        && let Err(e) = nts.check_response(reply, p)
    {
        if e == NtsError::Auth {
            // Cookies may be stale: run NTS-KE again on the next poll.
            s.nts = None;
        }
        return Err(Fail::Other(format!("nts: {e}")));
    }
    debug_assert!(n >= HEADER_LEN);
    match measure(&hdr, t1, t4, 1000) {
        Ok(sample) => Ok(sample),
        Err(PacketError::Kod(c)) => Err(Fail::Kod(c)),
        Err(e) => Err(Fail::Other(e.to_string())),
    }
}

fn udp_socket(peer: SocketAddr, egress: &Egress) -> Result<UdpSocket, Fail> {
    use socket2::{Domain, Protocol, Socket, Type};
    let sock = Socket::new(Domain::for_address(peer), Type::DGRAM, Some(Protocol::UDP))?;
    if let Some(d) = &egress.device {
        sock.bind_device(Some(d.as_bytes()))?;
    }
    let local = egress.source.unwrap_or(if peer.is_ipv4() {
        IpAddr::from([0, 0, 0, 0])
    } else {
        IpAddr::from([0u16; 8])
    });
    sock.bind(&SocketAddr::new(local, 0).into())?;
    sock.connect(&peer.into())?;
    sock.set_nonblocking(true)?;
    Ok(UdpSocket::from_std(sock.into())?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::Noop;

    fn cfg(name: &str, prefer: bool) -> NtpServer {
        NtpServer {
            name: name.into(),
            address: "192.0.2.1".parse().unwrap(),
            prefer,
            ..NtpServer::default()
        }
    }

    fn sample(off_ms: i64) -> Sample {
        Sample {
            offset_ns: off_ms * 1_000_000,
            delay_ns: 10_000_000,
            stratum: 2,
        }
    }

    fn core_with(n: usize) -> Core {
        let mut c = Core::new();
        let cfgs: Vec<_> = (0..n).map(|i| cfg(&format!("s{i}"), false)).collect();
        c.reconfigure(&cfgs, 6);
        c
    }

    #[tokio::test]
    async fn first_sync_steps_an_hour_then_slews_and_refuses() {
        let clock = Noop::default();
        let mut c = core_with(1);
        c.servers[0].record(sample(3_600_000), 1);
        let n = c.discipline(&clock, 10);
        assert_eq!(
            clock.calls.lock().unwrap().last().copied(),
            Some(("step", 3_600_000_000_000))
        );
        assert!(matches!(n[..], [Notice::ClockStepped { .. }]));
        assert!(c.status("noop").synchronized);
        // Later: 2000 s is refused, the clock is untouched.
        c.servers[0].record(sample(2_000_000), 2);
        assert_eq!(c.discipline(&clock, 20), vec![]);
        assert_eq!(clock.calls.lock().unwrap().len(), 1);
        assert!(c.status("noop").panic.is_some());
        // 50 ms slews and clears the panic.
        c.servers[0].record(sample(50), 3);
        c.discipline(&clock, 30);
        assert_eq!(
            clock.calls.lock().unwrap().last().copied(),
            Some(("slew", 50_000_000))
        );
        assert!(c.status("noop").panic.is_none());
    }

    #[tokio::test]
    async fn a_falseticker_is_not_selected() {
        let clock = Noop::default();
        let mut c = core_with(3);
        c.servers[0].record(sample(1), 1);
        c.servers[1].record(sample(10_000), 1);
        c.servers[2].record(sample(2), 1);
        c.discipline(&clock, 5);
        let st = c.status("noop");
        assert!(!st.servers[1].selected);
        assert_eq!(st.servers.iter().filter(|s| s.selected).count(), 1);
    }

    #[tokio::test]
    async fn reconfigure_keeps_unchanged_servers() {
        let mut c = core_with(2);
        c.servers[0].record(sample(1), 1);
        c.reconfigure(&[cfg("s0", false), cfg("new", false)], 6);
        assert_eq!(c.servers.len(), 2);
        assert!(c.servers[0].last_sync.is_some());
        assert!(c.servers[1].last_sync.is_none());
        c.reconfigure(&[], 6);
        assert_eq!(c.status("noop").servers, vec![]);
    }

    /// A real UDP exchange on loopback: `query` against a tiny server.
    #[tokio::test]
    async fn plain_query_over_loopback() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let (n, from) = server.recv_from(&mut buf).await.unwrap();
            let req = Header::decode(&buf[..n]).unwrap();
            let now = Ts::from_unix_nanos(Noop::default().now_ns() + 2_000_000_000);
            let reply = Header {
                li: 0,
                vn: 4,
                mode: 4,
                stratum: 2,
                origin: req.transmit,
                receive: now,
                transmit: now,
                ..Header::default()
            };
            server.send_to(&reply.encode(), from).await.unwrap();
        });
        let clock = Noop::default();
        let mut c = cfg("lo", false);
        c.address = "127.0.0.1".parse().unwrap();
        c.port = Some(port);
        let mut s = Srv::new(c, 6);
        let resolver = nos_dns::Resolver::new(vec![], vec![]);
        let env = Env {
            watchdog: Path::new("/nonexistent"),
            resolver: &resolver,
            source: None,
        };
        poll_one(&mut s, &env, &clock, 6, 1).await;
        assert_eq!(s.last_error, None);
        let off = s.last_best.unwrap().offset_ns;
        assert!((off - 2_000_000_000).abs() < 500_000_000, "{off}");
        assert!(s.view(false).reachable);
        // No answer: the next poll fails and the reach register shifts.
        s.stopped = false;
        s.cfg.port = Some(port); // the server task is gone
        poll_one(&mut s, &env, &clock, 6, 1).await;
        assert!(s.last_error.is_some());
    }

    fn env_for<'a>(r: &'a nos_dns::Resolver) -> Env<'a> {
        Env {
            watchdog: Path::new("/nonexistent"),
            resolver: r,
            source: None,
        }
    }

    /// A one-shot server answering with a Kiss-o'-Death `code`.
    async fn kod_server(code: &'static str) -> u16 {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let (n, from) = server.recv_from(&mut buf).await.unwrap();
            let req = Header::decode(&buf[..n]).unwrap();
            let mut ref_id = [0u8; 4];
            ref_id[..code.len()].copy_from_slice(code.as_bytes());
            let reply = Header {
                vn: 4,
                mode: 4,
                stratum: 0,
                ref_id,
                origin: req.transmit,
                ..Header::default()
            };
            server.send_to(&reply.encode(), from).await.unwrap();
        });
        port
    }

    #[tokio::test]
    async fn kiss_of_death_codes_stop_slow_or_note() {
        let clock = Noop::default();
        let resolver = nos_dns::Resolver::new(vec![], vec![]);
        for code in ["DENY", "RATE", "XYZW"] {
            let mut c = cfg("lo", false);
            c.address = "127.0.0.1".parse().unwrap();
            c.port = Some(kod_server(code).await);
            let mut s = Srv::new(c, 6);
            poll_one(&mut s, &env_for(&resolver), &clock, 6, 1).await;
            assert!(s.last_error.as_deref().unwrap().contains(code));
            match code {
                "DENY" => assert!(s.stopped),
                "RATE" => assert_eq!((s.poll_exp, s.burst_left), (7, 0)),
                _ => assert!(!s.stopped && s.poll_exp == 6),
            }
        }
    }

    #[test]
    fn trust_choice() {
        use nos_proto::schema::NtpTls;
        let mut c = cfg("t", false);
        assert_eq!(trust_of(&c).unwrap(), Trust::Roots);
        c.tls = Some(NtpTls::default());
        assert_eq!(trust_of(&c).unwrap(), Trust::Roots);
        c.tls = Some(NtpTls {
            ca: Some("PEM".into()),
            ..NtpTls::default()
        });
        assert_eq!(trust_of(&c).unwrap(), Trust::CaPem("PEM".into()));
        c.tls = Some(NtpTls {
            fingerprint: Some(format!("SHA-256:{}", vec!["ab"; 32].join(":"))),
            ..NtpTls::default()
        });
        assert_eq!(trust_of(&c).unwrap(), Trust::Fingerprint([0xab; 32]));
        c.tls = Some(NtpTls {
            fingerprint: Some("nonsense".into()),
            ..NtpTls::default()
        });
        assert!(trust_of(&c).is_err());
    }

    #[tokio::test]
    async fn query_failures_are_reasons() {
        let clock = Noop::default();
        let resolver = nos_dns::Resolver::new(vec![], vec![]);
        let env = env_for(&resolver);
        // A name nobody serves.
        let mut c = cfg("n", false);
        c.address = "no-such-host.invalid".parse().unwrap();
        let mut s = Srv::new(c.clone(), 6);
        assert!(query(&mut s, &env, &clock).await.is_err());
        // A routing table with no VRF.
        c.address = "127.0.0.1".parse().unwrap();
        c.routing_table = Some("red".into());
        let mut s = Srv::new(c.clone(), 6);
        assert!(
            matches!(query(&mut s, &env, &clock).await, Err(Fail::Other(m)) if m.contains("VRF"))
        );
        // NTS: key exchange refused (nothing on the NTS-KE port), then the rate limit.
        c.routing_table = None;
        c.nts = true;
        let mut s = Srv::new(c, 6);
        let first = query(&mut s, &env, &clock).await;
        assert!(matches!(first, Err(Fail::Other(m)) if m.starts_with("nts-ke")));
        let second = query(&mut s, &env, &clock).await;
        assert!(matches!(second, Err(Fail::Other(m)) if m.contains("waiting")));
        assert!(s.addr.is_some());
    }

    #[test]
    fn udp_sockets_for_both_families() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            assert!(udp_socket("127.0.0.1:9".parse().unwrap(), &Egress::default()).is_ok());
            // IPv6 may be absent in the sandbox: either answer is fine, no panic.
            let _ = udp_socket("[::1]:9".parse().unwrap(), &Egress::default());
            assert!(udp_socket(
                "127.0.0.1:9".parse().unwrap(),
                &Egress {
                    device: Some("no-such-dev0".into()),
                    source: None
                }
            )
            .is_err());
        });
    }

    #[tokio::test]
    async fn run_polls_nothing_without_configd_and_stops() {
        let (tx, rx) = watch::channel(false);
        let shared = Shared::new("noop");
        let p = Params {
            config_socket: "/nonexistent/c".into(),
            watchdog_socket: "/nonexistent/w".into(),
            clock: Arc::new(Noop::default()),
            min_poll_exp: 6,
            burst_secs: 1,
        };
        let t = tokio::spawn(run(p, shared.clone(), rx));
        tokio::time::sleep(Duration::from_millis(700)).await;
        tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), t)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(shared.get().clock_driver, "noop");
        assert!(!shared.get().synchronized);
        notify_watchdog(Path::new("/nonexistent/w"), 1, 2).await;
    }

    fn fake<Req, Ev>(role: &str, path: &Path, handler: impl Fn(Req) -> Ev + Send + Sync + 'static)
    where
        Req: serde::de::DeserializeOwned + Send + 'static,
        Ev: serde::Serialize + Send + 'static,
    {
        use futures::{SinkExt, StreamExt};
        use nos_proto::IpcCodec;
        use tokio_util::codec::{FramedRead, FramedWrite};
        let listener = nos_pki::testing::shared()
            .identity(role, "")
            .listen(path)
            .unwrap();
        let handler = Arc::new(handler);
        tokio::spawn(async move {
            loop {
                let incoming = listener.accept_resilient().await;
                let handler = handler.clone();
                tokio::spawn(async move {
                    let Ok((s, _, _)) = incoming.handshake_as(Role::parse).await else {
                        return;
                    };
                    let (r, w) = tokio::io::split(s);
                    let mut r = FramedRead::new(r, IpcCodec::<Req>::default());
                    let mut w = FramedWrite::new(w, IpcCodec::<Ev>::default());
                    while let Some(Ok(req)) = r.next().await {
                        if w.send(handler(req)).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
    }

    /// The run loop against a fake `nos-configd`, a fake watchdog and a UDP
    /// server that is two hours ahead: the first sync steps, tells the
    /// watchdog, and `show ntp` says synchronized.
    #[tokio::test]
    async fn the_loop_syncs_from_a_server_and_reports_the_step() {
        use nos_proto::{Event, Request};
        nos_pki::testing::shared().install("ntpd", "");
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 64];
            loop {
                let (n, from) = server.recv_from(&mut buf).await.unwrap();
                let req = Header::decode(&buf[..n]).unwrap();
                let now = Ts::from_unix_nanos(Noop::default().now_ns() + 7_200_000_000_000);
                let reply = Header {
                    vn: 4,
                    mode: 4,
                    stratum: 2,
                    origin: req.transmit,
                    receive: now,
                    transmit: now,
                    ..Header::default()
                };
                server.send_to(&reply.encode(), from).await.unwrap();
            }
        });
        let mut config = nos_proto::Config::default();
        let mut srv = cfg("lo", false);
        srv.address = "127.0.0.1".parse().unwrap();
        srv.port = Some(port);
        config.ntp.servers = vec![srv];
        let tmp = tempfile::tempdir().unwrap();
        let (cs, wd) = (tmp.path().join("cs"), tmp.path().join("wd"));
        fake("configd", &cs, move |r: Request| match r {
            Request::Get => Event::Config(config.clone().into()),
            _ => Event::Error("unexpected".into()),
        });
        let stepped = Arc::new(Mutex::new(Vec::new()));
        let seen = stepped.clone();
        fake("watchdog", &wd, move |r: WatchdogRequest| {
            if let WatchdogRequest::ClockStepped { old, new } = r {
                seen.lock().unwrap().push((old, new));
                WatchdogEvent::Ok
            } else {
                WatchdogEvent::NotAvailable
            }
        });
        let clock = Arc::new(Noop::default());
        let (tx, rx) = watch::channel(false);
        let shared = Shared::new("noop");
        let p = Params {
            config_socket: cs,
            watchdog_socket: wd,
            clock: clock.clone(),
            min_poll_exp: 6,
            burst_secs: 1,
        };
        let t = tokio::spawn(run(p, shared.clone(), rx));
        for _ in 0..40 {
            if shared.get().synchronized {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        assert!(shared.get().synchronized, "{:?}", shared.get());
        assert_eq!(clock.calls.lock().unwrap()[0].0, "step");
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(stepped.lock().unwrap().len(), 1);
        tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), t)
            .await
            .unwrap()
            .unwrap();
    }
}
