//! `nos-dns`: a stub DNS resolver with no NOS dependencies (#1773).
//!
//! Hand-encoded (no `getaddrinfo`, no `/etc/resolv.conf`, no subprocess): UDP
//! with EDNS0, TCP retry on truncation, a random ID and source port per query,
//! `SO_BINDTODEVICE` per server so a query leaves through a VRF. A small TTL
//! cache per `Resolver`.

pub mod codec;

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub use codec::DnsError;
use codec::{Answer, TYPE_A, TYPE_AAAA};

/// Per-attempt wait and attempts per server: fixed (YAGNI knobs).
const TIMEOUT: Duration = Duration::from_secs(2);
const ATTEMPTS: usize = 2;
const TTL_MIN: u32 = 5;
const TTL_MAX: u32 = 300;
const CACHE_MAX: usize = 256;

/// An address family wanted by the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Family {
    Any,
    V4,
    V6,
}

/// One upstream server; `vrf` is the device its sockets bind to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Server {
    pub addr: IpAddr,
    pub vrf: Option<String>,
    /// 53 unless a test says otherwise.
    pub port: u16,
}

impl Server {
    pub fn new(addr: IpAddr, vrf: Option<String>) -> Self {
        Self {
            addr,
            vrf,
            port: 53,
        }
    }
}

type Cache = HashMap<(String, Family), (Instant, Vec<IpAddr>)>;

pub struct Resolver {
    servers: Vec<Server>,
    search: Vec<String>,
    cache: Mutex<Cache>,
}

/// The names to try, in order: ndots=1 means a name with no dot gets each
/// search suffix first, then itself; a name with a dot or a trailing dot is
/// tried as is first, then with the suffixes (unless absolute).
pub fn candidates(name: &str, search: &[String]) -> Vec<String> {
    if name.ends_with('.') {
        return vec![name.to_string()];
    }
    let with: Vec<String> = search.iter().map(|s| format!("{name}.{s}")).collect();
    if name.contains('.') {
        std::iter::once(name.to_string()).chain(with).collect()
    } else {
        with.into_iter().chain([name.to_string()]).collect()
    }
}

/// Clamps a record TTL into the cache window.
pub fn clamp_ttl(ttl: u32) -> u32 {
    ttl.clamp(TTL_MIN, TTL_MAX)
}

fn rand16() -> u16 {
    let mut b = [0u8; 2];
    // ponytail: a failed getrandom leaves id 0; the checks on source address
    // and question still apply. Fine until the ID is the only defence.
    let _ = getrandom::getrandom(&mut b);
    u16::from_be_bytes(b)
}

impl Resolver {
    pub fn new(servers: Vec<Server>, search: Vec<String>) -> Self {
        Self {
            servers,
            search,
            cache: Mutex::default(),
        }
    }

    /// The addresses of `name`. A literal IP is returned without a query.
    /// Order: AAAA answers first, then A (no RFC 6724 sorting).
    pub async fn resolve(&self, name: &str, family: Family) -> Result<Vec<IpAddr>, DnsError> {
        if let Ok(ip) = name.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }
        if self.servers.is_empty() {
            return Err(DnsError::NoServer);
        }
        let mut last = DnsError::NxDomain;
        for cand in candidates(name, &self.search) {
            if let Some(hit) = self.cached(&cand, family) {
                return Ok(hit);
            }
            match self.lookup(&cand, family).await {
                Ok((addrs, ttl)) => {
                    self.store(&cand, family, &addrs, ttl);
                    return Ok(addrs);
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    fn cached(&self, name: &str, family: Family) -> Option<Vec<IpAddr>> {
        let c = self.cache.lock().ok()?;
        let (until, v) = c.get(&(name.to_string(), family))?;
        (*until > Instant::now()).then(|| v.clone())
    }

    fn store(&self, name: &str, family: Family, addrs: &[IpAddr], ttl: u32) {
        if let Ok(mut c) = self.cache.lock() {
            if c.len() >= CACHE_MAX {
                let now = Instant::now();
                c.retain(|_, (u, _)| *u > now);
                if c.len() >= CACHE_MAX {
                    c.clear();
                }
            }
            c.insert(
                (name.to_string(), family),
                (
                    Instant::now() + Duration::from_secs(u64::from(ttl)),
                    addrs.to_vec(),
                ),
            );
        }
    }

    async fn lookup(&self, name: &str, family: Family) -> Result<(Vec<IpAddr>, u32), DnsError> {
        let (a6, a4) = match family {
            Family::V4 => (None, Some(self.ask(name, TYPE_A).await)),
            Family::V6 => (Some(self.ask(name, TYPE_AAAA).await), None),
            Family::Any => {
                let (x, y) = tokio::join!(self.ask(name, TYPE_AAAA), self.ask(name, TYPE_A));
                (Some(x), Some(y))
            }
        };
        let mut addrs = Vec::new();
        let mut ttl = TTL_MAX;
        let mut err = DnsError::NoData;
        for r in [a6, a4].into_iter().flatten() {
            match r {
                Ok(a) => {
                    for (ip, t) in a.addrs {
                        ttl = ttl.min(clamp_ttl(t));
                        addrs.push(ip);
                    }
                }
                // NXDOMAIN of one type is final; keep the more telling error.
                Err(e) if err == DnsError::NoData || e == DnsError::NxDomain => err = e,
                Err(_) => {}
            }
        }
        if addrs.is_empty() {
            Err(err)
        } else {
            Ok((addrs, ttl))
        }
    }

    /// Servers in order, `ATTEMPTS` tries each; a definite answer (even an
    /// error rcode of NXDOMAIN) ends the walk, a timeout or SERVFAIL moves on.
    async fn ask(&self, name: &str, qtype: u16) -> Result<Answer, DnsError> {
        let mut last = DnsError::Timeout;
        for s in &self.servers {
            for _ in 0..ATTEMPTS {
                match exchange(s, name, qtype).await {
                    Ok(a) => return Ok(a),
                    Err(DnsError::NxDomain) => return Err(DnsError::NxDomain),
                    Err(e) => last = e,
                }
            }
        }
        Err(last)
    }
}

fn bind_socket(s: &Server, ty: socket2::Type) -> std::io::Result<socket2::Socket> {
    let domain = if s.addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let sock = socket2::Socket::new(domain, ty, None)?;
    if let Some(v) = &s.vrf {
        sock.bind_device(Some(v.as_bytes()))?;
    }
    sock.set_nonblocking(true)?;
    Ok(sock)
}

/// One query: UDP, then TCP when the answer is truncated.
async fn exchange(s: &Server, name: &str, qtype: u16) -> Result<Answer, DnsError> {
    let id = rand16();
    let q = codec::query(id, name, qtype)?;
    let to = SocketAddr::new(s.addr, s.port);
    let udp = async {
        let sock = bind_socket(s, socket2::Type::DGRAM)?;
        let any: SocketAddr = if s.addr.is_ipv4() {
            ([0, 0, 0, 0], 0).into()
        } else {
            ([0u16; 8], 0).into()
        };
        sock.bind(&any.into())?;
        sock.connect(&to.into())?; // only the queried server's replies arrive
        let sock = tokio::net::UdpSocket::from_std(sock.into())?;
        sock.send(&q).await?;
        let mut buf = vec![0u8; usize::from(codec::EDNS_PAYLOAD) + 64];
        loop {
            let n = sock.recv(&mut buf).await?;
            // A reply that does not match is ignored, the wait continues.
            match codec::parse(id, name, qtype, &buf[..n]) {
                Err(DnsError::Malformed) => {}
                other => return Ok::<_, std::io::Error>(other),
            }
        }
    };
    let r = tokio::time::timeout(TIMEOUT, udp)
        .await
        .map_err(|_| DnsError::Timeout)?
        .map_err(|_| DnsError::Timeout)?;
    match r {
        Ok(a) if a.truncated => tcp_exchange(s, to, id, name, qtype, &q).await,
        other => other,
    }
}

async fn tcp_exchange(
    s: &Server,
    to: SocketAddr,
    id: u16,
    name: &str,
    qtype: u16,
    q: &[u8],
) -> Result<Answer, DnsError> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let run = async {
        let sock = bind_socket(s, socket2::Type::STREAM)?;
        match sock.connect(&to.into()) {
            Ok(()) => {}
            Err(e) if e.raw_os_error() == Some(115) /* EINPROGRESS */ => {}
            Err(e) => return Err(e),
        }
        let mut st = tokio::net::TcpStream::from_std(sock.into())?;
        st.writable().await?; // connect finished
        if let Some(e) = st.take_error()? {
            return Err(e);
        }
        let mut msg = u16::try_from(q.len())
            .map_err(|_| std::io::ErrorKind::InvalidInput)?
            .to_be_bytes()
            .to_vec();
        msg.extend_from_slice(q);
        st.write_all(&msg).await?;
        let mut len = [0u8; 2];
        st.read_exact(&mut len).await?;
        let mut buf = vec![0u8; usize::from(u16::from_be_bytes(len))];
        st.read_exact(&mut buf).await?;
        Ok::<_, std::io::Error>(buf)
    };
    let buf = tokio::time::timeout(TIMEOUT, run)
        .await
        .map_err(|_| DnsError::Timeout)?
        .map_err(|_| DnsError::Timeout)?;
    codec::parse(id, name, qtype, &buf)
}

#[cfg(test)]
mod tests;
