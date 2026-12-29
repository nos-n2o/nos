//! The RPKI-to-Router protocol: the PDU codec and the router side of the
//! session. Version 2 (draft-ietf-sidrops-8210bis-32, with ASPA), then RFC
//! 8210 (version 1) and RFC 6810 (version 0) as fallbacks.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use futures::{SinkExt, StreamExt};
use ipnet::IpNet;
use nos_proto::{RpkiCache, RpkiSessionState, RpkiTls};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::{sleep, sleep_until, timeout, Instant};
use tokio_util::codec::{Decoder, Encoder, FramedRead, FramedWrite};
use tokio_util::either::Either;
use tracing::{info, warn};

use super::aspa::AspaTable;
use super::vrp::{Vrp, VrpTable};
use super::{RpkiData, SharedStatus};
use crate::session::ResolvedAuth;
use crate::tcp;

const SERIAL_NOTIFY: u8 = 0;
const SERIAL_QUERY: u8 = 1;
const RESET_QUERY: u8 = 2;
const CACHE_RESPONSE: u8 = 3;
const IPV4_PREFIX: u8 = 4;
const IPV6_PREFIX: u8 = 6;
const END_OF_DATA: u8 = 7;
const CACHE_RESET: u8 = 8;
const ROUTER_KEY: u8 = 9;
const ERROR_REPORT: u8 = 10;
const ASPA: u8 = 11;

/// Error Report codes (8210bis §13): a PDU this side can't parse.
pub const ERR_CORRUPT_DATA: u16 = 0;
/// The cache has no data yet.
pub const ERR_NO_DATA: u16 = 2;
/// The receiver does not speak the version of the query.
pub const ERR_UNSUPPORTED_VERSION: u16 = 4;
const ERR_UNSUPPORTED_PDU: u16 = 5;
const ERR_UNEXPECTED_VERSION: u16 = 8;
const ERR_ASPA_PROVIDERS: u16 = 9;
const ERR_TRANSPORT: u16 = 10;
const ERR_CACHE_RESTART: u16 = 12;

/// The highest version this router speaks.
pub const VERSION: u8 = 2;

/// 8210bis §5.1: no PDU is longer.
const MAX_PDU: usize = 65_535;

/// How much of a refused PDU an Error Report quotes.
const QUOTE_MAX: usize = 1024;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// A last Error Report may not hold the client on a cache that reads nothing.
const REPORT_TIMEOUT: Duration = Duration::from_secs(5);

/// The least time a query gets, whatever retry interval the cache sent: a
/// full table does not arrive in a few seconds.
const STALL_MIN: Duration = Duration::from_secs(60);

/// RFC 8210 §6 timing parameters, in seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Intervals {
    pub refresh: u32,
    pub retry: u32,
    pub expire: u32,
}

/// RFC 8210 §6's defaults, also used for a version 0 cache, which sends none.
impl Default for Intervals {
    fn default() -> Self {
        Self {
            refresh: 3600,
            retry: 600,
            expire: 7200,
        }
    }
}

impl Intervals {
    /// Clamped to RFC 8210 §6's maxima. The minima are not enforced (a 600s
    /// expire floor would make every lab test wait ten minutes); only 0 is
    /// raised to 1.
    fn clamped(self) -> Self {
        Self {
            refresh: self.refresh.clamp(1, 86_400),
            retry: self.retry.clamp(1, 7_200),
            expire: self.expire.clamp(1, 172_800),
        }
    }
}

fn secs(s: u32) -> Duration {
    Duration::from_secs(u64::from(s))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pdu {
    SerialNotify {
        session: u16,
        serial: u32,
    },
    SerialQuery {
        session: u16,
        serial: u32,
    },
    ResetQuery,
    CacheResponse {
        session: u16,
    },
    /// IPv4 or IPv6 Prefix PDU; `announce` is flags bit 0.
    Prefix {
        announce: bool,
        vrp: Vrp,
    },
    /// `intervals` is `Some` from version 1 on.
    EndOfData {
        session: u16,
        serial: u32,
        intervals: Option<Intervals>,
    },
    CacheReset,
    /// ASPA record (version 2): `providers` replaces the whole list of
    /// `customer`; empty in a withdrawal.
    Aspa {
        announce: bool,
        customer: u32,
        providers: Arc<[u32]>,
    },
    /// `BGPsec` router key (version 1): parsed only to be skipped.
    RouterKey,
    ErrorReport {
        code: u16,
        pdu: Bytes,
        text: String,
    },
}

/// One decoded PDU and the version in its header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub version: u8,
    pub pdu: Pdu,
}

/// Encodes with `version`; decodes any version, reporting it per frame.
#[derive(Debug, Clone, Copy)]
pub struct RtrCodec {
    pub version: u8,
}

fn corrupt(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("rtr: {what}"))
}

/// Why nothing more can be read from a cache.
#[derive(Debug)]
pub enum RtrError {
    /// The transport failed.
    Io(io::Error),
    /// A PDU this router refuses.
    Pdu(Refused),
}

/// A refused PDU: the Error Report to answer it with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub code: u16,
    pub why: &'static str,
    /// The start of the PDU, quoted in the report.
    pub pdu: Bytes,
}

impl Refused {
    /// An Error Report is never answered with another one (8210bis §5.8).
    fn is_error_report(&self) -> bool {
        self.pdu.get(1) == Some(&ERROR_REPORT)
    }
}

impl From<io::Error> for RtrError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl Decoder for RtrCodec {
    type Item = Frame;
    type Error = RtrError;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Frame>, RtrError> {
        if src.len() < 8 {
            return Ok(None);
        }
        let len = u32::from_be_bytes([src[4], src[5], src[6], src[7]]) as usize;
        if !(8..=MAX_PDU).contains(&len) {
            return Err(RtrError::Pdu(Refused {
                code: ERR_CORRUPT_DATA,
                why: "bad pdu length",
                pdu: Bytes::copy_from_slice(&src[..8]),
            }));
        }
        if src.len() < len {
            src.reserve(len - src.len());
            return Ok(None);
        }
        let mut b = src.split_to(len).freeze();
        let quote = b.slice(..len.min(QUOTE_MAX));
        let version = b.get_u8();
        let ty = b.get_u8();
        let field = b.get_u16();
        b.advance(4);
        match parse(version, ty, field, b) {
            Ok(pdu) => Ok(Some(Frame { version, pdu })),
            Err((code, why)) => Err(RtrError::Pdu(Refused {
                code,
                why,
                pdu: quote,
            })),
        }
    }
}

/// The provider list rules of an announcement (8210bis §5.12).
fn providers(customer: u32, list: &[u32]) -> Result<(), &'static str> {
    if list.is_empty() {
        return Err("aspa without a provider");
    }
    if !list.is_sorted_by(|a, b| a < b) {
        return Err("aspa providers not in increasing order");
    }
    if list.len() > 1 && list[0] == 0 {
        return Err("aspa with AS0 next to other providers");
    }
    if list.binary_search(&customer).is_ok() {
        return Err("aspa customer in its own provider list");
    }
    Ok(())
}

fn parse(version: u8, ty: u8, field: u16, mut b: Bytes) -> Result<Pdu, (u16, &'static str)> {
    let corrupt = |why: &'static str| (ERR_CORRUPT_DATA, why);
    let need = |b: &Bytes, n: usize| {
        if b.remaining() < n {
            Err(corrupt("truncated pdu"))
        } else {
            Ok(())
        }
    };
    Ok(match ty {
        SERIAL_NOTIFY | SERIAL_QUERY => {
            need(&b, 4)?;
            let serial = b.get_u32();
            if ty == SERIAL_NOTIFY {
                Pdu::SerialNotify {
                    session: field,
                    serial,
                }
            } else {
                Pdu::SerialQuery {
                    session: field,
                    serial,
                }
            }
        }
        RESET_QUERY => Pdu::ResetQuery,
        CACHE_RESPONSE => Pdu::CacheResponse { session: field },
        IPV4_PREFIX | IPV6_PREFIX => {
            let alen = if ty == IPV4_PREFIX { 4 } else { 16 };
            need(&b, 8 + alen)?;
            let flags = b.get_u8();
            let plen = b.get_u8();
            let max_len = b.get_u8();
            b.advance(1);
            let addr = if ty == IPV4_PREFIX {
                IpAddr::V4(Ipv4Addr::from(b.get_u32()))
            } else {
                IpAddr::V6(Ipv6Addr::from(b.get_u128()))
            };
            let asn = b.get_u32();
            let sent = IpNet::new(addr, plen).map_err(|_| corrupt("bad prefix length"))?;
            let prefix = sent.trunc();
            if version >= 2 && sent != prefix {
                return Err(corrupt("bits set after the prefix length"));
            }
            if max_len < plen || max_len > prefix.max_prefix_len() {
                return Err(corrupt("bad max length"));
            }
            Pdu::Prefix {
                announce: flags & 1 == 1,
                vrp: Vrp {
                    prefix,
                    max_len,
                    asn,
                },
            }
        }
        END_OF_DATA => {
            need(&b, 4)?;
            let serial = b.get_u32();
            let intervals = if version >= 1 {
                need(&b, 12)?;
                Some(Intervals {
                    refresh: b.get_u32(),
                    retry: b.get_u32(),
                    expire: b.get_u32(),
                })
            } else {
                None
            };
            Pdu::EndOfData {
                session: field,
                serial,
                intervals,
            }
        }
        CACHE_RESET => Pdu::CacheReset,
        ASPA if version >= 2 => {
            need(&b, 4)?;
            // The flags are the octet after the type.
            let announce = field >> 8 & 1 == 1;
            let customer = b.get_u32();
            if !b.remaining().is_multiple_of(4) || !announce && b.has_remaining() {
                return Err(corrupt("bad aspa length"));
            }
            let list: Vec<u32> = b.chunks_exact(4).map(|mut c| c.get_u32()).collect();
            if announce {
                providers(customer, &list).map_err(|why| (ERR_ASPA_PROVIDERS, why))?;
            }
            Pdu::Aspa {
                announce,
                customer,
                providers: list.into(),
            }
        }
        ROUTER_KEY => Pdu::RouterKey,
        ERROR_REPORT => {
            need(&b, 4)?;
            let n = b.get_u32() as usize;
            need(&b, n)?;
            let pdu = b.split_to(n);
            need(&b, 4)?;
            let t = b.get_u32() as usize;
            need(&b, t)?;
            let text = String::from_utf8_lossy(&b.split_to(t)).into_owned();
            Pdu::ErrorReport {
                code: field,
                pdu,
                text,
            }
        }
        _ => return Err((ERR_UNSUPPORTED_PDU, "unsupported pdu type")),
    })
}

impl Encoder<Pdu> for RtrCodec {
    type Error = io::Error;

    fn encode(&mut self, pdu: Pdu, dst: &mut BytesMut) -> io::Result<()> {
        let mut body = BytesMut::new();
        let (ty, field) = match pdu {
            Pdu::SerialNotify { session, serial } => {
                body.put_u32(serial);
                (SERIAL_NOTIFY, session)
            }
            Pdu::SerialQuery { session, serial } => {
                body.put_u32(serial);
                (SERIAL_QUERY, session)
            }
            Pdu::ResetQuery => (RESET_QUERY, 0),
            Pdu::CacheResponse { session } => (CACHE_RESPONSE, session),
            Pdu::Prefix { announce, vrp } => {
                body.put_u8(u8::from(announce));
                body.put_u8(vrp.prefix.prefix_len());
                body.put_u8(vrp.max_len);
                body.put_u8(0);
                let ty = match vrp.prefix.addr() {
                    IpAddr::V4(a) => {
                        body.put_slice(&a.octets());
                        IPV4_PREFIX
                    }
                    IpAddr::V6(a) => {
                        body.put_slice(&a.octets());
                        IPV6_PREFIX
                    }
                };
                body.put_u32(vrp.asn);
                (ty, 0)
            }
            Pdu::EndOfData {
                session,
                serial,
                intervals,
            } => {
                body.put_u32(serial);
                if let Some(i) = intervals.filter(|_| self.version >= 1) {
                    body.put_u32(i.refresh);
                    body.put_u32(i.retry);
                    body.put_u32(i.expire);
                }
                (END_OF_DATA, session)
            }
            Pdu::CacheReset => (CACHE_RESET, 0),
            Pdu::Aspa {
                announce,
                customer,
                providers,
            } => {
                body.put_u32(customer);
                providers.iter().for_each(|p| body.put_u32(*p));
                (ASPA, u16::from(announce) << 8)
            }
            Pdu::RouterKey => return Err(corrupt("router key pdus are never sent")),
            Pdu::ErrorReport { code, pdu, text } => {
                body.put_u32(u32::try_from(pdu.len()).map_err(|_| corrupt("too long"))?);
                body.put_slice(&pdu);
                body.put_u32(u32::try_from(text.len()).map_err(|_| corrupt("too long"))?);
                body.put_slice(text.as_bytes());
                (ERROR_REPORT, code)
            }
        };
        dst.put_u8(self.version);
        dst.put_u8(ty);
        dst.put_u16(field);
        dst.put_u32(u32::try_from(8 + body.len()).map_err(|_| corrupt("too long"))?);
        dst.put_slice(&body);
        Ok(())
    }
}

/// Why a session with one cache ended.
#[derive(Debug, PartialEq, Eq)]
enum End {
    Closed,
    /// The cache does not speak the version of this session: reconnect with
    /// this older one.
    Downgrade(u8),
}

/// 8210bis §13: whether an Error Report code also voids what the cache sent
/// before. A code nobody assigned makes the report itself invalid, which
/// counts as fatal (§5.8).
fn fatal(code: u16) -> bool {
    !matches!(
        code,
        ERR_NO_DATA | ERR_UNSUPPORTED_VERSION | ERR_TRANSPORT | ERR_CACHE_RESTART
    )
}

/// Whether the document that defines `version` defines this code (§13: no
/// other one may be sent).
fn code_exists(version: u8, code: u16) -> bool {
    code <= match version {
        0 => 7,
        1 => 8,
        _ => 13,
    }
}

/// Runs the RTR client for one `BgpInstance` until aborted: one cache at a
/// time, in `preference` order (RFC 8210 §10), publishing every changed data
/// set on `out`. A failed or closed session moves on to the next cache; once
/// every cache has been tried it waits the retry interval and starts over.
// ponytail: no preemption — a session on a less preferred cache is kept until
// it drops, even when a more preferred one comes back.
#[allow(
    clippy::implicit_hasher,
    reason = "one concrete map, built by rpki::resolve_auths"
)]
pub async fn run(
    caches: Vec<RpkiCache>,
    auths: HashMap<SocketAddr, ResolvedAuth>,
    vrf: Option<String>,
    status: SharedStatus,
    out: watch::Sender<RpkiData>,
) {
    Client::new(caches, auths, vrf, status, out).run().await;
}

struct Client {
    /// Already in preference order, matching `status`.
    caches: Vec<RpkiCache>,
    /// Resolved `RpkiCache.auth` per cache address (admin labels looked up).
    auths: HashMap<SocketAddr, ResolvedAuth>,
    vrf: Option<String>,
    status: SharedStatus,
    /// The published data is also the client's own copy.
    out: watch::Sender<RpkiData>,
    /// The cache that sent the published data.
    source: Option<usize>,
    /// Per cache, the version it last answered a query with. Forgotten when
    /// the data expires, so a cache that lost a version is not stuck.
    answered: Vec<Option<u8>>,
    intervals: Intervals,
    /// The last End of Data — the expire interval runs from it.
    data_at: Option<Instant>,
}

/// The data set being received, between Cache Response and End of Data.
#[derive(Default)]
struct Work {
    vrps: VrpTable,
    aspas: AspaTable,
}

impl Client {
    fn new(
        caches: Vec<RpkiCache>,
        auths: HashMap<SocketAddr, ResolvedAuth>,
        vrf: Option<String>,
        status: SharedStatus,
        out: watch::Sender<RpkiData>,
    ) -> Self {
        // Data taken over from an earlier client expires too.
        let seeded = *out.borrow() != RpkiData::default();
        Self {
            answered: vec![None; caches.len()],
            caches,
            auths,
            vrf,
            status,
            out,
            source: None,
            intervals: Intervals::default(),
            data_at: seeded.then(Instant::now),
        }
    }

    async fn run(&mut self) {
        loop {
            for i in 0..self.caches.len() {
                // Every round starts at the highest version again.
                let mut version = VERSION;
                loop {
                    let end = match self.connect(i).await {
                        Ok(stream) => self.session(i, stream, version).await,
                        Err(e) => {
                            warn!(cache = %self.addr(i), error = %e, evt = "rpki-cache-unreachable", "rpki cache unreachable");
                            End::Closed
                        }
                    };
                    match end {
                        End::Downgrade(v) if v < version => {
                            info!(cache = %self.addr(i), from = version, version = v,
                                evt = "rpki-version-downgrade",
                                "rpki cache refuses the protocol version, reconnecting with an older one"
                            );
                            version = v;
                        }
                        _ => break,
                    }
                }
                self.update(i, |s| {
                    s.state = RpkiSessionState::Idle;
                    s.active = false;
                    s.tls_group = None;
                });
                self.expire_if_due();
            }
            let mut wait = secs(self.intervals.retry);
            if let Some(at) = self.expire_at() {
                wait = wait.min(at.saturating_duration_since(Instant::now()));
            }
            sleep(wait).await;
            self.expire_if_due();
        }
    }

    fn addr(&self, i: usize) -> SocketAddr {
        super::socket_addr(&self.caches[i])
    }

    async fn connect(
        &self,
        i: usize,
    ) -> io::Result<Either<TcpStream, nos_pki::outbound::Stream>> {
        let addr = self.addr(i);
        let tcp = timeout(
            CONNECT_TIMEOUT,
            tcp::connect(
                addr,
                None,
                self.vrf.as_deref(),
                self.auths.get(&addr),
                None,
            ),
        )
        .await
        .unwrap_or_else(|_| {
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "connect timed out",
            ))
        })?;
        let Some(tls) = &self.caches[i].tls else {
            return Ok(Either::Left(tcp));
        };
        let (stream, n) = tls_connector(tls, addr.ip())?.connect(tcp).await?;
        self.update(i, |s| s.tls_group = Some(n.kx));
        Ok(Either::Right(stream))
    }

    fn update(&self, i: usize, f: impl FnOnce(&mut super::CacheStatus)) {
        if let Some(s) = self.status.lock().expect("rpki status lock").get_mut(i) {
            f(s);
        }
    }

    fn expire_at(&self) -> Option<Instant> {
        self.data_at.map(|t| t + secs(self.intervals.expire))
    }

    /// 8210bis §10: when a query sent now is stalled.
    fn stalled_at(&self) -> Option<Instant> {
        Some(Instant::now() + (3 * secs(self.intervals.retry)).max(STALL_MIN))
    }

    /// RFC 8210 §6: data older than the expire interval is dropped, so every
    /// route goes back to not-found and no path is verified any more.
    fn expire_if_due(&mut self) {
        if self.expire_at().is_some_and(|at| at <= Instant::now()) {
            let (vrps, aspas) = self.held();
            warn!(
                vrps,
                aspas,
                evt = "rpki-data-expired",
                "rpki data expired, every route is not-found until a cache answers"
            );
            self.answered.fill(None);
            self.drop_data();
        }
    }

    fn held(&self) -> (usize, usize) {
        let d = self.out.borrow();
        (d.vrps.len(), d.aspas.len())
    }

    fn drop_data(&mut self) {
        self.data_at = None;
        self.source = None;
        self.publish(Work::default());
        for s in self.status.lock().expect("rpki status lock").iter_mut() {
            s.active = false;
            s.vrp_count = 0;
            s.aspa_count = 0;
        }
    }

    /// Both tables change in one step; an unchanged one keeps its `Arc`.
    fn publish(&mut self, work: Work) {
        self.out.send_if_modified(|d| {
            let (vrps, aspas) = (work.vrps != *d.vrps, work.aspas != *d.aspas);
            if vrps {
                d.vrps = Arc::new(work.vrps);
            }
            if aspas {
                d.aspas = Arc::new(work.aspas);
            }
            vrps || aspas
        });
    }

    /// 8210bis §13: a fatal error in version 2 also voids the data of the
    /// cache that caused it. Versions 0 and 1 keep it until it expires.
    fn end_on(&mut self, i: usize, version: u8, code: u16) -> End {
        if version >= 2 && fatal(code) && self.source == Some(i) {
            let (vrps, aspas) = self.held();
            warn!(cache = %self.addr(i), code, vrps, aspas, evt = "rpki-data-flushed",
                "rpki data of the cache dropped after a fatal error"
            );
            self.drop_data();
        }
        End::Closed
    }

    /// Refuses what the cache sent: an Error Report, unless the version does
    /// not define the code or the PDU was one itself, then the end.
    async fn refuse<W: AsyncWrite + Unpin>(
        &mut self,
        i: usize,
        writer: &mut FramedWrite<W, RtrCodec>,
        r: Refused,
    ) -> End {
        let version = writer.encoder().version;
        warn!(cache = %self.addr(i), code = r.code, error = r.why, evt = "rpki-session-error", "rpki session error");
        if code_exists(version, r.code) && !r.is_error_report() {
            let code = r.code;
            let _ = timeout(
                REPORT_TIMEOUT,
                writer.send(Pdu::ErrorReport {
                    code,
                    pdu: r.pdu,
                    text: r.why.into(),
                }),
            )
            .await;
        }
        self.end_on(i, version, r.code)
    }

    /// The connection ended before any answer: some caches do that instead
    /// of naming the versions they speak. A cache that did answer this
    /// version before only restarted, or the network failed.
    fn closed_unanswered(&self, i: usize, version: u8) -> End {
        match self.answered[i] {
            Some(v) if v >= version => End::Closed,
            _ if version == 0 => End::Closed,
            _ => End::Downgrade(version - 1),
        }
    }

    #[allow(clippy::too_many_lines)]
    async fn session<S>(&mut self, i: usize, stream: S, version: u8) -> End
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let addr = self.addr(i);
        let (r, w) = tokio::io::split(stream);
        let mut reader = FramedRead::new(r, RtrCodec { version });
        let mut writer = FramedWrite::new(w, RtrCodec { version });
        info!(cache = %addr, version, evt = "rpki-cache-connected", "rpki cache connected");
        self.update(i, |s| {
            s.state = RpkiSessionState::Syncing;
            s.version = Some(version);
        });
        let bad = |why| Refused {
            code: ERR_CORRUPT_DATA,
            why,
            pdu: Bytes::new(),
        };
        // The cache answered a query: the version is settled.
        let mut answered = false;
        let mut session_id: Option<u16> = None;
        let mut serial = 0u32;
        // `Some` between Cache Response and End of Data.
        let mut work: Option<Work> = None;
        // The outstanding query is a Reset Query: start from an empty set.
        let mut full = true;
        let mut refresh_at: Option<Instant> = None;
        // A query is outstanding until then.
        let mut deadline = self.stalled_at();
        if writer.send(Pdu::ResetQuery).await.is_err() {
            return self.closed_unanswered(i, version);
        }
        loop {
            let expire_at = self.expire_at();
            let at = |t: Option<Instant>| sleep_until(t.unwrap_or_else(Instant::now));
            let frame = tokio::select! {
                frame = reader.next() => frame,
                () = at(refresh_at), if refresh_at.is_some() => {
                    refresh_at = None;
                    if let Some(session) = session_id {
                        deadline = self.stalled_at();
                        if writer.send(Pdu::SerialQuery { session, serial }).await.is_err() {
                            return End::Closed;
                        }
                    }
                    continue;
                }
                () = at(deadline), if deadline.is_some() => {
                    return self.refuse(i, &mut writer, Refused {
                        code: ERR_TRANSPORT,
                        why: "no end of data in time",
                        pdu: Bytes::new(),
                    }).await;
                }
                () = at(expire_at), if expire_at.is_some() => {
                    self.expire_if_due();
                    // A serial update has nothing to start from any more,
                    // and this cache did not refresh the data in time.
                    if !full {
                        return End::Closed;
                    }
                    continue;
                }
            };
            let frame = match frame {
                Some(Ok(f)) => f,
                Some(Err(RtrError::Pdu(r))) => return self.refuse(i, &mut writer, r).await,
                Some(Err(RtrError::Io(e))) => {
                    info!(cache = %addr, error = %e, "rpki session failed");
                    if answered {
                        return End::Closed;
                    }
                    return self.closed_unanswered(i, version);
                }
                None => {
                    info!(cache = %addr, "rpki cache closed the session");
                    if answered {
                        return End::Closed;
                    }
                    return self.closed_unanswered(i, version);
                }
            };
            if !answered {
                match &frame.pdu {
                    // §7: ignored whatever its version until the cache answers.
                    Pdu::SerialNotify { .. } => continue,
                    // One step at a time: the header version of this report is
                    // not always one the cache speaks best (StayRTR: 0).
                    Pdu::ErrorReport { code, text, .. }
                        if *code == ERR_UNSUPPORTED_VERSION || frame.version < version =>
                    {
                        warn!(cache = %addr, version, code, text = %text, "rpki cache refused the query");
                        return version
                            .checked_sub(1)
                            .map_or(End::Closed, End::Downgrade);
                    }
                    _ if frame.version < version => return End::Downgrade(frame.version),
                    _ => {}
                }
            }
            if frame.version != version {
                if let Pdu::ErrorReport { code, text, .. } = &frame.pdu {
                    warn!(cache = %addr, code, text = %text, "rpki cache sent an error report");
                    return self.end_on(i, version, ERR_UNEXPECTED_VERSION);
                }
                return self
                    .refuse(
                        i,
                        &mut writer,
                        Refused {
                            code: ERR_UNEXPECTED_VERSION,
                            why: "pdu with an unexpected version",
                            pdu: Bytes::new(),
                        },
                    )
                    .await;
            }
            answered = true;
            self.answered[i] = Some(version);
            match frame.pdu {
                Pdu::CacheResponse { session } => {
                    if !full && session_id != Some(session) {
                        // RFC 8210 §5.1: a new session id means the cache
                        // restarted; its serials mean nothing any more.
                        if version >= 2 {
                            return self
                                .refuse(i, &mut writer, bad("the session id changed"))
                                .await;
                        }
                        warn!(cache = %addr, "rpki cache session id changed, resetting");
                        full = true;
                        work = None;
                        deadline = self.stalled_at();
                        if writer.send(Pdu::ResetQuery).await.is_err() {
                            return End::Closed;
                        }
                        continue;
                    }
                    session_id = Some(session);
                    work = Some(if full {
                        Work::default()
                    } else {
                        let d = self.out.borrow();
                        Work {
                            vrps: (*d.vrps).clone(),
                            aspas: (*d.aspas).clone(),
                        }
                    });
                }
                Pdu::Prefix {
                    announce: false, ..
                }
                | Pdu::Aspa {
                    announce: false, ..
                } if version >= 2 && full => {
                    return self
                        .refuse(i, &mut writer, bad("a withdrawal in a full data set"))
                        .await;
                }
                // ponytail: a duplicate announce or an unknown withdraw
                // (RFC 8210 §12 codes 6/7) is tolerated, not an error.
                Pdu::Prefix { announce, vrp } => {
                    let Some(w) = work.as_mut() else {
                        return self
                            .refuse(i, &mut writer, bad("a prefix outside a cache response"))
                            .await;
                    };
                    if announce {
                        w.vrps.announce(vrp);
                    } else {
                        w.vrps.withdraw(vrp);
                    }
                }
                Pdu::Aspa {
                    announce,
                    customer,
                    providers,
                } => {
                    let Some(w) = work.as_mut() else {
                        return self
                            .refuse(i, &mut writer, bad("an aspa outside a cache response"))
                            .await;
                    };
                    if announce {
                        w.aspas.announce(customer, providers);
                    } else {
                        w.aspas.withdraw(customer);
                    }
                }
                Pdu::EndOfData {
                    session,
                    serial: s,
                    intervals,
                } => {
                    let Some(w) = work.take() else {
                        return self
                            .refuse(
                                i,
                                &mut writer,
                                bad("an end of data outside a cache response"),
                            )
                            .await;
                    };
                    if session_id != Some(session) {
                        return self
                            .refuse(i, &mut writer, bad("an end of data for another session"))
                            .await;
                    }
                    if version >= 2
                        && intervals.is_some_and(|v| v.expire <= v.refresh.max(v.retry))
                    {
                        return self
                            .refuse(
                                i,
                                &mut writer,
                                bad("an expire interval not above refresh and retry"),
                            )
                            .await;
                    }
                    serial = s;
                    full = false;
                    deadline = None;
                    if let Some(iv) = intervals {
                        self.intervals = iv.clamped();
                    }
                    let now = Instant::now();
                    self.data_at = Some(now);
                    self.source = Some(i);
                    refresh_at = Some(now + secs(self.intervals.refresh));
                    self.publish(w);
                    let (vrps, aspas) = self.held();
                    for (j, st) in self
                        .status
                        .lock()
                        .expect("rpki status lock")
                        .iter_mut()
                        .enumerate()
                    {
                        st.active = j == i;
                        if j == i {
                            st.state = RpkiSessionState::Established;
                            st.session_id = Some(session);
                            st.serial = Some(serial);
                            st.vrp_count = vrps;
                            st.aspa_count = aspas;
                            st.last_update = Some(now.into_std());
                        } else {
                            st.vrp_count = 0;
                            st.aspa_count = 0;
                        }
                    }
                    info!(cache = %addr, session_id = session, serial, vrps, aspas,
                        evt = "rpki-end-of-data", "rpki end of data"
                    );
                }
                Pdu::SerialNotify { session, .. } => {
                    if version >= 2 && session_id.is_some_and(|s| s != session) {
                        return self
                            .refuse(i, &mut writer, bad("a serial notify for another session"))
                            .await;
                    }
                    // An outstanding query brings the newest data anyway.
                    if let (Some(session), None) = (session_id, deadline) {
                        refresh_at = None;
                        deadline = self.stalled_at();
                        if writer
                            .send(Pdu::SerialQuery { session, serial })
                            .await
                            .is_err()
                        {
                            return End::Closed;
                        }
                    }
                }
                Pdu::CacheReset => {
                    full = true;
                    work = None;
                    refresh_at = None;
                    deadline = self.stalled_at();
                    if writer.send(Pdu::ResetQuery).await.is_err() {
                        return End::Closed;
                    }
                }
                Pdu::RouterKey => {}
                Pdu::ErrorReport { code, text, .. } => {
                    warn!(cache = %addr, code, text = %text, "rpki cache sent an error report");
                    return self.end_on(i, version, code);
                }
                Pdu::SerialQuery { .. } | Pdu::ResetQuery => {
                    return self
                        .refuse(i, &mut writer, bad("a pdu only a router sends"))
                        .await;
                }
            }
        }
    }
}

/// The TLS client of one cache. The commit checked the settings, so an error
/// here is a cache that stays unreachable, never one that is trusted blindly.
fn tls_connector(t: &RpkiTls, addr: IpAddr) -> io::Result<nos_pki::outbound::Connector> {
    use nos_pki::outbound::{Connector, Trust};
    let trust = match (&t.fingerprint, &t.trust_anchor) {
        (Some(f), _) => Trust::Fingerprint(
            nos_proto::parse_fingerprint(f).ok_or_else(|| corrupt("malformed fingerprint"))?,
        ),
        (None, Some(pem)) => Trust::AnchorPem(pem),
        (None, None) => return Err(corrupt("neither trust-anchor nor fingerprint")),
    };
    Connector::new(&trust, t.server_name.as_deref(), addr, false)
}

#[cfg(test)]
mod tests;
