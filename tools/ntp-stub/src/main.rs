//! Lab-only NTP and NTS-KE server for `nos-e2e`'s `ntp` phase (#1769).
//!
//! `nos-ntp-stub serve --ip <addr> --ports 123,124,125`: one UDP NTP server per
//! port, each with its own offset, stratum and Kiss-o'-Death code, changed at
//! run time with `nos-ntp-stub ctl <port> <key> <value>` (keys `offset-ms`,
//! `stratum`, `kod` (`none` clears), `badauth` (`on`/`off`), `drop` (`on`/`off`)).
//! A request that carries an NTS cookie is answered as NTS; the cookie holds
//! both keys (lab only: no secrecy). NTS-KE (TLS 1.3, ALPN `ntske/1`) listens
//! on 4460 with a self-signed certificate; its SHA-256 is printed at start.
//! Every event is one stdout line. Needs `cap_net_bind_service`.

#![allow(
    clippy::cast_possible_truncation,
    reason = "lab stub: lengths are bounded by the 1500-byte datagram"
)]

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

use clap::{Parser, Subcommand};
use nos_ntp::nts::{
    open_request, seal_response, AEAD_SIV_CMAC_256, EF_COOKIE, EF_PLACEHOLDER, KEY_LEN,
};
use nos_ntp::packet::{Header, Ts, HEADER_LEN};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

const CTL_PORT: u16 = 9123;
const COOKIE_LEN: usize = 96;

#[derive(Parser)]
#[command(name = "nos-ntp-stub")]
struct Args {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    Serve {
        #[arg(long)]
        ip: IpAddr,
        #[arg(long, value_delimiter = ',', default_value = "123")]
        ports: Vec<u16>,
    },
    Ctl {
        port: u16,
        key: String,
        value: String,
    },
}

#[derive(Clone, Default)]
struct Knobs {
    offset_ms: i64,
    stratum: u8,
    kod: Option<String>,
    badauth: bool,
    drop: bool,
}

type Shared = Arc<Mutex<HashMap<u16, Knobs>>>;

fn now_ns() -> i128 {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    i128::try_from(d.as_nanos()).unwrap_or(0)
}

fn ext(out: &mut Vec<u8>, ty: u16, body: &[u8]) {
    out.extend_from_slice(&ty.to_be_bytes());
    out.extend_from_slice(&((body.len() + 4) as u16).to_be_bytes());
    out.extend_from_slice(body);
}

fn record(out: &mut Vec<u8>, ty: u16, body: &[u8]) {
    out.extend_from_slice(&ty.to_be_bytes());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
}

fn new_cookie(c2s: &[u8; KEY_LEN], s2c: &[u8; KEY_LEN]) -> Vec<u8> {
    let mut c = Vec::with_capacity(COOKIE_LEN);
    c.extend_from_slice(c2s);
    c.extend_from_slice(s2c);
    c.resize(COOKIE_LEN, 0xA5);
    c
}

/// The extension fields of `p` after the header: (type, body).
fn exts(p: &[u8]) -> Vec<(u16, &[u8])> {
    let (mut at, mut v) = (HEADER_LEN, Vec::new());
    while p.len() >= at + 4 {
        let ty = u16::from_be_bytes([p[at], p[at + 1]]);
        let len = usize::from(u16::from_be_bytes([p[at + 2], p[at + 3]]));
        if len < 4 || p.len() < at + len {
            break;
        }
        v.push((ty, &p[at + 4..at + len]));
        at += len;
    }
    v
}

fn answer(req: &[u8], k: &Knobs) -> Option<Vec<u8>> {
    let h = Header::decode(req).ok()?;
    if h.mode != 3 || k.drop {
        return None;
    }
    let t = Ts::from_unix_nanos(now_ns() + i128::from(k.offset_ms) * 1_000_000);
    let mut r = Header {
        li: 0,
        vn: h.vn,
        mode: 4,
        stratum: if k.kod.is_some() { 0 } else { k.stratum.max(1) },
        poll: h.poll,
        precision: -20,
        ref_id: [b'N', b'O', b'S', 0],
        reference: t,
        origin: h.transmit,
        receive: t,
        transmit: t,
        ..Header::default()
    };
    if let Some(c) = &k.kod {
        r.ref_id = [0; 4];
        for (i, b) in c.bytes().take(4).enumerate() {
            r.ref_id[i] = b;
        }
    }
    let fields = exts(req);
    let Some((_, cookie)) = fields.iter().find(|(t, _)| *t == EF_COOKIE) else {
        return Some(r.encode().to_vec());
    };
    if cookie.len() < 2 * KEY_LEN {
        return None;
    }
    let c2s: [u8; KEY_LEN] = cookie[..KEY_LEN].try_into().ok()?;
    let s2c: [u8; KEY_LEN] = cookie[KEY_LEN..2 * KEY_LEN].try_into().ok()?;
    let uid = open_request(&c2s, req).ok()?;
    let fresh = fields.iter().filter(|(t, _)| *t == EF_PLACEHOLDER).count() + 1;
    let mut plain = Vec::new();
    for _ in 0..fresh {
        ext(&mut plain, EF_COOKIE, &new_cookie(&c2s, &s2c));
    }
    let key = if k.badauth { [7u8; KEY_LEN] } else { s2c };
    Some(seal_response(&key, &r, &uid, &plain))
}

async fn serve_ntp(ip: IpAddr, port: u16, shared: Shared) -> anyhow::Result<()> {
    let sock = UdpSocket::bind(SocketAddr::new(ip, port)).await?;
    let mut buf = [0u8; 1500];
    loop {
        let (n, from) = sock.recv_from(&mut buf).await?;
        let k = shared
            .lock()
            .expect("lock")
            .get(&port)
            .cloned()
            .unwrap_or_default();
        let nts = exts(&buf[..n]).iter().any(|(t, _)| *t == EF_COOKIE);
        match answer(&buf[..n], &k) {
            Some(out) => {
                println!("ntp port={port} nts={nts} kod={:?} replied", k.kod);
                sock.send_to(&out, from).await?;
            }
            None => println!("ntp port={port} nts={nts} dropped"),
        }
    }
}

async fn serve_ke(
    l: TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    ports: Vec<u16>,
) -> anyhow::Result<()> {
    loop {
        let (s, _) = l.accept().await?;
        let (acceptor, ports) = (acceptor.clone(), ports.clone());
        tokio::spawn(async move {
            if let Err(e) = ke_one(acceptor, s, &ports).await {
                println!("nts-ke failed: {e}");
            }
        });
    }
}

async fn ke_one<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    acceptor: tokio_rustls::TlsAcceptor,
    s: S,
    ports: &[u16],
) -> anyhow::Result<()> {
    let mut tls = acceptor.accept(s).await?;
    let mut buf = [0u8; 1024];
    let n = tls.read(&mut buf).await?;
    let (c2s, s2c) = {
        let conn = tls.get_ref().1;
        let key = |dir: u8| -> anyhow::Result<[u8; KEY_LEN]> {
            let ctx = [
                0,
                0,
                (AEAD_SIV_CMAC_256 >> 8) as u8,
                AEAD_SIV_CMAC_256 as u8,
                dir,
            ];
            conn.export_keying_material(
                [0u8; KEY_LEN],
                b"EXPORTER-network-time-security",
                Some(&ctx),
            )
            .map_err(|e| anyhow::anyhow!("{e}"))
        };
        (key(0)?, key(1)?)
    };
    let mut out = Vec::new();
    record(&mut out, 0x8001, &[0, 0]);
    record(&mut out, 4, &AEAD_SIV_CMAC_256.to_be_bytes());
    // The NTP port: the first one (the others are for plain servers).
    if let Some(p) = ports.first().filter(|p| **p != 123) {
        record(&mut out, 7, &p.to_be_bytes());
    }
    for _ in 0..8 {
        record(&mut out, 5, &new_cookie(&c2s, &s2c));
    }
    record(&mut out, 0x8000, &[]);
    tls.write_all(&out).await?;
    tls.shutdown().await?;
    println!("nts-ke ok request_bytes={n} cookies=8");
    Ok(())
}

/// The reply to one control line `<port> <key> <value>`.
fn ctl_reply(line: &str, shared: &Shared) -> &'static str {
    let p: Vec<&str> = line.split_whitespace().collect();
    let [port, key, value] = p[..] else {
        return "bad command";
    };
    let Ok(port) = port.parse::<u16>() else {
        return "bad port";
    };
    let mut g = shared.lock().expect("lock");
    let k = g.entry(port).or_default();
    match key {
        "offset-ms" => k.offset_ms = value.parse().unwrap_or(0),
        "stratum" => k.stratum = value.parse().unwrap_or(2),
        "kod" => k.kod = (value != "none").then(|| value.to_string()),
        "badauth" => k.badauth = value == "on",
        "drop" => k.drop = value == "on",
        _ => return "bad key",
    }
    println!("ctl port={port} {key}={value}");
    "ok"
}

async fn ctl_server(sock: UdpSocket, shared: Shared) -> anyhow::Result<()> {
    let mut buf = [0u8; 256];
    loop {
        let (n, from) = sock.recv_from(&mut buf).await?;
        let reply = ctl_reply(&String::from_utf8_lossy(&buf[..n]), &shared);
        sock.send_to(reply.as_bytes(), from).await?;
    }
}

/// `nos-ntp-stub ctl`: one command to the control port `ctl`.
async fn ctl_client(ctl: u16, port: u16, key: &str, value: &str) -> anyhow::Result<()> {
    let s = UdpSocket::bind("127.0.0.1:0").await?;
    s.send_to(
        format!("{port} {key} {value}").as_bytes(),
        ("127.0.0.1", ctl),
    )
    .await?;
    let mut b = [0u8; 64];
    let n = tokio::time::timeout(std::time::Duration::from_secs(3), s.recv(&mut b)).await??;
    let r = String::from_utf8_lossy(&b[..n]);
    anyhow::ensure!(r == "ok", "ctl: {r}");
    Ok(())
}

/// A self-signed TLS 1.3 server config (ALPN `ntske/1`) for `ip`, with the
/// certificate's SHA-256 and PEM.
fn tls_server(ip: IpAddr) -> anyhow::Result<(rustls::ServerConfig, String, String)> {
    let kp = rcgen::KeyPair::generate()?;
    let cert = rcgen::CertificateParams::new(vec![ip.to_string()])?.self_signed(&kp)?;
    let der = cert.der().to_vec();
    let fp = {
        use std::fmt::Write as _;
        Sha256::digest(&der).iter().fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
    };
    let key = rustls::pki_types::PrivateKeyDer::try_from(kp.serialize_der())
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_no_client_auth()
    .with_single_cert(vec![der.into()], key)?;
    tls.alpn_protocols = vec![b"ntske/1".to_vec()];
    Ok((tls, fp, cert.pem()))
}

fn start_knobs(ports: &[u16]) -> Shared {
    Arc::new(Mutex::new(
        ports
            .iter()
            .map(|p| {
                (
                    *p,
                    Knobs {
                        stratum: 2,
                        ..Knobs::default()
                    },
                )
            })
            .collect(),
    ))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    match Args::parse().cmd {
        Cmd::Ctl { port, key, value } => ctl_client(CTL_PORT, port, &key, &value).await,
        Cmd::Serve { ip, ports } => serve(ip, ports, CTL_PORT, 4460).await,
    }
}

/// Everything `nos-ntp-stub serve` runs: the control port, NTS-KE, one NTP
/// server per port.
async fn serve(ip: IpAddr, ports: Vec<u16>, ctl: u16, ke: u16) -> anyhow::Result<()> {
    let (tls, fp, pem) = tls_server(ip)?;
    println!("ntp-stub up fingerprint={fp}");
    println!("ntp-stub ca-b64={}", {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(pem)
    });
    let shared = start_knobs(&ports);
    let mut tasks = vec![
        tokio::spawn(ctl_server(
            UdpSocket::bind(("127.0.0.1", ctl)).await?,
            shared.clone(),
        )),
        tokio::spawn(serve_ke(
            TcpListener::bind(SocketAddr::new(ip, ke)).await?,
            tokio_rustls::TlsAcceptor::from(Arc::new(tls)),
            ports.clone(),
        )),
    ];
    for p in ports {
        tasks.push(tokio::spawn(serve_ntp(ip, p, shared.clone())));
    }
    for t in tasks {
        t.await??;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_ntp::ke::{run, Egress, Trust};
    use nos_ntp::nts::Session;

    fn client_header() -> Header {
        Header::client(Ts::from_unix_nanos(now_ns()), 6)
    }

    fn free_udp() -> u16 {
        std::net::UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    #[test]
    fn plain_answers_kod_and_drop() {
        let req = client_header().encode();
        let k = Knobs {
            stratum: 3,
            offset_ms: 5000,
            ..Knobs::default()
        };
        let r = Header::decode(&answer(&req, &k).unwrap()).unwrap();
        assert_eq!(
            (r.mode, r.stratum, r.origin),
            (4, 3, client_header_origin(&req))
        );
        let kod = Knobs {
            kod: Some("RATE".into()),
            ..k.clone()
        };
        let r = Header::decode(&answer(&req, &kod).unwrap()).unwrap();
        assert_eq!(r.kod().as_deref(), Some("RATE"));
        let drop = Knobs { drop: true, ..k };
        assert!(answer(&req, &drop).is_none());
        assert!(answer(&[1, 2, 3], &Knobs::default()).is_none());
        let mut server_mode = req;
        server_mode[0] = (server_mode[0] & !7) | 4;
        assert!(answer(&server_mode, &Knobs::default()).is_none());
    }

    fn client_header_origin(req: &[u8]) -> Ts {
        Header::decode(req).unwrap().transmit
    }

    #[test]
    fn nts_request_is_answered_and_bad_auth_is_caught() {
        let (c2s, s2c) = ([1u8; KEY_LEN], [2u8; KEY_LEN]);
        let mut sess = Session::new(c2s, s2c, vec![new_cookie(&c2s, &s2c); 3]);
        let (req, pending) = sess.build_request(&client_header()).unwrap();
        let resp = answer(&req, &Knobs::default()).unwrap();
        sess.check_response(&resp, &pending).unwrap();
        assert!(sess.cookies() >= 2, "fresh cookies came back");
        let (req, pending) = sess.build_request(&client_header()).unwrap();
        let bad = Knobs {
            badauth: true,
            ..Knobs::default()
        };
        let resp = answer(&req, &bad).unwrap();
        assert!(sess.check_response(&resp, &pending).is_err());
        // A cookie too short, and a tampered request, get no answer.
        let mut short = client_header().encode().to_vec();
        ext(&mut short, EF_COOKIE, &[0; 8]);
        assert!(answer(&short, &Knobs::default()).is_none());
        let (mut req, _) = sess.build_request(&client_header()).unwrap();
        let n = req.len();
        req[n - 1] ^= 1;
        assert!(answer(&req, &Knobs::default()).is_none());
    }

    #[test]
    fn exts_stops_at_a_bad_length() {
        let mut p = vec![0u8; HEADER_LEN];
        ext(&mut p, 0x0104, &[9; 4]);
        p.extend_from_slice(&[0x01, 0x04, 0, 2]);
        assert_eq!(exts(&p), [(0x0104, &[9u8; 4][..])]);
    }

    #[test]
    fn ctl_commands() {
        let shared = start_knobs(&[123]);
        assert_eq!(ctl_reply("123 offset-ms 40", &shared), "ok");
        assert_eq!(ctl_reply("123 stratum 4", &shared), "ok");
        assert_eq!(ctl_reply("123 kod DENY", &shared), "ok");
        assert_eq!(ctl_reply("123 badauth on", &shared), "ok");
        assert_eq!(ctl_reply("123 drop on", &shared), "ok");
        let k = shared.lock().unwrap()[&123].clone();
        assert_eq!(
            (k.offset_ms, k.stratum, k.badauth, k.drop),
            (40, 4, true, true)
        );
        assert_eq!(k.kod.as_deref(), Some("DENY"));
        assert_eq!(ctl_reply("123 kod none", &shared), "ok");
        assert!(shared.lock().unwrap()[&123].kod.is_none());
        assert_eq!(ctl_reply("123 nope 1", &shared), "bad key");
        assert_eq!(ctl_reply("x offset-ms 1", &shared), "bad port");
        assert_eq!(ctl_reply("123", &shared), "bad command");
    }

    #[tokio::test]
    async fn ctl_over_udp_and_ntp_over_udp() {
        let shared = start_knobs(&[]);
        let ctl = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let ctl_port = ctl.local_addr().unwrap().port();
        let t1 = tokio::spawn(ctl_server(ctl, shared.clone()));
        let port = free_udp();
        let t2 = tokio::spawn(serve_ntp(
            "127.0.0.1".parse().unwrap(),
            port,
            shared.clone(),
        ));
        ctl_client(ctl_port, port, "stratum", "5").await.unwrap();
        assert!(ctl_client(ctl_port, port, "nope", "1").await.is_err());
        let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; 100];
        for _ in 0..20 {
            c.send_to(&client_header().encode(), ("127.0.0.1", port))
                .await
                .unwrap();
            if let Ok(Ok(n)) =
                tokio::time::timeout(std::time::Duration::from_millis(200), c.recv(&mut buf)).await
            {
                assert_eq!(Header::decode(&buf[..n]).unwrap().stratum, 5);
                // A dropped server prints and sends nothing.
                ctl_client(ctl_port, port, "drop", "on").await.unwrap();
                c.send_to(&client_header().encode(), ("127.0.0.1", port))
                    .await
                    .unwrap();
                assert!(tokio::time::timeout(
                    std::time::Duration::from_millis(300),
                    c.recv(&mut buf)
                )
                .await
                .is_err());
                t1.abort();
                t2.abort();
                return;
            }
        }
        panic!("the stub never answered");
    }

    #[tokio::test]
    async fn nts_ke_against_the_real_client() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let (tls, fp, pem) = tls_server(ip).unwrap();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let t = tokio::spawn(serve_ke(
            l,
            tokio_rustls::TlsAcceptor::from(Arc::new(tls)),
            vec![124],
        ));
        let name = rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap();
        let mut raw = [0u8; 32];
        for (i, b) in raw.iter_mut().enumerate() {
            *b = u8::from_str_radix(&fp[2 * i..2 * i + 2], 16).unwrap();
        }
        let out = run(
            addr,
            name.clone(),
            &Trust::Fingerprint(raw),
            &Egress::default(),
        )
        .await
        .unwrap();
        assert_eq!(out.response.cookies.len(), 8);
        assert_eq!(out.response.port, Some(124));
        let out = run(addr, name.clone(), &Trust::CaPem(pem), &Egress::default())
            .await
            .unwrap();
        assert_eq!(out.response.aead, AEAD_SIV_CMAC_256);
        assert!(run(
            addr,
            name.clone(),
            &Trust::Fingerprint([0; 32]),
            &Egress::default()
        )
        .await
        .is_err());
        assert!(run(addr, name, &Trust::Roots, &Egress::default())
            .await
            .is_err());
        assert!(run(
            addr,
            rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap(),
            &Trust::CaPem("not pem".into()),
            &Egress::default()
        )
        .await
        .is_err());
        // The same exchange from a chosen source address and device.
        let egress = Egress {
            device: Some("lo".into()),
            source: Some("127.0.0.1".parse().unwrap()),
        };
        let name = rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap();
        let _ = run(addr, name, &Trust::Fingerprint(raw), &egress).await;
        t.abort();
    }

    #[tokio::test]
    async fn serve_starts_every_listener() {
        let (ntp, ctl) = (free_udp(), free_udp());
        let ke = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let t = tokio::spawn(serve("127.0.0.1".parse().unwrap(), vec![ntp], ctl, ke));
        for _ in 0..40 {
            if ctl_client(ctl, ntp, "stratum", "3").await.is_ok() {
                t.abort();
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        panic!("serve never answered on its control port");
    }

    /// A tiny `nos-configd` that serves one `Config`.
    fn fake_configd(path: &std::path::Path, cfg: nos_proto::Config) {
        use futures::{SinkExt, StreamExt};
        use nos_proto::{Event, IpcCodec, Request, Role};
        use tokio_util::codec::{FramedRead, FramedWrite};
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
                    while let Some(Ok(_)) = r.next().await {
                        let _ = w.send(Event::Config(cfg.clone())).await;
                    }
                });
            }
        });
    }

    /// The daemon's own loop against this stub: NTS-KE on the real NTS-KE
    /// port of loopback, cookies, authenticated NTP, synchronized.
    #[tokio::test]
    async fn the_daemon_syncs_over_nts_from_the_stub() {
        use nos_ntp::clock::Noop;
        use nos_ntp::daemon::{run, Params, Shared as Status};
        nos_pki::testing::shared().install("ntpd", "");
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let (tls, fp, _pem) = tls_server(ip).unwrap();
        let Ok(ke) = TcpListener::bind("127.0.0.1:4460").await else {
            return; // the NTS-KE port is taken on this host: nothing to prove here
        };
        let port = free_udp();
        let shared = start_knobs(&[port]);
        tokio::spawn(serve_ke(
            ke,
            tokio_rustls::TlsAcceptor::from(Arc::new(tls)),
            vec![port],
        ));
        tokio::spawn(serve_ntp(ip, port, shared));
        let mut config = nos_proto::Config::default();
        config.ntp.servers = vec![nos_proto::schema::NtpServer {
            name: "n1".into(),
            address: nos_proto::schema::Host::Ip(ip),
            nts: true,
            tls: Some(nos_proto::schema::NtpTls {
                fingerprint: Some(format!(
                    "SHA-256:{}",
                    (0..32)
                        .map(|i| fp[2 * i..2 * i + 2].to_string())
                        .collect::<Vec<_>>()
                        .join(":")
                )),
                ..Default::default()
            }),
            ..Default::default()
        }];
        let tmp = tempfile::tempdir().unwrap();
        let cs = tmp.path().join("cs");
        fake_configd(&cs, config);
        let status = Status::new("noop");
        let (tx, rx) = tokio::sync::watch::channel(false);
        let p = Params {
            config_socket: cs,
            watchdog_socket: tmp.path().join("wd"),
            clock: Arc::new(Noop::default()),
            min_poll_exp: 6,
            burst_secs: 1,
        };
        let t = tokio::spawn(run(p, status.clone(), rx));
        for _ in 0..80 {
            let s = status.get();
            if s.synchronized && s.servers.first().is_some_and(|x| x.nts_cookies > Some(0)) {
                tx.send(true).unwrap();
                t.await.unwrap();
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
        panic!("never synchronized over NTS: {:?}", status.get());
    }
}
