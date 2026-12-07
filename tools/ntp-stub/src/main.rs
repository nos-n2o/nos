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
    ip: IpAddr,
    acceptor: tokio_rustls::TlsAcceptor,
    ports: Vec<u16>,
) -> anyhow::Result<()> {
    let l = TcpListener::bind(SocketAddr::new(ip, 4460)).await?;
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

async fn ke_one(
    acceptor: tokio_rustls::TlsAcceptor,
    s: tokio::net::TcpStream,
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

async fn ctl_server(shared: Shared) -> anyhow::Result<()> {
    let sock = UdpSocket::bind(("127.0.0.1", CTL_PORT)).await?;
    let mut buf = [0u8; 256];
    loop {
        let (n, from) = sock.recv_from(&mut buf).await?;
        let line = String::from_utf8_lossy(&buf[..n]).to_string();
        let p: Vec<&str> = line.split_whitespace().collect();
        let reply = match p[..] {
            [port, key, value] => match port.parse::<u16>() {
                Ok(port) => {
                    let mut return_bad = false;
                    let mut g = shared.lock().expect("lock");
                    let k = g.entry(port).or_default();
                    match key {
                        "offset-ms" => k.offset_ms = value.parse().unwrap_or(0),
                        "stratum" => k.stratum = value.parse().unwrap_or(2),
                        "kod" => k.kod = (value != "none").then(|| value.to_string()),
                        "badauth" => k.badauth = value == "on",
                        "drop" => k.drop = value == "on",
                        _ => return_bad = true,
                    }
                    if return_bad {
                        "bad key"
                    } else {
                        println!("ctl port={port} {key}={value}");
                        "ok"
                    }
                }
                Err(_) => "bad port",
            },
            _ => "bad command",
        };
        sock.send_to(reply.as_bytes(), from).await?;
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    match Args::parse().cmd {
        Cmd::Ctl { port, key, value } => {
            let s = UdpSocket::bind("127.0.0.1:0").await?;
            s.send_to(
                format!("{port} {key} {value}").as_bytes(),
                ("127.0.0.1", CTL_PORT),
            )
            .await?;
            let mut b = [0u8; 64];
            let n =
                tokio::time::timeout(std::time::Duration::from_secs(3), s.recv(&mut b)).await??;
            let r = String::from_utf8_lossy(&b[..n]);
            anyhow::ensure!(r == "ok", "ctl: {r}");
            Ok(())
        }
        Cmd::Serve { ip, ports } => {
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
            println!("ntp-stub up fingerprint={fp}");
            println!("ntp-stub ca-b64={}", {
                use base64::Engine as _;
                base64::engine::general_purpose::STANDARD.encode(cert.pem())
            });
            let shared: Shared = Arc::new(Mutex::new(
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
            ));
            let mut tasks = vec![
                tokio::spawn(ctl_server(shared.clone())),
                tokio::spawn(serve_ke(
                    ip,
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
    }
}
