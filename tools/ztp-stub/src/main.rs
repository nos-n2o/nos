//! Lab-only fixture for `nos-e2e`'s `ztp` phase (#1841): the DHCP server, DNS
//! server and HTTP/HTTPS file server a factory-default router meets. One
//! process, one answer: the harness restarts it per case with other flags.
//!
//! The HTTPS certificate is generated at start (self-signed, no CA); its SPKI
//! hash goes into DHCP option 224 unless `--spki` says otherwise, and the
//! SHA-256 of the served file into option 225 unless `--file-sha` does.
//! Every request is one stdout line (`dhcp offer`, `http GET /ztp.yaml`, ...),
//! which is what the phase asserts on. Needs root (ports 67, 53, 80, 443).

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use base64::Engine;
use clap::Parser;
use nos_ztp::dhcp::{self, MsgType, Reply};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

#[derive(Parser)]
#[command(name = "nos-ztp-stub")]
struct Args {
    /// This server's address: DHCP server id, router, DNS server, name target.
    #[arg(long)]
    ip: Ipv4Addr,
    /// The address leased to the client.
    #[arg(long)]
    offer: Ipv4Addr,
    /// `http` or `https`.
    #[arg(long, default_value = "https")]
    scheme: String,
    /// A host name for the URL (answered by this server's DNS); else the IP.
    #[arg(long)]
    host_name: Option<String>,
    /// Option 224: `auto` (the served certificate), `none`, or 64 hex digits.
    #[arg(long, default_value = "auto")]
    spki: String,
    /// Option 225: `auto` (the served file), `none`, or 64 hex digits.
    #[arg(long, default_value = "none")]
    file_sha: String,
    /// The served config, base64 of the YAML.
    #[arg(long)]
    config_b64: String,
    /// Offer no URL at all (option 67 absent).
    #[arg(long)]
    no_url: bool,
}

fn hex(s: &str) -> anyhow::Result<Vec<u8>> {
    anyhow::ensure!(s.len() == 64, "need 64 hex digits");
    (0..32)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(Into::into))
        .collect()
}

fn pick(opt: &str, auto: [u8; 32]) -> anyhow::Result<Option<Vec<u8>>> {
    Ok(match opt {
        "none" => None,
        "auto" => Some(auto.to_vec()),
        h => Some(hex(h)?),
    })
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let a = Args::parse();
    let body = base64::engine::general_purpose::STANDARD.decode(&a.config_b64)?;
    let kp = rcgen::KeyPair::generate()?;
    let host = a.host_name.clone().unwrap_or_else(|| a.ip.to_string());
    let cert = rcgen::CertificateParams::new(vec![host.clone()])?.self_signed(&kp)?;
    let der = cert.der().to_vec();
    let (_, x) = x509_parser::parse_x509_certificate(&der)?;
    let spki: [u8; 32] = Sha256::digest(x.tbs_certificate.subject_pki.raw).into();
    let file: [u8; 32] = Sha256::digest(&body).into();
    let url = format!("{}://{host}/ztp.yaml", a.scheme);
    println!("ztp-stub up url={url} spki={}", a.spki);

    let reply = Reply {
        yiaddr: a.offer,
        server_id: Some(a.ip),
        subnet_mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
        routers: vec![a.ip],
        dns: vec![a.ip],
        lease_secs: Some(120),
        bootfile: (!a.no_url).then(|| url.into_bytes()),
        spki_sha256: pick(&a.spki, spki)?,
        file_sha256: pick(&a.file_sha, file)?,
        ..Reply::default()
    };

    let dhcp = tokio::spawn(serve_dhcp(reply));
    let dns = tokio::spawn(serve_dns(a.ip));
    let http = tokio::spawn(serve_http(80, body.clone(), None));
    let key = rustls::pki_types::PrivateKeyDer::try_from(kp.serialize_der())
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_no_client_auth()
    .with_single_cert(vec![der.into()], key)?;
    let https = tokio::spawn(serve_http(
        443,
        body,
        Some(tokio_rustls::TlsAcceptor::from(Arc::new(tls))),
    ));
    let (r, ..) = tokio::join!(dhcp, dns, http, https);
    r??;
    Ok(())
}

async fn serve_dhcp(reply: Reply) -> anyhow::Result<()> {
    let sock = UdpSocket::bind("0.0.0.0:67").await?;
    sock.set_broadcast(true)?;
    let mut buf = [0u8; dhcp::MAX_PACKET];
    loop {
        let (n, _) = sock.recv_from(&mut buf).await?;
        let Some((xid, mac, kind)) = dhcp::parse_request(&buf[..n]) else {
            continue;
        };
        let (answer, name) = match kind {
            MsgType::Discover => (MsgType::Offer, "offer"),
            MsgType::Request => (MsgType::Ack, "ack"),
            _ => continue,
        };
        println!("dhcp {name} to {mac:02x?}");
        let out = dhcp::encode_reply(answer, xid, mac, &reply);
        sock.send_to(&out, (Ipv4Addr::BROADCAST, dhcp::CLIENT_PORT))
            .await?;
    }
}

/// Every `A` query is answered with `ip`.
async fn serve_dns(ip: Ipv4Addr) -> anyhow::Result<()> {
    let sock = UdpSocket::bind(SocketAddr::from((ip, 53))).await?;
    let mut buf = [0u8; 512];
    loop {
        let (n, from) = sock.recv_from(&mut buf).await?;
        if n < 17 || buf[2] & 0x80 != 0 {
            continue;
        }
        let mut i = 12;
        while i < n && buf[i] != 0 {
            i += usize::from(buf[i]) + 1;
        }
        let qend = i + 5;
        if qend > n {
            continue;
        }
        let mut out = buf[..qend].to_vec();
        out[2] = 0x81;
        out[3] = 0x80;
        out[6..8].copy_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4]);
        out.extend_from_slice(&ip.octets());
        println!("dns A answered");
        sock.send_to(&out, from).await?;
    }
}

async fn serve_http(
    port: u16,
    body: Vec<u8>,
    tls: Option<tokio_rustls::TlsAcceptor>,
) -> anyhow::Result<()> {
    let l = TcpListener::bind(("0.0.0.0", port)).await?;
    loop {
        let (s, _) = l.accept().await?;
        let (body, tls) = (body.clone(), tls.clone());
        tokio::spawn(async move {
            let _ = match tls {
                Some(t) => match t.accept(s).await {
                    Ok(s) => answer(s, &body, "https").await,
                    Err(e) => {
                        println!("https handshake failed: {e}");
                        return;
                    }
                },
                None => answer(s, &body, "http").await,
            };
        });
    }
}

async fn answer<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    mut s: S,
    body: &[u8],
    what: &str,
) -> std::io::Result<()> {
    let mut buf = [0u8; 1024];
    let n = s.read(&mut buf).await?;
    let line = String::from_utf8_lossy(&buf[..n]);
    println!("{what} {}", line.lines().next().unwrap_or(""));
    s.write_all(b"HTTP/1.0 200 OK\r\nContent-Type: application/yaml\r\n\r\n")
        .await?;
    s.write_all(body).await?;
    s.shutdown().await
}
