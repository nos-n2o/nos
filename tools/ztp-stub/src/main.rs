//! Lab-only fixture for `nos-e2e`'s `ztp` phase (#1841): the DHCP server, DNS
//! server and HTTP/HTTPS file server a factory-default router meets. One
//! process, one answer: the harness restarts it per case with other flags.
//!
//! The HTTPS certificate is generated at start (self-signed, no CA); its SPKI
//! hash goes into DHCP option 224 unless `--spki` says otherwise, and the
//! SHA-256 of the served file into option 225 unless `--file-sha` does.
//! Every request is one stdout line (`dhcp offer`, `http GET /ztp.yaml`, ...),
//! which is what the phase asserts on. Needs root (ports 67, 53, 80, 443).

mod lease;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use base64::Engine;
use clap::Parser;
use nos_dhcp::v4::{self, Reply};
use nos_dhcp::{MsgType, CLIENT_PORT, MAX_PACKET, SERVER_PORT};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

/// `nos-ztp-stub <serve flags>` runs the fixture; `nos-ztp-stub client <iface>
/// <mac>` is a DHCP client on one link (#1743); `nos-ztp-stub lease` is an
/// address server on one link (#2068).
#[derive(Parser)]
#[command(
    name = "nos-ztp-stub",
    args_conflicts_with_subcommands = true,
    subcommand_negates_reqs = true
)]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
    #[command(flatten)]
    serve: Option<Args>,
}

#[derive(clap::Subcommand)]
enum Cmd {
    Client { iface: String, mac: String },
    Lease(lease::Args),
}

#[derive(clap::Args)]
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
    /// A relayed request (`giaddr` set) is answered without echoing option 82.
    #[arg(long)]
    no_echo: bool,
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
    match Cli::parse() {
        Cli {
            cmd: Some(Cmd::Client { iface, mac }),
            ..
        } => client(&[iface, mac], &Net::default()).await,
        Cli {
            cmd: Some(Cmd::Lease(a)),
            ..
        } => lease::run(&a).await,
        Cli { serve: Some(a), .. } => serve_all(&a, [67, 53, 80, 443]).await,
        _ => anyhow::bail!("usage: nos-ztp-stub <serve flags> | client <iface> <mac>"),
    }
}

/// DHCP, DNS, HTTP and HTTPS on `ports` (in that order).
async fn serve_all(a: &Args, ports: [u16; 4]) -> anyhow::Result<()> {
    let (reply, body, tls, _spki) = prepare(a)?;
    let dhcp = tokio::spawn(serve_dhcp(
        UdpSocket::bind(("0.0.0.0", ports[0])).await?,
        reply,
        !a.no_echo,
        (CLIENT_PORT, SERVER_PORT),
    ));
    let dns = tokio::spawn(serve_dns(
        UdpSocket::bind(SocketAddr::from((a.ip, ports[1]))).await?,
        a.ip,
    ));
    let http = tokio::spawn(serve_http(
        TcpListener::bind(("0.0.0.0", ports[2])).await?,
        body.clone(),
        None,
    ));
    let https = tokio::spawn(serve_http(
        TcpListener::bind(("0.0.0.0", ports[3])).await?,
        body,
        Some(tokio_rustls::TlsAcceptor::from(Arc::new(tls))),
    ));
    let (r, ..) = tokio::join!(dhcp, dns, http, https);
    r??;
    Ok(())
}

/// The DHCP answer, the served file, the TLS server config and the SPKI hash
/// of its certificate.
fn prepare(a: &Args) -> anyhow::Result<(Reply, Vec<u8>, rustls::ServerConfig, [u8; 32])> {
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
    let key = rustls::pki_types::PrivateKeyDer::try_from(kp.serialize_der())
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])?
    .with_no_client_auth()
    .with_single_cert(vec![der.into()], key)?;
    Ok((reply, body, tls, spki))
}

async fn serve_dhcp(
    sock: UdpSocket,
    reply: Reply,
    echo: bool,
    ports: (u16, u16),
) -> anyhow::Result<()> {
    sock.set_broadcast(true)?;
    let mut buf = [0u8; MAX_PACKET];
    loop {
        let (n, _) = sock.recv_from(&mut buf).await?;
        let Some((xid, mac, kind)) = v4::parse_request(&buf[..n]) else {
            continue;
        };
        let (answer, name) = match kind {
            MsgType::Discover => (MsgType::Offer, "offer"),
            MsgType::Request => (MsgType::Ack, "ack"),
            _ => continue,
        };
        let giaddr = Ipv4Addr::new(buf[24], buf[25], buf[26], buf[27]);
        let mut out = v4::encode_reply(answer, xid, mac, &reply);
        if giaddr.is_unspecified() {
            println!("dhcp {name} to {mac:02x?}");
            sock.send_to(&out, (Ipv4Addr::BROADCAST, ports.0)).await?;
            continue;
        }
        // A relayed request (#1743): log what the relay added, answer the
        // relay (RFC 2131 s4.1.1), echo option 82 unless told not to.
        let opt82 = nos_dhcp::options(&buf[..n])
            .and_then(|o| {
                o.into_iter()
                    .find(|(c, _)| *c == nos_dhcp::agent::OPT_AGENT_INFO)
            })
            .map(|(_, v)| v.to_vec());
        let sub = |c: u8| {
            opt82
                .as_deref()
                .and_then(|b| nos_dhcp::agent::sub_option(b, c))
        };
        let text = |c: u8| {
            sub(c).map_or("-".to_string(), |v| {
                String::from_utf8_lossy(&v).into_owned()
            })
        };
        let ip = |c: u8| {
            sub(c)
                .and_then(|v| <[u8; 4]>::try_from(v).ok())
                .map_or("-".to_string(), |v| Ipv4Addr::from(v).to_string())
        };
        println!(
            "dhcp {name} relayed giaddr={giaddr} hops={} circuit={} remote={} link={} sid={}",
            buf[3],
            text(nos_dhcp::agent::SUB_CIRCUIT_ID),
            text(nos_dhcp::agent::SUB_REMOTE_ID),
            ip(nos_dhcp::agent::SUB_LINK_SELECTION),
            ip(nos_dhcp::agent::SUB_SERVER_ID_OVERRIDE),
        );
        out[24..28].copy_from_slice(&giaddr.octets());
        out[10..12].copy_from_slice(&buf[10..12]);
        if let (true, Some(body)) = (echo, opt82) {
            if out.last() == Some(&nos_dhcp::OPT_END) {
                out.pop();
            }
            out.push(nos_dhcp::agent::OPT_AGENT_INFO);
            out.push(u8::try_from(body.len()).unwrap_or(255));
            out.extend_from_slice(&body);
            out.push(nos_dhcp::OPT_END);
        }
        sock.send_to(&out, (giaddr, ports.1)).await?;
    }
}

/// Every `A` query is answered with `ip`.
async fn serve_dns(sock: UdpSocket, ip: Ipv4Addr) -> anyhow::Result<()> {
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
    l: TcpListener,
    body: Vec<u8>,
    tls: Option<tokio_rustls::TlsAcceptor>,
) -> anyhow::Result<()> {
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

/// Where the client talks; the default is the real wire.
struct Net {
    port: u16,
    to: SocketAddr,
    device: bool,
}

impl Default for Net {
    fn default() -> Self {
        Self {
            port: CLIENT_PORT,
            to: SocketAddr::from((Ipv4Addr::BROADCAST, SERVER_PORT)),
            device: true,
        }
    }
}

/// One DHCP exchange as a client on `iface` with `mac` (hex, 12 digits): a
/// DISCOVER with the broadcast flag, the OFFER, a REQUEST, the ACK. One stdout
/// line per step; exit 1 when a reply does not come in 5 s.
async fn client(args: &[String], net: &Net) -> anyhow::Result<()> {
    let [iface, mac_hex] = args else {
        anyhow::bail!("client <iface> <mac-hex>");
    };
    let mut mac = [0u8; 6];
    for (i, m) in mac.iter_mut().enumerate() {
        *m = u8::from_str_radix(&mac_hex[2 * i..2 * i + 2], 16)?;
    }
    let sock = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    sock.set_reuse_address(true)?;
    sock.set_broadcast(true)?;
    if net.device {
        sock.bind_device(Some(iface.as_bytes()))?;
    }
    sock.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, net.port)).into())?;
    sock.set_nonblocking(true)?;
    let sock = UdpSocket::from_std(sock.into())?;
    let xid = 0x1743_0001;
    let send = |kind: MsgType, extra: &[(u8, Vec<u8>)]| {
        let mut b = nos_dhcp::Builder::new(1, xid, mac)
            .broadcast()
            .option(nos_dhcp::OPT_MSG_TYPE, &[kind.code()]);
        for (c, v) in extra {
            b = b.option(*c, v);
        }
        b.finish()
    };
    let to = net.to;
    let mut buf = [0u8; MAX_PACKET];
    sock.send_to(&send(MsgType::Discover, &[]), to).await?;
    let offer = wait_reply(&sock, &mut buf, 2).await?;
    println!("client offer yiaddr={} opt82={}", offer.0, offer.1);
    let extra = [
        (nos_dhcp::OPT_REQUESTED_IP, offer.0.octets().to_vec()),
        (nos_dhcp::OPT_SERVER_ID, offer.2.octets().to_vec()),
    ];
    sock.send_to(&send(MsgType::Request, &extra), to).await?;
    let ack = wait_reply(&sock, &mut buf, 5).await?;
    println!("client ack yiaddr={} opt82={}", ack.0, ack.1);
    Ok(())
}

/// `(yiaddr, option 82 present, server id)` of the next reply of our xid.
async fn wait_reply(
    sock: &UdpSocket,
    buf: &mut [u8],
    kind: u8,
) -> anyhow::Result<(Ipv4Addr, bool, Ipv4Addr)> {
    loop {
        let n = tokio::time::timeout(std::time::Duration::from_secs(5), sock.recv(buf))
            .await
            .map_err(|_| anyhow::anyhow!("no DHCP reply in 5 s"))??;
        let p = &buf[..n];
        let Some(opts) = nos_dhcp::options(p) else {
            continue;
        };
        let get = |c: u8| opts.iter().find(|(k, _)| *k == c).map(|(_, v)| *v);
        if p[0] != 2 || p[4..8] != 0x1743_0001u32.to_be_bytes() || get(53) != Some(&[kind][..]) {
            continue;
        }
        let sid = get(nos_dhcp::OPT_SERVER_ID)
            .and_then(|v| <[u8; 4]>::try_from(v).ok())
            .map_or(Ipv4Addr::UNSPECIFIED, Ipv4Addr::from);
        return Ok((
            Ipv4Addr::new(p[16], p[17], p[18], p[19]),
            get(nos_dhcp::agent::OPT_AGENT_INFO).is_some(),
            sid,
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: [u8; 6] = [2, 0, 0, 0, 0, 9];

    fn reply() -> Reply {
        Reply {
            yiaddr: Ipv4Addr::new(10, 0, 0, 50),
            server_id: Some(Ipv4Addr::LOCALHOST),
            routers: vec![Ipv4Addr::LOCALHOST],
            bootfile: Some(b"http://x/ztp.yaml".to_vec()),
            ..Reply::default()
        }
    }

    fn request(kind: MsgType, giaddr: Ipv4Addr, opt82: bool) -> Vec<u8> {
        let mut b =
            nos_dhcp::Builder::new(1, 7, MAC).option(nos_dhcp::OPT_MSG_TYPE, &[kind.code()]);
        if opt82 {
            b = b.option(
                nos_dhcp::agent::OPT_AGENT_INFO,
                &[1, 3, b'e', b't', b'h', 2, 1, 9],
            );
        }
        let mut p = b.finish();
        p[24..28].copy_from_slice(&giaddr.octets());
        p
    }

    #[test]
    fn hex_and_pick() {
        assert_eq!(hex(&"ab".repeat(32)).unwrap(), vec![0xab; 32]);
        assert!(hex("ab").is_err());
        assert!(hex(&"zz".repeat(32)).is_err());
        assert_eq!(pick("none", [1; 32]).unwrap(), None);
        assert_eq!(pick("auto", [1; 32]).unwrap(), Some(vec![1; 32]));
        assert_eq!(pick(&"01".repeat(32), [9; 32]).unwrap(), Some(vec![1; 32]));
        assert!(pick("nope", [0; 32]).is_err());
    }

    #[tokio::test]
    async fn dhcp_relayed_requests_are_answered_with_option_82_echo() {
        for echo in [true, false] {
            let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = srv.local_addr().unwrap();
            let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let rport = relay.local_addr().unwrap().port();
            let t = tokio::spawn(serve_dhcp(srv, reply(), echo, (1, rport)));
            // A message that is neither DISCOVER nor REQUEST is skipped.
            relay
                .send_to(&request(MsgType::Release, Ipv4Addr::LOCALHOST, true), addr)
                .await
                .unwrap();
            relay.send_to(&[1, 2, 3], addr).await.unwrap();
            for (kind, want) in [
                (MsgType::Discover, MsgType::Offer),
                (MsgType::Request, MsgType::Ack),
            ] {
                relay
                    .send_to(&request(kind, Ipv4Addr::LOCALHOST, true), addr)
                    .await
                    .unwrap();
                let mut buf = [0u8; MAX_PACKET];
                let n =
                    tokio::time::timeout(std::time::Duration::from_secs(3), relay.recv(&mut buf))
                        .await
                        .unwrap()
                        .unwrap();
                let opts = nos_dhcp::options(&buf[..n]).unwrap();
                assert!(opts.iter().any(|(c, v)| *c == 53 && *v == [want.code()]));
                assert_eq!(
                    opts.iter()
                        .any(|(c, _)| *c == nos_dhcp::agent::OPT_AGENT_INFO),
                    echo
                );
                assert_eq!(&buf[24..28], &[127, 0, 0, 1]);
            }
            t.abort();
        }
    }

    #[tokio::test]
    async fn dhcp_unrelayed_answer_goes_to_the_broadcast_port() {
        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = srv.local_addr().unwrap();
        let t = tokio::spawn(serve_dhcp(srv, reply(), true, (9, 9)));
        let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        c.send_to(
            &request(MsgType::Discover, Ipv4Addr::UNSPECIFIED, false),
            addr,
        )
        .await
        .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(!t.is_finished() || t.await.is_ok());
    }

    #[tokio::test]
    async fn dns_answers_every_a_query() {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let t = tokio::spawn(serve_dns(sock, Ipv4Addr::new(10, 9, 8, 7)));
        let c = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut q = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        q.extend_from_slice(b"\x04host\x03lab\x00\x00\x01\x00\x01");
        // Too short and "already a response" are ignored.
        c.send_to(&[0; 5], addr).await.unwrap();
        let mut resp = q.clone();
        resp[2] = 0x80;
        c.send_to(&resp, addr).await.unwrap();
        c.send_to(&q, addr).await.unwrap();
        let mut buf = [0u8; 512];
        let n = tokio::time::timeout(std::time::Duration::from_secs(3), c.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..2], &[0x12, 0x34]);
        assert_eq!(&buf[n - 4..n], &[10, 9, 8, 7]);
        t.abort();
    }

    #[tokio::test]
    async fn http_serves_the_body_and_logs() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let t = tokio::spawn(serve_http(l, b"hostname: x\n".to_vec(), None));
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(b"GET /ztp.yaml HTTP/1.0\r\n\r\n")
            .await
            .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        assert!(out.starts_with("HTTP/1.0 200") && out.ends_with("hostname: x\n"));
        t.abort();
    }

    #[tokio::test]
    async fn client_rejects_bad_arguments() {
        assert!(client(&[], &Net::default()).await.is_err());
        assert!(client(&["eth9".into(), "zz".into()], &Net::default())
            .await
            .is_err());
    }

    fn args(extra: &[&str]) -> Args {
        let mut v = vec![
            "nos-ztp-stub",
            "--ip",
            "127.0.0.1",
            "--offer",
            "10.0.0.50",
            "--config-b64",
            "aG9zdG5hbWU6IHgK",
        ];
        v.extend_from_slice(extra);
        Cli::parse_from(v).serve.unwrap()
    }

    #[test]
    fn prepare_builds_the_answer() {
        let (r, body, _tls, spki) = prepare(&args(&[])).unwrap();
        assert_eq!(body, b"hostname: x\n");
        assert_eq!(r.spki_sha256.as_deref(), Some(&spki[..]));
        assert!(r.file_sha256.is_none());
        assert_eq!(
            r.bootfile.as_deref(),
            Some(&b"https://127.0.0.1/ztp.yaml"[..])
        );
        let (r, ..) =
            prepare(&args(&["--no-url", "--spki", "none", "--file-sha", "auto"])).unwrap();
        assert!(r.bootfile.is_none() && r.spki_sha256.is_none() && r.file_sha256.is_some());
        assert!(prepare(&args(&["--spki", "zz"])).is_err());
    }

    #[tokio::test]
    async fn https_serves_to_a_pinned_client() {
        let (_, body, tls, spki) = prepare(&args(&["--scheme", "https"])).unwrap();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let t = tokio::spawn(serve_http(
            l,
            body.clone(),
            Some(tokio_rustls::TlsAcceptor::from(Arc::new(tls))),
        ));
        let plan = nos_ztp::dhcp::Plan {
            address: Ipv4Addr::new(10, 0, 0, 50),
            prefix_len: 24,
            router: None,
            dns: vec![],
            url: nos_ztp::http::Url {
                https: true,
                host: "127.0.0.1".into(),
                port,
                path: "/ztp.yaml".into(),
            },
            spki: Some(spki),
            file_hash: None,
        };
        let got = nos_ztp::fetch::get(&plan, "127.0.0.1".parse().unwrap())
            .await
            .unwrap();
        assert_eq!(got, body);
        // A wrong pin is refused by the client.
        let mut bad = plan;
        bad.spki = Some([0; 32]);
        assert!(nos_ztp::fetch::get(&bad, "127.0.0.1".parse().unwrap())
            .await
            .is_err());
        t.abort();
    }

    #[tokio::test]
    async fn the_client_gets_a_lease_from_a_server() {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let to = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; MAX_PACKET];
            loop {
                let (n, from) = sock.recv_from(&mut buf).await.unwrap();
                let Some((xid, mac, kind)) = v4::parse_request(&buf[..n]) else {
                    continue;
                };
                let answer = match kind {
                    MsgType::Discover => MsgType::Offer,
                    MsgType::Request => MsgType::Ack,
                    _ => continue,
                };
                let out = v4::encode_reply(answer, xid, mac, &reply());
                sock.send_to(&out, from).await.unwrap();
            }
        });
        let net = Net {
            port: 0,
            to,
            device: false,
        };
        client(&["lo".into(), "020000000009".into()], &net)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn serve_all_binds_the_four_listeners() {
        let udp = || {
            std::net::UdpSocket::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port()
        };
        let tcp = || {
            std::net::TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap()
                .port()
        };
        let a = args(&[]);
        let t = tokio::spawn(async move { serve_all(&a, [udp(), udp(), tcp(), tcp()]).await });
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        assert!(!t.is_finished(), "a listener failed to bind");
        t.abort();
    }

    #[test]
    fn the_command_line_is_a_fixture_or_a_client() {
        let c = Cli::try_parse_from(["nos-ztp-stub", "client", "eth1", "020000000009"]).unwrap();
        assert!(matches!(c.cmd, Some(Cmd::Client { .. })) && c.serve.is_none());
        let s = Cli::try_parse_from([
            "nos-ztp-stub",
            "--ip",
            "10.0.0.1",
            "--offer",
            "10.0.0.2",
            "--config-b64",
            "eA==",
        ])
        .unwrap();
        assert!(s.cmd.is_none() && s.serve.is_some());
        assert!(Cli::try_parse_from(["nos-ztp-stub", "--ip", "10.0.0.1"]).is_err());
    }
}
