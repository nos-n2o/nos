//! NTS Key Establishment (RFC 8915 section 4): the record codec and the TLS
//! 1.3 client.
//!
//! TLS policy exception (documented in `docs/architecture/ipc-security.md`):
//! the NTS-KE servers are third parties, so this client uses rustls' default
//! (classical) groups, TLS 1.3 only, ALPN `ntske/1`; never `nos-pki`'s
//! post-quantum policy, which no public NTS-KE server speaks.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::nts::{AEAD_SIV_CMAC_256, KEY_LEN};

/// Default NTS-KE TCP port.
pub const KE_PORT: u16 = 4460;
const ALPN: &[u8] = b"ntske/1";
const EXPORTER_LABEL: &[u8] = b"EXPORTER-network-time-security";
const MAX_RESPONSE: usize = 16 * 1024;
const STEP_TIMEOUT: Duration = Duration::from_secs(10);

const R_END: u16 = 0;
const R_NEXT_PROTO: u16 = 1;
const R_ERROR: u16 = 2;
const R_WARNING: u16 = 3;
const R_AEAD: u16 = 4;
const R_COOKIE: u16 = 5;
const R_SERVER: u16 = 6;
const R_PORT: u16 = 7;

/// Why a key establishment failed.
#[derive(Debug, thiserror::Error)]
pub enum KeError {
    /// Network or TLS.
    #[error("nts-ke i/o: {0}")]
    Io(#[from] std::io::Error),
    /// The server's answer breaks RFC 8915.
    #[error("nts-ke protocol: {0}")]
    Protocol(&'static str),
    /// The server sent an Error record.
    #[error("nts-ke server error code {0}")]
    Server(u16),
}

/// Who may be an NTS-KE server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trust {
    /// `webpki-roots`.
    Roots,
    /// PEM CA certificate(s).
    CaPem(String),
    /// SHA-256 of the server certificate.
    Fingerprint([u8; 32]),
}

fn record(out: &mut Vec<u8>, critical: bool, ty: u16, body: &[u8]) {
    let t = if critical { 0x8000 | ty } else { ty };
    out.extend_from_slice(&t.to_be_bytes());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
}

/// Our request: NTPv4 protocol, AES-SIV-CMAC-256, end.
pub fn request() -> Vec<u8> {
    let mut v = Vec::new();
    record(&mut v, true, R_NEXT_PROTO, &0u16.to_be_bytes());
    record(&mut v, false, R_AEAD, &AEAD_SIV_CMAC_256.to_be_bytes());
    record(&mut v, true, R_END, &[]);
    v
}

/// A parsed server answer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Response {
    /// The AEAD the server chose.
    pub aead: u16,
    /// Cookies, in order.
    pub cookies: Vec<Vec<u8>>,
    /// NTP server name to use instead of the KE host.
    pub server: Option<String>,
    /// NTP port.
    pub port: Option<u16>,
}

/// `Ok(None)` when the End of Message record has not arrived yet.
pub fn parse_response(buf: &[u8]) -> Result<Option<Response>, KeError> {
    let (mut at, mut r) = (0, Response::default());
    let (mut proto_ok, mut aead_ok) = (false, false);
    loop {
        if buf.len() < at + 4 {
            return Ok(None);
        }
        let t = u16::from_be_bytes([buf[at], buf[at + 1]]);
        let len = usize::from(u16::from_be_bytes([buf[at + 2], buf[at + 3]]));
        if buf.len() < at + 4 + len {
            return Ok(None);
        }
        let body = &buf[at + 4..at + 4 + len];
        at += 4 + len;
        let (critical, ty) = (t & 0x8000 != 0, t & 0x7FFF);
        match ty {
            R_END => {
                return if proto_ok && aead_ok && !r.cookies.is_empty() {
                    Ok(Some(r))
                } else {
                    Err(KeError::Protocol("incomplete answer"))
                };
            }
            R_NEXT_PROTO => {
                proto_ok = body == [0, 0];
                if !proto_ok {
                    return Err(KeError::Protocol("server did not pick NTPv4"));
                }
            }
            R_ERROR => {
                return Err(KeError::Server(
                    body.get(..2)
                        .map_or(0, |b| u16::from_be_bytes([b[0], b[1]])),
                ));
            }
            R_WARNING => {}
            R_AEAD => {
                if body.len() != 2 {
                    return Err(KeError::Protocol("bad AEAD record"));
                }
                r.aead = u16::from_be_bytes([body[0], body[1]]);
                aead_ok = r.aead == AEAD_SIV_CMAC_256;
                if !aead_ok {
                    return Err(KeError::Protocol("server picked an AEAD we did not offer"));
                }
            }
            R_COOKIE => r.cookies.push(body.to_vec()),
            R_SERVER => {
                r.server = Some(String::from_utf8_lossy(body).into_owned());
            }
            R_PORT if body.len() == 2 => r.port = Some(u16::from_be_bytes([body[0], body[1]])),
            _ if critical => return Err(KeError::Protocol("unknown critical record")),
            _ => {}
        }
    }
}

/// The two keys NTS-KE yields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Keys {
    /// Client to server.
    pub c2s: [u8; KEY_LEN],
    /// Server to client.
    pub s2c: [u8; KEY_LEN],
}

/// What a successful run returns.
#[derive(Debug)]
pub struct Outcome {
    /// Session keys.
    pub keys: Keys,
    /// The server's answer.
    pub response: Response,
}

fn bad<E>(_: E) -> KeError {
    KeError::Protocol("bad trust anchor")
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// TLS 1.3 only, ALPN `ntske/1`, no resumption.
pub fn tls_config(trust: &Trust) -> Result<ClientConfig, KeError> {
    let provider = provider();
    let verifier: Arc<dyn ServerCertVerifier> = match trust {
        Trust::Roots => {
            let roots = RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .map_err(bad)?
        }
        Trust::CaPem(pem) => {
            let mut roots = RootCertStore::empty();
            for c in CertificateDer::pem_slice_iter(pem.as_bytes()) {
                roots
                    .add(c.map_err(|_| KeError::Protocol("bad CA pem"))?)
                    .map_err(bad)?;
            }
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .map_err(bad)?
        }
        Trust::Fingerprint(fp) => Arc::new(Fingerprint {
            expected: *fp,
            provider: provider.clone(),
        }),
    };
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(bad)?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![ALPN.to_vec()];
    cfg.resumption = rustls::client::Resumption::disabled();
    cfg.enable_early_data = false;
    Ok(cfg)
}

/// The one certificate with this SHA-256 is accepted; the handshake
/// signature is still verified.
#[derive(Debug)]
struct Fingerprint {
    expected: [u8; 32],
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for Fingerprint {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let got: [u8; 32] = Sha256::digest(end_entity.as_ref()).into();
        if got == self.expected {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(m, c, d, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(m, c, d, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Where the TCP connection leaves from.
#[derive(Debug, Clone, Default)]
pub struct Egress {
    /// `SO_BINDTODEVICE` (the routing table's VRF device).
    pub device: Option<String>,
    /// `bind(2)` address.
    pub source: Option<IpAddr>,
}

/// TCP connect with `Egress`, a bounded wait.
pub async fn connect_tcp(addr: SocketAddr, egress: &Egress) -> std::io::Result<TcpStream> {
    let egress = egress.clone();
    let std = tokio::task::spawn_blocking(move || -> std::io::Result<std::net::TcpStream> {
        use socket2::{Domain, Socket, Type};
        let s = Socket::new(Domain::for_address(addr), Type::STREAM, None)?;
        if let Some(d) = &egress.device {
            s.bind_device(Some(d.as_bytes()))?;
        }
        if let Some(ip) = egress.source {
            s.bind(&SocketAddr::new(ip, 0).into())?;
        }
        s.connect_timeout(&addr.into(), STEP_TIMEOUT)?;
        s.set_nonblocking(true)?;
        Ok(s.into())
    })
    .await
    .map_err(std::io::Error::other)??;
    TcpStream::from_std(std)
}

/// One key establishment against `addr`; `name` is what the certificate must
/// carry (the configured host).
pub async fn run(
    addr: SocketAddr,
    name: ServerName<'static>,
    trust: &Trust,
    egress: &Egress,
) -> Result<Outcome, KeError> {
    let connector = TlsConnector::from(Arc::new(tls_config(trust)?));
    let tcp = connect_tcp(addr, egress).await?;
    let mut tls = tokio::time::timeout(STEP_TIMEOUT, connector.connect(name, tcp))
        .await
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;
    if tls.get_ref().1.alpn_protocol() != Some(ALPN) {
        return Err(KeError::Protocol("ALPN ntske/1 not negotiated"));
    }
    tls.write_all(&request()).await?;
    let mut buf = Vec::new();
    let response = loop {
        if let Some(r) = parse_response(&buf)? {
            break r;
        }
        if buf.len() > MAX_RESPONSE {
            return Err(KeError::Protocol("answer too long"));
        }
        let mut chunk = [0u8; 2048];
        let n = tokio::time::timeout(STEP_TIMEOUT, tls.read(&mut chunk))
            .await
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;
        if n == 0 {
            return Err(KeError::Protocol("closed before End of Message"));
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let conn = tls.get_ref().1;
    let key = |dir: u8| -> Result<[u8; KEY_LEN], KeError> {
        let ctx = [
            0,
            0,
            (AEAD_SIV_CMAC_256 >> 8) as u8,
            AEAD_SIV_CMAC_256 as u8,
            dir,
        ];
        conn.export_keying_material([0u8; KEY_LEN], EXPORTER_LABEL, Some(&ctx))
            .map_err(|_| KeError::Protocol("key export failed"))
    };
    Ok(Outcome {
        keys: Keys {
            c2s: key(0)?,
            s2c: key(1)?,
        },
        response,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(extra: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
        let mut v = Vec::new();
        record(&mut v, true, R_NEXT_PROTO, &[0, 0]);
        record(&mut v, false, R_AEAD, &[0, 15]);
        record(&mut v, false, R_COOKIE, &[1; 90]);
        record(&mut v, false, R_COOKIE, &[2; 90]);
        extra(&mut v);
        record(&mut v, true, R_END, &[]);
        v
    }

    #[test]
    fn request_is_the_three_records() {
        assert_eq!(
            request(),
            [0x80, 1, 0, 2, 0, 0, 0, 4, 0, 2, 0, 15, 0x80, 0, 0, 0]
        );
    }

    #[test]
    fn parses_cookies_server_and_port() {
        let b = answer(|v| {
            record(v, false, R_SERVER, b"ntp.example");
            record(v, false, R_PORT, &[0x1f, 0x90]);
            record(v, false, R_WARNING, &[0, 1]);
            record(v, false, 0x1234, &[]);
        });
        let r = parse_response(&b).unwrap().unwrap();
        assert_eq!(r.cookies.len(), 2);
        assert_eq!(r.server.as_deref(), Some("ntp.example"));
        assert_eq!(r.port, Some(8080));
        assert_eq!(r.aead, 15);
    }

    #[test]
    fn partial_input_waits() {
        let b = answer(|_| {});
        for cut in [0, 3, 10, b.len() - 1] {
            assert!(parse_response(&b[..cut]).unwrap().is_none(), "{cut}");
        }
    }

    #[test]
    fn refusals() {
        let unknown = answer(|v| record(v, true, 0x1234, &[]));
        assert!(matches!(
            parse_response(&unknown),
            Err(KeError::Protocol(_))
        ));
        let mut e = Vec::new();
        record(&mut e, true, R_ERROR, &[0, 1]);
        assert!(matches!(parse_response(&e), Err(KeError::Server(1))));
        let mut v = Vec::new();
        record(&mut v, true, R_NEXT_PROTO, &[0, 0]);
        record(&mut v, false, R_AEAD, &[0, 17]);
        assert!(parse_response(&v).is_err());
        let mut nocookie = Vec::new();
        record(&mut nocookie, true, R_NEXT_PROTO, &[0, 0]);
        record(&mut nocookie, false, R_AEAD, &[0, 15]);
        record(&mut nocookie, true, R_END, &[]);
        assert!(parse_response(&nocookie).is_err());
    }

    #[test]
    fn tls_config_builds_for_every_trust() {
        assert!(tls_config(&Trust::Roots).is_ok());
        assert!(tls_config(&Trust::Fingerprint([0; 32])).is_ok());
        assert!(tls_config(&Trust::CaPem(String::new())).is_err());
    }
}
