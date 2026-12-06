//! Fetching the config: TCP, or TLS 1.3 with an SPKI pin instead of a CA.
//!
//! The verifier checks only that the server's leaf `SubjectPublicKeyInfo`
//! hashes to the pin from DHCP, that the handshake signature proves the server
//! holds that key, and (when the clock is plausible) the certificate dates.
//! No CA, no host name check: the pin is the only trust. The pin itself came
//! over unauthenticated DHCP (see `ztp/CLAUDE.md`).

use std::net::IpAddr;
use std::sync::Arc;

use nos_proto::Config;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as TlsError, SignatureScheme};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;

use crate::dhcp::Plan;
use crate::http::{self, FETCH_TIMEOUT};

/// When this binary was built (seconds since the epoch, from `build.rs`).
pub const BUILD_UNIX: i64 = {
    // `parse` is not const; the env text is a decimal literal.
    let b = env!("NOS_BUILD_UNIX").as_bytes();
    let mut i = 0;
    let mut n: i64 = 0;
    while i < b.len() {
        n = n * 10 + (b[i] - b'0') as i64;
        i += 1;
    }
    n
};

/// SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Date check. A clock before the build time is not trusted (a router with no
/// NTP boots at 1970): then `notBefore` is skipped. `notAfter` always applies.
pub fn dates_ok(not_before: i64, not_after: i64, now: i64, build: i64) -> bool {
    now <= not_after && (now < build || now >= not_before)
}

/// The leaf checks, pure so tests need no handshake: pin and dates.
pub fn check_leaf(der: &[u8], pin: &[u8; 32], now: i64, build: i64) -> Result<(), String> {
    let (_, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|e| format!("server certificate unreadable: {e}"))?;
    if sha256(cert.tbs_certificate.subject_pki.raw) != *pin {
        return Err("server certificate does not match the pinned key".into());
    }
    let v = cert.validity();
    if !dates_ok(
        v.not_before.timestamp(),
        v.not_after.timestamp(),
        now,
        build,
    ) {
        return Err("server certificate is not valid now".into());
    }
    Ok(())
}

#[derive(Debug)]
struct PinVerifier {
    pin: [u8; 32],
    algs: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        let now = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
        check_leaf(end_entity, &self.pin, now, BUILD_UNIX)
            .map(|()| ServerCertVerified::assertion())
            .map_err(TlsError::General)
    }

    fn verify_tls12_signature(
        &self,
        _m: &[u8],
        _c: &CertificateDer<'_>,
        _d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General("TLS 1.2 is not allowed".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// TLS 1.3 client config trusting exactly the key with hash `pin`.
pub fn tls_config(pin: [u8; 32]) -> Result<rustls::ClientConfig, TlsError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let algs = provider.signature_verification_algorithms;
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(PinVerifier { pin, algs }))
        .with_no_client_auth())
}

/// Fetches `plan.url` from `ip` and checks the file hash when DHCP gave one.
pub async fn get(plan: &Plan, ip: IpAddr) -> Result<Vec<u8>, String> {
    let work = async {
        let tcp = TcpStream::connect((ip, plan.url.port))
            .await
            .map_err(|e| format!("connect {ip}:{}: {e}", plan.url.port))?;
        let body = if plan.url.https {
            let pin = plan.spki.ok_or("https without a pin")?;
            let cfg = tls_config(pin).map_err(|e| e.to_string())?;
            let name = match plan.url.host.parse::<IpAddr>() {
                Ok(a) => ServerName::IpAddress(a.into()),
                Err(_) => ServerName::try_from(plan.url.host.clone())
                    .map_err(|_| "bad server name".to_string())?,
            };
            let mut tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
                .connect(name, tcp)
                .await
                .map_err(|e| format!("TLS: {e}"))?;
            http::fetch(&mut tls, &plan.url).await
        } else {
            let mut tcp = tcp;
            http::fetch(&mut tcp, &plan.url).await
        }
        .map_err(|e| e.to_string())?;
        check_hash(&body, plan.file_hash.as_ref())?;
        Ok(body)
    };
    tokio::time::timeout(FETCH_TIMEOUT, work)
        .await
        .map_err(|_| "fetch timed out".to_string())?
}

/// `body` must hash to `want` when there is one.
pub fn check_hash(body: &[u8], want: Option<&[u8; 32]>) -> Result<(), String> {
    match want {
        Some(h) if sha256(body) != *h => {
            Err("the config file does not match its SHA-256 from DHCP".into())
        }
        _ => Ok(()),
    }
}

/// Parses the file as `config.yaml` is parsed. The file must define a user,
/// else the router would come up with admin/admin.
pub fn parse_config(body: &[u8]) -> Result<Config, String> {
    let c: Config = serde_norway::from_slice(body).map_err(|e| format!("config file: {e}"))?;
    if c.users.is_empty() {
        return Err("config file defines no user".into());
    }
    Ok(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cert() -> (Vec<u8>, [u8; 32], rcgen::KeyPair) {
        let kp = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["ztp.test".into()]).unwrap();
        let c = params.self_signed(&kp).unwrap();
        let der = c.der().to_vec();
        let (_, x) = x509_parser::parse_x509_certificate(&der).unwrap();
        let pin = sha256(x.tbs_certificate.subject_pki.raw);
        (der, pin, kp)
    }

    #[test]
    fn pin_and_dates() {
        let (der, pin, _) = cert();
        let now = 1_900_000_000;
        assert!(check_leaf(&der, &pin, now, 0).is_ok());
        let mut wrong = pin;
        wrong[0] ^= 1;
        assert!(check_leaf(&der, &wrong, now, 0)
            .unwrap_err()
            .contains("pinned"));
        assert!(check_leaf(&[1, 2, 3], &pin, now, 0).is_err());
        // Far in the future: expired, whatever the build time.
        assert!(check_leaf(&der, &pin, 9_000_000_000_000, 0).is_err());
        // A 1970 clock (before the build) skips notBefore.
        assert!(check_leaf(&der, &pin, 100, BUILD_UNIX).is_ok());
        // A sane clock before notBefore fails.
        assert!(check_leaf(&der, &pin, 100, 0).is_err());
    }

    #[test]
    fn date_rules() {
        assert!(dates_ok(10, 20, 15, 5));
        assert!(!dates_ok(10, 20, 25, 5));
        assert!(!dates_ok(10, 20, 5, 1));
        assert!(dates_ok(10, 20, 5, 100));
        assert!(!dates_ok(10, 20, 25, 100));
    }

    #[test]
    fn hash_and_config() {
        let h = sha256(b"abc");
        assert!(check_hash(b"abc", Some(&h)).is_ok());
        assert!(check_hash(b"abd", Some(&h)).is_err());
        assert!(check_hash(b"anything", None).is_ok());
        let mut c = Config::default();
        let none = serde_norway::to_string(&c).unwrap();
        assert!(parse_config(none.as_bytes())
            .unwrap_err()
            .contains("no user"));
        c.users.push(nos_proto::User {
            name: "ops".into(),
            password: "pw".into(),
            role: nos_proto::UserRole::Admin,
        });
        let yaml = serde_norway::to_string(&c).unwrap();
        assert_eq!(parse_config(yaml.as_bytes()).unwrap().users.len(), 1);
        assert!(parse_config(b"hostname: [").is_err());
        assert!(parse_config(b"").is_err());
    }

    async fn hello(acceptor: tokio_rustls::TlsAcceptor, s: TcpStream) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let Ok(mut t) = acceptor.accept(s).await else {
            return;
        };
        let mut buf = [0u8; 256];
        let _ = t.read(&mut buf).await;
        let _ = t.write_all(b"HTTP/1.0 200 OK\r\n\r\nhello").await;
        let _ = t.shutdown().await;
    }

    #[tokio::test]
    async fn tls_pin_handshake() {
        let (der, pin, kp) = cert();
        let key = rustls::pki_types::PrivateKeyDer::try_from(kp.serialize_der()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(der)], key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (s, _) = listener.accept().await.unwrap();
                tokio::spawn(hello(acceptor.clone(), s));
            }
        });
        let plan = |pin: [u8; 32]| Plan {
            address: "10.0.0.2".parse().unwrap(),
            prefix_len: 24,
            router: None,
            dns: vec![],
            url: http::Url::parse(&format!("https://127.0.0.1:{port}/x")).unwrap(),
            spki: Some(pin),
            file_hash: Some(sha256(b"hello")),
        };
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        assert_eq!(get(&plan(pin), ip).await.unwrap(), b"hello");
        let mut wrong = pin;
        wrong[5] ^= 0xff;
        assert!(get(&plan(wrong), ip).await.unwrap_err().contains("TLS"));
        let mut p = plan(pin);
        p.file_hash = Some([0; 32]);
        assert!(get(&p, ip).await.unwrap_err().contains("SHA-256"));
    }
}
