//! An in-process CA, so other crates' tests exercise the real TLS transport
//! instead of a plaintext hole.

use std::time::Duration;

use crate::{Ca, Identity, KeyAlg, PeerId};

/// One CA for the whole test process, so a fake server and the code under
/// test (dialing as the fallback identity `global()` provides) always agree.
pub fn shared() -> &'static TestPki {
    static SHARED: std::sync::LazyLock<TestPki> = std::sync::LazyLock::new(TestPki::new);
    &SHARED
}

/// A test CA that mints identities for fake servers and clients.
pub struct TestPki {
    ca: Ca,
}

impl Default for TestPki {
    fn default() -> Self {
        Self::new()
    }
}

impl TestPki {
    /// A fresh ML-DSA-65 test CA.
    pub fn new() -> Self {
        Self {
            ca: Ca::new(KeyAlg::MlDsa65).expect("test CA"),
        }
    }

    /// The underlying CA.
    pub fn ca(&self) -> &Ca {
        &self.ca
    }

    /// An identity for `role`/`name`, valid for an hour.
    pub fn identity(&self, role: &str, name: &str) -> Identity {
        let bundle = self
            .ca
            .issue(&PeerId::new(role, name), Duration::from_secs(3600))
            .expect("issue test identity");
        Identity::from_bundle(&bundle).expect("test identity")
    }

    /// Makes an identity from this CA the test process's own for outbound
    /// `nos_pki::connect` calls. Once per test binary — the first wins.
    pub fn install(&self, role: &str, name: &str) {
        crate::install(self.identity(role, name));
    }

    /// Trusts this CA but has no certificate — a not-yet-logged-in client.
    pub fn anonymous(&self) -> Identity {
        Identity::anonymous(self.ca.cert_der()).expect("anonymous identity")
    }
}

/// A TLS server `nos` does not control, with a certificate from a CA of its
/// own: the far end of `outbound::Connector` in other crates' tests.
pub struct OutboundServer {
    /// The CA certificate, as PEM.
    pub ca_pem: String,
    /// The accepting side.
    pub acceptor: tokio_rustls::TlsAcceptor,
}

impl OutboundServer {
    /// `dns_name` goes into the certificate. Without `post_quantum` the server
    /// offers classical key exchange groups only.
    pub fn new(dns_name: &str, post_quantum: bool) -> Self {
        use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
        use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
        let ca_key = KeyPair::generate().expect("ca key");
        let mut ca = CertificateParams::new(vec![]).expect("ca params");
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_pem = ca.self_signed(&ca_key).expect("ca cert").pem();
        let key = KeyPair::generate().expect("leaf key");
        let leaf = CertificateParams::new(vec![dns_name.to_string()])
            .expect("leaf params")
            .signed_by(&key, &Issuer::new(ca, ca_key))
            .expect("leaf cert");
        let mut provider = default_provider();
        provider.kx_groups = if post_quantum {
            vec![kx_group::X25519MLKEM768]
        } else {
            vec![kx_group::X25519, kx_group::SECP256R1]
        };
        let cfg = rustls::ServerConfig::builder_with_provider(provider.into())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("tls 1.3")
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
            )
            .expect("server config");
        Self {
            ca_pem,
            acceptor: tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(cfg)),
        }
    }
}
