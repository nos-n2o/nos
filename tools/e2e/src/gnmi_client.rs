//! A gNMI client over the harness's own TLS: the REST CA, the REST client
//! certificate (`rest::Identity`), PQ-only TLS 1.3 and HTTP/2 by ALPN (#1776).

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use hyper_util::rt::TokioIo;
use nos_gnmi::pb::g_nmi_client::GNmiClient;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tonic::codegen::http::Uri;
use tonic::transport::{Channel, Endpoint};

use crate::rest::Identity;

/// Connects to `ip:port`, presenting `identity` if given.
pub async fn connect(
    ip: &str,
    port: u16,
    ca_pem: &[u8],
    identity: Option<&Identity>,
) -> anyhow::Result<GNmiClient<Channel>> {
    let cfg = nos_pki::rest::client_config(
        ca_pem,
        identity.map(|i| (i.cert.as_slice(), i.key.as_slice())),
    )?;
    let tls = TlsConnector::from(Arc::new(cfg));
    let addr = format!("{ip}:{port}");
    let ip: IpAddr = ip.parse().context("gnmi address")?;
    let connect_addr = addr.clone();
    let channel = Endpoint::from_shared(format!("http://{addr}"))?
        .connect_timeout(Duration::from_secs(5))
        .connect_with_connector(tower::service_fn(move |_: Uri| {
            let (tls, addr) = (tls.clone(), connect_addr.clone());
            async move {
                let tcp = TcpStream::connect(&addr).await?;
                let stream = tls.connect(ServerName::IpAddress(ip.into()), tcp).await?;
                Ok::<_, std::io::Error>(TokioIo::new(stream))
            }
        }))
        .await
        .with_context(|| format!("gnmi connect to {addr}"))?;
    Ok(GNmiClient::new(channel))
}
