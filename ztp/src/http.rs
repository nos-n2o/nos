//! URL parsing and a minimal HTTP/1.0 GET. HTTP/1.0 with `Connection: close`
//! means the body runs to end of stream: no chunked encoding, no keep-alive,
//! no redirects (a 3xx is an error). Pure parsing here; `fetch` takes any
//! `AsyncRead + AsyncWrite` so the same code runs over TCP and TLS.

use std::net::IpAddr;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Largest config file accepted.
pub const MAX_BODY: usize = 2 * 1024 * 1024;
/// Largest response header block accepted.
const MAX_HEAD: usize = 16 * 1024;
/// Whole-fetch limit (connect, handshake, transfer).
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(30);

/// `http://` or `https://` URL, reduced to what a GET needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    /// `https`.
    pub https: bool,
    /// Host name or IP literal (no brackets).
    pub host: String,
    /// TCP port.
    pub port: u16,
    /// Path and query, starting with `/`.
    pub path: String,
}

impl Url {
    /// Parses `text`; the error says what is wrong.
    pub fn parse(text: &str) -> Result<Url, &'static str> {
        if text.len() > 255 || text.bytes().any(|b| b <= b' ' || b == 0x7f || b == b'#') {
            return Err("too long, or has a space, control character or fragment");
        }
        let (https, rest) = if let Some(r) = text.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = text.strip_prefix("http://") {
            (false, r)
        } else {
            return Err("scheme is not http or https");
        };
        let (auth, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        if auth.contains('@') {
            return Err("user information is not allowed");
        }
        let (host, port) = if let Some(v6) = auth.strip_prefix('[') {
            let (h, p) = v6.split_once(']').ok_or("bad IPv6 literal")?;
            (h, p.strip_prefix(':'))
        } else {
            match auth.split_once(':') {
                Some((h, p)) => (h, Some(p)),
                None => (auth, None),
            }
        };
        let port = match port {
            Some(p) => p.parse::<u16>().map_err(|_| "bad port")?,
            None if https => 443,
            None => 80,
        };
        let hostname_ok = !host.is_empty()
            && host.len() <= 253
            && host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b':');
        if !hostname_ok || port == 0 {
            return Err("bad host or port");
        }
        Ok(Url {
            https,
            host: host.to_string(),
            port,
            path: path.to_string(),
        })
    }

    /// The host is an IP literal (no DNS needed).
    pub fn host_is_ip(&self) -> bool {
        self.host.parse::<IpAddr>().is_ok()
    }
}

/// Why a fetch failed.
#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    /// Transport failure.
    #[error("{0}")]
    Io(String),
    /// The server answered with something other than 200.
    #[error("HTTP status {0}")]
    Status(u16),
    /// The response is not valid HTTP.
    #[error("malformed HTTP response")]
    Malformed,
    /// The body is over the limit.
    #[error("response body over {} bytes", MAX_BODY)]
    TooBig,
}

/// The request bytes.
pub fn request(url: &Url) -> Vec<u8> {
    let host = if url.host.contains(':') {
        format!("[{}]", url.host)
    } else {
        url.host.clone()
    };
    format!(
        "GET {} HTTP/1.0\r\nHost: {host}\r\nUser-Agent: nos-ztpd\r\nAccept: */*\r\nConnection: close\r\n\r\n",
        url.path
    )
    .into_bytes()
}

/// Splits a whole response into its body; only `200` passes.
pub fn body_of(resp: &[u8]) -> Result<&[u8], FetchError> {
    let end = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(FetchError::Malformed)?;
    if end > MAX_HEAD {
        return Err(FetchError::Malformed);
    }
    let head = std::str::from_utf8(&resp[..end]).map_err(|_| FetchError::Malformed)?;
    let line = head.lines().next().ok_or(FetchError::Malformed)?;
    let mut parts = line.split(' ');
    let version = parts.next().unwrap_or("");
    if !version.starts_with("HTTP/1.") {
        return Err(FetchError::Malformed);
    }
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or(FetchError::Malformed)?;
    if status != 200 {
        return Err(FetchError::Status(status));
    }
    let body = &resp[end + 4..];
    // A server that sends Content-Length must have sent all of it.
    for l in head.lines().skip(1) {
        if let Some((k, v)) = l.split_once(':')
            && k.eq_ignore_ascii_case("content-length")
        {
            let n: usize = v.trim().parse().map_err(|_| FetchError::Malformed)?;
            if body.len() != n {
                return Err(FetchError::Malformed);
            }
        }
        if let Some((k, _)) = l.split_once(':')
            && k.eq_ignore_ascii_case("transfer-encoding")
        {
            return Err(FetchError::Malformed);
        }
    }
    Ok(body)
}

/// Sends the GET over `io` and returns the body. Reads at most `MAX_BODY` plus
/// the header block, so a hostile server cannot fill memory.
pub async fn fetch<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    url: &Url,
) -> Result<Vec<u8>, FetchError> {
    let e = |e: std::io::Error| FetchError::Io(e.to_string());
    io.write_all(&request(url)).await.map_err(e)?;
    io.flush().await.map_err(e)?;
    let mut resp = Vec::new();
    io.take((MAX_BODY + MAX_HEAD + 1) as u64)
        .read_to_end(&mut resp)
        .await
        .map_err(e)?;
    if resp.len() > MAX_BODY + MAX_HEAD {
        return Err(FetchError::TooBig);
    }
    let body = body_of(&resp)?;
    if body.len() > MAX_BODY {
        return Err(FetchError::TooBig);
    }
    Ok(body.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        let u = Url::parse("https://10.0.0.1/ztp/a.yaml?x=1").unwrap();
        assert_eq!(
            (u.https, u.port, u.path.as_str()),
            (true, 443, "/ztp/a.yaml?x=1")
        );
        assert!(u.host_is_ip());
        let u = Url::parse("http://host.example:8080").unwrap();
        assert_eq!((u.https, u.port, u.path.as_str()), (false, 8080, "/"));
        assert!(!u.host_is_ip());
        let u = Url::parse("http://[2001:db8::1]:81/x").unwrap();
        assert_eq!((u.host.as_str(), u.port), ("2001:db8::1", 81));
        assert!(u.host_is_ip());
        for bad in [
            "ftp://h/x",
            "https://",
            "https://u:p@h/x",
            "http://h:0/x",
            "http://h:99999/x",
            "http://h/x#frag",
            "http://h /x",
            "http://[::1/x",
            "http://ho_st/x",
            "tftp",
        ] {
            assert!(Url::parse(bad).is_err(), "{bad}");
        }
        assert!(Url::parse(&format!("http://h/{}", "a".repeat(300))).is_err());
    }

    #[test]
    fn request_text() {
        let r = String::from_utf8(request(&Url::parse("http://10.0.0.1:81/a").unwrap())).unwrap();
        assert!(r.starts_with("GET /a HTTP/1.0\r\nHost: 10.0.0.1\r\n"));
        assert!(r.ends_with("\r\n\r\n"));
        let r = String::from_utf8(request(&Url::parse("http://[::1]/a").unwrap())).unwrap();
        assert!(r.contains("Host: [::1]"));
    }

    #[test]
    fn responses() {
        assert_eq!(body_of(b"HTTP/1.0 200 OK\r\n\r\nabc").unwrap(), b"abc");
        assert_eq!(
            body_of(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc").unwrap(),
            b"abc"
        );
        assert!(matches!(
            body_of(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc"),
            Err(FetchError::Malformed)
        ));
        assert!(matches!(
            body_of(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"),
            Err(FetchError::Malformed)
        ));
        // A redirect is an error, not followed.
        assert!(matches!(
            body_of(b"HTTP/1.1 302 Found\r\nLocation: http://x/\r\n\r\n"),
            Err(FetchError::Status(302))
        ));
        assert!(matches!(
            body_of(b"HTTP/1.1 404 NF\r\n\r\n"),
            Err(FetchError::Status(404))
        ));
        for bad in [
            &b""[..],
            b"garbage",
            b"HTTP/1.1 abc\r\n\r\n",
            b"SMTP 200 OK\r\n\r\n",
            b"HTTP/1.0 200 OK\r\n",
        ] {
            assert!(
                matches!(body_of(bad), Err(FetchError::Malformed)),
                "{bad:?}"
            );
        }
    }

    #[tokio::test]
    async fn fetch_over_a_pipe_and_size_limit() {
        let url = Url::parse("http://10.0.0.1/x").unwrap();
        let (mut a, mut b) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let n = b.read(&mut buf).await.unwrap();
            assert!(buf[..n].starts_with(b"GET /x HTTP/1.0"));
            b.write_all(b"HTTP/1.0 200 OK\r\n\r\nhello").await.unwrap();
        });
        assert_eq!(fetch(&mut a, &url).await.unwrap(), b"hello");
        server.await.unwrap();

        let (mut a, mut b) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            let _ = b.read(&mut buf).await.unwrap();
            let _ = b.write_all(b"HTTP/1.0 200 OK\r\n\r\n").await;
            let chunk = vec![b'a'; 64 * 1024];
            for _ in 0..40 {
                if b.write_all(&chunk).await.is_err() {
                    break;
                }
            }
        });
        assert!(matches!(fetch(&mut a, &url).await, Err(FetchError::TooBig)));
        drop(a);
        let _ = server.await;
    }
}
