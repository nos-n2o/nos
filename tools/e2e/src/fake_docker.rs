//! A fake Docker API server for unit tests (#1886): a local `TcpListener` that
//! answers the few calls the code under test makes and records them in order.
//! It shows that the code does what we expect from Docker, not that Docker does.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use bollard::Docker;

use crate::docker::Dock;

/// One request: method, path without the `/vX.YY` prefix, body.
pub struct Req {
    pub method: String,
    pub path: String,
    pub body: String,
}

pub enum Reply {
    /// Status and JSON body.
    Json(u16, String),
    /// The upgraded exec attach: one stdout frame with this text.
    Exec(String),
}

pub struct Fake {
    pub dock: Dock,
    /// `METHOD path` of each request, in order.
    pub calls: Arc<Mutex<Vec<String>>>,
    /// The bodies of the POSTs, in order, as `path body`.
    pub bodies: Arc<Mutex<Vec<String>>>,
}

impl Fake {
    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

fn read_request(s: &mut std::net::TcpStream) -> Option<Req> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        let n = s.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.lines();
    let mut first = lines.next()?.split_whitespace();
    let (method, target) = (first.next()?.to_string(), first.next()?.to_string());
    let len: usize = lines
        .filter_map(|l| l.split_once(':'))
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.trim().parse().ok())
        .unwrap_or(0);
    while buf.len() < head_end + len {
        let n = s.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let path = target.split('?').next().unwrap_or("");
    let path = match path.strip_prefix("/v") {
        Some(rest) if rest.starts_with(|c: char| c.is_ascii_digit()) => {
            rest.find('/').map_or("", |i| &rest[i..])
        }
        _ => path,
    };
    let query = target.split_once('?').map_or("", |(_, q)| q);
    let path = if query.is_empty() {
        path.to_string()
    } else {
        format!("{path}?{query}")
    };
    Some(Req {
        method,
        path,
        body: String::from_utf8_lossy(&buf[head_end..]).into_owned(),
    })
}

/// A `Dock` for lab `lab` talking to a fake that answers with `handler`.
pub fn serve(lab: u8, handler: impl Fn(&Req) -> Reply + Send + Sync + 'static) -> Fake {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let calls = Arc::new(Mutex::new(Vec::new()));
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let (c, b) = (calls.clone(), bodies.clone());
    let handler = Arc::new(handler);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut s) = stream else { return };
            let (c, b, handler) = (c.clone(), b.clone(), handler.clone());
            std::thread::spawn(move || {
                let Some(req) = read_request(&mut s) else {
                    return;
                };
                c.lock()
                    .unwrap()
                    .push(format!("{} {}", req.method, req.path));
                if req.method == "POST" && !req.body.is_empty() {
                    b.lock().unwrap().push(format!("{} {}", req.path, req.body));
                }
                let out = match handler(&req) {
                    Reply::Json(code, body) => format!(
                        "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .into_bytes(),
                    Reply::Exec(text) => {
                        let mut v = b"HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n".to_vec();
                        v.extend_from_slice(&[1, 0, 0, 0]);
                        v.extend_from_slice(&u32::try_from(text.len()).unwrap().to_be_bytes());
                        v.extend_from_slice(text.as_bytes());
                        v
                    }
                };
                let _ = s.write_all(&out);
                let _ = s.flush();
            });
        }
    });
    let docker =
        Docker::connect_with_http(&format!("http://{addr}"), 5, bollard::API_DEFAULT_VERSION)
            .unwrap();
    Fake {
        dock: Dock::with_docker(docker, lab),
        calls,
        bodies,
    }
}

/// The JSON of `GET /containers/<id>/json` for a router.
pub fn router_json(id: &str, router: &str, running: bool, oom_killed: bool) -> String {
    format!(
        r#"{{"Id":"{id}","Config":{{"Labels":{{"nos-e2e.lab":"0","nos-e2e.router":"{router}"}}}},"State":{{"Running":{running},"OOMKilled":{oom_killed}}}}}"#
    )
}

pub fn not_found() -> Reply {
    Reply::Json(404, r#"{"message":"No such container"}"#.to_string())
}
