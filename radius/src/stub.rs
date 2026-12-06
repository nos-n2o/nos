//! A scripted RADIUS server for tests and the e2e lab (`nos-radius-stub`): a
//! fixed user list, answers every Accounting-Request. Not for production.

use std::net::SocketAddr;

use tokio::net::UdpSocket;

use crate::packet::{attr, make_reply, unhide_password, Code, Packet};

/// One account the stub accepts; `role` goes out as Filter-Id.
#[derive(Clone, Debug)]
pub struct StubUser {
    pub name: String,
    pub password: String,
    pub role: String,
}

/// The reply to one request datagram, plus a line describing what happened.
///
/// Strict like `FreeRADIUS` 3.2 (#1849): an `Access-Request` needs `User-Name`, a NAS
/// identity and a valid `Message-Authenticator`; an `Accounting-Request` needs
/// `Acct-Status-Type`, `Acct-Session-Id` and a NAS identity. Else: silent drop.
fn answer(
    secret: &[u8],
    users: &[StubUser],
    wire: &[u8],
    with_ma: bool,
) -> Option<(Vec<u8>, String)> {
    let req = Packet::decode(wire).ok()?;
    let nas = req
        .attr(attr::NAS_IDENTIFIER)
        .or(req.attr(attr::NAS_IP_ADDRESS));
    let complete = match req.code {
        Code::AccessRequest => {
            req.attr(attr::USER_NAME).is_some()
                && nas.is_some()
                && Packet::request_ma_valid(wire, secret)
        }
        Code::AccountingRequest => {
            req.attr(attr::ACCT_STATUS_TYPE).is_some()
                && req.attr(attr::ACCT_SESSION_ID).is_some()
                && nas.is_some()
        }
        _ => true,
    };
    if !complete {
        println!("radius-stub: dropped incomplete {:?}", req.code);
        return None;
    }
    match req.code {
        Code::AccessRequest => {
            let name = String::from_utf8_lossy(req.attr(attr::USER_NAME)?).into_owned();
            let pw = unhide_password(req.attr(attr::USER_PASSWORD)?, secret, &req.authenticator);
            let hit = users
                .iter()
                .find(|u| u.name == name && u.password.as_bytes() == pw);
            let (code, attrs, what) = match hit {
                Some(u) => (
                    Code::AccessAccept,
                    vec![(attr::FILTER_ID, u.role.as_bytes().to_vec())],
                    "accept",
                ),
                None => (Code::AccessReject, vec![], "reject"),
            };
            Some((
                make_reply(code, &req, secret, attrs, with_ma),
                format!("{what} user={name}"),
            ))
        }
        Code::AccountingRequest => {
            let text = |ty| {
                req.attr(ty)
                    .map_or_else(String::new, |v| String::from_utf8_lossy(v).into_owned())
            };
            let status = req
                .attr(attr::ACCT_STATUS_TYPE)
                .and_then(|v| <[u8; 4]>::try_from(v).ok())
                .map_or(0, u32::from_be_bytes);
            Some((
                make_reply(Code::AccountingResponse, &req, secret, vec![], false),
                format!(
                    "accounting status={status} user={} session={}",
                    text(attr::USER_NAME),
                    text(attr::ACCT_SESSION_ID)
                ),
            ))
        }
        _ => None,
    }
}

/// Serves `addr` forever, printing one line per request to stdout.
pub async fn serve_stub(
    addr: SocketAddr,
    secret: &[u8],
    users: &[StubUser],
    omit_reply_ma: bool,
) -> std::io::Result<()> {
    let sock = UdpSocket::bind(addr).await?;
    let mut buf = [0u8; 4096];
    loop {
        let (n, from) = sock.recv_from(&mut buf).await?;
        if let Some((reply, line)) = answer(secret, users, &buf[..n], !omit_reply_ma) {
            println!("radius-stub: {line}");
            let _ = sock.send_to(&reply, from).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{account, authenticate, AuthError, Server};
    use std::time::Duration;

    #[test]
    fn strict_stub_drops_incomplete_requests() {
        let sec = b"k";
        let full = |attrs: Vec<(u8, Vec<u8>)>| Packet::access_request(1, sec, attrs).encode(sec);
        let usr = vec![StubUser {
            name: "a".into(),
            password: "p".into(),
            role: "admin".into(),
        }];
        let base = vec![
            (attr::USER_NAME, b"a".to_vec()),
            (attr::USER_PASSWORD, b"p".to_vec()),
            (attr::NAS_IDENTIFIER, b"n".to_vec()),
        ];
        assert!(answer(sec, &usr, &full(base.clone()), true).is_some());
        assert!(
            answer(sec, &usr, &full(base[..2].to_vec()), true).is_none(),
            "no NAS id"
        );
        assert!(
            answer(sec, &usr, &full(base[1..].to_vec()), true).is_none(),
            "no User-Name"
        );
        let mut bad = full(base);
        let n = bad.len();
        bad[n - 1] ^= 1;
        assert!(
            answer(sec, &usr, &bad, true).is_none(),
            "bad Message-Authenticator"
        );
        let acct = |attrs: Vec<(u8, Vec<u8>)>| {
            Packet {
                code: Code::AccountingRequest,
                id: 1,
                authenticator: [0; 16],
                attrs,
            }
            .encode(sec)
        };
        let recs = vec![
            (attr::NAS_IDENTIFIER, b"n".to_vec()),
            (attr::ACCT_STATUS_TYPE, vec![0, 0, 0, 1]),
            (attr::ACCT_SESSION_ID, b"x".to_vec()),
        ];
        assert!(answer(sec, &usr, &acct(recs.clone()), true).is_some());
        for i in 0..3 {
            let mut v = recs.clone();
            v.remove(i);
            assert!(
                answer(sec, &usr, &acct(v), true).is_none(),
                "missing attr {i}"
            );
        }
    }

    #[tokio::test]
    async fn stub_serves_the_client_end_to_end() {
        let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let users = vec![StubUser {
            name: "alice".into(),
            password: "pw".into(),
            role: "admin".into(),
        }];
        tokio::spawn(async move { serve_stub(addr, b"k", &users, false).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        let s = [Server {
            addr,
            secret: b"k".to_vec(),
            timeout: Duration::from_millis(500),
            retries: 1,
            vrf: None,
            require_message_authenticator: true,
        }];
        let ok = authenticate(&s, "alice", "pw", "t").await.unwrap();
        assert_eq!(ok.attr(attr::FILTER_ID), Some(&b"admin"[..]));
        assert_eq!(
            authenticate(&s, "alice", "bad", "t").await.unwrap_err(),
            AuthError::Rejected
        );
        let acct = vec![
            (attr::NAS_IDENTIFIER, b"t".to_vec()),
            (attr::ACCT_STATUS_TYPE, vec![0, 0, 0, 1]),
            (attr::ACCT_SESSION_ID, b"s".to_vec()),
        ];
        assert!(account(&s, acct).await);
    }

    #[tokio::test]
    async fn reply_without_ma_needs_the_opt_out() {
        let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);
        let users = vec![StubUser {
            name: "alice".into(),
            password: "pw".into(),
            role: "admin".into(),
        }];
        tokio::spawn(async move { serve_stub(addr, b"k", &users, true).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut s = [Server {
            addr,
            secret: b"k".to_vec(),
            timeout: Duration::from_millis(200),
            retries: 0,
            vrf: None,
            require_message_authenticator: true,
        }];
        assert_eq!(
            authenticate(&s, "alice", "pw", "t").await.unwrap_err(),
            AuthError::Unreachable
        );
        s[0].require_message_authenticator = false;
        assert!(authenticate(&s, "alice", "pw", "t").await.is_ok());
    }
}
