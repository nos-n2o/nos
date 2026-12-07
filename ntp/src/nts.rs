//! NTS client side of RFC 8915: extension fields, the cookie jar, and
//! AEAD_AES_SIV_CMAC_256 (RustCrypto `aes-siv`; no hand-written crypto).

use std::collections::VecDeque;

use aes_siv::aead::{generic_array::GenericArray, Aead, KeyInit, Payload};
use aes_siv::Aes128SivAead;

use crate::packet::{ext_fields, ext_seq, push_ext, Header, PacketError, HEADER_LEN};

/// Unique Identifier extension field.
pub const EF_UNIQUE_ID: u16 = 0x0104;
/// NTS Cookie.
pub const EF_COOKIE: u16 = 0x0204;
/// NTS Cookie Placeholder.
pub const EF_PLACEHOLDER: u16 = 0x0304;
/// NTS Authenticator and Encrypted Extension Fields.
pub const EF_AUTH: u16 = 0x0404;
/// AEAD_AES_SIV_CMAC_256.
pub const AEAD_SIV_CMAC_256: u16 = 15;
/// Key length of that AEAD.
pub const KEY_LEN: usize = 32;
/// Cookies the client keeps.
pub const COOKIE_TARGET: usize = 8;
const NONCE_LEN: usize = 16;

/// Why an NTS packet is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NtsError {
    /// No cookie left: run NTS-KE again.
    #[error("no cookies left")]
    NoCookies,
    /// The reply fails authentication or carries the wrong unique id.
    #[error("authentication failed")]
    Auth,
    /// Framing.
    #[error(transparent)]
    Packet(#[from] PacketError),
}

fn cipher(key: &[u8; KEY_LEN]) -> Aes128SivAead {
    Aes128SivAead::new(GenericArray::from_slice(key))
}

/// Keys and cookies of one NTS association.
pub struct Session {
    c2s: [u8; KEY_LEN],
    s2c: [u8; KEY_LEN],
    cookies: VecDeque<Vec<u8>>,
}

/// What `build_request` leaves for matching the reply.
pub struct Pending {
    /// The unique identifier sent.
    pub uid: [u8; 32],
}

impl Session {
    /// From NTS-KE output.
    pub fn new(c2s: [u8; KEY_LEN], s2c: [u8; KEY_LEN], cookies: Vec<Vec<u8>>) -> Session {
        Session {
            c2s,
            s2c,
            cookies: cookies.into(),
        }
    }

    /// Cookies left.
    pub fn cookies(&self) -> usize {
        self.cookies.len()
    }

    /// The packet for `header`: unique id, one cookie (never reused),
    /// placeholders for the cookies we want back, authenticator.
    pub fn build_request(&mut self, header: &Header) -> Result<(Vec<u8>, Pending), NtsError> {
        let cookie = self.cookies.pop_front().ok_or(NtsError::NoCookies)?;
        let mut uid = [0u8; 32];
        getrandom::getrandom(&mut uid).expect("os rng");
        let mut p = header.encode().to_vec();
        push_ext(&mut p, EF_UNIQUE_ID, &uid);
        push_ext(&mut p, EF_COOKIE, &cookie);
        let placeholders = (COOKIE_TARGET - 1).saturating_sub(self.cookies.len());
        for _ in 0..placeholders {
            push_ext(&mut p, EF_PLACEHOLDER, &vec![0; cookie.len()]);
        }
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::getrandom(&mut nonce).expect("os rng");
        let ct = cipher(&self.c2s)
            .encrypt(
                GenericArray::from_slice(&nonce),
                Payload { msg: &[], aad: &p },
            )
            .map_err(|_| NtsError::Auth)?;
        let mut body = Vec::new();
        body.extend_from_slice(&(NONCE_LEN as u16).to_be_bytes());
        body.extend_from_slice(&(ct.len() as u16).to_be_bytes());
        body.extend_from_slice(&nonce);
        body.extend_from_slice(&ct);
        body.resize(body.len().next_multiple_of(4), 0);
        push_ext(&mut p, EF_AUTH, &body);
        Ok((p, Pending { uid }))
    }

    /// Check a reply: unique id, authenticator over everything before it;
    /// new cookies from the encrypted fields join the jar.
    pub fn check_response(&mut self, packet: &[u8], pending: &Pending) -> Result<(), NtsError> {
        let fields = ext_fields(packet)?;
        let uid_ok = fields
            .iter()
            .any(|(t, b, _)| *t == EF_UNIQUE_ID && *b == pending.uid.as_slice());
        let Some((_, body, start)) = fields.iter().find(|(t, _, _)| *t == EF_AUTH) else {
            return Err(NtsError::Auth);
        };
        if !uid_ok || body.len() < 4 {
            return Err(NtsError::Auth);
        }
        let nlen = usize::from(u16::from_be_bytes([body[0], body[1]]));
        let clen = usize::from(u16::from_be_bytes([body[2], body[3]]));
        let npad = nlen.next_multiple_of(4);
        if nlen != NONCE_LEN || body.len() < 4 + npad + clen {
            return Err(NtsError::Auth);
        }
        let nonce = &body[4..4 + nlen];
        let ct = &body[4 + npad..4 + npad + clen];
        let plain = cipher(&self.s2c)
            .decrypt(
                GenericArray::from_slice(nonce),
                Payload {
                    msg: ct,
                    aad: &packet[..*start],
                },
            )
            .map_err(|_| NtsError::Auth)?;
        for (t, b, _) in ext_seq(&plain, 0)? {
            if t == EF_COOKIE && self.cookies.len() < COOKIE_TARGET {
                self.cookies.push_back(b.to_vec());
            }
        }
        Ok(())
    }
}

/// Server-side helpers for the lab stub (`tools/ntp-stub`) and tests: seal
/// `plain_exts` into a reply built from `header` and the request's unique id.
pub fn seal_response(
    s2c: &[u8; KEY_LEN],
    header: &Header,
    uid: &[u8],
    plain_exts: &[u8],
) -> Vec<u8> {
    let mut p = header.encode().to_vec();
    push_ext(&mut p, EF_UNIQUE_ID, uid);
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut nonce).expect("os rng");
    let ct = cipher(s2c)
        .encrypt(
            GenericArray::from_slice(&nonce),
            Payload {
                msg: plain_exts,
                aad: &p,
            },
        )
        .expect("siv encrypt");
    let mut body = Vec::new();
    body.extend_from_slice(&(NONCE_LEN as u16).to_be_bytes());
    body.extend_from_slice(&(ct.len() as u16).to_be_bytes());
    body.extend_from_slice(&nonce);
    body.extend_from_slice(&ct);
    body.resize(body.len().next_multiple_of(4), 0);
    push_ext(&mut p, EF_AUTH, &body);
    p
}

/// Server side: verify a request and return its unique id.
pub fn open_request(c2s: &[u8; KEY_LEN], packet: &[u8]) -> Result<Vec<u8>, NtsError> {
    let fields = ext_fields(packet)?;
    let uid = fields
        .iter()
        .find(|(t, _, _)| *t == EF_UNIQUE_ID)
        .ok_or(NtsError::Auth)?
        .1
        .to_vec();
    let (_, body, start) = fields
        .iter()
        .find(|(t, _, _)| *t == EF_AUTH)
        .ok_or(NtsError::Auth)?;
    if body.len() < 4 + NONCE_LEN {
        return Err(NtsError::Auth);
    }
    let clen = usize::from(u16::from_be_bytes([body[2], body[3]]));
    if body.len() < 4 + NONCE_LEN + clen {
        return Err(NtsError::Auth);
    }
    cipher(c2s)
        .decrypt(
            GenericArray::from_slice(&body[4..4 + NONCE_LEN]),
            Payload {
                msg: &body[4 + NONCE_LEN..4 + NONCE_LEN + clen],
                aad: &packet[..*start],
            },
        )
        .map_err(|_| NtsError::Auth)?;
    Ok(uid)
}

/// The header of an NTS packet is the first `HEADER_LEN` bytes.
pub fn header_of(packet: &[u8]) -> Result<Header, PacketError> {
    debug_assert!(packet.len() >= HEADER_LEN || packet.is_empty());
    Header::decode(packet)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::Ts;

    fn pair() -> (Session, [u8; KEY_LEN], [u8; KEY_LEN]) {
        let (c2s, s2c) = ([1u8; KEY_LEN], [2u8; KEY_LEN]);
        let cookies = (0..8).map(|i| vec![i; 100]).collect();
        (Session::new(c2s, s2c, cookies), c2s, s2c)
    }

    #[test]
    fn request_reply_round_trip_refills_cookies() {
        let (mut s, c2s, s2c) = pair();
        let (req, pending) = s.build_request(&Header::client(Ts(5), 6)).unwrap();
        assert_eq!(s.cookies(), 7);
        let uid = open_request(&c2s, &req).unwrap();
        assert_eq!(uid, pending.uid);
        // The server returns one fresh cookie.
        let mut plain = Vec::new();
        push_ext(&mut plain, EF_COOKIE, &[9; 100]);
        let reply = seal_response(&s2c, &Header::default(), &uid, &plain);
        s.check_response(&reply, &pending).unwrap();
        assert_eq!(s.cookies(), 8);
    }

    #[test]
    fn tampering_and_wrong_uid_are_refused() {
        let (mut s, c2s, s2c) = pair();
        let (req, pending) = s.build_request(&Header::client(Ts(5), 6)).unwrap();
        let uid = open_request(&c2s, &req).unwrap();
        let mut reply = seal_response(&s2c, &Header::default(), &uid, &[]);
        reply[2] ^= 1; // header is associated data
        assert_eq!(s.check_response(&reply, &pending), Err(NtsError::Auth));
        let other = seal_response(&s2c, &Header::default(), &[0; 32], &[]);
        assert_eq!(s.check_response(&other, &pending), Err(NtsError::Auth));
        let wrong_key = seal_response(&c2s, &Header::default(), &uid, &[]);
        assert_eq!(s.check_response(&wrong_key, &pending), Err(NtsError::Auth));
        let mut bad_req = req.clone();
        bad_req[1] ^= 1;
        assert!(open_request(&c2s, &bad_req).is_err());
    }

    #[test]
    fn cookies_are_never_reused() {
        let mut s = Session::new([0; KEY_LEN], [0; KEY_LEN], vec![vec![1; 100]]);
        s.build_request(&Header::default()).unwrap();
        assert!(matches!(
            s.build_request(&Header::default()),
            Err(NtsError::NoCookies)
        ));
    }

    #[test]
    fn malformed_packets_are_refused_not_panicked_on() {
        let (mut s, c2s, s2c) = pair();
        let (req, pending) = s.build_request(&Header::client(Ts(5), 6)).unwrap();
        // No extension fields at all, then a unique id but no authenticator.
        let bare = Header::client(Ts(5), 6).encode().to_vec();
        assert!(open_request(&c2s, &bare).is_err());
        assert!(s.check_response(&bare, &pending).is_err());
        let mut uid_only = bare.clone();
        push_ext(&mut uid_only, EF_UNIQUE_ID, &pending.uid);
        assert!(open_request(&c2s, &uid_only).is_err());
        assert!(s.check_response(&uid_only, &pending).is_err());
        // An authenticator whose lengths lie, for both directions.
        for body in [
            vec![0u8; 2],
            vec![0, 16, 0, 200, 0, 0, 0, 0],
            vec![0, 9, 0, 0, 0, 0, 0, 0],
        ] {
            let mut p = uid_only.clone();
            push_ext(&mut p, EF_AUTH, &body);
            assert!(open_request(&c2s, &p).is_err());
            assert!(s.check_response(&p, &pending).is_err());
        }
        // A reply sealed under the wrong key is an authentication failure.
        let reply = seal_response(&[9u8; KEY_LEN], &Header::default(), &pending.uid, &[]);
        assert_eq!(s.check_response(&reply, &pending), Err(NtsError::Auth));
        let _ = (req, s2c);
    }
}
