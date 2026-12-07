//! RFC 5304 (HMAC-MD5) and RFC 5310 (HMAC-SHA) authentication of IS-IS
//! PDUs. Pure: [`KeySet::sign`] fills the digest of an encoded PDU that
//! carries a placeholder TLV 10 ([`KeySet::placeholder`]), [`KeySet::verify`]
//! checks a received one.
//!
//! The text hashed is the PDU with the digest field set to zero (RFC 5304)
//! or to `Apad` (RFC 5310 section 3.3), and for an LSP the Checksum and
//! Remaining Lifetime set to zero (both RFCs). RFC 5310 keys are `Ko`:
//! exactly `L` bytes (`H(K)` when longer). The algorithm always comes from
//! the local key, never from the wire. Every configured key verifies (key
//! rollover); the current one signs. Key scope (both RFCs): level-1 LSP and
//! SNP use the area keys, level 2 the domain keys, hellos the circuit keys.

use hmac::digest::{Digest, KeyInit};
use hmac::{Hmac, Mac};
use nos_proto::schema::{Config, IsisAuth, IsisAuthAlgorithm};

use crate::packet::{
    AuthTlv, Tlv, AUTH_TYPE_CRYPTO, AUTH_TYPE_HMAC_MD5, MD5_DIGEST_LEN, PDU_L1_LAN_IIH, PDU_L1_LSP,
    PDU_L2_LAN_IIH, PDU_L2_LSP, PDU_P2P_IIH,
};

/// RFC 5310 section 3.3 `Apad`: 0x878FE1F3 repeated.
const APAD: [u8; 4] = [0x87, 0x8F, 0xE1, 0xF3];

/// The digest length `L` of an algorithm.
#[must_use]
pub const fn digest_len(a: IsisAuthAlgorithm) -> usize {
    match a {
        IsisAuthAlgorithm::HmacMd5 => MD5_DIGEST_LEN,
        IsisAuthAlgorithm::HmacSha1 => 20,
        IsisAuthAlgorithm::HmacSha224 => 28,
        IsisAuthAlgorithm::HmacSha256 => 32,
        IsisAuthAlgorithm::HmacSha384 => 48,
        IsisAuthAlgorithm::HmacSha512 => 64,
    }
}

fn mac<M: Mac + KeyInit>(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut m = <M as KeyInit>::new_from_slice(key).expect("hmac takes a key of any length");
    m.update(data);
    m.finalize().into_bytes().to_vec()
}

fn hash<D: Digest>(k: &[u8]) -> Vec<u8> {
    D::digest(k).to_vec()
}

/// RFC 5310 section 3.3 (1): `Ko` is `K` zero-padded to `L`, or `H(K)` when
/// `K` is longer than `L`. Zero padding to `L` changes nothing for HMAC
/// (it pads to the block size anyway), so a short key is used as is.
fn ko(a: IsisAuthAlgorithm, k: &[u8]) -> Vec<u8> {
    if k.len() <= digest_len(a) {
        return k.to_vec();
    }
    match a {
        // RFC 5304 is plain HMAC (RFC 2104): no Ko step.
        IsisAuthAlgorithm::HmacMd5 => k.to_vec(),
        IsisAuthAlgorithm::HmacSha1 => hash::<sha1::Sha1>(k),
        IsisAuthAlgorithm::HmacSha224 => hash::<sha2::Sha224>(k),
        IsisAuthAlgorithm::HmacSha256 => hash::<sha2::Sha256>(k),
        IsisAuthAlgorithm::HmacSha384 => hash::<sha2::Sha384>(k),
        IsisAuthAlgorithm::HmacSha512 => hash::<sha2::Sha512>(k),
    }
}

/// The authentication data of `text` under key `k` with algorithm `a`
/// (the Ko step included).
#[must_use]
pub fn digest(a: IsisAuthAlgorithm, k: &[u8], text: &[u8]) -> Vec<u8> {
    let k = ko(a, k);
    match a {
        IsisAuthAlgorithm::HmacMd5 => mac::<Hmac<md5::Md5>>(&k, text),
        IsisAuthAlgorithm::HmacSha1 => mac::<Hmac<sha1::Sha1>>(&k, text),
        IsisAuthAlgorithm::HmacSha224 => mac::<Hmac<sha2::Sha224>>(&k, text),
        IsisAuthAlgorithm::HmacSha256 => mac::<Hmac<sha2::Sha256>>(&k, text),
        IsisAuthAlgorithm::HmacSha384 => mac::<Hmac<sha2::Sha384>>(&k, text),
        IsisAuthAlgorithm::HmacSha512 => mac::<Hmac<sha2::Sha512>>(&k, text),
    }
}

/// One key: its ID, algorithm and secret. `Debug` hides the secret.
#[derive(Clone, PartialEq, Eq)]
pub struct Key {
    /// The Key ID (RFC 5310); for MD5 it only names the key.
    pub id: u16,
    /// The algorithm.
    pub algorithm: IsisAuthAlgorithm,
    secret: Vec<u8>,
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Key")
            .field("id", &self.id)
            .field("algorithm", &self.algorithm)
            .field("secret", &"<hidden>")
            .finish()
    }
}

impl Key {
    /// A key.
    #[must_use]
    pub fn new(id: u16, algorithm: IsisAuthAlgorithm, secret: &[u8]) -> Self {
        Self {
            id,
            algorithm,
            secret: secret.to_vec(),
        }
    }
}

/// How often one (scope, reason) failure is logged.
const LOG_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// Rate limit of `isis authentication failed`: one line per (scope,
/// reason) per minute; the counters count every failure.
#[derive(Debug, Default)]
pub struct LogLimit(std::collections::HashMap<(usize, AuthError), std::time::Instant>);

impl LogLimit {
    /// Whether a failure of `reason` in `scope` (a level index, or 0 for a
    /// circuit) is logged at `now`.
    pub fn allow(&mut self, scope: usize, reason: AuthError, now: std::time::Instant) -> bool {
        match self.0.get(&(scope, reason)) {
            Some(t) if now.saturating_duration_since(*t) < LOG_EVERY => false,
            _ => {
                self.0.insert((scope, reason), now);
                true
            }
        }
    }
}

/// Why a received PDU failed authentication (the `reason` of the log line).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum AuthError {
    /// No TLV 10.
    #[error("missing")]
    Missing,
    /// The PDU or its TLVs are cut short.
    #[error("truncated")]
    Truncated,
    /// TLV 10 of a type (or digest length) no local key has.
    #[error("type mismatch")]
    TypeMismatch,
    /// RFC 5310: no local key with this Key ID.
    #[error("unknown key id")]
    UnknownKeyId,
    /// The digest does not match.
    #[error("bad digest")]
    BadDigest,
    /// A configured key's secret cannot be resolved: the scope fails
    /// closed and drops everything.
    #[error("key unavailable")]
    KeyUnavailable,
}

/// The keys of one scope (a level, or a circuit's hellos).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySet {
    keys: Vec<Key>,
    current: usize,
    /// Transition mode (RFC 5304 section 2, RFC 5310 section 3.5): sign
    /// what we send, accept what we receive whatever its authentication.
    pub send_only: bool,
    /// The Key ID of a configured key whose secret did not resolve: the
    /// scope fails closed (nothing accepted, nothing of it sent).
    missing: Option<u16>,
}

impl KeySet {
    /// A key set signing with `current_id`; `None` without such a key.
    #[must_use]
    pub fn new(keys: Vec<Key>, current_id: u16, send_only: bool) -> Option<Self> {
        let current = keys.iter().position(|k| k.id == current_id)?;
        Some(Self {
            keys,
            current,
            send_only,
            missing: None,
        })
    }

    /// A scope whose key `key_id` has no secret: fails closed.
    #[must_use]
    pub fn unavailable(key_id: u16) -> Self {
        Self {
            keys: Vec::new(),
            current: 0,
            send_only: false,
            missing: Some(key_id),
        }
    }

    /// The Key ID without a secret, when the scope fails closed: the
    /// callers send nothing of this scope.
    #[must_use]
    pub fn missing_key(&self) -> Option<u16> {
        self.missing
    }

    /// The key set of an `IsisAuth` block, the secrets resolved from the
    /// admin keys. `None` when authentication is off or no key is current
    /// (the config validator rejects that already). A key whose admin label
    /// has no secret (a config this process cannot see) fails closed:
    /// [`KeySet::unavailable`], never `None`, which would accept anything.
    #[must_use]
    pub fn from_config(a: &IsisAuth, cfg: &Config) -> Option<Self> {
        if !a.enabled() {
            return None;
        }
        let mut keys = Vec::new();
        for k in &a.keys {
            let Some(secret) = cfg.key(&k.key) else {
                return Some(Self::unavailable(k.key_id));
            };
            keys.push(Key::new(k.key_id, k.algorithm, secret.as_bytes()));
        }
        let current = a.keys.iter().find(|k| k.is_current)?.key_id;
        Self::new(keys, current, a.send_only)
    }

    /// The signing key; `None` when the scope fails closed.
    #[must_use]
    pub fn current(&self) -> Option<&Key> {
        self.keys
            .get(self.current)
            .filter(|_| self.missing.is_none())
    }

    /// TLV 10 of the signing key with a zero digest, to encode into a PDU
    /// before [`KeySet::sign`].
    #[must_use]
    pub fn placeholder(&self) -> Option<Tlv> {
        let k = self.current()?;
        Some(Tlv::Authentication(match k.algorithm {
            IsisAuthAlgorithm::HmacMd5 => AuthTlv::HmacMd5([0; MD5_DIGEST_LEN]),
            a => AuthTlv::Crypto {
                key_id: k.id,
                digest: vec![0; digest_len(a)],
            },
        }))
    }

    /// Bytes the signing key's TLV 10 takes in a PDU (19 for MD5, 2 + 3 +
    /// L for RFC 5310).
    #[must_use]
    pub fn tlv_len(&self) -> usize {
        match self.current().map(|k| k.algorithm) {
            None => 0,
            Some(IsisAuthAlgorithm::HmacMd5) => 3 + MD5_DIGEST_LEN,
            Some(a) => 5 + digest_len(a),
        }
    }

    /// Puts [`KeySet::placeholder`] first in `tlvs`, replacing any TLV 10.
    pub fn add_placeholder(&self, tlvs: &mut Vec<Tlv>) {
        tlvs.retain(|t| !matches!(t, Tlv::Authentication(_)));
        if let Some(p) = self.placeholder() {
            tlvs.insert(0, p);
        }
    }

    /// Signs an encoded PDU that carries [`KeySet::placeholder`] (padded
    /// already, for a hello): writes the digest and, for an LSP, the new
    /// Fletcher checksum. `false` when the PDU has no matching TLV 10.
    pub fn sign(&self, pdu: &mut [u8]) -> bool {
        let Some(k) = self.current() else {
            return false;
        };
        let Ok(Some(at)) = find_auth(pdu) else {
            return false;
        };
        let (ty, data) = (pdu[at.value], at.value + 1);
        let start = match k.algorithm {
            IsisAuthAlgorithm::HmacMd5 if ty == AUTH_TYPE_HMAC_MD5 => data,
            IsisAuthAlgorithm::HmacMd5 => return false,
            _ if ty == AUTH_TYPE_CRYPTO => data + 2,
            _ => return false,
        };
        if at.end.checked_sub(start) != Some(digest_len(k.algorithm)) {
            return false;
        }
        let d = digest(
            k.algorithm,
            &k.secret,
            &text(pdu, at.len, start..at.end, k.algorithm),
        );
        pdu[start..at.end].copy_from_slice(&d);
        if is_lsp(pdu) && at.len >= 27 {
            crate::fletcher::set_lsp_checksum(&mut pdu[..at.len]);
        }
        true
    }

    /// Checks a received PDU. In `send_only` mode everything passes; a
    /// scope without its secret refuses everything.
    ///
    /// # Errors
    /// The [`AuthError`] of the first problem found.
    pub fn verify(&self, pdu: &[u8]) -> Result<(), AuthError> {
        if self.missing.is_some() {
            return Err(AuthError::KeyUnavailable);
        }
        if self.send_only {
            return Ok(());
        }
        let at = find_auth(pdu)?.ok_or(AuthError::Missing)?;
        let (ty, data) = (pdu[at.value], at.value + 1);
        let candidates: Vec<(&Key, usize)> = match ty {
            // RFC 5304 has no Key ID: try every MD5 key (rollover).
            AUTH_TYPE_HMAC_MD5 => self
                .keys
                .iter()
                .filter(|k| k.algorithm == IsisAuthAlgorithm::HmacMd5)
                .map(|k| (k, data))
                .collect(),
            AUTH_TYPE_CRYPTO => {
                let id = pdu.get(data..data + 2).ok_or(AuthError::Truncated)?;
                let id = u16::from_be_bytes([id[0], id[1]]);
                let k = self
                    .keys
                    .iter()
                    .find(|k| k.id == id && k.algorithm != IsisAuthAlgorithm::HmacMd5)
                    .ok_or(AuthError::UnknownKeyId)?;
                vec![(k, data + 2)]
            }
            _ => return Err(AuthError::TypeMismatch),
        };
        let mut mismatch = true;
        for (k, start) in candidates {
            if start > at.end || at.end - start != digest_len(k.algorithm) {
                continue;
            }
            mismatch = false;
            let t = text(pdu, at.len, start..at.end, k.algorithm);
            if verify_digest(k, &t, &pdu[start..at.end]) {
                return Ok(());
            }
        }
        Err(if mismatch {
            AuthError::TypeMismatch
        } else {
            AuthError::BadDigest
        })
    }
}

fn verify_digest(k: &Key, text: &[u8], want: &[u8]) -> bool {
    fn v<M: Mac + KeyInit>(key: &[u8], text: &[u8], want: &[u8]) -> bool {
        let mut m = <M as KeyInit>::new_from_slice(key).expect("hmac takes a key of any length");
        m.update(text);
        m.verify_slice(want).is_ok()
    }
    let key = ko(k.algorithm, &k.secret);
    match k.algorithm {
        IsisAuthAlgorithm::HmacMd5 => v::<Hmac<md5::Md5>>(&key, text, want),
        IsisAuthAlgorithm::HmacSha1 => v::<Hmac<sha1::Sha1>>(&key, text, want),
        IsisAuthAlgorithm::HmacSha224 => v::<Hmac<sha2::Sha224>>(&key, text, want),
        IsisAuthAlgorithm::HmacSha256 => v::<Hmac<sha2::Sha256>>(&key, text, want),
        IsisAuthAlgorithm::HmacSha384 => v::<Hmac<sha2::Sha384>>(&key, text, want),
        IsisAuthAlgorithm::HmacSha512 => v::<Hmac<sha2::Sha512>>(&key, text, want),
    }
}

/// Where TLV 10 sits in a PDU.
struct AuthAt {
    /// The PDU Length.
    len: usize,
    /// Offset of the value (the authentication type byte).
    value: usize,
    /// One past the value.
    end: usize,
}

fn is_lsp(pdu: &[u8]) -> bool {
    matches!(pdu.get(4).map(|t| t & 0x1f), Some(PDU_L1_LSP | PDU_L2_LSP))
}

/// The first TLV 10 of a PDU, bounded by its PDU Length.
fn find_auth(pdu: &[u8]) -> Result<Option<AuthAt>, AuthError> {
    let hdr = usize::from(*pdu.get(1).ok_or(AuthError::Truncated)?);
    let ty = pdu.get(4).ok_or(AuthError::Truncated)? & 0x1f;
    // The PDU Length follows circuit type, source ID and holding time in
    // a hello, the common header otherwise (ISO 10589 section 9).
    let len_at = if matches!(ty, PDU_L1_LAN_IIH | PDU_L2_LAN_IIH | PDU_P2P_IIH) {
        17
    } else {
        8
    };
    let l = pdu.get(len_at..len_at + 2).ok_or(AuthError::Truncated)?;
    let len = usize::from(u16::from_be_bytes([l[0], l[1]]));
    if len > pdu.len() || len < hdr || hdr < len_at + 2 {
        return Err(AuthError::Truncated);
    }
    let mut at = hdr;
    while at < len {
        let t = pdu[at];
        let tl = usize::from(
            *pdu.get(at + 1)
                .filter(|_| at + 1 < len)
                .ok_or(AuthError::Truncated)?,
        );
        let end = at + 2 + tl;
        if end > len {
            return Err(AuthError::Truncated);
        }
        if t == crate::packet::tlv_type::AUTHENTICATION {
            if tl == 0 {
                return Err(AuthError::Truncated);
            }
            return Ok(Some(AuthAt {
                len,
                value: at + 2,
                end,
            }));
        }
        at = end;
    }
    Ok(None)
}

/// The text hashed: the PDU with the digest field set to zero (MD5) or
/// `Apad` (SHA), and for an LSP the Remaining Lifetime and Checksum zero.
fn text(pdu: &[u8], len: usize, digest: std::ops::Range<usize>, a: IsisAuthAlgorithm) -> Vec<u8> {
    let mut t = pdu[..len].to_vec();
    for (i, b) in t[digest].iter_mut().enumerate() {
        *b = match a {
            IsisAuthAlgorithm::HmacMd5 => 0,
            _ => APAD[i % 4],
        };
    }
    if is_lsp(&t) && t.len() >= 26 {
        t[10..12].fill(0);
        t[24..26].fill(0);
    }
    t
}

#[cfg(test)]
mod tests {
    use nos_proto::schema::{AdminKey, IsisAuthKey};
    use nos_proto::IsisLevel;

    use super::*;
    use crate::packet::{decode, pad_iih, IihP2p, Lsp, LspId, Pdu, SystemId};

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    const ALGS: [IsisAuthAlgorithm; 6] = [
        IsisAuthAlgorithm::HmacMd5,
        IsisAuthAlgorithm::HmacSha1,
        IsisAuthAlgorithm::HmacSha224,
        IsisAuthAlgorithm::HmacSha256,
        IsisAuthAlgorithm::HmacSha384,
        IsisAuthAlgorithm::HmacSha512,
    ];

    /// Known answers from Python's `hmac`/`hashlib` (an independent oracle),
    /// run once by hand:
    /// `ko = k if md5 or len(k) <= L else H(k).digest()`;
    /// `hmac.new(ko, b"nos isis rfc 5304/5310 test vector", H).hexdigest()`
    /// for `k = b"s3cret"` and `k = bytes(range(50))` (longer than `L` of
    /// SHA-1/224/256/384: the RFC 5310 `Ko = H(K)` rule applies).
    #[test]
    fn known_answers_md5_and_the_five_sha() {
        let text = b"nos isis rfc 5304/5310 test vector";
        let short: [&str; 6] = [
            "e48b8ffe7f61520b7bfc4cb443fa2efc",
            "3a8ae199a53cea9844a5c25e3b32116377c3a168",
            "d38b0d27801f00c9739536bf8093528124d45d267aa16c3ff0d942cd",
            "94643436ab289a5c21833be73c3eda271f1a730b57265549726f2da22016a402",
            "4560ae62da9c271b930d45dcaed00ca3f00fe779cfeb1404a384f24c19e228a031b5f602ef678e82ad9b99110b230b55",
            "4614f5a6b582980bf465305ec168bda61f527983b2f18ff32b7c737813312733abd208fd9a6e033017f07dab2d8222991370dc2436ca8c982c2d778b1d96023a",
        ];
        let long: [&str; 6] = [
            "45d3f67991e0c42acbd081a10d35e589",
            "9b6f1147463e360ff63784a02dde26faafbf42a8",
            "581b67793bb14561ae0bd49344564d93c9175bddc213d0c5b5e07c8a",
            "84e0aec2a0bae6f68c89947b1e0c46806ec467129b27c481ff17381a95f6f920",
            "367fac5cfd129238e5ba4c4ef1ccec61e672f96deb0551a3a3c8e28493e855fd93b02a66feb1834a4643473e1ab30d45",
            "10e2297bbb4350350c09739a6acb66f9ab63700933528cef9154745104f4ca75983ae1c268d7a75552e097b01d9b50e4c069ad133b82fccb0fcf73e354611800",
        ];
        let long_key: Vec<u8> = (0..50).collect();
        for (i, a) in ALGS.into_iter().enumerate() {
            assert_eq!(digest(a, b"s3cret", text), unhex(short[i]), "{a:?}");
            assert_eq!(digest(a, &long_key, text), unhex(long[i]), "{a:?} long key");
            assert_eq!(digest(a, b"x", text).len(), digest_len(a));
        }
        // Plain RFC 2104 HMAC-SHA-1 with the 50-byte key differs (python:
        // hmac.new(bytes(range(50)), text, sha1)): Ko matters.
        assert_eq!(
            mac::<Hmac<sha1::Sha1>>(&long_key, text),
            unhex("6f6b368cd00ee4b2a24ea5e35832be574d7c5702")
        );
        assert_eq!(
            ko(IsisAuthAlgorithm::HmacSha1, &long_key),
            hash::<sha1::Sha1>(&long_key)
        );
    }

    fn set(keys: &[(u16, IsisAuthAlgorithm, &str)], current: u16) -> KeySet {
        KeySet::new(
            keys.iter()
                .map(|(i, a, s)| Key::new(*i, *a, s.as_bytes()))
                .collect(),
            current,
            false,
        )
        .unwrap()
    }

    /// Whole-PDU known answers: an L1 LSP (lifetime 1200, checksum 0xabcd)
    /// with TLV 137 "r1" and a placeholder TLV 10. The digest is Python's
    /// `hmac.new(b"s3cret", p, H)` over the same bytes with lifetime and
    /// checksum zeroed and the digest field zero (MD5) or Apad (SHA-256).
    #[test]
    fn lsp_known_answers_zero_lifetime_and_checksum() {
        for (hexpdu, alg, want) in [
            (
                "831b010012010000003204b0000000000001000000000005abcd03890272310a113600000000000000000000000000000000",
                IsisAuthAlgorithm::HmacMd5,
                "0fddea9c4a4429de3564edb13fcd69d7",
            ),
            (
                "831b010012010000004404b0000000000001000000000005abcd03890272310a230300070000000000000000000000000000000000000000000000000000000000000000",
                IsisAuthAlgorithm::HmacSha256,
                "1e0fb7ebbae49bb7ea39ccfef085ed13d4c43eef74f8ba396269f1d23bade512",
            ),
        ] {
            let ks = set(&[(7, alg, "s3cret")], 7);
            let mut p = unhex(hexpdu);
            assert!(ks.sign(&mut p));
            let d = digest_len(alg);
            assert_eq!(&p[p.len() - d..], &unhex(want)[..], "{alg:?}");
            assert!(crate::fletcher::lsp_checksum_ok(&p));
            assert_eq!(ks.verify(&p), Ok(()));
            // The lifetime is outside the hash (it is patched while flooding).
            p[10..12].copy_from_slice(&7u16.to_be_bytes());
            assert_eq!(ks.verify(&p), Ok(()));
            // Any other byte is not.
            p[20] ^= 1;
            assert_eq!(ks.verify(&p), Err(AuthError::BadDigest));
        }
    }

    fn lsp(ks: &KeySet) -> Vec<u8> {
        let mut tlvs = vec![Tlv::Hostname("r1".into())];
        ks.add_placeholder(&mut tlvs);
        let mut p = Lsp {
            level: IsisLevel::L2,
            remaining_lifetime: 1200,
            lsp_id: LspId::default(),
            sequence: 1,
            checksum: 0,
            flags: 3,
            tlvs,
        }
        .encode();
        assert!(ks.sign(&mut p));
        p
    }

    fn with_tlvs(raw_tlvs: &[u8]) -> Vec<u8> {
        let mut p = Lsp {
            level: IsisLevel::L2,
            remaining_lifetime: 1200,
            lsp_id: LspId::default(),
            sequence: 1,
            checksum: 0,
            flags: 3,
            tlvs: vec![],
        }
        .encode();
        p.extend_from_slice(raw_tlvs);
        let n = u16::try_from(p.len()).unwrap();
        p[8..10].copy_from_slice(&n.to_be_bytes());
        p
    }

    #[test]
    fn wrong_key_id_wrong_digest_missing_and_type_mismatch() {
        let a = set(&[(1, IsisAuthAlgorithm::HmacSha256, "one")], 1);
        let p = lsp(&a);
        let other_id = set(&[(2, IsisAuthAlgorithm::HmacSha256, "one")], 2);
        assert_eq!(other_id.verify(&p), Err(AuthError::UnknownKeyId));
        let other_secret = set(&[(1, IsisAuthAlgorithm::HmacSha256, "two")], 1);
        assert_eq!(other_secret.verify(&p), Err(AuthError::BadDigest));
        // Same Key ID, local algorithm SHA-1: the wire digest is 32 bytes.
        let other_alg = set(&[(1, IsisAuthAlgorithm::HmacSha1, "one")], 1);
        assert_eq!(other_alg.verify(&p), Err(AuthError::TypeMismatch));
        // An MD5 key never matches a type-3 TLV, and the reverse.
        let md5 = set(&[(1, IsisAuthAlgorithm::HmacMd5, "one")], 1);
        assert_eq!(md5.verify(&p), Err(AuthError::UnknownKeyId));
        assert_eq!(a.verify(&lsp(&md5)), Err(AuthError::TypeMismatch));
        // No TLV 10, a cleartext password.
        assert_eq!(a.verify(&with_tlvs(&[])), Err(AuthError::Missing));
        assert_eq!(
            a.verify(&with_tlvs(&[10, 4, 1, b'o', b'n', b'e'])),
            Err(AuthError::TypeMismatch)
        );
        // Signing without a placeholder, or with another key's, fails.
        assert!(!a.sign(&mut with_tlvs(&[])));
        assert!(!md5.sign(&mut lsp(&a)));
        assert!(!a.sign(&mut lsp(&md5)));
        let sha1 = set(&[(1, IsisAuthAlgorithm::HmacSha1, "one")], 1);
        assert!(!sha1.sign(&mut lsp(&a)));
    }

    #[test]
    fn truncated_pdus_and_tlvs() {
        let a = set(&[(1, IsisAuthAlgorithm::HmacSha256, "one")], 1);
        let p = lsp(&a);
        // Cut anywhere: never a panic, never a pass.
        for n in 0..p.len() {
            assert!(a.verify(&p[..n]).is_err(), "{n}");
        }
        // The placeholder is the first TLV; make its length run past the PDU.
        let mut over = p.clone();
        assert_eq!(over[27], 10);
        over[28] = 200;
        assert_eq!(a.verify(&over), Err(AuthError::Truncated));
        // A type-3 TLV with no room for the Key ID, an empty TLV 10, a TLV
        // header cut after its type.
        assert_eq!(
            a.verify(&with_tlvs(&[10, 2, 3, 0])),
            Err(AuthError::Truncated)
        );
        assert_eq!(a.verify(&with_tlvs(&[10, 0])), Err(AuthError::Truncated));
        assert_eq!(a.verify(&with_tlvs(&[137])), Err(AuthError::Truncated));
        // A type-3 TLV whose digest is shorter than the key's L.
        assert_eq!(
            a.verify(&with_tlvs(&[10, 4, 3, 0, 1, 9])),
            Err(AuthError::TypeMismatch)
        );
    }

    #[test]
    fn sign_and_verify_never_panic_on_garbage() {
        for a in [IsisAuthAlgorithm::HmacMd5, IsisAuthAlgorithm::HmacSha1] {
            let k = set(&[(1, a, "k")], 1);
            let base = lsp(&k);
            // A short "LSP" whose header length still leaves room for TLV 10.
            let mut tiny = vec![0x83, 10, 1, 0, 18, 1, 0, 0, 0, 13, 10, 1, 54];
            assert_eq!(k.verify(&tiny), Err(AuthError::TypeMismatch));
            let _ = k.sign(&mut tiny);
            for n in 0..base.len() {
                for v in [0u8, 1, 10, 0x7f, 0xff] {
                    let mut m = base.clone();
                    m[n] = v;
                    let _ = k.verify(&m);
                    let _ = k.sign(&mut m);
                    let _ = k.sign(&mut m[..n]);
                }
            }
            assert_eq!(k.tlv_len(), 2 + base[28] as usize);
        }
    }

    #[test]
    fn failure_logs_are_rate_limited_per_scope_and_reason() {
        let mut l = LogLimit::default();
        let t = std::time::Instant::now();
        assert!(l.allow(0, AuthError::BadDigest, t));
        assert!(!l.allow(
            0,
            AuthError::BadDigest,
            t + std::time::Duration::from_secs(59)
        ));
        assert!(l.allow(1, AuthError::BadDigest, t));
        assert!(l.allow(0, AuthError::Missing, t));
        assert!(l.allow(
            0,
            AuthError::BadDigest,
            t + std::time::Duration::from_secs(60)
        ));
    }

    #[test]
    fn md5_key_rollover_accepts_every_key_and_signs_with_the_current() {
        let old = set(&[(1, IsisAuthAlgorithm::HmacMd5, "old")], 1);
        let new = set(&[(2, IsisAuthAlgorithm::HmacMd5, "new")], 2);
        let both = set(
            &[
                (1, IsisAuthAlgorithm::HmacMd5, "old"),
                (2, IsisAuthAlgorithm::HmacMd5, "new"),
            ],
            2,
        );
        assert_eq!(both.verify(&lsp(&old)), Ok(()));
        assert_eq!(both.verify(&lsp(&new)), Ok(()));
        assert_eq!(new.verify(&lsp(&both)), Ok(()));
        assert_eq!(old.verify(&lsp(&both)), Err(AuthError::BadDigest));
        assert_eq!(both.current().unwrap().id, 2);
        // SHA rollover goes by Key ID.
        let sha = set(
            &[
                (1, IsisAuthAlgorithm::HmacSha1, "a"),
                (2, IsisAuthAlgorithm::HmacSha512, "b"),
            ],
            1,
        );
        let only2 = set(&[(2, IsisAuthAlgorithm::HmacSha512, "b")], 2);
        assert_eq!(sha.verify(&lsp(&only2)), Ok(()));
        assert_eq!(only2.verify(&lsp(&sha)), Err(AuthError::UnknownKeyId));
        assert!(KeySet::new(vec![], 1, false).is_none());
    }

    #[test]
    fn send_only_signs_and_accepts_anything() {
        let mut s = set(&[(1, IsisAuthAlgorithm::HmacMd5, "k")], 1);
        s.send_only = true;
        let p = lsp(&s);
        let strict = set(&[(1, IsisAuthAlgorithm::HmacMd5, "k")], 1);
        assert_eq!(strict.verify(&p), Ok(()));
        assert_eq!(s.verify(&[0u8; 3]), Ok(()));
        let x = set(&[(1, IsisAuthAlgorithm::HmacMd5, "x")], 1);
        assert_eq!(s.verify(&lsp(&x)), Ok(()));
    }

    #[test]
    fn hellos_are_signed_after_padding() {
        let ks = set(&[(5, IsisAuthAlgorithm::HmacSha384, "hello")], 5);
        let mut iih = IihP2p {
            circuit_type: 3,
            source: SystemId([0, 0, 0, 0, 0, 1]),
            holding_time: 30,
            local_circuit_id: 1,
            tlvs: vec![],
        };
        ks.add_placeholder(&mut iih.tlvs);
        ks.add_placeholder(&mut iih.tlvs); // replaces, never doubles
        assert_eq!(iih.tlvs.len(), 1);
        let mut p = iih.encode();
        pad_iih(&mut p, 1497);
        assert!(ks.sign(&mut p));
        assert_eq!(p.len(), 1497);
        assert_eq!(ks.verify(&p), Ok(()));
        let Ok(Pdu::IihP2p(back)) = decode(&p) else {
            panic!()
        };
        assert!(matches!(
            back.tlvs[0],
            Tlv::Authentication(AuthTlv::Crypto { key_id: 5, .. })
        ));
        // Padding changed after signing breaks it.
        let last = p.len() - 1;
        p[last] = 1;
        assert_eq!(ks.verify(&p), Err(AuthError::BadDigest));
    }

    #[test]
    fn keys_resolve_from_the_admin_labels_and_debug_hides_secrets() {
        let mut cfg = Config::default();
        cfg.admin.keys.push(AdminKey {
            label: "isis-a".into(),
            secret: "topsecret".into(),
        });
        let auth = IsisAuth {
            keys: vec![
                IsisAuthKey {
                    key_id: 3,
                    algorithm: IsisAuthAlgorithm::HmacSha256,
                    key: "isis-a".into(),
                    is_current: true,
                },
                IsisAuthKey {
                    key_id: 4,
                    algorithm: IsisAuthAlgorithm::HmacMd5,
                    key: "isis-a".into(),
                    is_current: false,
                },
            ],
            send_only: true,
        };
        let ks = KeySet::from_config(&auth, &cfg).unwrap();
        assert_eq!(ks.current().unwrap().id, 3);
        assert!(ks.send_only);
        let dbg = format!("{ks:?}");
        assert!(
            !dbg.contains("topsecret") && dbg.contains("<hidden>"),
            "{dbg}"
        );
        assert!(KeySet::from_config(&IsisAuth::default(), &cfg).is_none());
        // A secret this process cannot resolve fails closed, never open.
        let mut unknown = auth.clone();
        unknown.keys[1].key = "nope".into();
        let ks = KeySet::from_config(&unknown, &cfg).unwrap();
        assert_eq!(ks.missing_key(), Some(4));
        assert!(ks.current().is_none());
        assert_eq!(ks.verify(&[0u8; 40]), Err(AuthError::KeyUnavailable));
        assert_eq!(ks.tlv_len(), 0);
        let mut tlvs = vec![Tlv::Hostname("x".into())];
        ks.add_placeholder(&mut tlvs);
        assert_eq!(tlvs, vec![Tlv::Hostname("x".into())]);
        assert!(!ks.sign(&mut [0u8; 40]));
        assert_eq!(AuthError::KeyUnavailable.to_string(), "key unavailable");
        let mut no_current = auth;
        no_current.keys[0].is_current = false;
        assert!(KeySet::from_config(&no_current, &cfg).is_none());
        assert_eq!(AuthError::UnknownKeyId.to_string(), "unknown key id");
    }
}
