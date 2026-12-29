//! The four packet formats of RFC 8762 section 4 and the HMAC of the
//! authenticated mode (section 4.4). Pure: every time is an argument.
//!
//! No packet says which mode it is in. An authenticated side checks the HMAC
//! first, so anything else fails there. An unauthenticated side refuses a zero
//! time stamp: an authenticated packet has zeros at that place.

use std::fmt;
use std::time::Duration;

use hmac::{Hmac, Mac};
use nos_proto::Config;
use sha2::Sha256;
use zeroize::Zeroizing;

/// Size of a base packet, unauthenticated mode.
pub const OPEN_LEN: usize = 44;
/// Size of a base packet, authenticated mode.
pub const AUTH_LEN: usize = 112;
/// The HMAC covers the octets before it.
const HMAC_AT: usize = 96;
/// Up to the end of the error estimate: a shorter probe has no time stamp.
const OPEN_MIN: usize = 14;
/// RFC 4656 section 4.1.2: not known to be synchronised, NTP format, 2^-10 s.
const ERROR_ESTIMATE: [u8; 2] = [22, 1];
/// From 1900 (NTP) to 1970 (Unix), seconds.
const NTP_UNIX: u64 = 2_208_988_800;

/// The HMAC key of the authenticated mode; `Debug` hides it.
#[derive(Clone, PartialEq, Eq)]
pub struct Key(Zeroizing<Vec<u8>>);

impl Key {
    /// A key from the secret of an admin key.
    #[must_use]
    pub fn new(secret: &str) -> Self {
        Self(Zeroizing::new(secret.as_bytes().to_vec()))
    }

    fn mac(&self, data: &[u8]) -> Hmac<Sha256> {
        let mut m = Hmac::<Sha256>::new_from_slice(&self.0).expect("HMAC takes any key length");
        m.update(data);
        m
    }

    fn seal(&self, p: &mut [u8]) {
        let tag = self.mac(&p[..HMAC_AT]).finalize().into_bytes();
        p[HMAC_AT..AUTH_LEN].copy_from_slice(&tag[..AUTH_LEN - HMAC_AT]);
    }

    /// Whether `p` is long enough and its HMAC is right (constant time).
    fn opens(&self, p: &[u8]) -> bool {
        p.get(HMAC_AT..AUTH_LEN)
            .is_some_and(|tag| self.mac(&p[..HMAC_AT]).verify_truncated_left(tag).is_ok())
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<hidden>")
    }
}

/// The mode of a session or a reflector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Auth {
    /// Unauthenticated mode.
    Open,
    /// Authenticated mode.
    Keyed(Key),
    /// A key label that the keystore does not have: send and answer nothing.
    Missing,
}

impl Auth {
    /// The mode for a config's `auth_key`.
    #[must_use]
    pub fn of(label: Option<&String>, cfg: &Config) -> Self {
        match label.map(|l| cfg.key(l)) {
            None => Self::Open,
            Some(Some(secret)) => Self::Keyed(Key::new(secret)),
            Some(None) => Self::Missing,
        }
    }
}

/// Why a packet is dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reject {
    /// Too short, or no time stamp.
    Malformed,
    /// Wrong key, wrong mode, or no key.
    Auth,
}

/// Where the fields are: (sender time stamp, error estimate, receive time
/// stamp, sender sequence number, its time stamp, its error estimate, TTL).
struct Layout {
    t: usize,
    err: usize,
    rx: usize,
    sender_seq: usize,
    sender_t: usize,
    sender_err: usize,
    ttl: usize,
    len: usize,
}

const OPEN: Layout = Layout {
    t: 4,
    err: 12,
    rx: 16,
    sender_seq: 24,
    sender_t: 28,
    sender_err: 36,
    ttl: 40,
    len: OPEN_LEN,
};
const AUTH: Layout = Layout {
    t: 16,
    err: 24,
    rx: 32,
    sender_seq: 48,
    sender_t: 64,
    sender_err: 72,
    ttl: 80,
    len: AUTH_LEN,
};

/// The NTP 64-bit time stamp of `t` (since the Unix epoch). It wraps in 2036,
/// and every use is a difference.
#[must_use]
pub fn ntp(t: Duration) -> u64 {
    let secs = t.as_secs().wrapping_add(NTP_UNIX) << 32;
    secs | ((u64::from(t.subsec_nanos()) << 32) / 1_000_000_000)
}

/// `a - b` in nanoseconds, for two NTP time stamps less than 68 years apart.
#[must_use]
pub fn ntp_diff(a: u64, b: u64) -> i64 {
    let d = i128::from(a.wrapping_sub(b).cast_signed());
    i64::try_from((d * 1_000_000_000) >> 32).unwrap_or(i64::MAX)
}

fn u32_at(p: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(p.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(p: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_be_bytes(p.get(at..at + 8)?.try_into().ok()?))
}

/// A Session-Sender packet, `None` without the configured key.
#[must_use]
pub fn probe(seq: u32, t1: u64, auth: &Auth) -> Option<Vec<u8>> {
    let l = match auth {
        Auth::Open => OPEN,
        Auth::Keyed(_) => AUTH,
        Auth::Missing => return None,
    };
    let mut p = vec![0; l.len];
    p[..4].copy_from_slice(&seq.to_be_bytes());
    p[l.t..l.t + 8].copy_from_slice(&t1.to_be_bytes());
    p[l.err..l.err + 2].copy_from_slice(&ERROR_ESTIMATE);
    if let Auth::Keyed(k) = auth {
        k.seal(&mut p);
    }
    Some(p)
}

/// The Session-Reflector's answer to `request` (stateless, section 4.3): it has
/// the size of the request, and at least the base size. The octets after the
/// base packet and the two after the error estimate (the SSID of RFC 8972) are
/// copied. `t3` is read last, just before the packet is complete.
///
/// # Errors
/// Why the request is dropped.
pub fn reflect(
    request: &[u8],
    auth: &Auth,
    ttl: u8,
    t2: u64,
    t3: impl FnOnce() -> u64,
) -> Result<Vec<u8>, Reject> {
    let l = match auth {
        Auth::Open => OPEN,
        Auth::Keyed(k) if k.opens(request) => AUTH,
        Auth::Keyed(_) | Auth::Missing => return Err(Reject::Auth),
    };
    if request.len() < OPEN_MIN {
        return Err(Reject::Malformed);
    }
    let seq = u32_at(request, 0).ok_or(Reject::Malformed)?;
    let t1 = u64_at(request, l.t).ok_or(Reject::Malformed)?;
    if t1 == 0 {
        // An authenticated probe, for which this side has no key.
        return Err(if request.len() >= AUTH_LEN {
            Reject::Auth
        } else {
            Reject::Malformed
        });
    }
    let mut p = vec![0; l.len];
    let ssid = l.err + 2;
    if let Some(s) = request.get(ssid..ssid + 2) {
        p[ssid..ssid + 2].copy_from_slice(s);
    }
    p[..4].copy_from_slice(&seq.to_be_bytes());
    p[l.err..l.err + 2].copy_from_slice(&ERROR_ESTIMATE);
    p[l.rx..l.rx + 8].copy_from_slice(&t2.to_be_bytes());
    p[l.sender_seq..l.sender_seq + 4].copy_from_slice(&seq.to_be_bytes());
    p[l.sender_t..l.sender_t + 8].copy_from_slice(&t1.to_be_bytes());
    p[l.sender_err..l.sender_err + 2].copy_from_slice(&request[l.err..l.err + 2]);
    p[l.ttl] = ttl;
    p.extend_from_slice(request.get(l.len..).unwrap_or_default());
    p[l.t..l.t + 8].copy_from_slice(&t3().to_be_bytes());
    if let Auth::Keyed(k) = auth {
        k.seal(&mut p);
    }
    Ok(p)
}

/// What the sender reads from a reflected packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reply {
    /// The sequence number of the probe.
    pub seq: u32,
    /// T1, as it was in the probe.
    pub t1: u64,
    /// T2: the reflector received the probe.
    pub t2: u64,
    /// T3: the reflector sent the answer.
    pub t3: u64,
}

/// Decodes a reflected packet. It never panics.
///
/// # Errors
/// Why the packet is dropped.
pub fn decode_reply(p: &[u8], auth: &Auth) -> Result<Reply, Reject> {
    let l = match auth {
        Auth::Open => OPEN,
        Auth::Keyed(k) if k.opens(p) => AUTH,
        Auth::Keyed(_) | Auth::Missing => return Err(Reject::Auth),
    };
    if p.len() < l.len {
        return Err(Reject::Malformed);
    }
    let read = || {
        Some(Reply {
            seq: u32_at(p, l.sender_seq)?,
            t1: u64_at(p, l.sender_t)?,
            t2: u64_at(p, l.rx)?,
            t3: u64_at(p, l.t)?,
        })
    };
    read().ok_or(Reject::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const T1: u64 = 0x1122_3344_5566_7788;
    const T2: u64 = 0x2222_2222_2222_2222;
    const T3: u64 = 0x3333_3333_3333_3333;

    fn keyed(s: &str) -> Auth {
        Auth::Keyed(Key::new(s))
    }

    /// The octets of `p` that are not zero, as (offset, octets) runs.
    fn runs(p: &[u8]) -> Vec<(usize, Vec<u8>)> {
        let mut out: Vec<(usize, Vec<u8>)> = Vec::new();
        for (i, b) in p.iter().enumerate().filter(|(_, b)| **b != 0) {
            match out.last_mut() {
                Some((at, r)) if *at + r.len() == i => r.push(*b),
                _ => out.push((i, vec![*b])),
            }
        }
        out
    }

    /// Figures 2 and 4: the sender packets.
    #[test]
    fn sender_layouts() {
        let p = probe(0x0102_0304, T1, &Auth::Open).unwrap();
        assert_eq!(p.len(), 44);
        let mut head = vec![1, 2, 3, 4];
        head.extend(T1.to_be_bytes());
        head.extend(ERROR_ESTIMATE);
        assert_eq!(runs(&p), [(0, head)]);

        let p = probe(0x0102_0304, T1, &keyed("k")).unwrap();
        assert_eq!(p.len(), 112);
        let mut stamp = T1.to_be_bytes().to_vec();
        stamp.extend(ERROR_ESTIMATE);
        assert_eq!(runs(&p[..96]), [(0, vec![1, 2, 3, 4]), (16, stamp)]);
        assert!(p[96..].iter().any(|b| *b != 0));
        assert_eq!(probe(1, T1, &Auth::Missing), None);
    }

    /// Figures 5 and 6: the reflector packets.
    #[test]
    fn reflector_layouts() {
        let t3 = [T3.to_be_bytes().to_vec(), ERROR_ESTIMATE.to_vec()].concat();
        let t1 = [T1.to_be_bytes().to_vec(), ERROR_ESTIMATE.to_vec()].concat();
        let seq = vec![1, 2, 3, 4];
        let t2 = T2.to_be_bytes().to_vec();

        let q = probe(0x0102_0304, T1, &Auth::Open).unwrap();
        let p = reflect(&q, &Auth::Open, 255, T2, || T3).unwrap();
        assert_eq!(p.len(), 44);
        assert_eq!(
            runs(&p),
            [
                (0, [seq.clone(), t3.clone()].concat()),
                (16, [t2.clone(), seq.clone(), t1.clone()].concat()),
                (40, vec![255]),
            ]
        );

        let q = probe(0x0102_0304, T1, &keyed("k")).unwrap();
        let p = reflect(&q, &keyed("k"), 254, T2, || T3).unwrap();
        assert_eq!(p.len(), 112);
        assert_eq!(
            runs(&p[..96]),
            [
                (0, seq.clone()),
                (16, t3),
                (32, t2),
                (48, seq),
                (64, t1),
                (80, vec![254]),
            ]
        );
    }

    #[test]
    fn a_reply_decodes_to_the_four_values() {
        for auth in [Auth::Open, keyed("k")] {
            let q = probe(7, T1, &auth).unwrap();
            let p = reflect(&q, &auth, 1, T2, || T3).unwrap();
            let want = Reply {
                seq: 7,
                t1: T1,
                t2: T2,
                t3: T3,
            };
            assert_eq!(decode_reply(&p, &auth), Ok(want));
        }
    }

    /// `openssl dgst -sha256 -hmac stamp-test-key` over the octets 0 to 95.
    #[test]
    fn the_hmac_matches_openssl() {
        let mut p: Vec<u8> = (0..112).collect();
        let k = Key::new("stamp-test-key");
        k.seal(&mut p);
        let mac = 0x1a18_cb2a_bded_202b_cf2c_3812_6628_7879_u128;
        assert_eq!(p[96..], mac.to_be_bytes());
        assert!(k.opens(&p));
        for i in [0, 95, 96, 111] {
            p[i] ^= 1;
            assert!(!k.opens(&p), "octet {i}");
            p[i] ^= 1;
        }
        assert!(!k.opens(&p[..111]));
    }

    #[test]
    fn the_answer_keeps_the_size_the_ssid_and_the_tlvs() {
        let mut q = probe(1, T1, &Auth::Open).unwrap();
        q[14..16].copy_from_slice(&[0xab, 0xcd]);
        q.extend([9; 30]);
        let p = reflect(&q, &Auth::Open, 1, T2, || T3).unwrap();
        assert_eq!((p.len(), &p[14..16]), (74, &[0xab, 0xcd][..]));
        assert_eq!(p[44..], [9; 30]);

        // An authenticated one: the SSID is in the HMAC, the TLVs are not.
        let k = keyed("k");
        let mut q = probe(1, T1, &k).unwrap();
        q[26..28].copy_from_slice(&[0xab, 0xcd]);
        let Auth::Keyed(key) = &k else { unreachable!() };
        key.seal(&mut q);
        q.extend([9; 8]);
        let p = reflect(&q, &k, 1, T2, || T3).unwrap();
        assert_eq!((p.len(), &p[26..28]), (120, &[0xab, 0xcd][..]));
        assert_eq!(p[112..], [9; 8]);
        assert!(decode_reply(&p, &k).is_ok());

        // A TWAMP Light probe without padding: the base size.
        let short = &probe(1, T1, &Auth::Open).unwrap()[..14];
        assert_eq!(reflect(short, &Auth::Open, 1, T2, || T3).unwrap().len(), 44);
    }

    #[test]
    fn the_modes_never_mix() {
        let open = probe(1, T1, &Auth::Open).unwrap();
        let sealed = probe(1, T1, &keyed("a")).unwrap();
        let no = |q: &[u8], a: &Auth| reflect(q, a, 1, T2, || T3).unwrap_err();
        assert_eq!(no(&open, &keyed("a")), Reject::Auth);
        assert_eq!(no(&sealed, &Auth::Open), Reject::Auth);
        assert_eq!(no(&sealed, &keyed("b")), Reject::Auth);
        assert_eq!(no(&sealed, &Auth::Missing), Reject::Auth);
        assert_eq!(no(&open, &Auth::Missing), Reject::Auth);
        let r = reflect(&open, &Auth::Open, 1, T2, || T3).unwrap();
        assert_eq!(decode_reply(&r, &keyed("a")), Err(Reject::Auth));
        assert_eq!(decode_reply(&r, &Auth::Missing), Err(Reject::Auth));
    }

    #[test]
    fn truncated_and_random_input_is_refused_without_a_panic() {
        let k = keyed("k");
        for auth in [&Auth::Open, &k] {
            let q = probe(1, T1, auth).unwrap();
            let r = reflect(&q, auth, 1, T2, || T3).unwrap();
            for n in 0..r.len() {
                assert!(decode_reply(&r[..n], auth).is_err(), "{n}");
            }
        }
        for n in 0..14 {
            let got = reflect(&vec![1; n], &Auth::Open, 1, T2, || T3);
            assert_eq!(got, Err(Reject::Malformed));
        }
        assert_eq!(
            reflect(&[0; 44], &Auth::Open, 1, T2, || T3),
            Err(Reject::Malformed)
        );
        let mut x = 1_u32;
        for n in 0..600 {
            let junk: Vec<u8> = (0..n % 150)
                .map(|_| {
                    x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    x.to_be_bytes()[0]
                })
                .collect();
            for auth in [&Auth::Open, &k] {
                let _ = decode_reply(&junk, auth);
                if let Ok(r) = reflect(&junk, auth, 1, T2, || T3) {
                    assert_eq!(r.len(), junk.len().max(44));
                }
            }
        }
    }

    #[test]
    fn ntp_time_stamps() {
        assert_eq!(ntp(Duration::ZERO), 2_208_988_800 << 32);
        assert_eq!(
            ntp(Duration::new(1, 500_000_000)),
            (2_208_988_801 << 32) | 0x8000_0000
        );
        let a = Duration::new(1_800_000_000, 999_999_000);
        let b = a + Duration::from_micros(1500);
        assert!((ntp_diff(ntp(b), ntp(a)) - 1_500_000).abs() <= 1);
        assert!((ntp_diff(ntp(a), ntp(b)) + 1_500_000).abs() <= 1);
        // Over the end of the NTP era in 2036.
        let end = Duration::from_secs((1 << 32) - NTP_UNIX);
        let d = ntp_diff(
            ntp(end + Duration::from_secs(1)),
            ntp(end.checked_sub(Duration::from_secs(1)).unwrap()),
        );
        assert_eq!(d, 2_000_000_000);
    }

    #[test]
    fn the_key_is_hidden_and_the_mode_follows_the_keystore() {
        let mut c = Config::default();
        c.admin.keys.push(nos_proto::schema::AdminKey {
            label: "l".into(),
            secret: "hunter2".into(),
        });
        let a = Auth::of(Some(&"l".to_string()), &c);
        assert_eq!(a, keyed("hunter2"));
        assert_eq!(format!("{a:?}"), "Keyed(<hidden>)");
        assert_eq!(Auth::of(Some(&"x".to_string()), &c), Auth::Missing);
        assert_eq!(Auth::of(None, &c), Auth::Open);
    }
}
