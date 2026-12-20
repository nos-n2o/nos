//! The EAPOL-MKA PDU (IEEE 802.1X-2010 clause 11), as laid out by hostap's
//! `ieee802_1x_kay_i.h`. Decoding is bounded and never panics: a PDU is at most
//! `MAX_FRAME` bytes, every length is checked before use.

use crate::kdf;

/// The PAE group address MKPDUs go to (802.1X-2010 Table 11-1).
pub const PAE_GROUP: [u8; 6] = [0x01, 0x80, 0xC2, 0x00, 0x00, 0x03];
/// EAPOL ethertype.
pub const ETH_P_EAPOL: u16 = 0x888E;
/// The largest frame accepted.
pub const MAX_FRAME: usize = 1500;
/// EAPOL protocol version we send (802.1X-2010).
const EAPOL_VERSION: u8 = 3;
/// EAPOL packet type: MKA.
const EAPOL_MKA: u8 = 5;
/// MKA version identifier.
const MKA_VERSION: u8 = 1;
/// Algorithm agility: IEEE 802.1X-2010 (AES-CMAC KDF).
pub const ALGO_AGILITY: [u8; 4] = [0x00, 0x80, 0xC2, 0x01];
/// ICV length.
pub const ICV_LEN: usize = 16;

const T_LIVE: u8 = 1;
const T_POTENTIAL: u8 = 2;
const T_SAK_USE: u8 = 3;
const T_DIST_SAK: u8 = 4;

/// A member identifier and message number as listed in a peer list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerId {
    /// Member identifier.
    pub mi: [u8; 12],
    /// Message number.
    pub mn: u32,
}

/// The Basic Parameter Set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Basic {
    /// Key server priority.
    pub priority: u8,
    /// The sender has not decided another is the key server.
    pub key_server: bool,
    /// MACsec desired.
    pub macsec_desired: bool,
    /// MACsec capability (0 none, 1 integrity, 2 integrity and confidentiality, 3 with offset).
    pub capability: u8,
    /// Sender SCI.
    pub sci: [u8; 8],
    /// Sender member identifier.
    pub mi: [u8; 12],
    /// Sender message number.
    pub mn: u32,
    /// The CAK name.
    pub ckn: Vec<u8>,
}

/// A key identifier: the key server's MI and the key number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Ki {
    /// Key server MI.
    pub mi: [u8; 12],
    /// Key number.
    pub kn: u32,
}

impl Ki {
    /// The 16-byte form (MI then KN), as the kernel's key id.
    #[must_use]
    pub fn bytes(&self) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[..12].copy_from_slice(&self.mi);
        b[12..].copy_from_slice(&self.kn.to_be_bytes());
        b
    }
}

/// What one key is used for, as reported in the SAK Use parameter set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KeyUse {
    /// Association number.
    pub an: u8,
    /// Transmitting with it.
    pub tx: bool,
    /// Receiving with it.
    pub rx: bool,
    /// The key.
    pub ki: Ki,
    /// Lowest acceptable PN.
    pub lpn: u32,
}

/// The SAK Use parameter set.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SakUse {
    /// The latest key.
    pub latest: KeyUse,
    /// The previous key (zeroes when none).
    pub old: KeyUse,
    /// protectFrames is false.
    pub plain_tx: bool,
    /// validateFrames is not strict.
    pub plain_rx: bool,
}

/// The Distributed SAK parameter set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistSak {
    /// Association number of the key.
    pub an: u8,
    /// Confidentiality offset.
    pub offset: u8,
    /// Key number.
    pub kn: u32,
    /// The cipher suite id, absent for the default GCM-AES-128.
    pub cipher: Option<u64>,
    /// The RFC 3394 wrapped SAK.
    pub wrapped: Vec<u8>,
}

/// A decoded MKPDU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mkpdu {
    /// Basic Parameter Set.
    pub basic: Basic,
    /// Live Peer List.
    pub live: Vec<PeerId>,
    /// Potential Peer List.
    pub potential: Vec<PeerId>,
    /// SAK Use.
    pub sak_use: Option<SakUse>,
    /// Distributed SAK.
    pub dist_sak: Option<DistSak>,
}

/// Why a frame was not an MKPDU of ours.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    /// Too short, too long, or a length field overruns the frame.
    #[error("malformed")]
    Malformed,
    /// Not EAPOL-MKA.
    #[error("not an MKPDU")]
    NotMka,
    /// The algorithm agility is not the 2010 one.
    #[error("unsupported algorithm")]
    Algorithm,
}

fn put_header(out: &mut Vec<u8>, ty: u8, b2: u8, flags_hi: u8, len: usize) {
    out.push(ty);
    out.push(b2);
    out.push(flags_hi | u8::try_from((len >> 8) & 0x0f).unwrap_or(0));
    out.push(u8::try_from(len & 0xff).unwrap_or(0));
}

/// Parameter sets are aligned to 4 octets from the start of the EAPOL body.
fn pad(out: &mut Vec<u8>) {
    while !(out.len() - 18).is_multiple_of(4) {
        out.push(0);
    }
}

fn put_list(out: &mut Vec<u8>, ty: u8, list: &[PeerId]) {
    if list.is_empty() {
        return;
    }
    put_header(out, ty, 0, 0, list.len() * 16);
    for p in list {
        out.extend_from_slice(&p.mi);
        out.extend_from_slice(&p.mn.to_be_bytes());
    }
}

fn use_bits(u: &KeyUse) -> u8 {
    (u.an & 3) << 6 | u8::from(u.tx) << 5 | u8::from(u.rx) << 4
}

impl Mkpdu {
    /// The whole frame: Ethernet, EAPOL, parameter sets, ICV under `ick`.
    pub fn encode(&self, src: [u8; 6], ick: &[u8]) -> Result<Vec<u8>, kdf::KeyLength> {
        let mut f = Vec::with_capacity(256);
        f.extend_from_slice(&PAE_GROUP);
        f.extend_from_slice(&src);
        f.extend_from_slice(&ETH_P_EAPOL.to_be_bytes());
        f.extend_from_slice(&[EAPOL_VERSION, EAPOL_MKA, 0, 0]);
        let body_start = f.len();
        let b = &self.basic;
        f.push(MKA_VERSION);
        f.push(b.priority);
        let flags =
            u8::from(b.key_server) << 7 | u8::from(b.macsec_desired) << 6 | (b.capability & 3) << 4;
        let len = 28 + b.ckn.len();
        f.push(flags | u8::try_from((len >> 8) & 0x0f).unwrap_or(0));
        f.push(u8::try_from(len & 0xff).unwrap_or(0));
        f.extend_from_slice(&b.sci);
        f.extend_from_slice(&b.mi);
        f.extend_from_slice(&b.mn.to_be_bytes());
        f.extend_from_slice(&ALGO_AGILITY);
        f.extend_from_slice(&b.ckn);
        pad(&mut f);
        put_list(&mut f, T_LIVE, &self.live);
        pad(&mut f);
        put_list(&mut f, T_POTENTIAL, &self.potential);
        pad(&mut f);
        if let Some(u) = &self.sak_use {
            put_header(
                &mut f,
                T_SAK_USE,
                use_bits(&u.latest)
                    | (u.old.an & 3) << 2
                    | u8::from(u.old.tx) << 1
                    | u8::from(u.old.rx),
                u8::from(u.plain_tx) << 7 | u8::from(u.plain_rx) << 6,
                40,
            );
            for k in [&u.latest, &u.old] {
                f.extend_from_slice(&k.ki.mi);
                f.extend_from_slice(&k.ki.kn.to_be_bytes());
                f.extend_from_slice(&k.lpn.to_be_bytes());
            }
        }
        if let Some(d) = &self.dist_sak {
            let len = 4 + d.cipher.map_or(0, |_| 8) + d.wrapped.len();
            put_header(
                &mut f,
                T_DIST_SAK,
                (d.an & 3) << 6 | (d.offset & 3) << 4,
                0,
                len,
            );
            f.extend_from_slice(&d.kn.to_be_bytes());
            if let Some(c) = d.cipher {
                f.extend_from_slice(&c.to_be_bytes());
            }
            f.extend_from_slice(&d.wrapped);
            pad(&mut f);
        }
        // The ICV covers the frame from the Ethernet header to here, with the final EAPOL length (hostap).
        let body_len = u16::try_from(f.len() - body_start + ICV_LEN).unwrap_or(u16::MAX);
        f[body_start - 2..body_start].copy_from_slice(&body_len.to_be_bytes());
        let icv = kdf::icv(ick, &f)?;
        f.extend_from_slice(&icv);
        Ok(f)
    }
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

fn arr<const N: usize>(b: &[u8]) -> [u8; N] {
    let mut a = [0u8; N];
    a.copy_from_slice(&b[..N]);
    a
}

fn peers(body: &[u8]) -> Vec<PeerId> {
    body.as_chunks::<16>()
        .0
        .iter()
        .map(|c| PeerId {
            mi: arr(c),
            mn: be32(&c[12..]),
        })
        .collect()
}

fn key_use(bits: u8, tx: u8, rx: u8, an_shift: u8, body: &[u8]) -> KeyUse {
    KeyUse {
        an: (bits >> an_shift) & 3,
        tx: bits >> tx & 1 == 1,
        rx: bits >> rx & 1 == 1,
        ki: Ki {
            mi: arr(body),
            kn: be32(&body[12..]),
        },
        lpn: be32(&body[16..]),
    }
}

/// A decoded frame with the bytes its ICV covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded {
    /// The parameter sets.
    pub pdu: Mkpdu,
    /// Where the ICV starts in the frame.
    pub icv_at: usize,
}

/// Decodes `frame` (Ethernet header included); the ICV is checked by [`verify`].
pub fn decode(frame: &[u8]) -> Result<Decoded, DecodeError> {
    if frame.len() < 14 + 4 + 4 + 32 + ICV_LEN || frame.len() > MAX_FRAME {
        return Err(DecodeError::Malformed);
    }
    if frame[12..14] != ETH_P_EAPOL.to_be_bytes() || frame[15] != EAPOL_MKA {
        return Err(DecodeError::NotMka);
    }
    let body_len = usize::from(u16::from_be_bytes([frame[16], frame[17]]));
    let end = 18 + body_len;
    if end > frame.len() || body_len < 32 + ICV_LEN {
        return Err(DecodeError::Malformed);
    }
    let icv_at = end - ICV_LEN;
    let body = &frame[18..icv_at];
    let blen = (usize::from(body[2] & 0x0f) << 8) | usize::from(body[3]);
    if body[0] > MKA_VERSION || !(28 + 1..=28 + 32).contains(&blen) || 4 + blen > body.len() {
        return Err(DecodeError::Malformed);
    }
    if body[4 + 24..4 + 28] != ALGO_AGILITY {
        return Err(DecodeError::Algorithm);
    }
    let basic = Basic {
        priority: body[1],
        key_server: body[2] & 0x80 != 0,
        macsec_desired: body[2] & 0x40 != 0,
        capability: (body[2] >> 4) & 3,
        sci: arr(&body[4..]),
        mi: arr(&body[12..]),
        mn: be32(&body[24..]),
        ckn: body[4 + 28..4 + blen].to_vec(),
    };
    let mut pdu = Mkpdu {
        basic,
        live: Vec::new(),
        potential: Vec::new(),
        sak_use: None,
        dist_sak: None,
    };
    let mut at = (4 + blen).next_multiple_of(4);
    while at + 4 <= body.len() {
        let ty = body[at];
        let len = (usize::from(body[at + 2] & 0x0f) << 8) | usize::from(body[at + 3]);
        let b = body
            .get(at + 4..at + 4 + len)
            .ok_or(DecodeError::Malformed)?;
        match ty {
            T_LIVE => pdu.live = peers(b),
            T_POTENTIAL => pdu.potential = peers(b),
            T_SAK_USE if len >= 40 => {
                let (b1, b3) = (body[at + 1], body[at + 2]);
                pdu.sak_use = Some(SakUse {
                    latest: key_use(b1, 5, 4, 6, b),
                    old: key_use(b1, 1, 0, 2, &b[20..]),
                    plain_tx: b3 & 0x80 != 0,
                    plain_rx: b3 & 0x40 != 0,
                });
            }
            T_DIST_SAK if len >= 4 + 24 => {
                let b1 = body[at + 1];
                let (cipher, wrapped) = if len >= 4 + 8 + 24 {
                    (Some(u64::from_be_bytes(arr(&b[4..]))), &b[12..])
                } else {
                    (None, &b[4..])
                };
                pdu.dist_sak = Some(DistSak {
                    an: b1 >> 6,
                    offset: (b1 >> 4) & 3,
                    kn: be32(b),
                    cipher,
                    wrapped: wrapped.to_vec(),
                });
            }
            _ => {}
        }
        at += (4 + len).next_multiple_of(4);
    }
    Ok(Decoded { pdu, icv_at })
}

/// Whether the ICV of `frame` (decoded as `d`) is right under `ick`.
#[must_use]
pub fn verify(frame: &[u8], d: &Decoded, ick: &[u8]) -> bool {
    let Ok(want) = kdf::icv(ick, &frame[..d.icv_at]) else {
        return false;
    };
    // Constant time enough: the ICV is public once sent, a forger must guess 128 bits.
    want.iter()
        .zip(&frame[d.icv_at..d.icv_at + ICV_LEN])
        .fold(0u8, |a, (x, y)| a | (x ^ y))
        == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    const ICK: [u8; 16] = [3; 16];

    fn sample() -> Mkpdu {
        Mkpdu {
            basic: Basic {
                priority: 16,
                key_server: true,
                macsec_desired: true,
                capability: 2,
                sci: [1, 2, 3, 4, 5, 6, 0, 1],
                mi: [7; 12],
                mn: 9,
                ckn: vec![0xAB; 5],
            },
            live: vec![PeerId { mi: [8; 12], mn: 3 }],
            potential: vec![PeerId { mi: [9; 12], mn: 4 }],
            sak_use: Some(SakUse {
                latest: KeyUse {
                    an: 2,
                    tx: true,
                    rx: true,
                    ki: Ki { mi: [7; 12], kn: 5 },
                    lpn: 0,
                },
                old: KeyUse {
                    an: 1,
                    tx: false,
                    rx: true,
                    ki: Ki { mi: [7; 12], kn: 4 },
                    lpn: 0,
                },
                plain_tx: false,
                plain_rx: true,
            }),
            dist_sak: Some(DistSak {
                an: 2,
                offset: 0,
                kn: 5,
                cipher: Some(0x0080_C200_0100_0004),
                wrapped: vec![0x55; 40],
            }),
        }
    }

    #[test]
    fn a_pdu_round_trips_and_verifies() {
        let p = sample();
        let f = p.encode([1, 2, 3, 4, 5, 6], &ICK).unwrap();
        assert_eq!((f.len() - 18) % 4, 0);
        let d = decode(&f).unwrap();
        assert_eq!(d.pdu, p);
        assert!(verify(&f, &d, &ICK));
        assert!(!verify(&f, &d, &[4; 16]));
        let mut bad = f.clone();
        bad[30] ^= 1;
        let d2 = decode(&bad).unwrap();
        assert!(!verify(&bad, &d2, &ICK));
    }

    #[test]
    fn the_default_cipher_has_no_id_and_a_minimal_pdu_decodes() {
        let mut p = sample();
        p.live.clear();
        p.potential.clear();
        p.sak_use = None;
        p.dist_sak.as_mut().unwrap().cipher = None;
        p.dist_sak.as_mut().unwrap().wrapped = vec![1; 24];
        let f = p.encode([0; 6], &ICK).unwrap();
        assert_eq!(decode(&f).unwrap().pdu, p);
        p.dist_sak = None;
        let f = p.encode([0; 6], &ICK).unwrap();
        assert_eq!(decode(&f).unwrap().pdu, p);
    }

    #[test]
    fn the_basic_set_has_the_hostap_layout() {
        let f = sample().encode([1, 2, 3, 4, 5, 6], &ICK).unwrap();
        // Ethernet 14, EAPOL 4, then version, priority, flags (ks, desired, cap 2), length 33.
        assert_eq!(&f[18..22], &[1, 16, 0b1110_0000, 33]);
        assert_eq!(&f[22..30], &[1, 2, 3, 4, 5, 6, 0, 1]);
        assert_eq!(&f[42..46], &9u32.to_be_bytes());
        assert_eq!(&f[46..50], &ALGO_AGILITY);
    }

    #[test]
    fn garbage_never_panics() {
        let f = sample().encode([0; 6], &ICK).unwrap();
        for n in 0..f.len() {
            let _ = decode(&f[..n]);
        }
        let mut x = 0x1234_5678u32;
        for _ in 0..4000 {
            let mut g = f.clone();
            for _ in 0..4 {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let i = (x >> 8) as usize % g.len();
                g[i] = (x >> 24) as u8;
            }
            if let Ok(d) = decode(&g) {
                let _ = verify(&g, &d, &ICK);
            }
        }
        assert_eq!(decode(&[0u8; 2000]), Err(DecodeError::Malformed));
    }

    #[test]
    fn a_foreign_algorithm_is_refused() {
        let mut f = sample().encode([0; 6], &ICK).unwrap();
        f[46] = 0xFF;
        assert_eq!(decode(&f), Err(DecodeError::Algorithm));
    }
}
