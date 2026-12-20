//! The MKA key hierarchy (IEEE 802.1X-2010 clause 6.2 and 9): the AES-CMAC
//! KDF, KEK/ICK from the CAK, the SAK, the ICV, and the RFC 3394 key wrap of
//! a distributed SAK. Pure; the layout of the KDF input follows hostap's
//! `src/pae/ieee802_1x_key.c`, which the tests cross-check with vectors from
//! an independent implementation (python `cryptography`).

use aes::cipher::generic_array::GenericArray;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes256};
use cmac::{Cmac, Mac};

/// A key of 16 or 32 bytes was expected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a 128 or 256 bit key is needed")]
pub struct KeyLength;

fn cmac(key: &[u8], msg: &[u8]) -> Result<[u8; 16], KeyLength> {
    fn run<M: Mac + cmac::digest::KeyInit>(key: &[u8], msg: &[u8]) -> [u8; 16] {
        let mut m = <M as Mac>::new_from_slice(key).expect("the key length is checked");
        m.update(msg);
        let mut out = [0u8; 16];
        out.copy_from_slice(&m.finalize().into_bytes());
        out
    }
    match key.len() {
        16 => Ok(run::<Cmac<Aes128>>(key, msg)),
        32 => Ok(run::<Cmac<Aes256>>(key, msg)),
        _ => Err(KeyLength),
    }
}

/// `KDF(key, label, context, bits)` of 802.1X-2010 6.2.1 (counter mode over AES-CMAC).
pub fn kdf(key: &[u8], label: &str, context: &[u8], bits: usize) -> Result<Vec<u8>, KeyLength> {
    let mut out = Vec::new();
    let blocks = bits.div_ceil(128);
    for i in 1..=blocks {
        let mut m = vec![u8::try_from(i).map_err(|_| KeyLength)?];
        m.extend_from_slice(label.as_bytes());
        m.push(0);
        m.extend_from_slice(context);
        m.extend_from_slice(&u16::try_from(bits).map_err(|_| KeyLength)?.to_be_bytes());
        out.extend_from_slice(&cmac(key, &m)?);
    }
    out.truncate(bits / 8);
    Ok(out)
}

/// The first 16 octets of the CKN, zero padded (the key identifier of 9.3.3).
fn ckn_context(ckn: &[u8]) -> [u8; 16] {
    let mut c = [0u8; 16];
    let n = ckn.len().min(16);
    c[..n].copy_from_slice(&ckn[..n]);
    c
}

/// The KEK and the ICK, as long as the CAK.
#[derive(Clone)]
pub struct Keys {
    /// Key encrypting key (wraps the SAK).
    pub kek: Vec<u8>,
    /// Integrity check key (the MKPDU ICV).
    pub ick: Vec<u8>,
}

impl std::fmt::Debug for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Keys(<hidden>)")
    }
}

impl Drop for Keys {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.kek);
        zeroize::Zeroize::zeroize(&mut self.ick);
    }
}

/// Derives the KEK and ICK of a connectivity association.
pub fn derive(cak: &[u8], ckn: &[u8]) -> Result<Keys, KeyLength> {
    let ctx = ckn_context(ckn);
    let bits = cak.len() * 8;
    Ok(Keys {
        kek: kdf(cak, "IEEE8021 KEK", &ctx, bits)?,
        ick: kdf(cak, "IEEE8021 ICK", &ctx, bits)?,
    })
}

/// A fresh SAK (9.8.1): `KDF(CAK, "IEEE8021 SAK", nonce | peer MIs | own MI | KN)`.
pub fn sak(
    cak: &[u8],
    nonce: &[u8],
    live_peers: &[[u8; 12]],
    own_mi: &[u8; 12],
    kn: u32,
) -> Result<Vec<u8>, KeyLength> {
    let mut ctx = nonce.to_vec();
    for p in live_peers {
        ctx.extend_from_slice(p);
    }
    ctx.extend_from_slice(own_mi);
    ctx.extend_from_slice(&kn.to_be_bytes());
    kdf(cak, "IEEE8021 SAK", &ctx, nonce.len() * 8)
}

/// The XPN salt of a SAK. ponytail: 802.1X-2018 defines the salt exchange; the
/// 2010 text has no XPN, so NOS derives it from the SAK and its key identifier
/// (both ends hold both). NOS-to-NOS only; no interop claim for XPN.
pub fn xpn_salt(sak: &[u8], ki: &[u8; 16]) -> Result<[u8; 12], KeyLength> {
    let v = kdf(sak, "NOS XPN SALT", ki, 96)?;
    let mut s = [0u8; 12];
    s.copy_from_slice(&v);
    Ok(s)
}

/// The ICV of a frame (`AES-CMAC(ICK, frame)`, 9.4.1).
pub fn icv(ick: &[u8], frame: &[u8]) -> Result<[u8; 16], KeyLength> {
    cmac(ick, frame)
}

const IV: [u8; 8] = [0xA6; 8];

fn with_cipher<R>(
    kek: &[u8],
    enc: impl FnOnce(&dyn Fn(&mut [u8; 16], bool)) -> R,
) -> Result<R, KeyLength> {
    match kek.len() {
        16 => {
            let c = Aes128::new(GenericArray::from_slice(kek));
            Ok(enc(&|b, e| {
                let g = GenericArray::from_mut_slice(b);
                if e {
                    c.encrypt_block(g);
                } else {
                    c.decrypt_block(g);
                }
            }))
        }
        32 => {
            let c = Aes256::new(GenericArray::from_slice(kek));
            Ok(enc(&|b, e| {
                let g = GenericArray::from_mut_slice(b);
                if e {
                    c.encrypt_block(g);
                } else {
                    c.decrypt_block(g);
                }
            }))
        }
        _ => Err(KeyLength),
    }
}

#[allow(clippy::many_single_char_names, reason = "RFC 3394's own names")]
/// RFC 3394 AES key wrap of `plain` (a multiple of 8 bytes, at least 16).
pub fn wrap(kek: &[u8], plain: &[u8]) -> Result<Vec<u8>, KeyLength> {
    if plain.len() < 16 || !plain.len().is_multiple_of(8) {
        return Err(KeyLength);
    }
    let n = plain.len() / 8;
    let mut a = IV;
    let mut r: Vec<[u8; 8]> = plain.chunks(8).map(|c| c.try_into().expect("8")).collect();
    with_cipher(kek, |blk| {
        for j in 0..6 {
            for (i, ri) in r.iter_mut().enumerate() {
                let mut b = [0u8; 16];
                b[..8].copy_from_slice(&a);
                b[8..].copy_from_slice(ri);
                blk(&mut b, true);
                let t = (n * j + i + 1) as u64;
                a.copy_from_slice(&b[..8]);
                for (x, y) in a.iter_mut().zip(t.to_be_bytes()) {
                    *x ^= y;
                }
                ri.copy_from_slice(&b[8..]);
            }
        }
    })?;
    let mut out = a.to_vec();
    for x in &r {
        out.extend_from_slice(x);
    }
    Ok(out)
}

#[allow(clippy::many_single_char_names, reason = "RFC 3394's own names")]
/// RFC 3394 unwrap; `None` when the key is wrong or the data is damaged.
pub fn unwrap(kek: &[u8], wrapped: &[u8]) -> Option<Vec<u8>> {
    if wrapped.len() < 24 || !wrapped.len().is_multiple_of(8) {
        return None;
    }
    let n = wrapped.len() / 8 - 1;
    let mut a: [u8; 8] = wrapped[..8].try_into().ok()?;
    let mut r: Vec<[u8; 8]> = wrapped[8..]
        .chunks(8)
        .map(|c| c.try_into().expect("8"))
        .collect();
    with_cipher(kek, |blk| {
        for j in (0..6).rev() {
            for i in (0..n).rev() {
                let t = (n * j + i + 1) as u64;
                let mut b = [0u8; 16];
                for (x, (y, z)) in b[..8].iter_mut().zip(a.iter().zip(t.to_be_bytes())) {
                    *x = y ^ z;
                }
                b[8..].copy_from_slice(&r[i]);
                blk(&mut b, false);
                a.copy_from_slice(&b[..8]);
                r[i].copy_from_slice(&b[8..]);
            }
        }
    })
    .ok()?;
    (a == IV).then(|| r.concat())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    fn seq(n: u8) -> Vec<u8> {
        (0..n).collect()
    }

    const CKN: &str = "000102030405060708090a0b0c0d0e0f1011";

    #[test]
    fn kek_and_ick_match_the_reference_vectors() {
        let k = derive(&seq(16), &h(CKN)).unwrap();
        assert_eq!(k.kek, h("92837d1d5f4564f49d55cfdf623a91b7"));
        assert_eq!(k.ick, h("940dd70d87fe2547897ed54b732b6dc7"));
        let k = derive(&seq(32), &h(CKN)).unwrap();
        assert_eq!(
            k.kek,
            h("ee3e9ec623df65de67e89f10114293ba834519bc39d8bc5a5d8072f3e935ebe6")
        );
        assert_eq!(
            k.ick,
            h("4c25a2504c53d864eca795781ad01748f5f9759289324452221d8735d7b28a81")
        );
        assert!(derive(&seq(20), &h(CKN)).is_err());
    }

    #[test]
    fn the_sak_matches_the_reference_vectors() {
        let nonce: Vec<u8> = seq(32);
        let peers = [[0xaa; 12]];
        let own = [0xbb; 12];
        // 128 bit: the nonce is the key length.
        let ctx16 = &nonce[..16];
        let _ = ctx16;
        // The reference context was nonce(32) | aa*12 | bb*12 | kn, for both sizes.
        let want16 = h("cd943eda420bcffa4c58fabd6bff314c");
        let mut ctx = nonce.clone();
        ctx.extend_from_slice(&peers[0]);
        ctx.extend_from_slice(&own);
        ctx.extend_from_slice(&1u32.to_be_bytes());
        assert_eq!(kdf(&seq(16), "IEEE8021 SAK", &ctx, 128).unwrap(), want16);
        assert_eq!(
            sak(&seq(32), &nonce, &peers, &own, 1).unwrap(),
            h("21e6a96a56ecdbbc524725731607fed71b0eb89fb7919bf0ea5f0b910e891d70")
        );
    }

    #[test]
    fn the_salt_matches_the_reference_vector() {
        let mut ki = [0xaa; 16];
        ki[12..].copy_from_slice(&1u32.to_be_bytes());
        // The reference used the 12-byte MI then KN as the context: the same bytes.
        assert_eq!(
            xpn_salt(&seq(32), &ki).unwrap().to_vec(),
            h("635692b4e9ee989778909ed0")
        );
    }

    #[test]
    fn rfc3394_vectors() {
        // RFC 3394 section 4.1 and 4.3.
        let w = wrap(
            &h("000102030405060708090A0B0C0D0E0F"),
            &h("00112233445566778899AABBCCDDEEFF"),
        )
        .unwrap();
        assert_eq!(w, h("1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5"));
        let w = wrap(
            &h("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F"),
            &h("00112233445566778899AABBCCDDEEFF0001020304050607"),
        )
        .unwrap();
        assert_eq!(
            w,
            h("A8F9BC1612C68B3FF6E6F4FBE30E71E4769C8B80A32CB8958CD5D17D6B254DA1")
        );
        let k = h("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");
        assert_eq!(
            unwrap(&k, &w).unwrap(),
            h("00112233445566778899AABBCCDDEEFF0001020304050607")
        );
    }

    #[test]
    fn a_wrong_kek_or_damage_is_refused() {
        let kek = seq(16);
        let w = wrap(&kek, &[7; 32]).unwrap();
        assert_eq!(unwrap(&kek, &w).unwrap(), vec![7; 32]);
        assert!(unwrap(&[1; 16], &w).is_none());
        let mut bad = w.clone();
        bad[9] ^= 1;
        assert!(unwrap(&kek, &bad).is_none());
        assert!(unwrap(&kek, &w[..16]).is_none());
        assert!(wrap(&kek, &[0; 9]).is_err());
    }

    /// RFC 4493 example 2 (16 bytes of message).
    #[test]
    fn aes_cmac_rfc4493() {
        let k = h("2b7e151628aed2a6abf7158809cf4f3c");
        let m = h("6bc1bee22e409f96e93d7e117393172a");
        assert_eq!(
            icv(&k, &m).unwrap().to_vec(),
            h("070a16b46b4d4144f79bdd9dd04a287c")
        );
    }
}
