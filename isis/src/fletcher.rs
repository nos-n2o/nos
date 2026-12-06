//! The ISO 10589 Annex C LSP checksum (the ISO 8473 Fletcher checksum, mod
//! 255), written once here. The OSPF copies are separate and untouched.
//!
//! It covers an LSP from the LSP ID (byte 12) to the end; the Remaining
//! Lifetime is excluded so aging does not change it. The checksum field sits at
//! byte 24 of the PDU, offset 12 inside the covered region.

/// Start of the covered region inside an LSP PDU: after the 8-byte common
/// header, PDU length (2) and Remaining Lifetime (2).
pub const LSP_COVERED_FROM: usize = 12;
/// Position of the checksum field inside an LSP PDU.
pub const LSP_CHECKSUM_AT: usize = 24;

/// Fletcher running sums over `data` (both mod 255).
fn sums(data: &[u8]) -> (u32, u32) {
    let (mut c0, mut c1) = (0u32, 0u32);
    for &b in data {
        c0 = (c0 + u32::from(b)) % 255;
        c1 = (c1 + c0) % 255;
    }
    (c0, c1)
}

/// Computes the checksum for `region` whose two checksum bytes sit at
/// `offset` (zeroed by the caller) and returns them. Algorithm: ISO 8473
/// Annex C.4 (X = (L-k)*C0 - C1, Y = C1 - (L-k+1)*C0, mod 255, zero mapped
/// to 255), with `k = offset + 1`.
#[must_use]
pub fn create(region: &[u8], offset: usize) -> [u8; 2] {
    let (c0, c1) = sums(region);
    let len = i64::try_from(region.len()).unwrap_or(0);
    let off = i64::try_from(offset).unwrap_or(0);
    let mut x = ((len - off - 1) * i64::from(c0) - i64::from(c1)) % 255;
    if x <= 0 {
        x += 255;
    }
    let mut y = 510 - i64::from(c0) - x;
    if y > 255 {
        y -= 255;
    }
    [
        u8::try_from(x).unwrap_or(0xff),
        u8::try_from(y).unwrap_or(0xff),
    ]
}

/// Whether `region` (checksum bytes included) verifies: both sums are 0.
#[must_use]
pub fn verify(region: &[u8]) -> bool {
    sums(region) == (0, 0)
}

/// Writes the checksum of the complete LSP PDU `pdu` into its field.
///
/// # Panics
/// When `pdu` is shorter than the LSP header (27 bytes).
pub fn set_lsp_checksum(pdu: &mut [u8]) {
    pdu[LSP_CHECKSUM_AT] = 0;
    pdu[LSP_CHECKSUM_AT + 1] = 0;
    let c = create(&pdu[LSP_COVERED_FROM..], LSP_CHECKSUM_AT - LSP_COVERED_FROM);
    pdu[LSP_CHECKSUM_AT] = c[0];
    pdu[LSP_CHECKSUM_AT + 1] = c[1];
}

/// Whether the LSP PDU's stored checksum is right. A PDU too short to be an
/// LSP never verifies.
#[must_use]
pub fn lsp_checksum_ok(pdu: &[u8]) -> bool {
    pdu.len() >= 27 && verify(&pdu[LSP_COVERED_FROM..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn created_checksum_verifies_for_many_inputs() {
        for seed in 0u32..200 {
            let len = 27 + (seed as usize % 60);
            let mut pdu: Vec<u8> = (0..len)
                .map(|i| u8::try_from((u32::try_from(i).unwrap() * 31 + seed * 7) % 256).unwrap())
                .collect();
            set_lsp_checksum(&mut pdu);
            assert!(lsp_checksum_ok(&pdu), "seed {seed}");
            // flipping any covered byte breaks it (single-byte errors are always caught)
            pdu[LSP_COVERED_FROM + 3] ^= 0x10;
            assert!(!lsp_checksum_ok(&pdu), "seed {seed}");
        }
    }

    #[test]
    fn lifetime_is_not_covered() {
        let mut pdu = vec![0x55u8; 40];
        set_lsp_checksum(&mut pdu);
        pdu[10] ^= 0xff;
        pdu[11] ^= 0xff;
        assert!(lsp_checksum_ok(&pdu));
    }

    #[test]
    fn short_input_is_not_ok() {
        assert!(!lsp_checksum_ok(&[0; 10]));
    }

    #[test]
    fn checksum_never_uses_zero_bytes() {
        // ISO 8473 maps a zero checksum octet to 255.
        for seed in 0u8..255 {
            let mut pdu = vec![seed; 30];
            set_lsp_checksum(&mut pdu);
            assert_ne!(pdu[LSP_CHECKSUM_AT], 0);
            assert_ne!(pdu[LSP_CHECKSUM_AT + 1], 0);
        }
    }
}
