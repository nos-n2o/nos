//! The kernel's `macsec` generic-netlink family, hand-encoded. See `CLAUDE.md`.
#![warn(missing_docs)]

mod decode;
mod encode;
mod socket;

pub use decode::{RxSc, Sa, Secy};
pub use socket::Macsec;

/// What an association needs when it is added.
#[derive(Clone, PartialEq, Eq)]
pub struct SaSpec {
    /// Association number, 0 to 3.
    pub an: u8,
    /// The key, 16 or 32 bytes.
    pub key: Vec<u8>,
    /// The 16-byte key identifier.
    pub key_id: [u8; 16],
    /// First packet number (the lowest acceptable one on receive).
    pub pn: u64,
    /// `(ssci, salt)` on an XPN link, which then takes a 64-bit PN.
    pub xpn: Option<(u32, [u8; 12])>,
    /// Active at once (the kernel adds it inactive otherwise).
    pub active: bool,
}

impl std::fmt::Debug for SaSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SaSpec")
            .field("an", &self.an)
            .field("key", &"<hidden>")
            .finish_non_exhaustive()
    }
}
