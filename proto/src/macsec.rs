//! MACsec wire types (#1847): what `nos-macsecd` pushes to `nos-interfaced`
//! (`InterfaceRequest::PushMacsec`) and `nos-macsecd`'s own query protocol,
//! behind `show macsec` and `GET /v1/macsec` (`ServiceRef::Macsec`).

use std::fmt;

use nos_proto_derive::View;
use serde::{Deserialize, Serialize};

use crate::schema::MacsecCipher;

/// One secure association the kernel link must hold.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacsecSa {
    /// The association number, 0 to 3.
    pub an: u8,
    /// The SAK (16 or 32 bytes).
    pub key: Vec<u8>,
    /// The key identifier (the MKA key identifier, 16 bytes).
    pub key_id: [u8; 16],
    /// The XPN salt (`xpn` ciphers only).
    pub salt: [u8; 12],
    /// Our SSCI (`xpn` ciphers only).
    pub tx_ssci: u32,
    /// Transmit with this SA (at most one SA has it).
    pub tx: bool,
    /// Receive with this SA from every peer.
    pub rx: bool,
}

impl fmt::Debug for MacsecSa {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MacsecSa")
            .field("an", &self.an)
            .field("key", &"<hidden>")
            .field("tx", &self.tx)
            .field("rx", &self.rx)
            .finish_non_exhaustive()
    }
}

/// A peer's secure channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacsecPeer {
    /// The peer's SCI (MAC then port, as on the wire).
    pub sci: [u8; 8],
    /// Its SSCI (`xpn` ciphers only).
    pub ssci: u32,
}

/// The whole wanted SA state of one MACsec link; a push replaces the previous one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacsecState {
    /// The macsec `Interface` name.
    pub interface: String,
    /// The cipher suite.
    pub cipher: MacsecCipher,
    /// The peers' secure channels.
    pub peers: Vec<MacsecPeer>,
    /// The associations (at most one transmits).
    pub sas: Vec<MacsecSa>,
}

/// Counters of one association as the kernel keeps them.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, View)]
pub struct MacsecSaCounters {
    /// `tx` or `rx`.
    #[view(brief, text)]
    pub direction: String,
    /// Peer SCI (hex), empty for `tx`.
    #[view(brief, text)]
    pub sci: String,
    /// Association number.
    #[view(brief, unit = count)]
    pub an: u8,
    /// The association is active.
    #[view(brief, text)]
    pub active: bool,
    /// Next packet number.
    #[view(brief, unit = count)]
    pub next_pn: u64,
    /// Packets sent encrypted (`tx`) or received valid (`rx`).
    #[view(brief, unit = count)]
    pub packets: u64,
}

/// What `nos-interfaced` reads from the kernel for one link.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MacsecKernel {
    /// The link exists and answered.
    pub present: bool,
    /// The encoding (transmit) association.
    pub encoding_sa: u8,
    /// Counters of every association.
    pub sas: Vec<MacsecSaCounters>,
}

/// One live peer of a link.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, View)]
pub struct MacsecPeerStatus {
    /// Peer member identifier (hex).
    #[view(brief, text, sort)]
    pub mi: String,
    /// Peer SCI (hex).
    #[view(brief, text)]
    pub sci: String,
    /// Peer key server priority.
    #[view(brief, unit = count)]
    pub priority: u8,
    /// The peer is live (it lists us).
    #[view(brief, text)]
    pub live: bool,
}

/// One MACsec link as `nos-macsecd` sees it.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, View)]
pub struct MacsecLinkStatus {
    /// The macsec interface.
    #[view(brief, text, sort)]
    pub interface: String,
    /// The physical parent.
    #[view(brief, text)]
    pub parent: String,
    /// The `macsec-profile`.
    #[view(brief, text)]
    pub profile: String,
    /// Our SCI (hex).
    #[view(brief, text)]
    pub sci: String,
    /// Our member identifier (hex).
    #[view(brief, text)]
    pub mi: String,
    /// Key server member identifier (hex), empty before the election.
    #[view(brief, text)]
    pub key_server: String,
    /// We are the key server.
    #[view(brief, text)]
    pub is_key_server: bool,
    /// The current SAK key identifier (hex), empty before a SAK exists.
    #[view(brief, text)]
    pub sak_id: String,
    /// Seconds since the current SAK was installed.
    #[view(brief, unit = count)]
    pub sak_age: u64,
    /// SAKs installed since start.
    #[view(brief, unit = count)]
    pub rekeys: u64,
    /// MKPDUs received and accepted.
    #[view(brief, unit = count)]
    pub rx_mkpdu: u64,
    /// MKPDUs dropped (bad ICV, wrong CKN, malformed).
    #[view(brief, unit = count)]
    pub rx_dropped: u64,
    /// The peers.
    #[view(nested)]
    pub peers: Vec<MacsecPeerStatus>,
    /// Kernel counters of every association.
    #[view(nested)]
    pub sas: Vec<MacsecSaCounters>,
}

/// What `show macsec` prints.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, View)]
pub struct MacsecStatus {
    /// Every MACsec link.
    #[view(nested)]
    pub links: Vec<MacsecLinkStatus>,
}

/// Messages sent from a client to `nos-macsecd`. New variants are appended.
#[derive(Debug, Serialize, Deserialize)]
pub enum MacsecRequest {
    /// One-shot: the current status with fresh kernel counters.
    GetStatus,
}

/// Messages sent from `nos-macsecd` to a query client.
#[derive(Debug, Serialize, Deserialize)]
pub enum MacsecEvent {
    /// Reply to `GetStatus`.
    Status(MacsecStatus),
}
