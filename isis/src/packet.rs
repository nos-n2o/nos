//! IS-IS PDU codec: ISO 10589 headers plus the TLVs of RFC 1195, 5301, 5303,
//! 5305 and 5308. Decoding never panics and never trusts a length: every
//! read is bounds-checked and the PDU Length field must agree with the buffer
//! (rules of `nos-lldp`'s `packet.rs`).
//!
//! Constants that are not in an RFC (PDU type numbers, header lengths, the
//! Ethernet/LLC framing) come from ISO 10589 as implemented by FRR
//! (`isisd/isis_constants.h`, `isis_pdu.h`) and the Wireshark `isis`
//! dissector; each carries a comment naming its source.

use std::net::{Ipv4Addr, Ipv6Addr};

use ipnet::{Ipv4Net, Ipv6Net};
use nos_proto::{IsisLevel, IsisThreeWay};

/// Intradomain Routeing Protocol Discriminator: the NLPID of IS-IS
/// (ISO 10589 section 9.5; Wireshark `isis`, FRR `ISO10589_ISIS`).
pub const DISCRIMINATOR: u8 = 0x83;
/// PDU types (ISO 10589 section 9.5; FRR `isis_pdu.h` `L1_LAN_HELLO` and so on).
pub const PDU_L1_LAN_IIH: u8 = 15;
/// Level-2 LAN IIH.
pub const PDU_L2_LAN_IIH: u8 = 16;
/// Point-to-point IIH.
pub const PDU_P2P_IIH: u8 = 17;
/// Level-1 LSP.
pub const PDU_L1_LSP: u8 = 18;
/// Level-2 LSP.
pub const PDU_L2_LSP: u8 = 20;
/// Level-1 CSNP.
pub const PDU_L1_CSNP: u8 = 24;
/// Level-2 CSNP.
pub const PDU_L2_CSNP: u8 = 25;
/// Level-1 PSNP.
pub const PDU_L1_PSNP: u8 = 26;
/// Level-2 PSNP.
pub const PDU_L2_PSNP: u8 = 27;

/// Fixed header lengths (the Length Indicator field), per PDU type
/// (ISO 10589 section 9.5 to 9.12; Wireshark `isis` dissector).
const HDR_LAN_IIH: usize = 27;
const HDR_P2P_IIH: usize = 20;
const HDR_LSP: usize = 27;
const HDR_CSNP: usize = 33;
const HDR_PSNP: usize = 17;
/// The common header every PDU starts with.
const COMMON_HDR: usize = 8;
/// The only ID length and maximum area count accepted (owner decision): the
/// wire value 0 means "default": 6 and 3.
const ID_LEN: usize = 6;

/// TLV type numbers (ISO 10589 table 6; RFC 1195, 5301, 5303, 5305, 5308).
pub mod tlv_type {
    /// Area Addresses.
    pub const AREA_ADDRESSES: u8 = 1;
    /// IS Neighbors (LAN hello: SNPA list).
    pub const IS_NEIGHBORS_LAN: u8 = 6;
    /// Padding.
    pub const PADDING: u8 = 8;
    /// LSP Entries (SNPs).
    pub const LSP_ENTRIES: u8 = 9;
    /// Authentication.
    pub const AUTHENTICATION: u8 = 10;
    /// Extended IS Reachability (RFC 5305).
    pub const EXTENDED_IS_REACH: u8 = 22;
    /// Protocols Supported (RFC 1195).
    pub const PROTOCOLS_SUPPORTED: u8 = 129;
    /// IPv4 Interface Addresses (RFC 1195).
    pub const IPV4_ADDRESSES: u8 = 132;
    /// Traffic Engineering Router ID (RFC 5305).
    pub const TE_ROUTER_ID: u8 = 134;
    /// Extended IP Reachability (RFC 5305).
    pub const EXTENDED_IP_REACH: u8 = 135;
    /// Dynamic Hostname (RFC 5301).
    pub const HOSTNAME: u8 = 137;
    /// IPv6 Interface Addresses (RFC 5308).
    pub const IPV6_ADDRESSES: u8 = 232;
    /// IPv6 Reachability (RFC 5308).
    pub const IPV6_REACH: u8 = 236;
    /// Point-to-point Three-Way Adjacency (RFC 5303).
    pub const THREE_WAY: u8 = 240;
}

/// NLPID of IPv4 (RFC 1195), carried in Protocols Supported.
pub const NLPID_IPV4: u8 = 0xCC;
/// NLPID of IPv6 (RFC 5308).
pub const NLPID_IPV6: u8 = 0x8E;

/// A 6-byte system ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct SystemId(pub [u8; 6]);

impl std::fmt::Display for SystemId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let b = self.0;
        write!(
            f,
            "{:02x}{:02x}.{:02x}{:02x}.{:02x}{:02x}",
            b[0], b[1], b[2], b[3], b[4], b[5]
        )
    }
}

/// A system ID plus a one-byte circuit (pseudonode) ID: a LAN ID, or the
/// source ID of an SNP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct LanId {
    /// The system ID (of the DIS, for a LAN ID).
    pub system_id: SystemId,
    /// The pseudonode number; 0 is the system itself.
    pub pseudonode: u8,
}

impl std::fmt::Display for LanId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{:02x}", self.system_id, self.pseudonode)
    }
}

/// An LSP ID: system ID, pseudonode and fragment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct LspId {
    /// The originating system.
    pub system_id: SystemId,
    /// The pseudonode number.
    pub pseudonode: u8,
    /// The fragment number.
    pub fragment: u8,
}

impl std::fmt::Display for LspId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}.{:02x}-{:02x}",
            self.system_id, self.pseudonode, self.fragment
        )
    }
}

/// Why a buffer is not a usable IS-IS PDU.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DecodeError {
    /// Shorter than the header it announces.
    #[error("truncated PDU")]
    Truncated,
    /// The first byte is not 0x83.
    #[error("not an IS-IS PDU (discriminator {0:#04x})")]
    Discriminator(u8),
    /// A header field holds an unsupported value (version, ID length, max areas).
    #[error("unsupported header field {0}")]
    Header(&'static str),
    /// A PDU type this code does not know.
    #[error("unknown PDU type {0}")]
    UnknownType(u8),
    /// The Length Indicator or the PDU Length disagrees with the type or the buffer.
    #[error("inconsistent length")]
    Length,
    /// A TLV is malformed (the TLV type is the payload).
    #[error("malformed TLV {0}")]
    Tlv(u8),
}

/// One LSP entry of a CSNP or PSNP (ISO 10589 section 9.9, TLV 9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LspEntry {
    /// Remaining lifetime, seconds.
    pub remaining_lifetime: u16,
    /// The LSP.
    pub lsp_id: LspId,
    /// Its sequence number.
    pub sequence: u32,
    /// Its checksum.
    pub checksum: u16,
}

/// One neighbor of an Extended IS Reachability TLV (RFC 5305 section 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsReach {
    /// The neighbor (a LAN ID: system ID plus pseudonode).
    pub neighbor: LanId,
    /// 24-bit metric.
    pub metric: u32,
    /// The raw sub-TLVs, kept for later parts.
    pub sub_tlvs: Vec<u8>,
}

/// One prefix of an Extended IP Reachability TLV (RFC 5305 section 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpReach4 {
    /// 32-bit metric.
    pub metric: u32,
    /// The up/down bit (RFC 5305, used by RFC 5302 leaking).
    pub up_down: bool,
    /// The prefix, host bits cleared.
    pub prefix: Ipv4Net,
    /// The raw sub-TLVs.
    pub sub_tlvs: Vec<u8>,
}

/// One prefix of an IPv6 Reachability TLV (RFC 5308 section 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpReach6 {
    /// 32-bit metric.
    pub metric: u32,
    /// The up/down bit.
    pub up_down: bool,
    /// The external bit.
    pub external: bool,
    /// The prefix, host bits cleared.
    pub prefix: Ipv6Net,
    /// The raw sub-TLVs.
    pub sub_tlvs: Vec<u8>,
}

/// RFC 5303 section 3.1 Point-to-point Three-Way Adjacency TLV.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThreeWayTlv {
    /// The sender's view of the adjacency.
    pub state: IsisThreeWay,
    /// The sender's extended local circuit ID.
    pub local_circuit_id: Option<u32>,
    /// The neighbor system ID and neighbor extended circuit ID the sender knows.
    pub neighbor: Option<(SystemId, u32)>,
}

/// One TLV. Unknown types are kept so a PDU re-encodes unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tlv {
    /// TLV 1: area addresses (each 1 to 13 bytes).
    AreaAddresses(Vec<Vec<u8>>),
    /// TLV 6: SNPAs of the neighbors heard on a LAN.
    IsNeighbors(Vec<[u8; 6]>),
    /// TLV 8: padding of this many value bytes.
    Padding(usize),
    /// TLV 9: LSP entries.
    LspEntries(Vec<LspEntry>),
    /// TLV 10: authentication (type byte and data, kept raw; verified in #1967).
    Authentication(Vec<u8>),
    /// TLV 22: extended IS reachability.
    ExtendedIsReach(Vec<IsReach>),
    /// TLV 129: NLPIDs.
    ProtocolsSupported(Vec<u8>),
    /// TLV 132: IPv4 interface addresses.
    Ipv4Addresses(Vec<Ipv4Addr>),
    /// TLV 134: TE router ID.
    TeRouterId(Ipv4Addr),
    /// TLV 135: extended IP reachability.
    ExtendedIpReach(Vec<IpReach4>),
    /// TLV 137: dynamic hostname.
    Hostname(String),
    /// TLV 232: IPv6 interface addresses.
    Ipv6Addresses(Vec<Ipv6Addr>),
    /// TLV 236: IPv6 reachability.
    Ipv6Reach(Vec<IpReach6>),
    /// TLV 240: three-way adjacency.
    ThreeWay(ThreeWayTlv),
    /// Any other TLV.
    Unknown {
        /// The TLV type.
        ty: u8,
        /// The value bytes.
        data: Vec<u8>,
    },
}

/// A LAN IIH (ISO 10589 section 9.5), level-1 or level-2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IihLan {
    /// Level-1 or level-2 (the PDU type).
    pub level: IsisLevel,
    /// Circuit type bits: 1 level-1, 2 level-2, 3 both.
    pub circuit_type: u8,
    /// The sender's system ID.
    pub source: SystemId,
    /// Holding time, seconds.
    pub holding_time: u16,
    /// DIS priority, 0 to 127.
    pub priority: u8,
    /// The LAN ID the sender believes is the DIS.
    pub lan_id: LanId,
    /// The TLVs.
    pub tlvs: Vec<Tlv>,
}

/// A point-to-point IIH (ISO 10589 section 9.6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IihP2p {
    /// Circuit type bits.
    pub circuit_type: u8,
    /// The sender's system ID.
    pub source: SystemId,
    /// Holding time, seconds.
    pub holding_time: u16,
    /// The sender's local circuit ID (one byte).
    pub local_circuit_id: u8,
    /// The TLVs.
    pub tlvs: Vec<Tlv>,
}

/// A link state PDU (ISO 10589 section 9.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lsp {
    /// Level-1 or level-2.
    pub level: IsisLevel,
    /// Remaining lifetime, seconds.
    pub remaining_lifetime: u16,
    /// The LSP ID.
    pub lsp_id: LspId,
    /// Sequence number.
    pub sequence: u32,
    /// Checksum as received; `encode` recomputes it.
    pub checksum: u16,
    /// Flags: P bit 0x80, ATT 0x78, OL 0x04, IS type 0x03.
    pub flags: u8,
    /// The TLVs.
    pub tlvs: Vec<Tlv>,
}

/// A complete sequence number PDU (ISO 10589 section 9.10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Csnp {
    /// Level-1 or level-2.
    pub level: IsisLevel,
    /// The sender (system ID and circuit ID).
    pub source: LanId,
    /// First LSP ID covered.
    pub start: LspId,
    /// Last LSP ID covered.
    pub end: LspId,
    /// The TLVs (LSP entries).
    pub tlvs: Vec<Tlv>,
}

/// A partial sequence number PDU (ISO 10589 section 9.11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Psnp {
    /// Level-1 or level-2.
    pub level: IsisLevel,
    /// The sender.
    pub source: LanId,
    /// The TLVs (LSP entries).
    pub tlvs: Vec<Tlv>,
}

/// A decoded PDU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pdu {
    /// LAN IIH.
    IihLan(IihLan),
    /// Point-to-point IIH.
    IihP2p(IihP2p),
    /// LSP.
    Lsp(Lsp),
    /// CSNP.
    Csnp(Csnp),
    /// PSNP.
    Psnp(Psnp),
}

// ---- reading helpers --------------------------------------------------------

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        let end = self.at.checked_add(n).ok_or(DecodeError::Truncated)?;
        let s = self.b.get(self.at..end).ok_or(DecodeError::Truncated)?;
        self.at = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, DecodeError> {
        let s = self.take(2)?;
        Ok(u16::from_be_bytes([s[0], s[1]]))
    }
    fn u32(&mut self) -> Result<u32, DecodeError> {
        let s = self.take(4)?;
        Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn system_id(&mut self) -> Result<SystemId, DecodeError> {
        let s = self.take(6)?;
        let mut a = [0u8; 6];
        a.copy_from_slice(s);
        Ok(SystemId(a))
    }
    fn lan_id(&mut self) -> Result<LanId, DecodeError> {
        Ok(LanId {
            system_id: self.system_id()?,
            pseudonode: self.u8()?,
        })
    }
    fn lsp_id(&mut self) -> Result<LspId, DecodeError> {
        Ok(LspId {
            system_id: self.system_id()?,
            pseudonode: self.u8()?,
            fragment: self.u8()?,
        })
    }
}

/// Most TLVs one PDU may carry; a PDU is at most 64 KiB so this bounds work.
const MAX_TLVS: usize = 8192;

fn level_of(ty: u8) -> Option<IsisLevel> {
    match ty {
        PDU_L1_LAN_IIH | PDU_L1_LSP | PDU_L1_CSNP | PDU_L1_PSNP => Some(IsisLevel::L1),
        PDU_L2_LAN_IIH | PDU_L2_LSP | PDU_L2_CSNP | PDU_L2_PSNP => Some(IsisLevel::L2),
        _ => None,
    }
}

fn prefix_bytes(len: u8) -> usize {
    usize::from(len).div_ceil(8)
}

fn decode_tlvs(buf: &[u8]) -> Result<Vec<Tlv>, DecodeError> {
    let mut r = Reader { b: buf, at: 0 };
    let mut out = Vec::new();
    while r.at < buf.len() {
        if out.len() >= MAX_TLVS {
            return Err(DecodeError::Length);
        }
        let ty = r.u8()?;
        let len = usize::from(r.u8()?);
        let v = r.take(len).map_err(|_| DecodeError::Tlv(ty))?;
        out.push(decode_tlv(ty, v).ok_or(DecodeError::Tlv(ty))?);
    }
    Ok(out)
}

#[allow(clippy::too_many_lines)] // one arm per TLV
fn decode_tlv(ty: u8, v: &[u8]) -> Option<Tlv> {
    Some(match ty {
        tlv_type::AREA_ADDRESSES => {
            let mut areas = Vec::new();
            let mut i = 0;
            while i < v.len() {
                let l = usize::from(v[i]);
                let a = v.get(i + 1..i + 1 + l)?;
                if l == 0 || l > 13 {
                    return None;
                }
                areas.push(a.to_vec());
                i += 1 + l;
            }
            Tlv::AreaAddresses(areas)
        }
        tlv_type::IS_NEIGHBORS_LAN => {
            if !v.len().is_multiple_of(6) {
                return None;
            }
            Tlv::IsNeighbors(v.as_chunks::<6>().0.to_vec())
        }
        tlv_type::PADDING => Tlv::Padding(v.len()),
        tlv_type::LSP_ENTRIES => {
            if !v.len().is_multiple_of(16) {
                return None;
            }
            let mut out = Vec::new();
            for c in v.as_chunks::<16>().0 {
                let mut r = Reader { b: c, at: 0 };
                out.push(LspEntry {
                    remaining_lifetime: r.u16().ok()?,
                    lsp_id: r.lsp_id().ok()?,
                    sequence: r.u32().ok()?,
                    checksum: r.u16().ok()?,
                });
            }
            Tlv::LspEntries(out)
        }
        tlv_type::AUTHENTICATION => {
            if v.is_empty() {
                return None;
            }
            Tlv::Authentication(v.to_vec())
        }
        tlv_type::EXTENDED_IS_REACH => {
            let mut r = Reader { b: v, at: 0 };
            let mut out = Vec::new();
            while r.at < v.len() {
                let neighbor = r.lan_id().ok()?;
                let m = r.take(3).ok()?;
                let metric = u32::from_be_bytes([0, m[0], m[1], m[2]]);
                let sl = usize::from(r.u8().ok()?);
                out.push(IsReach {
                    neighbor,
                    metric,
                    sub_tlvs: r.take(sl).ok()?.to_vec(),
                });
            }
            Tlv::ExtendedIsReach(out)
        }
        tlv_type::PROTOCOLS_SUPPORTED => Tlv::ProtocolsSupported(v.to_vec()),
        tlv_type::IPV4_ADDRESSES => {
            if !v.len().is_multiple_of(4) {
                return None;
            }
            Tlv::Ipv4Addresses(
                v.as_chunks::<4>()
                    .0
                    .iter()
                    .map(|c| Ipv4Addr::from(*c))
                    .collect(),
            )
        }
        tlv_type::TE_ROUTER_ID => {
            if v.len() != 4 {
                return None;
            }
            Tlv::TeRouterId(Ipv4Addr::new(v[0], v[1], v[2], v[3]))
        }
        tlv_type::EXTENDED_IP_REACH => {
            let mut r = Reader { b: v, at: 0 };
            let mut out = Vec::new();
            while r.at < v.len() {
                let metric = r.u32().ok()?;
                let ctrl = r.u8().ok()?;
                let plen = ctrl & 0x3f;
                if plen > 32 {
                    return None;
                }
                let pb = r.take(prefix_bytes(plen)).ok()?;
                let mut o = [0u8; 4];
                o[..pb.len()].copy_from_slice(pb);
                let sub_tlvs = if ctrl & 0x40 != 0 {
                    let sl = usize::from(r.u8().ok()?);
                    r.take(sl).ok()?.to_vec()
                } else {
                    Vec::new()
                };
                out.push(IpReach4 {
                    metric,
                    up_down: ctrl & 0x80 != 0,
                    prefix: Ipv4Net::new(Ipv4Addr::from(o), plen).ok()?.trunc(),
                    sub_tlvs,
                });
            }
            Tlv::ExtendedIpReach(out)
        }
        tlv_type::HOSTNAME => Tlv::Hostname(String::from_utf8_lossy(v).into_owned()),
        tlv_type::IPV6_ADDRESSES => {
            if !v.len().is_multiple_of(16) {
                return None;
            }
            Tlv::Ipv6Addresses(
                v.as_chunks::<16>()
                    .0
                    .iter()
                    .map(|c| Ipv6Addr::from(*c))
                    .collect(),
            )
        }
        tlv_type::IPV6_REACH => {
            let mut r = Reader { b: v, at: 0 };
            let mut out = Vec::new();
            while r.at < v.len() {
                let metric = r.u32().ok()?;
                let ctrl = r.u8().ok()?;
                let plen = r.u8().ok()?;
                if plen > 128 {
                    return None;
                }
                let pb = r.take(prefix_bytes(plen)).ok()?;
                let mut o = [0u8; 16];
                o[..pb.len()].copy_from_slice(pb);
                let sub_tlvs = if ctrl & 0x20 != 0 {
                    let sl = usize::from(r.u8().ok()?);
                    r.take(sl).ok()?.to_vec()
                } else {
                    Vec::new()
                };
                out.push(IpReach6 {
                    metric,
                    up_down: ctrl & 0x80 != 0,
                    external: ctrl & 0x40 != 0,
                    prefix: Ipv6Net::new(Ipv6Addr::from(o), plen).ok()?.trunc(),
                    sub_tlvs,
                });
            }
            Tlv::Ipv6Reach(out)
        }
        tlv_type::THREE_WAY => {
            // RFC 5303 section 3.1: 1, 5 or 5 + ID length + 4 (= 15) bytes.
            let state = match v.first()? {
                0 => IsisThreeWay::Up,
                1 => IsisThreeWay::Initializing,
                2 => IsisThreeWay::Down,
                _ => return None,
            };
            let mut r = Reader { b: v, at: 1 };
            let (local, neighbor) = match v.len() {
                1 => (None, None),
                5 => (Some(r.u32().ok()?), None),
                n if n == 5 + ID_LEN + 4 => {
                    let l = r.u32().ok()?;
                    let sid = r.system_id().ok()?;
                    (Some(l), Some((sid, r.u32().ok()?)))
                }
                _ => return None,
            };
            Tlv::ThreeWay(ThreeWayTlv {
                state,
                local_circuit_id: local,
                neighbor,
            })
        }
        _ => Tlv::Unknown {
            ty,
            data: v.to_vec(),
        },
    })
}

// ---- decoding ---------------------------------------------------------------

/// Decodes one PDU (the bytes after the LLC header). `buf` may be longer than
/// the PDU (Ethernet padding); the PDU Length field decides.
///
/// # Errors
/// A [`DecodeError`] for anything that is not a well-formed supported PDU.
pub fn decode(buf: &[u8]) -> Result<Pdu, DecodeError> {
    if buf.len() < COMMON_HDR {
        return Err(DecodeError::Truncated);
    }
    if buf[0] != DISCRIMINATOR {
        return Err(DecodeError::Discriminator(buf[0]));
    }
    // byte 2: version/protocol ID extension; byte 5: version. Both must be 1.
    if buf[2] != 1 {
        return Err(DecodeError::Header("version/protocol id extension"));
    }
    if buf[5] != 1 {
        return Err(DecodeError::Header("version"));
    }
    // ID length 0 means 6 (ISO 10589 section 9.5); only 6 is accepted.
    if buf[3] != 0 && usize::from(buf[3]) != ID_LEN {
        return Err(DecodeError::Header("id length"));
    }
    // Maximum area addresses 0 means 3.
    if buf[7] != 0 && buf[7] != 3 {
        return Err(DecodeError::Header("maximum area addresses"));
    }
    let ty = buf[4] & 0x1f;
    let hdr = match ty {
        PDU_L1_LAN_IIH | PDU_L2_LAN_IIH => HDR_LAN_IIH,
        PDU_P2P_IIH => HDR_P2P_IIH,
        PDU_L1_LSP | PDU_L2_LSP => HDR_LSP,
        PDU_L1_CSNP | PDU_L2_CSNP => HDR_CSNP,
        PDU_L1_PSNP | PDU_L2_PSNP => HDR_PSNP,
        t => return Err(DecodeError::UnknownType(t)),
    };
    if usize::from(buf[1]) != hdr || buf.len() < hdr {
        return Err(DecodeError::Length);
    }
    let mut r = Reader {
        b: buf,
        at: COMMON_HDR,
    };
    // The PDU Length sits right after circuit type, source ID and holding
    // time for IIHs, directly after the common header for the others.
    let mut hold = (0u8, SystemId::default(), 0u16);
    if matches!(ty, PDU_L1_LAN_IIH | PDU_L2_LAN_IIH | PDU_P2P_IIH) {
        hold.0 = r.u8()?;
        hold.1 = r.system_id()?;
        hold.2 = r.u16()?;
    }
    let pdu_len = usize::from(r.u16()?);
    if pdu_len < hdr || pdu_len > buf.len() {
        return Err(DecodeError::Length);
    }
    let body = &buf[..pdu_len];
    let mut r = Reader { b: body, at: r.at };
    let level = level_of(ty);
    let pdu = match ty {
        PDU_L1_LAN_IIH | PDU_L2_LAN_IIH => {
            let priority = r.u8()? & 0x7f;
            let lan_id = r.lan_id()?;
            Pdu::IihLan(IihLan {
                level: level.ok_or(DecodeError::UnknownType(ty))?,
                circuit_type: hold.0 & 0x03,
                source: hold.1,
                holding_time: hold.2,
                priority,
                lan_id,
                tlvs: decode_tlvs(&body[hdr..])?,
            })
        }
        PDU_P2P_IIH => {
            let local_circuit_id = r.u8()?;
            Pdu::IihP2p(IihP2p {
                circuit_type: hold.0 & 0x03,
                source: hold.1,
                holding_time: hold.2,
                local_circuit_id,
                tlvs: decode_tlvs(&body[hdr..])?,
            })
        }
        PDU_L1_LSP | PDU_L2_LSP => {
            let remaining_lifetime = r.u16()?;
            let lsp_id = r.lsp_id()?;
            let sequence = r.u32()?;
            let checksum = r.u16()?;
            let flags = r.u8()?;
            Pdu::Lsp(Lsp {
                level: level.ok_or(DecodeError::UnknownType(ty))?,
                remaining_lifetime,
                lsp_id,
                sequence,
                checksum,
                flags,
                tlvs: decode_tlvs(&body[hdr..])?,
            })
        }
        PDU_L1_CSNP | PDU_L2_CSNP => {
            let source = r.lan_id()?;
            let start = r.lsp_id()?;
            let end = r.lsp_id()?;
            Pdu::Csnp(Csnp {
                level: level.ok_or(DecodeError::UnknownType(ty))?,
                source,
                start,
                end,
                tlvs: decode_tlvs(&body[hdr..])?,
            })
        }
        _ => {
            let source = r.lan_id()?;
            Pdu::Psnp(Psnp {
                level: level.ok_or(DecodeError::UnknownType(ty))?,
                source,
                tlvs: decode_tlvs(&body[hdr..])?,
            })
        }
    };
    Ok(pdu)
}

// ---- encoding ---------------------------------------------------------------

fn put_tlv(out: &mut Vec<u8>, ty: u8, v: &[u8]) {
    debug_assert!(v.len() <= 255);
    out.push(ty);
    out.push(u8::try_from(v.len()).unwrap_or(255));
    out.extend_from_slice(v);
}

/// Splits `items` (already encoded, each at most 255 bytes) into TLVs of at
/// most 255 value bytes.
fn put_list(out: &mut Vec<u8>, ty: u8, items: impl Iterator<Item = Vec<u8>>) {
    let mut cur: Vec<u8> = Vec::new();
    for it in items {
        if cur.len() + it.len() > 255 {
            put_tlv(out, ty, &cur);
            cur.clear();
        }
        cur.extend_from_slice(&it);
    }
    if !cur.is_empty() {
        put_tlv(out, ty, &cur);
    }
}

fn encode_tlv(out: &mut Vec<u8>, t: &Tlv) {
    match t {
        Tlv::AreaAddresses(a) => put_list(
            out,
            tlv_type::AREA_ADDRESSES,
            a.iter().map(|x| {
                let mut v = vec![u8::try_from(x.len()).unwrap_or(0)];
                v.extend_from_slice(x);
                v
            }),
        ),
        Tlv::IsNeighbors(n) => put_list(
            out,
            tlv_type::IS_NEIGHBORS_LAN,
            n.iter().map(|s| s.to_vec()),
        ),
        Tlv::Padding(n) => put_tlv(out, tlv_type::PADDING, &vec![0u8; (*n).min(255)]),
        Tlv::LspEntries(e) => put_list(
            out,
            tlv_type::LSP_ENTRIES,
            e.iter().map(|x| {
                let mut v = x.remaining_lifetime.to_be_bytes().to_vec();
                v.extend_from_slice(&x.lsp_id.system_id.0);
                v.push(x.lsp_id.pseudonode);
                v.push(x.lsp_id.fragment);
                v.extend_from_slice(&x.sequence.to_be_bytes());
                v.extend_from_slice(&x.checksum.to_be_bytes());
                v
            }),
        ),
        Tlv::Authentication(d) => put_tlv(out, tlv_type::AUTHENTICATION, &d[..d.len().min(255)]),
        Tlv::ExtendedIsReach(n) => put_list(
            out,
            tlv_type::EXTENDED_IS_REACH,
            n.iter().map(|x| {
                let mut v = x.neighbor.system_id.0.to_vec();
                v.push(x.neighbor.pseudonode);
                v.extend_from_slice(&x.metric.to_be_bytes()[1..]);
                v.push(u8::try_from(x.sub_tlvs.len()).unwrap_or(0));
                v.extend_from_slice(&x.sub_tlvs);
                v
            }),
        ),
        Tlv::ProtocolsSupported(p) => put_tlv(out, tlv_type::PROTOCOLS_SUPPORTED, p),
        Tlv::Ipv4Addresses(a) => put_list(
            out,
            tlv_type::IPV4_ADDRESSES,
            a.iter().map(|x| x.octets().to_vec()),
        ),
        Tlv::TeRouterId(a) => put_tlv(out, tlv_type::TE_ROUTER_ID, &a.octets()),
        Tlv::ExtendedIpReach(p) => put_list(
            out,
            tlv_type::EXTENDED_IP_REACH,
            p.iter().map(|x| {
                let plen = x.prefix.prefix_len();
                let mut v = x.metric.to_be_bytes().to_vec();
                let mut ctrl = plen;
                if x.up_down {
                    ctrl |= 0x80;
                }
                if !x.sub_tlvs.is_empty() {
                    ctrl |= 0x40;
                }
                v.push(ctrl);
                v.extend_from_slice(&x.prefix.network().octets()[..prefix_bytes(plen)]);
                if !x.sub_tlvs.is_empty() {
                    v.push(u8::try_from(x.sub_tlvs.len()).unwrap_or(0));
                    v.extend_from_slice(&x.sub_tlvs);
                }
                v
            }),
        ),
        Tlv::Hostname(h) => {
            let b = h.as_bytes();
            put_tlv(out, tlv_type::HOSTNAME, &b[..b.len().min(255)]);
        }
        Tlv::Ipv6Addresses(a) => put_list(
            out,
            tlv_type::IPV6_ADDRESSES,
            a.iter().map(|x| x.octets().to_vec()),
        ),
        Tlv::Ipv6Reach(p) => put_list(
            out,
            tlv_type::IPV6_REACH,
            p.iter().map(|x| {
                let plen = x.prefix.prefix_len();
                let mut v = x.metric.to_be_bytes().to_vec();
                let mut ctrl = 0u8;
                if x.up_down {
                    ctrl |= 0x80;
                }
                if x.external {
                    ctrl |= 0x40;
                }
                if !x.sub_tlvs.is_empty() {
                    ctrl |= 0x20;
                }
                v.push(ctrl);
                v.push(plen);
                v.extend_from_slice(&x.prefix.network().octets()[..prefix_bytes(plen)]);
                if !x.sub_tlvs.is_empty() {
                    v.push(u8::try_from(x.sub_tlvs.len()).unwrap_or(0));
                    v.extend_from_slice(&x.sub_tlvs);
                }
                v
            }),
        ),
        Tlv::ThreeWay(t) => {
            let mut v = vec![match t.state {
                IsisThreeWay::Up => 0,
                IsisThreeWay::Initializing => 1,
                IsisThreeWay::Down => 2,
            }];
            if let Some(l) = t.local_circuit_id {
                v.extend_from_slice(&l.to_be_bytes());
                if let Some((sid, c)) = t.neighbor {
                    v.extend_from_slice(&sid.0);
                    v.extend_from_slice(&c.to_be_bytes());
                }
            }
            put_tlv(out, tlv_type::THREE_WAY, &v);
        }
        Tlv::Unknown { ty, data } => put_tlv(out, *ty, &data[..data.len().min(255)]),
    }
}

fn common_header(ty: u8, hdr_len: usize) -> Vec<u8> {
    vec![
        DISCRIMINATOR,
        u8::try_from(hdr_len).unwrap_or(0),
        1,
        0, // ID length: 6
        ty,
        1,
        0,
        0, // maximum area addresses: 3
    ]
}

fn finish(mut pdu: Vec<u8>, len_at: usize, tlvs: &[Tlv]) -> Vec<u8> {
    for t in tlvs {
        encode_tlv(&mut pdu, t);
    }
    let total = u16::try_from(pdu.len()).unwrap_or(u16::MAX);
    pdu[len_at..len_at + 2].copy_from_slice(&total.to_be_bytes());
    pdu
}

/// Where the PDU Length field sits in an IIH (after circuit type, source
/// ID and holding time).
const IIH_PDU_LEN_AT: usize = COMMON_HDR + 1 + 6 + 2;
/// Where it sits in an LSP, CSNP or PSNP.
const SEQ_PDU_LEN_AT: usize = COMMON_HDR;

impl IihLan {
    /// Encodes the PDU.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let ty = match self.level {
            IsisLevel::L1 => PDU_L1_LAN_IIH,
            IsisLevel::L2 => PDU_L2_LAN_IIH,
        };
        let mut p = common_header(ty, HDR_LAN_IIH);
        p.push(self.circuit_type & 0x03);
        p.extend_from_slice(&self.source.0);
        p.extend_from_slice(&self.holding_time.to_be_bytes());
        p.extend_from_slice(&[0, 0]);
        p.push(self.priority & 0x7f);
        p.extend_from_slice(&self.lan_id.system_id.0);
        p.push(self.lan_id.pseudonode);
        finish(p, IIH_PDU_LEN_AT, &self.tlvs)
    }
}

impl IihP2p {
    /// Encodes the PDU.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut p = common_header(PDU_P2P_IIH, HDR_P2P_IIH);
        p.push(self.circuit_type & 0x03);
        p.extend_from_slice(&self.source.0);
        p.extend_from_slice(&self.holding_time.to_be_bytes());
        p.extend_from_slice(&[0, 0]);
        p.push(self.local_circuit_id);
        finish(p, IIH_PDU_LEN_AT, &self.tlvs)
    }
}

impl Lsp {
    /// Encodes the PDU and writes the Fletcher checksum (so `checksum` is ignored).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let ty = match self.level {
            IsisLevel::L1 => PDU_L1_LSP,
            IsisLevel::L2 => PDU_L2_LSP,
        };
        let mut p = common_header(ty, HDR_LSP);
        p.extend_from_slice(&[0, 0]);
        p.extend_from_slice(&self.remaining_lifetime.to_be_bytes());
        p.extend_from_slice(&self.lsp_id.system_id.0);
        p.push(self.lsp_id.pseudonode);
        p.push(self.lsp_id.fragment);
        p.extend_from_slice(&self.sequence.to_be_bytes());
        p.extend_from_slice(&[0, 0]);
        p.push(self.flags);
        let mut p = finish(p, SEQ_PDU_LEN_AT, &self.tlvs);
        crate::fletcher::set_lsp_checksum(&mut p);
        p
    }
}

impl Csnp {
    /// Encodes the PDU.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let ty = match self.level {
            IsisLevel::L1 => PDU_L1_CSNP,
            IsisLevel::L2 => PDU_L2_CSNP,
        };
        let mut p = common_header(ty, HDR_CSNP);
        p.extend_from_slice(&[0, 0]);
        p.extend_from_slice(&self.source.system_id.0);
        p.push(self.source.pseudonode);
        for id in [self.start, self.end] {
            p.extend_from_slice(&id.system_id.0);
            p.push(id.pseudonode);
            p.push(id.fragment);
        }
        finish(p, SEQ_PDU_LEN_AT, &self.tlvs)
    }
}

impl Psnp {
    /// Encodes the PDU.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let ty = match self.level {
            IsisLevel::L1 => PDU_L1_PSNP,
            IsisLevel::L2 => PDU_L2_PSNP,
        };
        let mut p = common_header(ty, HDR_PSNP);
        p.extend_from_slice(&[0, 0]);
        p.extend_from_slice(&self.source.system_id.0);
        p.push(self.source.pseudonode);
        finish(p, SEQ_PDU_LEN_AT, &self.tlvs)
    }
}

impl Pdu {
    /// Encodes any PDU.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Pdu::IihLan(p) => p.encode(),
            Pdu::IihP2p(p) => p.encode(),
            Pdu::Lsp(p) => p.encode(),
            Pdu::Csnp(p) => p.encode(),
            Pdu::Psnp(p) => p.encode(),
        }
    }
}

/// Pads an encoded IIH with TLV 8 so it is `target` bytes (ISO 10589 section
/// 8.4.2.1: hellos fill the circuit MTU), and fixes the PDU Length. A PDU
/// already at or over `target`, or one byte short (no TLV is 1 byte), is left
/// as it is.
pub fn pad_iih(pdu: &mut Vec<u8>, target: usize) {
    if pdu.len() + 1 >= target || pdu.len() < IIH_PDU_LEN_AT + 2 {
        return;
    }
    let mut remaining = target - pdu.len();
    while remaining >= 2 {
        let mut chunk = remaining.min(257);
        if remaining - chunk == 1 {
            chunk -= 1;
        }
        pdu.push(tlv_type::PADDING);
        pdu.push(u8::try_from(chunk - 2).unwrap_or(0));
        pdu.extend(std::iter::repeat_n(0u8, chunk - 2));
        remaining -= chunk;
    }
    let total = u16::try_from(pdu.len()).unwrap_or(u16::MAX);
    pdu[IIH_PDU_LEN_AT..IIH_PDU_LEN_AT + 2].copy_from_slice(&total.to_be_bytes());
}

// ---- Ethernet framing -------------------------------------------------------

/// Length of the Ethernet header (destination, source, 802.3 length).
pub const ETH_LEN: usize = 14;
/// Length of the 802.2 LLC header in front of every PDU.
pub const LLC_LEN: usize = 3;

/// Builds an 802.3 + LLC frame around `pdu`.
#[must_use]
pub fn frame(dst: [u8; 6], src: [u8; 6], pdu: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(ETH_LEN + LLC_LEN + pdu.len());
    f.extend_from_slice(&dst);
    f.extend_from_slice(&src);
    f.extend_from_slice(
        &u16::try_from(LLC_LEN + pdu.len())
            .unwrap_or(u16::MAX)
            .to_be_bytes(),
    );
    f.extend_from_slice(&nos_l2_socket::ISIS_LLC);
    f.extend_from_slice(pdu);
    f
}

/// Splits a received frame into its source MAC and PDU bytes. Checks the
/// 802.3 length (at most 1500 and covering the LLC; Ethernet padding beyond
/// it is cut off) and the LLC; the destination group was filtered by the
/// kernel. `None` for anything else.
#[must_use]
pub fn unframe(frame: &[u8]) -> Option<([u8; 6], &[u8])> {
    if frame.len() < ETH_LEN + LLC_LEN {
        return None;
    }
    let len = usize::from(u16::from_be_bytes([frame[12], frame[13]]));
    if !(LLC_LEN..=1500).contains(&len) || ETH_LEN + len > frame.len() {
        return None;
    }
    if frame[ETH_LEN..ETH_LEN + LLC_LEN] != nos_l2_socket::ISIS_LLC {
        return None;
    }
    let mut src = [0u8; 6];
    src.copy_from_slice(&frame[6..12]);
    Some((src, &frame[ETH_LEN + LLC_LEN..ETH_LEN + len]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sid(n: u8) -> SystemId {
        SystemId([0, 0, 0, 0, 0, n])
    }

    fn all_tlvs() -> Vec<Tlv> {
        vec![
            Tlv::AreaAddresses(vec![vec![0x49, 0, 1], vec![0x49, 0, 2]]),
            Tlv::ProtocolsSupported(vec![NLPID_IPV4, NLPID_IPV6]),
            Tlv::Hostname("r1".into()),
            Tlv::Ipv4Addresses(vec!["10.0.0.1".parse().unwrap()]),
            Tlv::Ipv6Addresses(vec!["fe80::1".parse().unwrap()]),
            Tlv::IsNeighbors(vec![[1, 2, 3, 4, 5, 6]]),
            Tlv::ExtendedIsReach(vec![IsReach {
                neighbor: LanId {
                    system_id: sid(2),
                    pseudonode: 1,
                },
                metric: 0x00ab_cdef,
                sub_tlvs: vec![3, 1, 9],
            }]),
            Tlv::ExtendedIpReach(vec![
                IpReach4 {
                    metric: 10,
                    up_down: true,
                    prefix: "10.1.2.0/23".parse().unwrap(),
                    sub_tlvs: vec![],
                },
                IpReach4 {
                    metric: 0,
                    up_down: false,
                    prefix: "0.0.0.0/0".parse().unwrap(),
                    sub_tlvs: vec![1, 0],
                },
            ]),
            Tlv::Ipv6Reach(vec![IpReach6 {
                metric: 5,
                up_down: false,
                external: true,
                prefix: "2001:db8::/33".parse().unwrap(),
                sub_tlvs: vec![],
            }]),
            Tlv::TeRouterId("1.1.1.1".parse().unwrap()),
            Tlv::Authentication(vec![1, b'p']),
            Tlv::ThreeWay(ThreeWayTlv {
                state: IsisThreeWay::Initializing,
                local_circuit_id: Some(7),
                neighbor: Some((sid(9), 3)),
            }),
            Tlv::LspEntries(vec![LspEntry {
                remaining_lifetime: 1200,
                lsp_id: LspId {
                    system_id: sid(3),
                    pseudonode: 0,
                    fragment: 1,
                },
                sequence: 77,
                checksum: 0xbeef,
            }]),
            Tlv::Unknown {
                ty: 99,
                data: vec![1, 2, 3],
            },
        ]
    }

    #[test]
    fn every_pdu_type_round_trips() {
        let pdus = [
            Pdu::IihLan(IihLan {
                level: IsisLevel::L1,
                circuit_type: 3,
                source: sid(1),
                holding_time: 30,
                priority: 64,
                lan_id: LanId {
                    system_id: sid(1),
                    pseudonode: 2,
                },
                tlvs: all_tlvs(),
            }),
            Pdu::IihLan(IihLan {
                level: IsisLevel::L2,
                circuit_type: 2,
                source: sid(1),
                holding_time: 9,
                priority: 127,
                lan_id: LanId::default(),
                tlvs: vec![],
            }),
            Pdu::IihP2p(IihP2p {
                circuit_type: 3,
                source: sid(4),
                holding_time: 30,
                local_circuit_id: 5,
                tlvs: all_tlvs(),
            }),
            Pdu::Csnp(Csnp {
                level: IsisLevel::L2,
                source: LanId {
                    system_id: sid(1),
                    pseudonode: 0,
                },
                start: LspId::default(),
                end: LspId {
                    system_id: SystemId([0xff; 6]),
                    pseudonode: 0xff,
                    fragment: 0xff,
                },
                tlvs: all_tlvs(),
            }),
            Pdu::Psnp(Psnp {
                level: IsisLevel::L1,
                source: LanId::default(),
                tlvs: all_tlvs(),
            }),
        ];
        for p in pdus {
            assert_eq!(decode(&p.encode()).unwrap(), p);
        }
    }

    #[test]
    fn lsp_round_trips_and_carries_a_valid_checksum() {
        let lsp = Lsp {
            level: IsisLevel::L2,
            remaining_lifetime: 1200,
            lsp_id: LspId {
                system_id: sid(1),
                pseudonode: 0,
                fragment: 0,
            },
            sequence: 3,
            checksum: 0,
            flags: 0x03,
            tlvs: all_tlvs(),
        };
        let bytes = lsp.encode();
        assert!(crate::fletcher::lsp_checksum_ok(&bytes));
        let Pdu::Lsp(back) = decode(&bytes).unwrap() else {
            panic!("not an lsp");
        };
        assert_eq!(back.checksum, u16::from_be_bytes([bytes[24], bytes[25]]));
        assert_ne!(back.checksum, 0);
        assert_eq!(
            Lsp {
                checksum: 0,
                ..back
            },
            lsp
        );
    }

    #[test]
    fn header_bytes_match_iso_10589() {
        let p = IihP2p {
            circuit_type: 3,
            source: sid(1),
            holding_time: 30,
            local_circuit_id: 1,
            tlvs: vec![],
        }
        .encode();
        assert_eq!(&p[..8], &[0x83, 20, 1, 0, 17, 1, 0, 0]);
        assert_eq!(p.len(), 20);
        assert_eq!(u16::from_be_bytes([p[17], p[18]]), 20);
        let l = IihLan {
            level: IsisLevel::L1,
            circuit_type: 1,
            source: sid(1),
            holding_time: 30,
            priority: 64,
            lan_id: LanId::default(),
            tlvs: vec![],
        }
        .encode();
        assert_eq!((l[1], l[4], l.len()), (27, 15, 27));
        assert_eq!(l[17..19], [0, 27]);
    }

    #[test]
    fn rejects_bad_headers() {
        let good = IihP2p {
            circuit_type: 3,
            source: sid(1),
            holding_time: 30,
            local_circuit_id: 1,
            tlvs: vec![],
        }
        .encode();
        assert!(decode(&good).is_ok());
        let mut b = good.clone();
        b[0] = 0x84;
        assert_eq!(decode(&b), Err(DecodeError::Discriminator(0x84)));
        let mut b = good.clone();
        b[3] = 8; // ID length 8
        assert!(matches!(decode(&b), Err(DecodeError::Header(_))));
        let mut b = good.clone();
        b[7] = 5; // max areas 5
        assert!(matches!(decode(&b), Err(DecodeError::Header(_))));
        let mut b = good.clone();
        b[1] = 21; // wrong length indicator
        assert_eq!(decode(&b), Err(DecodeError::Length));
        let mut b = good.clone();
        b[4] = 3;
        assert_eq!(decode(&b), Err(DecodeError::UnknownType(3)));
        let mut b = good.clone();
        b[18] = 200; // PDU length beyond buffer
        assert_eq!(decode(&b), Err(DecodeError::Length));
        assert_eq!(decode(&good[..5]), Err(DecodeError::Truncated));
        // trailing Ethernet padding is ignored
        let mut padded = good;
        padded.extend_from_slice(&[0; 20]);
        assert!(decode(&padded).is_ok());
    }

    #[test]
    fn rejects_malformed_tlvs_and_keeps_unknown_ones() {
        let mut p = IihP2p {
            circuit_type: 3,
            source: sid(1),
            holding_time: 30,
            local_circuit_id: 1,
            tlvs: vec![],
        }
        .encode();
        // an IPv4 address TLV with 3 bytes
        let mut bad = p.clone();
        bad.extend_from_slice(&[132, 3, 1, 2, 3]);
        let n = u16::try_from(bad.len()).unwrap();
        bad[17..19].copy_from_slice(&n.to_be_bytes());
        assert_eq!(decode(&bad), Err(DecodeError::Tlv(132)));
        // a TLV whose length runs past the PDU
        let mut over = p.clone();
        over.extend_from_slice(&[137, 50, 1]);
        let n = u16::try_from(over.len()).unwrap();
        over[17..19].copy_from_slice(&n.to_be_bytes());
        assert_eq!(decode(&over), Err(DecodeError::Tlv(137)));
        // an area address of 14 bytes
        let mut area = p.clone();
        area.extend_from_slice(&[1, 15, 14]);
        area.extend_from_slice(&[0; 14]);
        let n = u16::try_from(area.len()).unwrap();
        area[17..19].copy_from_slice(&n.to_be_bytes());
        assert_eq!(decode(&area), Err(DecodeError::Tlv(1)));
        // an unknown TLV survives
        p.extend_from_slice(&[200, 2, 9, 9]);
        let n = u16::try_from(p.len()).unwrap();
        p[17..19].copy_from_slice(&n.to_be_bytes());
        let Pdu::IihP2p(i) = decode(&p).unwrap() else {
            panic!()
        };
        assert_eq!(
            i.tlvs,
            vec![Tlv::Unknown {
                ty: 200,
                data: vec![9, 9]
            }]
        );
    }

    #[test]
    fn three_way_tlv_lengths() {
        for (v, ok) in [
            (vec![2u8], true),
            (vec![0, 0, 0, 0, 5], true),
            (vec![1, 0, 0, 0, 5, 0, 0, 0, 0, 0, 9, 0, 0, 0, 3], true),
            (vec![0, 0, 0], false),
            (vec![3], false),
            (vec![], false),
        ] {
            let mut t = vec![tlv_type::THREE_WAY, u8::try_from(v.len()).unwrap()];
            t.extend_from_slice(&v);
            assert_eq!(decode_tlvs(&t).is_ok(), ok, "{v:?}");
        }
    }

    #[test]
    fn long_lists_split_into_several_tlvs() {
        let addrs: Vec<Ipv4Addr> = (0..100u8).map(|i| Ipv4Addr::new(10, 0, 0, i)).collect();
        let mut out = Vec::new();
        encode_tlv(&mut out, &Tlv::Ipv4Addresses(addrs.clone()));
        let back = decode_tlvs(&out).unwrap();
        assert!(back.len() >= 2);
        let flat: Vec<Ipv4Addr> = back
            .into_iter()
            .flat_map(|t| match t {
                Tlv::Ipv4Addresses(a) => a,
                _ => vec![],
            })
            .collect();
        assert_eq!(flat, addrs);
    }

    #[test]
    fn padding_fills_exactly() {
        for target in [30usize, 31, 100, 257, 258, 259, 1497, 1500, 9000] {
            let mut p = IihP2p {
                circuit_type: 3,
                source: sid(1),
                holding_time: 30,
                local_circuit_id: 1,
                tlvs: vec![Tlv::ProtocolsSupported(vec![NLPID_IPV4])],
            }
            .encode();
            let before = p.len();
            pad_iih(&mut p, target);
            assert_eq!(p.len(), target.max(before), "target {target}");
            let Pdu::IihP2p(i) = decode(&p).unwrap() else {
                panic!()
            };
            assert!(i.tlvs.iter().any(|t| matches!(t, Tlv::Padding(_))));
        }
        // already big enough: untouched
        let mut p = vec![0u8; 40];
        pad_iih(&mut p, 20);
        assert_eq!(p.len(), 40);
    }

    #[test]
    fn framing() {
        let pdu = IihP2p {
            circuit_type: 3,
            source: sid(1),
            holding_time: 30,
            local_circuit_id: 1,
            tlvs: vec![],
        }
        .encode();
        let mut f = frame(nos_l2_socket::ISIS_ALL_ISS, [2, 0, 0, 0, 0, 1], &pdu);
        assert_eq!(&f[12..14], &[0, 23]);
        assert_eq!(&f[14..17], &[0xFE, 0xFE, 0x03]);
        // NIC padding past the 802.3 length is cut off
        f.extend_from_slice(&[0; 10]);
        let (src, body) = unframe(&f).unwrap();
        assert_eq!(src, [2, 0, 0, 0, 0, 1]);
        assert_eq!(body, &pdu[..]);
        // length claims more than present, over 1500, wrong LLC, runt
        let mut short = f.clone();
        short[13] = 250;
        assert!(unframe(&short).is_none());
        let mut huge = f.clone();
        huge[12] = 0x06;
        assert!(unframe(&huge).is_none(), "an ethertype is not a length");
        let mut llc = f.clone();
        llc[14] = 0x42;
        assert!(unframe(&llc).is_none());
        assert!(unframe(&f[..15]).is_none());
    }

    #[test]
    fn decode_never_panics_on_garbage() {
        // a cheap deterministic fuzz: every prefix and single-byte mutation of a real PDU
        let base = Pdu::IihLan(IihLan {
            level: IsisLevel::L1,
            circuit_type: 3,
            source: sid(1),
            holding_time: 30,
            priority: 64,
            lan_id: LanId::default(),
            tlvs: all_tlvs(),
        })
        .encode();
        for n in 0..base.len() {
            let _ = decode(&base[..n]);
            for v in [0u8, 1, 0x7f, 0xff] {
                let mut m = base.clone();
                m[n] = v;
                let _ = decode(&m);
            }
        }
    }

    #[test]
    fn display_forms() {
        assert_eq!(sid(1).to_string(), "0000.0000.0001");
        assert_eq!(
            LanId {
                system_id: sid(1),
                pseudonode: 2
            }
            .to_string(),
            "0000.0000.0001.02"
        );
        assert_eq!(
            LspId {
                system_id: sid(1),
                pseudonode: 0,
                fragment: 3
            }
            .to_string(),
            "0000.0000.0001.00-03"
        );
    }

    /// The constants checked against FRR `isisd/isis_pdu.h`, `isis_pfpacket.c`
    /// and the Wireshark `packet-isis.h` (#1965): a change must be deliberate.
    #[test]
    fn wire_constants_match_frr_and_wireshark() {
        assert_eq!(DISCRIMINATOR, 0x83);
        assert_eq!(
            [
                PDU_L1_LAN_IIH,
                PDU_L2_LAN_IIH,
                PDU_P2P_IIH,
                PDU_L1_LSP,
                PDU_L2_LSP,
                PDU_L1_CSNP,
                PDU_L2_CSNP,
                PDU_L1_PSNP,
                PDU_L2_PSNP
            ],
            [15, 16, 17, 18, 20, 24, 25, 26, 27]
        );
        // FRR: fixed header 8 plus ISIS_LANHELLO_HDRLEN 19, P2PHELLO 12, LSP 19,
        // CSNP 25, PSNP 9.
        assert_eq!(
            [HDR_LAN_IIH, HDR_P2P_IIH, HDR_LSP, HDR_CSNP, HDR_PSNP],
            [8 + 19, 8 + 12, 8 + 19, 8 + 25, 8 + 9]
        );
        assert_eq!(COMMON_HDR, 8);
        assert_eq!(ID_LEN, 6);
        assert_eq!(nos_l2_socket::ISIS_LLC, [0xFE, 0xFE, 0x03]);
        assert_eq!(
            nos_l2_socket::ISIS_ALL_L1,
            [0x01, 0x80, 0xC2, 0x00, 0x00, 0x14]
        );
        assert_eq!(
            nos_l2_socket::ISIS_ALL_L2,
            [0x01, 0x80, 0xC2, 0x00, 0x00, 0x15]
        );
        assert_eq!(
            nos_l2_socket::ISIS_ALL_ISS,
            [0x09, 0x00, 0x2B, 0x00, 0x00, 0x05]
        );
    }
}
