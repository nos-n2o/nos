//! IS-IS PDU codec: ISO 10589 headers plus the TLVs of RFC 1195, 5301, 5303,
//! 5305 and 5308. Decoding never panics and never trusts a length: every
//! read is bounds-checked and the PDU Length field must agree with the buffer
//! (rules of `nos-lldp`'s `packet.rs`).
//!
//! Constants that are not in an RFC (PDU type numbers, header lengths, the
//! Ethernet/LLC framing) come from ISO 10589 as implemented by FRR
//! (`isisd/isis_constants.h`, `isis_pdu.h`) and the Wireshark `isis`
//! dissector; each carries a comment naming its source.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{Ipv4Net, Ipv6Net};
use nos_proto::{IsisLevel, IsisThreeWay, Srv6Sid};
use nos_spf::flex::{self, Fad, LinkAttrs};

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
    /// Authentication (ISO 10589; RFC 5304, 5310).
    pub const AUTHENTICATION: u8 = 10;
    /// Extended IS Reachability (RFC 5305).
    pub const EXTENDED_IS_REACH: u8 = 22;
    /// `SRv6` Locator (RFC 9352 section 7.1).
    pub const SRV6_LOCATOR: u8 = 27;
    /// BFD-Enabled (RFC 6213 section 2).
    pub const BFD_ENABLED: u8 = 148;
    /// Restart (RFC 8706 section 3.2).
    pub const RESTART: u8 = 211;
    /// Multi-Topology IS Reachability (RFC 5120 section 7.2).
    pub const MT_IS_REACH: u8 = 222;
    /// Multi-Topology (RFC 5120 section 7.1).
    pub const MULTI_TOPOLOGY: u8 = 229;
    /// Multi-Topology IPv4 Reachability (RFC 5120 section 7.4).
    pub const MT_IP_REACH: u8 = 235;
    /// Multi-Topology IPv6 Reachability (RFC 5120 section 7.5).
    pub const MT_IPV6_REACH: u8 = 237;
    /// Router Capability (RFC 7981 section 2).
    pub const ROUTER_CAPABILITY: u8 = 242;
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

/// One locator of an `SRv6` Locator TLV (RFC 9352 section 7.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Srv6Loc {
    /// 32-bit metric.
    pub metric: u32,
    /// The flags ([`srv6::LOC_D`]).
    pub flags: u8,
    /// The algorithm that computes the path to it.
    pub algorithm: u8,
    /// The locator, host bits cleared.
    pub prefix: Ipv6Net,
    /// The raw sub-TLVs ([`end_sids`]).
    pub sub_tlvs: Vec<u8>,
}

/// RFC 9352 sub-TLV and flag numbers.
pub mod srv6 {
    /// `SRv6` End SID, in a locator (section 7.2).
    pub const SUB_END_SID: u8 = 5;
    /// `SRv6` Capabilities, in a TLV 242 (section 2).
    pub const SUB_CAPABILITIES: u8 = 25;
    /// `SRv6` End.X SID, in a TLV 22 or 222 entry (section 8.1).
    pub const SUB_END_X: u8 = 43;
    /// `SRv6` LAN End.X SID (section 8.2).
    pub const SUB_LAN_END_X: u8 = 44;
    /// `SRv6` SID Structure sub-sub-TLV (section 9).
    pub const SUBSUB_STRUCTURE: u8 = 1;
    /// IPv6 TE Router ID (RFC 5316 section 3.1), in a TLV 242 whose router
    /// ID is 0.0.0.0.
    pub const SUB_IPV6_TE_ROUTER_ID: u8 = 12;
    /// Locator flag: leaked down.
    pub const LOC_D: u8 = 0x80;
}

/// Appends the behavior-independent tail of an `SRv6` SID sub-TLV: the
/// length of the sub-sub-TLVs and the SID structure.
fn put_structure(out: &mut Vec<u8>, sid: &Srv6Sid) {
    out.push(6);
    put_sub(out, srv6::SUBSUB_STRUCTURE, &sid.structure());
}

/// Reads `behavior, SID, sub-sub-TLV length, sub-sub-TLVs`. A structure over
/// 128 bits is ignored; two of them make the SID ignored (section 9).
fn read_sid(v: &[u8]) -> Option<Srv6Sid> {
    let (head, rest) = v.split_first_chunk::<18>()?;
    let mut octets = [0u8; 16];
    octets.copy_from_slice(&head[2..]);
    let (&len, rest) = rest.split_first()?;
    let mut structures = sub_tlvs(rest.get(..usize::from(len))?)
        .filter(|(t, _)| *t == srv6::SUBSUB_STRUCTURE)
        .map(|(_, v)| v);
    let structure = structures.next();
    if structures.next().is_some() {
        return None;
    }
    let [block_len, node_len, function_len, argument_len] = structure
        .and_then(|s| <[u8; 4]>::try_from(s).ok())
        .filter(|s| s.iter().map(|&b| u16::from(b)).sum::<u16>() <= 128)
        .unwrap_or_default();
    Some(Srv6Sid {
        sid: Ipv6Addr::from(octets),
        block_len,
        node_len,
        function_len,
        argument_len,
        behavior: u16::from_be_bytes([head[0], head[1]]),
    })
}

/// The `SRv6` End SID sub-TLV of `sid`, for a locator's `sub_tlvs`.
#[must_use]
pub fn encode_end_sid(sid: &Srv6Sid) -> Vec<u8> {
    let mut v = vec![0];
    v.extend_from_slice(&sid.behavior.to_be_bytes());
    v.extend_from_slice(&sid.sid.octets());
    put_structure(&mut v, sid);
    let mut out = Vec::new();
    put_sub(&mut out, srv6::SUB_END_SID, &v);
    out
}

/// The End SIDs of a locator; one outside its prefix is ignored (section 7.2).
#[must_use]
pub fn end_sids(l: &Srv6Loc) -> Vec<Srv6Sid> {
    sub_tlvs(&l.sub_tlvs)
        .filter(|(t, _)| *t == srv6::SUB_END_SID)
        .filter_map(|(_, v)| read_sid(v.get(1..)?))
        .filter(|s| l.prefix.contains(&s.sid))
        .collect()
}

/// An `SRv6` End.X SID or, with `neighbor`, a LAN End.X SID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndX {
    /// The LAN neighbor (LAN End.X SID only).
    pub neighbor: Option<SystemId>,
    /// The algorithm of its locator.
    pub algorithm: u8,
    /// The SID.
    pub sid: Srv6Sid,
}

impl EndX {
    /// The sub-TLV bytes (43, or 44 with a neighbor): flags and weight 0.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::new();
        if let Some(n) = self.neighbor {
            v.extend_from_slice(&n.0);
        }
        v.extend_from_slice(&[0, self.algorithm, 0]);
        v.extend_from_slice(&self.sid.behavior.to_be_bytes());
        v.extend_from_slice(&self.sid.sid.octets());
        put_structure(&mut v, &self.sid);
        let ty = if self.neighbor.is_some() {
            srv6::SUB_LAN_END_X
        } else {
            srv6::SUB_END_X
        };
        let mut out = Vec::new();
        put_sub(&mut out, ty, &v);
        out
    }
}

/// The End.X and LAN End.X SIDs in the raw sub-TLVs of a TLV 22/222 entry.
#[must_use]
pub fn end_xs(sub: &[u8]) -> Vec<EndX> {
    sub_tlvs(sub)
        .filter_map(|(t, v)| {
            let (neighbor, rest) = match t {
                srv6::SUB_END_X => (None, v),
                srv6::SUB_LAN_END_X => {
                    let (id, rest) = v.split_first_chunk::<ID_LEN>()?;
                    (Some(SystemId(*id)), rest)
                }
                _ => return None,
            };
            Some(EndX {
                neighbor,
                algorithm: *rest.get(1)?,
                sid: read_sid(rest.get(3..)?)?,
            })
        })
        .collect()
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

/// Authentication type of RFC 5304 HMAC-MD5.
pub const AUTH_TYPE_HMAC_MD5: u8 = 54;
/// Authentication type of RFC 5310 generic cryptographic authentication.
pub const AUTH_TYPE_CRYPTO: u8 = 3;
/// HMAC-MD5 digest length (RFC 5304 section 2).
pub const MD5_DIGEST_LEN: usize = 16;

/// The value of TLV 10.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthTlv {
    /// RFC 5304: type 54 and a 16-byte HMAC-MD5 digest.
    HmacMd5([u8; MD5_DIGEST_LEN]),
    /// RFC 5310: type 3, a Key ID, then the digest (its length follows the
    /// algorithm of the local key, never the wire).
    Crypto {
        /// The Key ID of the security association.
        key_id: u16,
        /// The authentication data.
        digest: Vec<u8>,
    },
    /// Any other type (cleartext 1, private 255, a malformed 54 or 3), raw.
    Other {
        /// The authentication type byte.
        auth_type: u8,
        /// The rest of the value.
        data: Vec<u8>,
    },
}

impl AuthTlv {
    fn decode(v: &[u8]) -> Option<Self> {
        let (&ty, rest) = v.split_first()?;
        Some(match ty {
            AUTH_TYPE_HMAC_MD5 if rest.len() == MD5_DIGEST_LEN => {
                let mut d = [0u8; MD5_DIGEST_LEN];
                d.copy_from_slice(rest);
                Self::HmacMd5(d)
            }
            AUTH_TYPE_CRYPTO if rest.len() >= 2 => Self::Crypto {
                key_id: u16::from_be_bytes([rest[0], rest[1]]),
                digest: rest[2..].to_vec(),
            },
            _ => Self::Other {
                auth_type: ty,
                data: rest.to_vec(),
            },
        })
    }

    /// The TLV value bytes.
    #[must_use]
    pub fn value(&self) -> Vec<u8> {
        match self {
            Self::HmacMd5(d) => {
                let mut v = vec![AUTH_TYPE_HMAC_MD5];
                v.extend_from_slice(d);
                v
            }
            Self::Crypto { key_id, digest } => {
                let mut v = vec![AUTH_TYPE_CRYPTO];
                v.extend_from_slice(&key_id.to_be_bytes());
                v.extend_from_slice(digest);
                v
            }
            Self::Other { auth_type, data } => {
                let mut v = vec![*auth_type];
                v.extend_from_slice(data);
                v
            }
        }
    }
}

/// RFC 8706 section 3.2 Restart TLV flags.
pub mod restart_flag {
    /// Restart Request.
    pub const RR: u8 = 0x01;
    /// Restart Acknowledgement.
    pub const RA: u8 = 0x02;
    /// Suppress adjacency advertisement.
    pub const SA: u8 = 0x04;
    /// Restart is planned.
    pub const PR: u8 = 0x08;
    /// Planned restart acknowledgement.
    pub const PA: u8 = 0x10;
}

/// RFC 8706 section 3.2 Restart TLV (211). Decoding keeps whatever is
/// present; the flag rules are [`RestartTlv::valid_combination`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RestartTlv {
    /// The flags byte as received (reserved bits included).
    pub flags: u8,
    /// Remaining Time, seconds (required with RA, PR, PA).
    pub remaining_time: Option<u16>,
    /// Restarting Neighbor System ID (required with RA, PA).
    pub neighbor: Option<SystemId>,
}

impl RestartTlv {
    /// Whether the flags are a valid combination: at most one of RR, RA,
    /// SA, PR, PA, or exactly RR and SA (RFC 8706 section 3.2: "All other
    /// combinations ... MUST be ignored"). Reserved bits do not count.
    #[must_use]
    pub fn valid_combination(&self) -> bool {
        let f = self.flags & 0x1f;
        f.count_ones() <= 1 || f == restart_flag::RR | restart_flag::SA
    }

    /// Whether flag `f` (a [`restart_flag`] value) is set.
    #[must_use]
    pub fn has(&self, f: u8) -> bool {
        self.flags & f != 0
    }
}

/// One component of the RFC 5120 section 7.1 Multi-Topology TLV (229).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MtEntry {
    /// The 12-bit MT ID.
    pub mt_id: u16,
    /// O bit (overload of this MT; LSP fragment 0 only).
    pub overload: bool,
    /// A bit (attached in this MT; LSP fragment 0 only).
    pub attached: bool,
}

/// MT ID 2: the IPv6 routing topology (RFC 5120 section 7.5).
pub const MT_IPV6: u16 = 2;
const MT_ID_MASK: u16 = 0x0fff;

/// RFC 7981 Router Capability TLV (242) flags.
pub mod cap_flag {
    /// S: flood across the whole routing domain.
    pub const S: u8 = 0x01;
    /// D: leaked from level 2 to level 1.
    pub const D: u8 = 0x02;
}

/// RFC 7981 section 2 Router Capability TLV (242). The sub-TLVs stay raw;
/// [`RouterCap::sr_capabilities`] and [`RouterCap::sr_algorithms`] read the
/// RFC 8667 ones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouterCap {
    /// The router ID.
    pub router_id: Ipv4Addr,
    /// The flags ([`cap_flag`]).
    pub flags: u8,
    /// The raw sub-TLVs.
    pub sub_tlvs: Vec<u8>,
}

/// RFC 8667 sub-TLV and flag numbers.
pub mod sr {
    /// SID/Label sub-TLV (section 2.3).
    pub const SUB_SID_LABEL: u8 = 1;
    /// SR-Capabilities sub-TLV of TLV 242 (section 3.1).
    pub const SUB_SR_CAPABILITIES: u8 = 2;
    /// Prefix-SID sub-TLV of TLV 135/235/236/237 (section 2.1).
    pub const SUB_PREFIX_SID: u8 = 3;
    /// SR-Algorithm sub-TLV of TLV 242 (section 3.2).
    pub const SUB_SR_ALGORITHM: u8 = 19;
    /// Flexible Algorithm Definition sub-TLV of TLV 242 (RFC 9350 section
    /// 5.1).
    pub const SUB_FAD: u8 = 26;
    /// Its sub-TLVs (section 6): exclude, include-any and include-all admin
    /// groups, flags. 5 (exclude SRLG) is not built.
    pub const FAD_EXCLUDE: u8 = 1;
    /// Include-any admin groups.
    pub const FAD_INCLUDE_ANY: u8 = 2;
    /// Include-all admin groups.
    pub const FAD_INCLUDE_ALL: u8 = 3;
    /// Definition flags.
    pub const FAD_FLAGS: u8 = 4;
    /// Application-Specific Link Attributes sub-TLV of TLV 22/222 (RFC 8919
    /// section 4.2). The attributes below keep their TLV 22 numbers in it.
    pub const SUB_ASLA: u8 = 16;
    /// Administrative group (RFC 5305): one word.
    pub const ATTR_ADMIN_GROUP: u8 = 3;
    /// Extended administrative group (RFC 7308).
    pub const ATTR_EXT_ADMIN_GROUP: u8 = 14;
    /// TE default metric (RFC 5305): 3 bytes.
    pub const ATTR_TE_METRIC: u8 = 18;
    /// Min/max unidirectional link delay (RFC 8570).
    pub const ATTR_MIN_MAX_DELAY: u8 = 34;
    /// The L flag of an ASLA: read the attributes outside it.
    pub const ASLA_L: u8 = 0x80;
    /// The X bit of the standard application bit mask: flexible algorithm.
    pub const SABM_X: u8 = 0x10;
    /// SR Local Block sub-TLV of TLV 242 (section 3.3), kept raw.
    pub const SUB_SR_LOCAL_BLOCK: u8 = 22;
    /// SRMS Preference sub-TLV of TLV 242 (section 3.4), kept raw.
    pub const SUB_SRMS_PREFERENCE: u8 = 24;
    /// Adj-SID sub-TLV of TLV 22/222 (section 2.2.1).
    pub const SUB_ADJ_SID: u8 = 31;
    /// LAN-Adj-SID sub-TLV of TLV 22/222 (section 2.2.2).
    pub const SUB_LAN_ADJ_SID: u8 = 32;

    /// SR-Capabilities I flag: SR-MPLS over IPv4.
    pub const CAP_I: u8 = 0x80;
    /// SR-Capabilities V flag: SR-MPLS over IPv6.
    pub const CAP_V: u8 = 0x40;

    /// Prefix-SID R flag: re-advertised.
    pub const PREFIX_R: u8 = 0x80;
    /// Prefix-SID N flag: Node-SID.
    pub const PREFIX_N: u8 = 0x40;
    /// Prefix-SID P flag: no PHP.
    pub const PREFIX_P: u8 = 0x20;
    /// Prefix-SID E flag: explicit null.
    pub const PREFIX_E: u8 = 0x10;
    /// Prefix-SID V flag: a value, not an index.
    pub const PREFIX_V: u8 = 0x08;
    /// Prefix-SID L flag: local significance.
    pub const PREFIX_L: u8 = 0x04;

    /// Adj-SID F flag: IPv6 adjacency.
    pub const ADJ_F: u8 = 0x80;
    /// Adj-SID B flag: eligible for protection.
    pub const ADJ_B: u8 = 0x40;
    /// Adj-SID V flag: a value.
    pub const ADJ_V: u8 = 0x20;
    /// Adj-SID L flag: local significance.
    pub const ADJ_L: u8 = 0x10;
    /// Adj-SID S flag: a set of adjacencies.
    pub const ADJ_S: u8 = 0x08;
    /// Adj-SID P flag: persistent.
    pub const ADJ_P: u8 = 0x04;
}

/// A SID as carried by RFC 8667: a 20-bit label (3 bytes) or a 32-bit index.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SidLabel {
    /// A 20-bit MPLS label.
    Label(u32),
    /// A 32-bit index into the SRGB.
    Index(u32),
}

impl SidLabel {
    fn from_bytes(b: &[u8]) -> Option<Self> {
        match *b {
            [a, b, c] => Some(Self::Label(u32::from_be_bytes([0, a, b, c]) & 0x000f_ffff)),
            [a, b, c, d] => Some(Self::Index(u32::from_be_bytes([a, b, c, d]))),
            _ => None,
        }
    }
    fn bytes(self) -> Vec<u8> {
        match self {
            Self::Label(l) => (l & 0x000f_ffff).to_be_bytes()[1..].to_vec(),
            Self::Index(i) => i.to_be_bytes().to_vec(),
        }
    }
}

/// The RFC 8667 section 2.1.1.1 V/L rule: V=0,L=0 a 4-byte index; V=1,L=1
/// a 3-byte label; anything else is ignored (`None`).
fn sid_by_vl(v: bool, l: bool, b: &[u8]) -> Option<SidLabel> {
    match (v, l, SidLabel::from_bytes(b)?) {
        (false, false, s @ SidLabel::Index(_)) | (true, true, s @ SidLabel::Label(_)) => Some(s),
        _ => None,
    }
}

/// Walks a raw sub-TLV block; stops at the first truncated sub-TLV.
pub fn sub_tlvs(mut b: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    std::iter::from_fn(move || {
        let (&ty, rest) = b.split_first()?;
        let (&len, rest) = rest.split_first()?;
        let v = rest.get(..usize::from(len))?;
        b = &rest[usize::from(len)..];
        Some((ty, v))
    })
}

/// [`sub_tlvs`], or `None` when the block does not end with a whole sub-TLV.
fn sub_tlvs_exact(b: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let all: Vec<_> = sub_tlvs(b).collect();
    (all.iter().map(|(_, v)| 2 + v.len()).sum::<usize>() == b.len()).then_some(all)
}

fn put_sub(out: &mut Vec<u8>, ty: u8, v: &[u8]) {
    out.push(ty);
    out.push(u8::try_from(v.len()).unwrap_or(0));
    out.extend_from_slice(v);
}

/// The link address and identifier sub-TLVs of TLV 22/222.
pub mod link_id {
    /// Link local and remote identifiers (RFC 5307 section 1.1).
    pub const IDS: u8 = 4;
    /// IPv4 interface address (RFC 5305 section 3.2).
    pub const LOCAL_V4: u8 = 6;
    /// IPv4 neighbor address (RFC 5305 section 3.3).
    pub const REMOTE_V4: u8 = 8;
    /// IPv6 interface address, global (RFC 6119 section 4.2).
    pub const LOCAL_V6: u8 = 12;
    /// IPv6 neighbor address, global (RFC 6119 section 4.3).
    pub const REMOTE_V6: u8 = 13;
}

/// IPv6 Global Interface Address TLV, in hellos only (RFC 6119 section 4.1).
/// Kept as [`Tlv::Unknown`]: [`global_v6`] reads it.
pub const TLV_GLOBAL_V6: u8 = 233;

/// The addresses of every TLV 233 of a hello.
#[must_use]
pub fn global_v6(tlvs: &[Tlv]) -> Vec<Ipv6Addr> {
    let of = |t: &Tlv| match t {
        Tlv::Unknown { ty, data } if *ty == TLV_GLOBAL_V6 && data.len() % 16 == 0 => {
            data.as_chunks::<16>().0.to_vec()
        }
        _ => Vec::new(),
    };
    let all = tlvs.iter().flat_map(of).map(Ipv6Addr::from);
    all.filter(|a| !a.is_unicast_link_local()).collect()
}

/// Appends the interface (or, with `far`, the neighbor) address sub-TLV.
pub fn put_link_address(out: &mut Vec<u8>, far: bool, addr: IpAddr) {
    match (addr, far) {
        (IpAddr::V4(a), false) => put_sub(out, link_id::LOCAL_V4, &a.octets()),
        (IpAddr::V4(a), true) => put_sub(out, link_id::REMOTE_V4, &a.octets()),
        (IpAddr::V6(a), false) => put_sub(out, link_id::LOCAL_V6, &a.octets()),
        (IpAddr::V6(a), true) => put_sub(out, link_id::REMOTE_V6, &a.octets()),
    }
}

/// Appends the link identifiers sub-TLV; `remote` is 0 when unknown.
pub fn put_link_ids(out: &mut Vec<u8>, local: u32, remote: u32) {
    let v = [local.to_be_bytes(), remote.to_be_bytes()].concat();
    put_sub(out, link_id::IDS, &v);
}

/// RFC 8667 section 2.1 Prefix-SID sub-TLV.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrefixSid {
    /// Flags ([`sr`] `PREFIX_*`).
    pub flags: u8,
    /// The algorithm (0: SPF).
    pub algorithm: u8,
    /// The SID.
    pub sid: SidLabel,
}

impl PrefixSid {
    /// The sub-TLV bytes (type, length, value), ready to append to an
    /// entry's `sub_tlvs`. The V and L flags follow `sid`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let vl = sr::PREFIX_V | sr::PREFIX_L;
        let flags = match self.sid {
            SidLabel::Label(_) => self.flags | vl,
            SidLabel::Index(_) => self.flags & !vl,
        };
        let mut v = vec![flags, self.algorithm];
        v.extend_from_slice(&self.sid.bytes());
        let mut out = Vec::new();
        put_sub(&mut out, sr::SUB_PREFIX_SID, &v);
        out
    }
}

/// The valid Prefix-SIDs in the raw sub-TLVs of a TLV 135/235/236/237 entry.
/// A bad V/L pair or length is ignored (the algorithm check needs the
/// originator's SR-Algorithm and is the caller's).
#[must_use]
pub fn prefix_sids(sub: &[u8]) -> Vec<PrefixSid> {
    sub_tlvs(sub)
        .filter(|(t, _)| *t == sr::SUB_PREFIX_SID)
        .filter_map(|(_, v)| {
            let (&flags, rest) = v.split_first()?;
            let (&algorithm, sid) = rest.split_first()?;
            Some(PrefixSid {
                flags,
                algorithm,
                sid: sid_by_vl(flags & sr::PREFIX_V != 0, flags & sr::PREFIX_L != 0, sid)?,
            })
        })
        .collect()
}

/// RFC 8667 section 2.2.1 Adj-SID or, with `neighbor`, 2.2.2 LAN-Adj-SID.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdjSid {
    /// Flags ([`sr`] `ADJ_*`).
    pub flags: u8,
    /// Weight.
    pub weight: u8,
    /// The LAN neighbor (LAN-Adj-SID only).
    pub neighbor: Option<SystemId>,
    /// The SID.
    pub sid: SidLabel,
}

impl AdjSid {
    /// The sub-TLV bytes (31, or 32 with a neighbor). V and L follow `sid`.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let vl = sr::ADJ_V | sr::ADJ_L;
        let flags = match self.sid {
            SidLabel::Label(_) => self.flags | vl,
            SidLabel::Index(_) => self.flags & !vl,
        };
        let mut v = vec![flags, self.weight];
        if let Some(n) = self.neighbor {
            v.extend_from_slice(&n.0);
        }
        v.extend_from_slice(&self.sid.bytes());
        let ty = if self.neighbor.is_some() {
            sr::SUB_LAN_ADJ_SID
        } else {
            sr::SUB_ADJ_SID
        };
        let mut out = Vec::new();
        put_sub(&mut out, ty, &v);
        out
    }
}

/// The valid Adj-SIDs and LAN-Adj-SIDs in the raw sub-TLVs of a TLV 22/222
/// entry (TLV 141 is not parsed: RFC 8667 section 2.2.2 forbids LAN-Adj-SID
/// there).
#[must_use]
pub fn adj_sids(sub: &[u8]) -> Vec<AdjSid> {
    sub_tlvs(sub)
        .filter_map(|(t, v)| {
            let (&flags, rest) = v.split_first()?;
            let (&weight, rest) = rest.split_first()?;
            let (neighbor, sid) = match t {
                sr::SUB_ADJ_SID => (None, rest),
                sr::SUB_LAN_ADJ_SID => {
                    let id = rest.get(..ID_LEN)?;
                    let mut a = [0u8; ID_LEN];
                    a.copy_from_slice(id);
                    (Some(SystemId(a)), &rest[ID_LEN..])
                }
                _ => return None,
            };
            Some(AdjSid {
                flags,
                weight,
                neighbor,
                sid: sid_by_vl(flags & sr::ADJ_V != 0, flags & sr::ADJ_L != 0, sid)?,
            })
        })
        .collect()
}

/// The flexible-algorithm ASLA sub-TLV (RFC 8919 section 4.2) of a link's
/// attributes, empty when it has none.
#[must_use]
pub fn encode_link_attrs(a: &LinkAttrs) -> Vec<u8> {
    let mut out = Vec::new();
    if a.is_empty() {
        return out;
    }
    let mut v = vec![1, 0, sr::SABM_X];
    if !a.admin_groups.is_empty() {
        put_sub(
            &mut v,
            sr::ATTR_EXT_ADMIN_GROUP,
            &flex::words_bytes(&a.admin_groups),
        );
    }
    if let Some(m) = a.te_metric {
        put_sub(&mut v, sr::ATTR_TE_METRIC, &m.to_be_bytes()[1..]);
    }
    if let Some(d) = a.delay {
        put_sub(&mut v, sr::ATTR_MIN_MAX_DELAY, &flex::delay_value(d));
    }
    put_sub(&mut out, sr::SUB_ASLA, &v);
    out
}

/// What the flexible algorithms read of the raw sub-TLVs of a TLV 22/222
/// entry (RFC 8919 section 4.2): the ASLAs with the X bit, or without any
/// those with both masks empty; with the L flag on one of them the legacy
/// sub-TLVs of the entry instead. The first value of an attribute counts.
#[must_use]
pub fn link_attrs(sub: &[u8]) -> LinkAttrs {
    let (mut named, mut any): (Vec<(bool, &[u8])>, _) = (Vec::new(), Vec::new());
    for (_, v) in sub_tlvs(sub).filter(|(t, _)| *t == sr::SUB_ASLA) {
        let [s, u, rest @ ..] = v else { continue };
        let (sabm, udabm) = (usize::from(s & 0x7f), usize::from(u & 0x7f));
        let Some(attrs) = rest.get(sabm + udabm..).filter(|_| sabm <= 8 && udabm <= 8) else {
            continue;
        };
        let legacy = s & sr::ASLA_L != 0;
        if sabm == 0 && udabm == 0 {
            any.push((legacy, attrs));
        } else if sabm > 0 && rest[0] & sr::SABM_X != 0 {
            named.push((legacy, attrs));
        }
    }
    let set = if named.is_empty() { any } else { named };
    let mut out = LinkAttrs::default();
    let mut group = None;
    let mut read = |attrs: &[u8]| {
        for (t, v) in sub_tlvs(attrs) {
            match (t, v) {
                (sr::ATTR_ADMIN_GROUP, &[a, b, c, d]) => {
                    group = group.or(Some(u32::from_be_bytes([a, b, c, d])));
                }
                (sr::ATTR_EXT_ADMIN_GROUP, _) if out.admin_groups.is_empty() => {
                    out.admin_groups = flex::bytes_words(v).unwrap_or_default();
                }
                (sr::ATTR_TE_METRIC, &[a, b, c]) => {
                    out.te_metric = out.te_metric.or(Some(u32::from_be_bytes([0, a, b, c])));
                }
                (sr::ATTR_MIN_MAX_DELAY, _) => out.delay = out.delay.or(flex::delays(v)),
                _ => {}
            }
        }
    };
    if set.iter().any(|(legacy, _)| *legacy) {
        read(sub);
    } else {
        for (_, a) in set {
            read(a);
        }
    }
    // RFC 7308 section 2.3.1: the plain group is the first word, and wins.
    if let Some(g) = group {
        match out.admin_groups.first_mut() {
            Some(w) => *w = g,
            None => out.admin_groups.push(g),
        }
    }
    out
}

/// RFC 8667 section 3.1 SR-Capabilities: flags and the SRGB descriptors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SrCapabilities {
    /// I and V flags ([`sr::CAP_I`], [`sr::CAP_V`]).
    pub flags: u8,
    /// `(first label, range)` per SRGB descriptor, in order.
    pub srgb: Vec<(u32, u32)>,
}

impl RouterCap {
    /// Adds the `SRv6` Capabilities sub-TLV (RFC 9352 section 2), no flag set.
    pub fn add_srv6(&mut self) {
        put_sub(&mut self.sub_tlvs, srv6::SUB_CAPABILITIES, &[0, 0]);
    }

    /// Adds the IPv6 TE Router ID, which RFC 7981 section 2 wants beside a
    /// router ID of 0.0.0.0.
    pub fn add_ipv6_router_id(&mut self, id: Ipv6Addr) {
        put_sub(
            &mut self.sub_tlvs,
            srv6::SUB_IPV6_TE_ROUTER_ID,
            &id.octets(),
        );
    }

    /// Whether the router announces the `SRv6` capability.
    #[must_use]
    pub fn srv6(&self) -> bool {
        sub_tlvs(&self.sub_tlvs).any(|(t, v)| t == srv6::SUB_CAPABILITIES && v.len() >= 2)
    }

    /// A TLV 242 with SR-Algorithm only: algorithm 0, no SR-MPLS.
    #[must_use]
    pub fn algorithm_0(router_id: Ipv4Addr) -> Self {
        let mut sub_tlvs = Vec::new();
        put_sub(&mut sub_tlvs, sr::SUB_SR_ALGORITHM, &[0]);
        Self {
            router_id,
            flags: 0,
            sub_tlvs,
        }
    }

    /// A TLV 242 carrying SR-Capabilities (one SRGB) and SR-Algorithm.
    #[must_use]
    pub fn sr(router_id: Ipv4Addr, flags: u8, caps: &SrCapabilities, algorithms: &[u8]) -> Self {
        let mut c = vec![caps.flags];
        for &(base, range) in &caps.srgb {
            c.extend_from_slice(&range.to_be_bytes()[1..]);
            put_sub(&mut c, sr::SUB_SID_LABEL, &SidLabel::Label(base).bytes());
        }
        let mut sub_tlvs = Vec::new();
        put_sub(&mut sub_tlvs, sr::SUB_SR_CAPABILITIES, &c);
        put_sub(&mut sub_tlvs, sr::SUB_SR_ALGORITHM, algorithms);
        Self {
            router_id,
            flags,
            sub_tlvs,
        }
    }

    /// A TLV 242 carrying one flexible algorithm definition (S and D clear,
    /// RFC 9350 section 5.1).
    #[must_use]
    pub fn fad(router_id: Ipv4Addr, f: &Fad) -> Self {
        let mut v = vec![f.algorithm, f.metric_type, f.calc_type, f.priority];
        for (t, words) in [
            (sr::FAD_EXCLUDE, &f.exclude),
            (sr::FAD_INCLUDE_ANY, &f.include_any),
            (sr::FAD_INCLUDE_ALL, &f.include_all),
        ] {
            if !words.is_empty() {
                put_sub(&mut v, t, &flex::words_bytes(words));
            }
        }
        if !f.flags.is_empty() {
            put_sub(&mut v, sr::FAD_FLAGS, &f.flags);
        }
        let mut sub_tlvs = Vec::new();
        put_sub(&mut sub_tlvs, sr::SUB_FAD, &v);
        Self {
            router_id,
            flags: 0,
            sub_tlvs,
        }
    }

    /// The flexible algorithm definitions, one per sub-TLV; the parts of one
    /// split over several are joined by [`merge_fad`]. A malformed one, or
    /// one with a sub-TLV twice (RFC 9350 section 6), is ignored; one with a
    /// sub-TLV this router does not build is `unsupported`.
    #[must_use]
    pub fn fads(&self) -> Vec<Fad> {
        sub_tlvs(&self.sub_tlvs)
            .filter(|(t, _)| *t == sr::SUB_FAD)
            .filter_map(|(_, v)| {
                let &[algorithm, metric_type, calc_type, priority, ref rest @ ..] = v else {
                    return None;
                };
                if algorithm < 128 {
                    return None;
                }
                let mut f = Fad {
                    algorithm,
                    metric_type,
                    calc_type,
                    priority,
                    ..Fad::default()
                };
                let mut seen = [false; 256];
                for (t, v) in sub_tlvs_exact(rest)? {
                    if std::mem::replace(&mut seen[usize::from(t)], true) {
                        return None;
                    }
                    match t {
                        sr::FAD_EXCLUDE => f.exclude = flex::bytes_words(v)?,
                        sr::FAD_INCLUDE_ANY => f.include_any = flex::bytes_words(v)?,
                        sr::FAD_INCLUDE_ALL => f.include_all = flex::bytes_words(v)?,
                        sr::FAD_FLAGS => f.flags = v.to_vec(),
                        _ => f.unsupported = true,
                    }
                }
                Some(f)
            })
            .collect()
    }

    /// The first SR-Capabilities sub-TLV; `None` when absent or malformed.
    /// An SRGB descriptor needs a 3-byte label SID/Label and a range above 0.
    #[must_use]
    pub fn sr_capabilities(&self) -> Option<SrCapabilities> {
        let (_, v) = sub_tlvs(&self.sub_tlvs).find(|(t, _)| *t == sr::SUB_SR_CAPABILITIES)?;
        let (&flags, mut rest) = v.split_first()?;
        let mut srgb = Vec::new();
        while !rest.is_empty() {
            let r = rest.get(..3)?;
            let range = u32::from_be_bytes([0, r[0], r[1], r[2]]);
            let (t, sid) = sub_tlvs(&rest[3..]).next()?;
            let (sr::SUB_SID_LABEL, SidLabel::Label(base)) = (t, SidLabel::from_bytes(sid)?) else {
                return None;
            };
            if range == 0 {
                return None;
            }
            srgb.push((base, range));
            rest = &rest[3 + 2 + sid.len()..];
        }
        Some(SrCapabilities { flags, srgb })
    }

    /// The first SR-Algorithm sub-TLV's list; `None` when absent.
    #[must_use]
    pub fn sr_algorithms(&self) -> Option<Vec<u8>> {
        sub_tlvs(&self.sub_tlvs)
            .find(|(t, _)| *t == sr::SUB_SR_ALGORITHM)
            .map(|(_, v)| v.to_vec())
    }
}

/// Joins a later part of a split definition to `into` (RFC 9350 sections 5.1
/// and 6): the first occurrence of the fixed part and of each sub-TLV counts.
pub fn merge_fad(into: &mut Fad, part: Fad) {
    let fill = |a: &mut Vec<u32>, b| {
        if a.is_empty() {
            *a = b;
        }
    };
    fill(&mut into.exclude, part.exclude);
    fill(&mut into.include_any, part.include_any);
    fill(&mut into.include_all, part.include_all);
    if into.flags.is_empty() {
        into.flags = part.flags;
    }
    into.unsupported |= part.unsupported;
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
    /// TLV 10: authentication.
    Authentication(AuthTlv),
    /// TLV 22: extended IS reachability.
    ExtendedIsReach(Vec<IsReach>),
    /// TLV 27: `SRv6` locators (MT ID, entries).
    Srv6Locator(u16, Vec<Srv6Loc>),
    /// TLV 148: BFD-Enabled `(MT ID, NLPID)` pairs.
    BfdEnabled(Vec<(u16, u8)>),
    /// TLV 211: restart.
    Restart(RestartTlv),
    /// TLV 222: MT IS reachability (MT ID, entries as TLV 22).
    MtIsReach(u16, Vec<IsReach>),
    /// TLV 229: multi-topology membership.
    MultiTopology(Vec<MtEntry>),
    /// TLV 235: MT IPv4 reachability (MT ID, entries as TLV 135).
    MtIpReach(u16, Vec<IpReach4>),
    /// TLV 237: MT IPv6 reachability (MT ID, entries as TLV 236).
    MtIpv6Reach(u16, Vec<IpReach6>),
    /// TLV 242: router capability.
    RouterCapability(RouterCap),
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

/// Splits the 2-byte MT membership (RFC 5120: 4 reserved bits, 12-bit MT ID)
/// off an MT TLV value.
fn mt_split(v: &[u8]) -> Option<(u16, &[u8])> {
    let m = v.get(..2)?;
    Some((u16::from_be_bytes([m[0], m[1]]) & MT_ID_MASK, &v[2..]))
}

/// TLV 22 entries (RFC 5305 section 3), also the body of TLV 222.
fn decode_is_reach(v: &[u8]) -> Option<Vec<IsReach>> {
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
    Some(out)
}

/// TLV 135 entries (RFC 5305 section 4), also the body of TLV 235.
fn decode_ip_reach4(v: &[u8]) -> Option<Vec<IpReach4>> {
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
    Some(out)
}

/// TLV 236 entries (RFC 5308 section 2), also the body of TLV 237.
fn decode_ip_reach6(v: &[u8]) -> Option<Vec<IpReach6>> {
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
    Some(out)
}

/// TLV 27 entries (RFC 9352 section 7.1).
fn decode_srv6_locators(v: &[u8]) -> Option<Vec<Srv6Loc>> {
    let mut r = Reader { b: v, at: 0 };
    let mut out = Vec::new();
    while r.at < v.len() {
        let metric = r.u32().ok()?;
        let (flags, algorithm) = (r.u8().ok()?, r.u8().ok()?);
        let len = r.u8().ok()?;
        if !(1..=128).contains(&len) {
            return None;
        }
        let pb = r.take(prefix_bytes(len)).ok()?;
        let mut o = [0u8; 16];
        o[..pb.len()].copy_from_slice(pb);
        let sl = usize::from(r.u8().ok()?);
        out.push(Srv6Loc {
            metric,
            flags,
            algorithm,
            prefix: Ipv6Net::new(Ipv6Addr::from(o), len).ok()?.trunc(),
            sub_tlvs: r.take(sl).ok()?.to_vec(),
        });
    }
    Some(out)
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
        tlv_type::AUTHENTICATION => Tlv::Authentication(AuthTlv::decode(v)?),
        tlv_type::EXTENDED_IS_REACH => Tlv::ExtendedIsReach(decode_is_reach(v)?),
        tlv_type::MT_IS_REACH => {
            let (mt, rest) = mt_split(v)?;
            Tlv::MtIsReach(mt, decode_is_reach(rest)?)
        }
        // A malformed one is not worth the whole LSP (RFC 8918 section 3.2).
        tlv_type::SRV6_LOCATOR => {
            match mt_split(v).and_then(|(mt, r)| Some((mt, decode_srv6_locators(r)?))) {
                Some((mt, l)) => Tlv::Srv6Locator(mt, l),
                None => Tlv::Unknown {
                    ty,
                    data: v.to_vec(),
                },
            }
        }
        tlv_type::MT_IP_REACH => {
            let (mt, rest) = mt_split(v)?;
            Tlv::MtIpReach(mt, decode_ip_reach4(rest)?)
        }
        tlv_type::MT_IPV6_REACH => {
            let (mt, rest) = mt_split(v)?;
            Tlv::MtIpv6Reach(mt, decode_ip_reach6(rest)?)
        }
        tlv_type::MULTI_TOPOLOGY => {
            if !v.len().is_multiple_of(2) {
                return None;
            }
            Tlv::MultiTopology(
                v.as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| MtEntry {
                        mt_id: u16::from_be_bytes(*c) & MT_ID_MASK,
                        overload: c[0] & 0x80 != 0,
                        attached: c[0] & 0x40 != 0,
                    })
                    .collect(),
            )
        }
        tlv_type::BFD_ENABLED => {
            if !v.len().is_multiple_of(3) {
                return None;
            }
            Tlv::BfdEnabled(
                v.as_chunks::<3>()
                    .0
                    .iter()
                    .map(|c| (u16::from_be_bytes([c[0], c[1]]) & MT_ID_MASK, c[2]))
                    .collect(),
            )
        }
        tlv_type::RESTART => {
            // RFC 8706 section 3.2: 1, 3 or 3 + ID length bytes.
            let mut r = Reader { b: v, at: 0 };
            let flags = r.u8().ok()?;
            let (remaining_time, neighbor) = match v.len() {
                1 => (None, None),
                3 => (Some(r.u16().ok()?), None),
                n if n == 3 + ID_LEN => (Some(r.u16().ok()?), Some(r.system_id().ok()?)),
                _ => return None,
            };
            Tlv::Restart(RestartTlv {
                flags,
                remaining_time,
                neighbor,
            })
        }
        tlv_type::ROUTER_CAPABILITY => {
            // RFC 7981 section 2: router ID, flags, sub-TLVs (5 to 255 bytes).
            if v.len() < 5 {
                return None;
            }
            Tlv::RouterCapability(RouterCap {
                router_id: Ipv4Addr::new(v[0], v[1], v[2], v[3]),
                flags: v[4],
                sub_tlvs: v[5..].to_vec(),
            })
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
        tlv_type::EXTENDED_IP_REACH => Tlv::ExtendedIpReach(decode_ip_reach4(v)?),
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
        tlv_type::IPV6_REACH => Tlv::Ipv6Reach(decode_ip_reach6(v)?),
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
    put_list_hdr(out, ty, &[], items);
}

/// [`put_list`] where every TLV starts with `hdr` (the MT ID of RFC 5120).
/// An empty list still writes one TLV when `hdr` is not empty.
fn put_list_hdr(out: &mut Vec<u8>, ty: u8, hdr: &[u8], items: impl Iterator<Item = Vec<u8>>) {
    let mut cur: Vec<u8> = hdr.to_vec();
    for it in items {
        if cur.len() > hdr.len() && cur.len() + it.len() > 255 {
            put_tlv(out, ty, &cur);
            cur.truncate(hdr.len());
        }
        cur.extend_from_slice(&it);
    }
    if !cur.is_empty() {
        put_tlv(out, ty, &cur);
    }
}

fn enc_is_reach(x: &IsReach) -> Vec<u8> {
    let mut v = x.neighbor.system_id.0.to_vec();
    v.push(x.neighbor.pseudonode);
    v.extend_from_slice(&x.metric.to_be_bytes()[1..]);
    v.push(u8::try_from(x.sub_tlvs.len()).unwrap_or(0));
    v.extend_from_slice(&x.sub_tlvs);
    v
}

fn enc_ip_reach4(x: &IpReach4) -> Vec<u8> {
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
}

fn enc_ip_reach6(x: &IpReach6) -> Vec<u8> {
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
}

fn enc_srv6_loc(x: &Srv6Loc) -> Vec<u8> {
    let len = x.prefix.prefix_len();
    let mut v = x.metric.to_be_bytes().to_vec();
    v.extend_from_slice(&[x.flags, x.algorithm, len]);
    v.extend_from_slice(&x.prefix.network().octets()[..prefix_bytes(len)]);
    v.push(u8::try_from(x.sub_tlvs.len()).unwrap_or(0));
    v.extend_from_slice(&x.sub_tlvs);
    v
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
        Tlv::Authentication(a) => put_tlv(out, tlv_type::AUTHENTICATION, &a.value()),
        Tlv::ExtendedIsReach(n) => {
            put_list(out, tlv_type::EXTENDED_IS_REACH, n.iter().map(enc_is_reach));
        }
        Tlv::MtIsReach(mt, n) => put_list_hdr(
            out,
            tlv_type::MT_IS_REACH,
            &(mt & MT_ID_MASK).to_be_bytes(),
            n.iter().map(enc_is_reach),
        ),
        Tlv::Srv6Locator(mt, l) => put_list_hdr(
            out,
            tlv_type::SRV6_LOCATOR,
            &(mt & MT_ID_MASK).to_be_bytes(),
            l.iter().map(enc_srv6_loc),
        ),
        Tlv::MtIpReach(mt, p) => put_list_hdr(
            out,
            tlv_type::MT_IP_REACH,
            &(mt & MT_ID_MASK).to_be_bytes(),
            p.iter().map(enc_ip_reach4),
        ),
        Tlv::MtIpv6Reach(mt, p) => put_list_hdr(
            out,
            tlv_type::MT_IPV6_REACH,
            &(mt & MT_ID_MASK).to_be_bytes(),
            p.iter().map(enc_ip_reach6),
        ),
        Tlv::MultiTopology(m) => put_list(
            out,
            tlv_type::MULTI_TOPOLOGY,
            m.iter().map(|e| {
                let mut w = e.mt_id & MT_ID_MASK;
                if e.overload {
                    w |= 0x8000;
                }
                if e.attached {
                    w |= 0x4000;
                }
                w.to_be_bytes().to_vec()
            }),
        ),
        Tlv::BfdEnabled(b) => put_list(
            out,
            tlv_type::BFD_ENABLED,
            b.iter().map(|(mt, nlpid)| {
                let mut v = (mt & MT_ID_MASK).to_be_bytes().to_vec();
                v.push(*nlpid);
                v
            }),
        ),
        Tlv::Restart(r) => {
            let mut v = vec![r.flags];
            if let Some(t) = r.remaining_time {
                v.extend_from_slice(&t.to_be_bytes());
                if let Some(n) = r.neighbor {
                    v.extend_from_slice(&n.0);
                }
            }
            put_tlv(out, tlv_type::RESTART, &v);
        }
        Tlv::RouterCapability(c) => {
            let mut v = c.router_id.octets().to_vec();
            v.push(c.flags);
            v.extend_from_slice(&c.sub_tlvs[..c.sub_tlvs.len().min(250)]);
            put_tlv(out, tlv_type::ROUTER_CAPABILITY, &v);
        }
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
            p.iter().map(enc_ip_reach4),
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
        Tlv::Ipv6Reach(p) => put_list(out, tlv_type::IPV6_REACH, p.iter().map(enc_ip_reach6)),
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

    fn srv6_sid(sid: &str) -> Srv6Sid {
        Srv6Sid {
            sid: sid.parse().unwrap(),
            block_len: 32,
            node_len: 16,
            function_len: 0,
            argument_len: 80,
            behavior: 43,
        }
    }

    /// The bytes of RFC 9352 sections 2, 7.1, 7.2, 8.1, 8.2 and 9.
    #[test]
    fn srv6_tlvs_have_the_bytes_of_rfc_9352() {
        let un = srv6_sid("fc00:0:a::");
        let octets = un.sid.octets();
        let structure = [6, 1, 4, 32, 16, 0, 80];
        let end = [&[5, 26, 0, 0, 43][..], &octets, &structure].concat();
        assert_eq!(encode_end_sid(&un), end);
        let l = Srv6Loc {
            metric: 10,
            flags: 0,
            algorithm: 0,
            prefix: "fc00:0:a::/48".parse().unwrap(),
            sub_tlvs: end.clone(),
        };
        let head = [
            27, 44, 0, 2, 0, 0, 0, 10, 0, 0, 48, 0xfc, 0, 0, 0, 0, 10, 28,
        ];
        assert_eq!(
            tlv_bytes(&Tlv::Srv6Locator(MT_IPV6, vec![l.clone()])),
            [&head[..], &end].concat()
        );
        assert_eq!(end_sids(&l), [un]);
        let foreign = Srv6Loc {
            prefix: "fc00:0:b::/48".parse().unwrap(),
            ..l
        };
        assert_eq!(end_sids(&foreign), [], "outside its locator");

        let x = EndX {
            neighbor: None,
            algorithm: 128,
            sid: un,
        };
        let tail = [&[0, 128, 0, 0, 43][..], &octets, &structure].concat();
        assert_eq!(x.encode(), [&[43, 28][..], &tail].concat());
        let lan = EndX {
            neighbor: Some(sid(7)),
            ..x
        };
        assert_eq!(
            lan.encode(),
            [&[44, 34, 0, 0, 0, 0, 0, 7][..], &tail].concat()
        );
        let both = [&[250, 1, 0][..], &x.encode(), &lan.encode()].concat();
        assert_eq!(end_xs(&both), [x, lan]);

        let mut cap = RouterCap::algorithm_0(Ipv4Addr::UNSPECIFIED);
        assert!(!cap.srv6());
        cap.add_srv6();
        cap.add_ipv6_router_id(un.sid);
        let want = [&[19, 1, 0, 25, 2, 0, 0, 12, 16][..], &octets].concat();
        assert_eq!(cap.sub_tlvs, want);
        assert!(cap.srv6());
    }

    /// RFC 9352 section 9: a structure over 128 bits or of another length does
    /// not count, two of them make the SID not count; no length is trusted.
    #[test]
    fn bad_srv6_tlvs_are_ignored_without_the_lsp() {
        let octets = [0xfc; 16];
        let end_x = |tail: &[u8]| {
            let v = [&[0, 0, 0, 0, 5][..], &octets, tail].concat();
            let mut out = vec![43, u8::try_from(v.len()).unwrap()];
            out.extend(v);
            end_xs(&out).first().map(|x| x.sid.structure())
        };
        assert_eq!(end_x(&[0]), Some([0; 4]));
        assert_eq!(end_x(&[6, 1, 4, 64, 64, 1, 0]), Some([0; 4]));
        assert_eq!(end_x(&[5, 1, 3, 32, 16, 16]), Some([0; 4]));
        let two = [12, 1, 4, 32, 16, 16, 0, 1, 4, 32, 16, 16, 0];
        assert_eq!(end_x(&two), None);
        assert_eq!(end_x(&[]), None);
        assert_eq!(end_x(&[9, 1]), None);
        assert_eq!(end_xs(&[44, 3, 0, 0, 0]), []);
        for v in [
            vec![0],                                     // no MT ID
            vec![0, 0, 0, 0],                            // short metric
            vec![0, 0, 0, 0, 0, 1, 0, 0, 0],             // length 0
            vec![0, 0, 0, 0, 0, 1, 0, 0, 129],           // length 129
            vec![0, 0, 0, 0, 0, 1, 0, 0, 16, 0xfc],      // short prefix
            vec![0, 0, 0, 0, 0, 1, 0, 0, 8, 0xfc, 9, 0], // short sub-TLVs
        ] {
            let mut b = vec![27, u8::try_from(v.len()).unwrap()];
            b.extend_from_slice(&v);
            let got = decode_tlvs(&b).unwrap();
            assert_eq!(got, [Tlv::Unknown { ty: 27, data: v }]);
        }
    }

    #[allow(clippy::too_many_lines, reason = "one entry per TLV")]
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
            Tlv::Authentication(AuthTlv::Other {
                auth_type: 1,
                data: vec![b'p'],
            }),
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
            Tlv::Authentication(AuthTlv::HmacMd5([7; 16])),
            Tlv::Authentication(AuthTlv::Crypto {
                key_id: 0x0102,
                digest: vec![9; 32],
            }),
            Tlv::BfdEnabled(vec![(0, NLPID_IPV4), (MT_IPV6, NLPID_IPV6)]),
            Tlv::Restart(RestartTlv {
                flags: restart_flag::RA,
                remaining_time: Some(40),
                neighbor: Some(sid(8)),
            }),
            Tlv::Restart(RestartTlv {
                flags: restart_flag::RR,
                remaining_time: None,
                neighbor: None,
            }),
            Tlv::Restart(RestartTlv {
                flags: restart_flag::PR,
                remaining_time: Some(60),
                neighbor: None,
            }),
            Tlv::MultiTopology(vec![
                MtEntry {
                    mt_id: 0,
                    overload: false,
                    attached: false,
                },
                MtEntry {
                    mt_id: MT_IPV6,
                    overload: true,
                    attached: true,
                },
            ]),
            Tlv::MtIsReach(
                MT_IPV6,
                vec![IsReach {
                    neighbor: LanId {
                        system_id: sid(2),
                        pseudonode: 0,
                    },
                    metric: 10,
                    sub_tlvs: AdjSid {
                        flags: sr::ADJ_F,
                        weight: 0,
                        neighbor: None,
                        sid: SidLabel::Label(24000),
                    }
                    .encode(),
                }],
            ),
            Tlv::MtIpReach(
                4095,
                vec![IpReach4 {
                    metric: 1,
                    up_down: false,
                    prefix: "10.0.0.1/32".parse().unwrap(),
                    sub_tlvs: vec![],
                }],
            ),
            Tlv::MtIpv6Reach(
                MT_IPV6,
                vec![IpReach6 {
                    metric: 7,
                    up_down: true,
                    external: false,
                    prefix: "2001:db8::1/128".parse().unwrap(),
                    sub_tlvs: PrefixSid {
                        flags: sr::PREFIX_N,
                        algorithm: 0,
                        sid: SidLabel::Index(5),
                    }
                    .encode(),
                }],
            ),
            Tlv::Srv6Locator(
                MT_IPV6,
                vec![Srv6Loc {
                    metric: 10,
                    flags: srv6::LOC_D,
                    algorithm: 128,
                    prefix: "fc00:0:a::/48".parse().unwrap(),
                    sub_tlvs: encode_end_sid(&srv6_sid("fc00:0:a::")),
                }],
            ),
            Tlv::RouterCapability(RouterCap::sr(
                "1.1.1.1".parse().unwrap(),
                0,
                &SrCapabilities {
                    flags: sr::CAP_I | sr::CAP_V,
                    srgb: vec![(16000, 8000)],
                },
                &[0],
            )),
        ]
    }

    fn tlv_bytes(t: &Tlv) -> Vec<u8> {
        let mut out = Vec::new();
        encode_tlv(&mut out, t);
        out
    }

    #[test]
    fn authentication_tlv_forms() {
        // RFC 5304: type 54, length 17.
        let md5 = tlv_bytes(&Tlv::Authentication(AuthTlv::HmacMd5([1; 16])));
        assert_eq!(&md5[..3], &[10, 17, 54]);
        // RFC 5310: type 3, key id, digest; length 35 for SHA-256.
        let sha = tlv_bytes(&Tlv::Authentication(AuthTlv::Crypto {
            key_id: 7,
            digest: vec![0; 32],
        }));
        assert_eq!(&sha[..5], &[10, 35, 3, 0, 7]);
        // A type 54 of the wrong length, a type 3 without a key id and the
        // cleartext type stay raw; an empty value is malformed.
        for (v, want) in [
            (
                vec![54u8, 1, 2],
                AuthTlv::Other {
                    auth_type: 54,
                    data: vec![1, 2],
                },
            ),
            (
                vec![3, 1],
                AuthTlv::Other {
                    auth_type: 3,
                    data: vec![1],
                },
            ),
            (
                vec![1, b'x'],
                AuthTlv::Other {
                    auth_type: 1,
                    data: vec![b'x'],
                },
            ),
        ] {
            let mut t = vec![10, u8::try_from(v.len()).unwrap()];
            t.extend_from_slice(&v);
            assert_eq!(decode_tlvs(&t).unwrap(), vec![Tlv::Authentication(want)]);
        }
        assert_eq!(decode_tlvs(&[10, 0]), Err(DecodeError::Tlv(10)));
    }

    #[test]
    fn restart_tlv_lengths_and_flag_rules() {
        use restart_flag::{PA, PR, RA, RR, SA};
        for (v, ok) in [
            (vec![1u8], true),
            (vec![2, 0, 30], true),
            (vec![2, 0, 30, 0, 0, 0, 0, 0, 9], true),
            (vec![], false),
            (vec![2, 0], false),
            (vec![2, 0, 30, 0], false),
        ] {
            let mut t = vec![tlv_type::RESTART, u8::try_from(v.len()).unwrap()];
            t.extend_from_slice(&v);
            assert_eq!(decode_tlvs(&t).is_ok(), ok, "{v:?}");
        }
        // RFC 8706 section 3.2: one flag, or exactly RR and SA.
        let valid = |flags| {
            RestartTlv {
                flags,
                remaining_time: None,
                neighbor: None,
            }
            .valid_combination()
        };
        for f in [0, RR, RA, SA, PR, PA, RR | SA, 0xe0 | RA] {
            assert!(valid(f), "{f:#x}");
        }
        for f in [
            RR | RA,
            RA | SA,
            RR | PR,
            PR | PA,
            RA | PA,
            RR | SA | RA,
            0x1f,
        ] {
            assert!(!valid(f), "{f:#x}");
        }
        let t = RestartTlv {
            flags: RR | SA,
            remaining_time: None,
            neighbor: None,
        };
        assert!(t.has(SA) && !t.has(RA));
    }

    #[test]
    fn mt_and_bfd_tlvs_mask_reserved_bits() {
        // TLV 229 with reserved bits set: only O, A and the MT ID survive.
        let t = decode_tlvs(&[229, 4, 0x00, 0x00, 0xf0, 0x02]).unwrap();
        assert_eq!(
            t,
            vec![Tlv::MultiTopology(vec![
                MtEntry {
                    mt_id: 0,
                    overload: false,
                    attached: false
                },
                MtEntry {
                    mt_id: 2,
                    overload: true,
                    attached: true
                },
            ])]
        );
        assert_eq!(decode_tlvs(&[229, 3, 0, 0, 0]), Err(DecodeError::Tlv(229)));
        // TLV 148 (RFC 6213): 3-byte MTID/NLPID entries.
        assert_eq!(
            decode_tlvs(&[148, 3, 0xf0, 0x00, 0xcc]).unwrap(),
            vec![Tlv::BfdEnabled(vec![(0, 0xcc)])]
        );
        assert_eq!(decode_tlvs(&[148, 2, 0, 0]), Err(DecodeError::Tlv(148)));
        // MT reachability needs its 2-byte MT ID.
        for ty in [222u8, 235, 237] {
            assert_eq!(decode_tlvs(&[ty, 1, 0]), Err(DecodeError::Tlv(ty)));
            assert!(decode_tlvs(&[ty, 2, 0, 2]).is_ok(), "{ty}");
        }
        // An empty MT list still encodes its MT ID.
        assert_eq!(tlv_bytes(&Tlv::MtIsReach(2, vec![])), vec![222, 2, 0, 2]);
    }

    #[test]
    fn mt_reach_lists_split_with_the_mt_id_in_every_tlv() {
        let n: Vec<IsReach> = (0..40u8)
            .map(|i| IsReach {
                neighbor: LanId {
                    system_id: sid(i),
                    pseudonode: 0,
                },
                metric: 10,
                sub_tlvs: vec![],
            })
            .collect();
        let out = tlv_bytes(&Tlv::MtIsReach(MT_IPV6, n.clone()));
        let back = decode_tlvs(&out).unwrap();
        assert!(back.len() >= 2);
        let mut flat = Vec::new();
        for t in back {
            let Tlv::MtIsReach(MT_IPV6, e) = t else {
                panic!("{t:?}")
            };
            flat.extend(e);
        }
        assert_eq!(flat, n);
    }

    #[test]
    fn router_capability_and_sr_capabilities() {
        assert_eq!(
            decode_tlvs(&[242, 4, 1, 1, 1, 1]),
            Err(DecodeError::Tlv(242))
        );
        let caps = SrCapabilities {
            flags: sr::CAP_I,
            srgb: vec![(16000, 8000), (100_000, 10)],
        };
        let c = RouterCap::sr("1.1.1.1".parse().unwrap(), cap_flag::S, &caps, &[0, 1]);
        let Tlv::RouterCapability(back) =
            decode_tlvs(&tlv_bytes(&Tlv::RouterCapability(c.clone()))).unwrap()[0].clone()
        else {
            panic!()
        };
        assert_eq!(back, c);
        assert_eq!(back.sr_capabilities(), Some(caps));
        assert_eq!(back.sr_algorithms(), Some(vec![0, 1]));
        // RFC 8667 section 3.1 layout: type 2, length 9, flags I|V, range
        // 8000, SID/Label type 1 length 3 label 16000; then an SR Local
        // Block and an SRMS Preference, both ignored.
        let raw = RouterCap {
            router_id: Ipv4Addr::LOCALHOST,
            flags: 0,
            sub_tlvs: vec![
                2, 9, 0xc0, 0x00, 0x1f, 0x40, 1, 3, 0x00, 0x3e, 0x80, // SR-Cap
                22, 9, 0, 0, 0, 0x10, 1, 3, 0, 0x3a, 0x98, // SRLB
                24, 1, 5, // SRMS Preference
            ],
        };
        assert_eq!(
            raw.sr_capabilities(),
            Some(SrCapabilities {
                flags: 0xc0,
                srgb: vec![(16000, 8000)]
            })
        );
        assert_eq!(raw.sr_algorithms(), None);
        // Malformed SR-Capabilities: index form, zero range, cut short, a
        // different sub-TLV in the descriptor, a truncated SID/Label.
        for sub in [
            vec![2u8, 10, 0, 0, 0, 1, 1, 4, 0, 0, 0, 1],
            vec![2, 9, 0, 0, 0, 0, 1, 3, 0, 0x3e, 0x80],
            vec![2, 3, 0, 0, 0],
            vec![2, 9, 0, 0, 0, 1, 7, 3, 0, 0x3e, 0x80],
            vec![2, 6, 0, 0, 0, 1, 1, 3],
        ] {
            let c = RouterCap {
                router_id: Ipv4Addr::LOCALHOST,
                flags: 0,
                sub_tlvs: sub.clone(),
            };
            assert_eq!(c.sr_capabilities(), None, "{sub:?}");
        }
    }

    #[test]
    fn prefix_sid_v_l_rules() {
        let idx = PrefixSid {
            flags: sr::PREFIX_N | sr::PREFIX_P,
            algorithm: 0,
            sid: SidLabel::Index(100),
        };
        let lbl = PrefixSid {
            flags: sr::PREFIX_E,
            algorithm: 0,
            sid: SidLabel::Label(0x12_3456),
        };
        // The builder sets V/L from the SID form; a label keeps 20 bits.
        assert_eq!(idx.encode(), vec![3, 6, 0x60, 0, 0, 0, 0, 100]);
        assert_eq!(lbl.encode(), vec![3, 5, 0x1c, 0, 0x02, 0x34, 0x56]);
        let mut sub = idx.encode();
        sub.extend_from_slice(&[99, 1, 0]); // another sub-TLV
        sub.extend(lbl.encode());
        assert_eq!(
            prefix_sids(&sub),
            vec![
                idx,
                PrefixSid {
                    flags: 0x1c,
                    sid: SidLabel::Label(0x2_3456),
                    ..lbl
                }
            ]
        );
        // V=1,L=0 / V=0,L=1 / an index of 3 bytes / a label of 4 bytes /
        // too short / truncated: all ignored.
        for bad in [
            vec![3u8, 5, 0x08, 0, 0, 0, 1],
            vec![3, 6, 0x04, 0, 0, 0, 0, 1],
            vec![3, 5, 0x00, 0, 0, 0, 1],
            vec![3, 6, 0x0c, 0, 0, 0, 0, 1],
            vec![3, 1, 0],
            vec![3, 9, 0],
        ] {
            assert!(prefix_sids(&bad).is_empty(), "{bad:?}");
        }
    }

    #[test]
    fn adj_sid_and_lan_adj_sid() {
        let p2p = AdjSid {
            flags: sr::ADJ_F | sr::ADJ_B,
            weight: 1,
            neighbor: None,
            sid: SidLabel::Label(24001),
        };
        let lan = AdjSid {
            flags: 0,
            weight: 0,
            neighbor: Some(sid(4)),
            sid: SidLabel::Label(24002),
        };
        let p = p2p.encode();
        assert_eq!(&p[..4], &[31, 5, 0xf0, 1]);
        let l = lan.encode();
        assert_eq!(&l[..2], &[32, 11]);
        let mut sub = p;
        sub.extend(l);
        sub.extend(
            PrefixSid {
                flags: 0,
                algorithm: 0,
                sid: SidLabel::Index(1),
            }
            .encode(),
        );
        let got = adj_sids(&sub);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].sid, SidLabel::Label(24001));
        assert_eq!(
            (got[1].neighbor, got[1].sid),
            (Some(sid(4)), SidLabel::Label(24002))
        );
        // Index form with V/L clear is valid; a bad V/L, a short LAN-Adj-SID
        // and a value cut short are ignored.
        let idx = AdjSid {
            flags: 0,
            weight: 0,
            neighbor: None,
            sid: SidLabel::Index(3),
        };
        assert_eq!(adj_sids(&idx.encode()), vec![idx]);
        for bad in [
            &[31u8, 5, 0x20, 0, 0, 0, 1][..],
            &[32, 5, 0x30, 0, 0, 0, 1],
            &[31, 1, 0x30],
        ] {
            assert_eq!(adj_sids(bad), vec![], "{bad:?}");
        }
    }

    /// RFC 8919 section 4.2: what a flexible algorithm reads of a link.
    #[test]
    fn link_attributes_round_trip_and_follow_the_asla_rules() {
        let a = LinkAttrs {
            admin_groups: vec![0b1010],
            te_metric: Some(0x01_0203),
            delay: Some((500, 500)),
        };
        let wire = encode_link_attrs(&a);
        assert_eq!(
            wire,
            [
                16, 24, 1, 0, 0x10, 14, 4, 0, 0, 0, 0b1010, 18, 3, 1, 2, 3, 34, 8, 0, 0, 1, 0xf4,
                0, 0, 1, 0xf4
            ]
        );
        assert_eq!(link_attrs(&wire), a);
        assert_eq!(encode_link_attrs(&LinkAttrs::default()), Vec::<u8>::new());

        let te = |m: u8| [18u8, 3, 0, 0, m];
        let asla = |head: &[u8], attrs: &[u8]| {
            let mut v = Vec::new();
            put_sub(&mut v, 16, &[head, attrs].concat());
            v
        };
        let x: &[u8] = &[1, 0, 0x10];
        let got = |parts: &[Vec<u8>]| link_attrs(&parts.concat()).te_metric;
        // Legacy sub-TLVs alone say nothing, nor does another application.
        assert_eq!(got(&[te(1).to_vec()]), None);
        assert_eq!(got(&[asla(&[1, 0, 0x80], &te(1))]), None);
        // The first advertisement counts.
        assert_eq!(got(&[asla(x, &te(1)), asla(x, &te(2))]), Some(1));
        // Empty masks: any application, unless one names ours.
        assert_eq!(got(&[asla(&[0, 0], &te(3))]), Some(3));
        assert_eq!(got(&[asla(&[0, 0], &te(3)), asla(x, &te(4))]), Some(4));
        assert_eq!(got(&[asla(&[0, 1, 0xff], &te(3))]), None);
        // The L flag, on one of them: the legacy values, not the ASLA's.
        let l = asla(&[0x81, 0, 0x10], &te(5));
        assert_eq!(got(&[te(9).to_vec(), l.clone()]), Some(9));
        assert_eq!(got(&[asla(x, &te(1)), l.clone(), te(9).to_vec()]), Some(9));
        assert_eq!(got(&[l]), None);
        // A mask longer than 8 octets, or than the sub-TLV: ignored.
        assert_eq!(
            got(&[asla(&[9, 0, 0x10, 0, 0, 0, 0, 0, 0, 0, 0], &te(1))]),
            None
        );
        assert_eq!(
            got(&[asla(&[0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 0], &te(1))]),
            None
        );
        assert_eq!(got(&[vec![16, 3, 8, 0, 0x10]]), None);
        // A longer mask that fits is read.
        assert_eq!(got(&[asla(&[2, 1, 0x10, 0, 0xff], &te(7))]), Some(7));
        // The plain group is the first word of the extended one, and wins;
        // the A bit of the delay is ignored.
        let groups = [3u8, 4, 0, 0, 0, 1, 14, 8, 0, 0, 0, 2, 0, 0, 0, 4];
        let delay = [34u8, 8, 0x80, 0, 0, 9, 0, 0, 0, 9];
        let got = link_attrs(&asla(x, &[&groups[..], &delay].concat()));
        assert_eq!(got.admin_groups, [1, 4]);
        assert_eq!(got.delay, Some((9, 9)));
        // Bad lengths of each attribute.
        let bad = [
            3u8, 3, 0, 0, 1, 14, 2, 0, 1, 18, 4, 0, 0, 0, 1, 34, 4, 0, 0, 0, 1,
        ];
        assert!(link_attrs(&asla(x, &bad)).is_empty());
    }

    /// RFC 9350 sections 5.1 and 6.
    #[test]
    fn flexible_algorithm_definitions() {
        let f = Fad {
            algorithm: 128,
            metric_type: 1,
            calc_type: 0,
            priority: 200,
            exclude: vec![2],
            include_any: vec![4],
            include_all: vec![8],
            flags: vec![0],
            unsupported: false,
        };
        let c = RouterCap::fad("192.0.2.1".parse().unwrap(), &f);
        assert_eq!(c.flags, 0, "S and D clear");
        assert_eq!(c.sub_tlvs[..12], [26, 25, 128, 1, 0, 200, 1, 4, 0, 0, 0, 2]);
        assert_eq!(c.fads(), std::slice::from_ref(&f));
        let read = |sub: &[u8]| {
            let mut sub_tlvs = Vec::new();
            put_sub(&mut sub_tlvs, 26, sub);
            RouterCap {
                sub_tlvs,
                ..c.clone()
            }
            .fads()
        };
        // Exclude SRLG and an unknown sub-TLV: kept, but not usable.
        for t in [5u8, 99] {
            let got = read(&[128, 0, 0, 1, t, 4, 0, 0, 0, 1]);
            assert!(got[0].unsupported && !got[0].supported(), "{t}");
        }
        // Too short, a number below 128, a group list that is no word, a
        // sub-TLV cut short, a sub-TLV twice.
        for bad in [
            &[128u8, 0, 0][..],
            &[127, 0, 0, 1],
            &[128, 0, 0, 1, 1, 3, 0, 0, 1],
            &[128, 0, 0, 1, 1, 0],
            &[128, 0, 0, 1, 1, 9, 0],
            &[128, 0, 0, 1, 7],
            &[128, 0, 0, 1, 2, 4, 0, 0, 0, 1, 2, 4, 0, 0, 0, 2],
        ] {
            assert_eq!(read(bad), vec![], "{bad:?}");
        }
        // A split definition: the first of everything counts.
        let mut first = Fad {
            include_any: vec![],
            flags: vec![],
            ..f.clone()
        };
        let second = Fad {
            metric_type: 0,
            priority: 1,
            exclude: vec![1],
            flags: vec![0x40],
            unsupported: true,
            ..f.clone()
        };
        merge_fad(&mut first, second);
        assert_eq!(
            first,
            Fad {
                flags: vec![0x40],
                unsupported: true,
                ..f
            }
        );
    }

    #[test]
    fn sr_sub_tlv_parsers_never_panic_on_garbage() {
        let mut base = PrefixSid {
            flags: 0,
            algorithm: 0,
            sid: SidLabel::Index(1),
        }
        .encode();
        base.extend(
            AdjSid {
                flags: 0,
                weight: 0,
                neighbor: Some(sid(1)),
                sid: SidLabel::Label(16),
            }
            .encode(),
        );
        let cap = RouterCap::sr(
            Ipv4Addr::LOCALHOST,
            0,
            &SrCapabilities {
                flags: 0,
                srgb: vec![(16, 8)],
            },
            &[0],
        )
        .sub_tlvs;
        for b in [base, cap] {
            for n in 0..=b.len() {
                for v in [0u8, 1, 0x7f, 0xff] {
                    let mut m = b[..n].to_vec();
                    if let Some(x) = m.last_mut() {
                        *x = v;
                    }
                    let _ = prefix_sids(&m);
                    let _ = link_attrs(&m);
                    let _ = RouterCap {
                        router_id: Ipv4Addr::LOCALHOST,
                        flags: 0,
                        sub_tlvs: m.clone(),
                    }
                    .fads();
                    let _ = adj_sids(&m);
                    let c = RouterCap {
                        router_id: Ipv4Addr::LOCALHOST,
                        flags: 0,
                        sub_tlvs: m,
                    };
                    let _ = c.sr_capabilities();
                    let _ = c.sr_algorithms();
                }
            }
        }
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
        let lsp = Lsp {
            level: IsisLevel::L2,
            remaining_lifetime: 1200,
            lsp_id: LspId::default(),
            sequence: 1,
            checksum: 0,
            flags: 3,
            tlvs: all_tlvs(),
        }
        .encode();
        for base in [base, lsp] {
            garble(&base);
        }
    }

    fn garble(base: &[u8]) {
        for n in 0..base.len() {
            let _ = decode(&base[..n]);
            for v in [0u8, 1, 0x7f, 0xff] {
                let mut m = base.to_vec();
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
