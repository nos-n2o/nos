//! RFC 7432 / RFC 9136 EVPN NLRI (AFI 25, SAFI 70): the five route types'
//! wire format. Pure encode/decode — no I/O, no RIB state.
//!
//! Every NLRI on the wire is `route_type(1) length(1) body(length)`. Route
//! types this crate doesn't know are kept verbatim as [`EvpnNlri::Unknown`]
//! so they can still be stored, shown and withdrawn.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;

use crate::message::WireError;

pub const ROUTE_ETHERNET_AD: u8 = 1;
pub const ROUTE_MAC_IP: u8 = 2;
pub const ROUTE_INCLUSIVE_MULTICAST: u8 = 3;
pub const ROUTE_ETHERNET_SEGMENT: u8 = 4;
pub const ROUTE_IP_PREFIX: u8 = 5;
pub const ROUTE_SELECTIVE_MULTICAST: u8 = 6;
pub const ROUTE_MCAST_MEMBERSHIP_SYNC: u8 = 7;
pub const ROUTE_MCAST_LEAVE_SYNC: u8 = 8;
/// RFC 9572 §3.1 S-PMSI A-D (used by RFC 9625 OISM).
pub const ROUTE_S_PMSI_AD: u8 = 10;

/// Route Distinguisher (RFC 4364 §4.2), kept as its 8 raw wire bytes.
pub type Rd = [u8; 8];
/// Ethernet Segment Identifier (RFC 7432 §5), 10 raw wire bytes.
pub type Esi = [u8; 10];

/// The `(S,G)` + originator common to RFC 9251 Types 6, 7 and 8. `source` is
/// `None` for a wildcard `(*,G)` (source length 0 on the wire).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct McastGroup {
    pub source: Option<IpAddr>,
    pub group: IpAddr,
    pub origin: IpAddr,
}

/// One EVPN route's NLRI. Its identity in the RIB is [`EvpnNlri::route_key`].
/// `label`/`labels` hold the raw 24-bit field (a VNI for VXLAN, RFC 8365).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum EvpnNlri {
    /// Type 1.
    EthernetAd {
        rd: Rd,
        esi: Esi,
        tag: u32,
        label: u32,
    },
    /// Type 2. `labels` holds one label, or two (MAC-VRF + IP-VRF).
    MacIp {
        rd: Rd,
        esi: Esi,
        tag: u32,
        mac: [u8; 6],
        ip: Option<IpAddr>,
        labels: Vec<u32>,
    },
    /// Type 3.
    InclusiveMulticast { rd: Rd, tag: u32, origin: IpAddr },
    /// Type 4.
    EthernetSegment { rd: Rd, esi: Esi, origin: IpAddr },
    /// Type 5 (RFC 9136).
    IpPrefix {
        rd: Rd,
        esi: Esi,
        tag: u32,
        prefix: IpNet,
        gateway: IpAddr,
        label: u32,
    },
    /// Type 6 (RFC 9251 §9.1). `flags` is the raw Flags octet, outside the key.
    SelectiveMulticast {
        rd: Rd,
        tag: u32,
        grp: McastGroup,
        flags: u8,
    },
    /// Type 7 (RFC 9251 §9.2).
    McastMembershipSync {
        rd: Rd,
        esi: Esi,
        tag: u32,
        grp: McastGroup,
        flags: u8,
    },
    /// Type 8 (RFC 9251 §9.3). `reserved`, `max_resp` and `flags` are outside the key.
    McastLeaveSync {
        rd: Rd,
        esi: Esi,
        tag: u32,
        grp: McastGroup,
        reserved: u32,
        max_resp: u8,
        flags: u8,
    },
    /// Type 10 S-PMSI A-D (RFC 9572 §3.1). `source`/`group` `None` is the
    /// wildcard (length 0, RFC 6625): OISM's `(C-*,C-*)`.
    SPmsiAd {
        rd: Rd,
        tag: u32,
        source: Option<IpAddr>,
        group: Option<IpAddr>,
        origin: IpAddr,
    },
    /// Any other route type, body untouched.
    Unknown { route_type: u8, body: Vec<u8> },
}

impl EvpnNlri {
    #[must_use]
    pub fn route_type(&self) -> u8 {
        match self {
            EvpnNlri::EthernetAd { .. } => ROUTE_ETHERNET_AD,
            EvpnNlri::MacIp { .. } => ROUTE_MAC_IP,
            EvpnNlri::InclusiveMulticast { .. } => ROUTE_INCLUSIVE_MULTICAST,
            EvpnNlri::EthernetSegment { .. } => ROUTE_ETHERNET_SEGMENT,
            EvpnNlri::IpPrefix { .. } => ROUTE_IP_PREFIX,
            EvpnNlri::SelectiveMulticast { .. } => ROUTE_SELECTIVE_MULTICAST,
            EvpnNlri::McastMembershipSync { .. } => ROUTE_MCAST_MEMBERSHIP_SYNC,
            EvpnNlri::McastLeaveSync { .. } => ROUTE_MCAST_LEAVE_SYNC,
            EvpnNlri::SPmsiAd { .. } => ROUTE_S_PMSI_AD,
            EvpnNlri::Unknown { route_type, .. } => *route_type,
        }
    }

    /// The route distinguisher, when the type carries one (all known ones do).
    #[must_use]
    pub fn rd(&self) -> Option<Rd> {
        match self {
            EvpnNlri::EthernetAd { rd, .. }
            | EvpnNlri::MacIp { rd, .. }
            | EvpnNlri::InclusiveMulticast { rd, .. }
            | EvpnNlri::EthernetSegment { rd, .. }
            | EvpnNlri::IpPrefix { rd, .. }
            | EvpnNlri::SelectiveMulticast { rd, .. }
            | EvpnNlri::McastMembershipSync { rd, .. }
            | EvpnNlri::McastLeaveSync { rd, .. }
            | EvpnNlri::SPmsiAd { rd, .. } => Some(*rd),
            EvpnNlri::Unknown { .. } => None,
        }
    }

    /// The route's identity in a RIB: the NLRI with the fields RFC 7432 §7.1/
    /// §7.2 and RFC 9136 §3.1 call route *attributes* zeroed (Type-1's label,
    /// Type-2's ESI and labels, Type-5's ESI, gateway and label). A re-announce
    /// changing one of them is an implicit replace, and a withdrawal carrying
    /// different ones still removes the route.
    #[must_use]
    pub fn route_key(&self) -> EvpnNlri {
        let mut key = self.clone();
        match &mut key {
            EvpnNlri::EthernetAd { label, .. } => *label = 0,
            EvpnNlri::MacIp { esi, labels, .. } => {
                *esi = [0; 10];
                labels.clear();
            }
            EvpnNlri::IpPrefix {
                esi,
                gateway,
                label,
                prefix,
                ..
            } => {
                *esi = [0; 10];
                *label = 0;
                *gateway = match prefix {
                    IpNet::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
                    IpNet::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
                };
            }
            EvpnNlri::SelectiveMulticast { flags, .. }
            | EvpnNlri::McastMembershipSync { flags, .. } => *flags = 0,
            EvpnNlri::McastLeaveSync {
                reserved,
                max_resp,
                flags,
                ..
            } => (*reserved, *max_resp, *flags) = (0, 0, 0),
            _ => {}
        }
        key
    }

    /// Why the route's Flags octet makes it unusable (RFC 9251 §9.1/§10), if
    /// it does. The decoder keeps flags raw so an `MP_UNREACH` still decodes.
    /// A Type 6 ignores the `IGMPv1` bit (§9.1: "receiver MUST ignore").
    #[must_use]
    pub fn flags_malformed(&self) -> Option<&'static str> {
        use nos_proto::evpn_id::mcast_flags::{valid_for, V1, V2, V3};
        let (grp, flags, t6) = match self {
            EvpnNlri::SelectiveMulticast { grp, flags, .. } => (grp, *flags, true),
            EvpnNlri::McastMembershipSync { grp, flags, .. }
            | EvpnNlri::McastLeaveSync { grp, flags, .. } => (grp, *flags, false),
            _ => return None,
        };
        let ipv6 = grp.group.is_ipv6();
        if valid_for(ipv6, flags) {
            return None;
        }
        Some(if ipv6 && flags & V3 != 0 {
            "IPv6 route with the v3 bit"
        } else if flags & (V1 | V2 | V3) == 0 {
            "no IGMP/MLD version bit"
        } else if t6 {
            // IGMPv1-only on a Type 6: the bit is ignored, not invalid.
            return None;
        } else {
            "IGMPv1-only"
        })
    }

    /// Whether the route's extended communities break RFC 9251 §9.5: a Type
    /// 7/8 needs exactly one EVI-RT and exactly one ES-Import RT. `nos-bgpd`
    /// does not know the PE's import RTs, so this is stricter than §9.5.
    #[must_use]
    pub fn ext_malformed(&self, ecs: &[u64]) -> Option<&'static str> {
        if !matches!(
            self,
            EvpnNlri::McastMembershipSync { .. } | EvpnNlri::McastLeaveSync { .. }
        ) {
            return None;
        }
        let evi = ecs
            .iter()
            .filter(|c| nos_proto::evpn_id::is_evi_rt(**c))
            .count();
        let esi = ecs.iter().filter(|c| **c >> 48 == 0x0602).count();
        if evi != 1 {
            Some("not exactly one EVI-RT")
        } else if esi != 1 {
            Some("not exactly one ES-Import RT")
        } else {
            None
        }
    }
}

/// `type:administrator:assigned` per RFC 4364 §4.2 (`65000:1`, `192.0.2.1:7`);
/// an unrecognised RD type falls back to hex.
#[must_use]
pub fn format_rd(rd: &Rd) -> String {
    let n16 = u16::from_be_bytes([rd[6], rd[7]]);
    match u16::from_be_bytes([rd[0], rd[1]]) {
        0 => format!(
            "{}:{}",
            u16::from_be_bytes([rd[2], rd[3]]),
            u32::from_be_bytes([rd[4], rd[5], rd[6], rd[7]])
        ),
        1 => format!("{}:{n16}", Ipv4Addr::new(rd[2], rd[3], rd[4], rd[5])),
        2 => format!("{}:{n16}", u32::from_be_bytes([rd[2], rd[3], rd[4], rd[5]])),
        _ => hex(rd),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

impl fmt::Display for EvpnNlri {
    /// `[type]:[rd]:...` in the style of other stacks' `show` output.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}]", self.route_type())?;
        match self {
            EvpnNlri::EthernetAd {
                rd,
                esi,
                tag,
                label,
            } => {
                write!(f, ":[{}]:[{}]:[{tag}]:[{label}]", format_rd(rd), hex(esi))
            }
            EvpnNlri::MacIp {
                rd,
                esi,
                tag,
                mac,
                ip,
                labels,
            } => {
                write!(
                    f,
                    ":[{}]:[{}]:[{tag}]:[48]:[{}]",
                    format_rd(rd),
                    hex(esi),
                    hex(mac)
                )?;
                match ip {
                    Some(ip) => write!(f, ":[{ip}]")?,
                    None => write!(f, ":[]")?,
                }
                for l in labels {
                    write!(f, ":[{l}]")?;
                }
                Ok(())
            }
            EvpnNlri::InclusiveMulticast { rd, tag, origin } => {
                write!(f, ":[{}]:[{tag}]:[{origin}]", format_rd(rd))
            }
            EvpnNlri::EthernetSegment { rd, esi, origin } => {
                write!(f, ":[{}]:[{}]:[{origin}]", format_rd(rd), hex(esi))
            }
            EvpnNlri::IpPrefix {
                rd,
                esi,
                tag,
                prefix,
                gateway,
                label,
            } => write!(
                f,
                ":[{}]:[{}]:[{tag}]:[{prefix}]:[{gateway}]:[{label}]",
                format_rd(rd),
                hex(esi)
            ),
            EvpnNlri::SelectiveMulticast {
                rd,
                tag,
                grp,
                flags,
            } => write!(f, ":[{}]:[{tag}]{}", format_rd(rd), fmt_grp(grp, *flags)),
            EvpnNlri::McastMembershipSync {
                rd,
                esi,
                tag,
                grp,
                flags,
            } => write!(
                f,
                ":[{}]:[{}]:[{tag}]{}",
                format_rd(rd),
                hex(esi),
                fmt_grp(grp, *flags)
            ),
            EvpnNlri::McastLeaveSync {
                rd,
                esi,
                tag,
                grp,
                max_resp,
                flags,
                ..
            } => write!(
                f,
                ":[{}]:[{}]:[{tag}]{}:[max-resp={max_resp}]",
                format_rd(rd),
                hex(esi),
                fmt_grp(grp, *flags)
            ),
            EvpnNlri::SPmsiAd {
                rd,
                tag,
                source,
                group,
                origin,
            } => {
                let w = |a: &Option<IpAddr>| a.map_or("*".to_string(), |a| a.to_string());
                write!(
                    f,
                    ":[{}]:[{tag}]:[{}]:[{}]:[{origin}]",
                    format_rd(rd),
                    w(source),
                    w(group)
                )
            }
            EvpnNlri::Unknown { body, .. } => write!(f, ":[{}]", hex(body)),
        }
    }
}

/// `:[S or *]:[G or *]:[origin]:[flags]`.
fn fmt_grp(g: &McastGroup, flags: u8) -> String {
    let src = g.source.map_or("*".to_string(), |s| s.to_string());
    let grp = if g.group.is_unspecified() {
        "*".to_string()
    } else {
        g.group.to_string()
    };
    format!(
        ":[{src}]:[{grp}]:[{}]:[{}]",
        g.origin,
        fmt_flags(g.group.is_ipv6(), flags)
    )
}

/// `v2,v3,ie` (IPv4) / `mldv1,mldv2,ie` (IPv6); `none` when empty.
fn fmt_flags(ipv6: bool, flags: u8) -> String {
    let names: [(u8, &str); 4] = if ipv6 {
        [(1, "mldv1"), (2, "mldv2"), (4, "v3?"), (8, "ie")]
    } else {
        [(1, "v1"), (2, "v2"), (4, "v3"), (8, "ie")]
    };
    let mut v: Vec<String> = names
        .iter()
        .filter(|(b, _)| flags & b != 0)
        .map(|(_, n)| (*n).to_string())
        .collect();
    if flags & 0xf0 != 0 {
        v.push(format!("0x{:02x}", flags & 0xf0));
    }
    if v.is_empty() {
        "none".into()
    } else {
        v.join(",")
    }
}

// ---- decode ---------------------------------------------------------------

/// Bounds-checked cursor over one NLRI body.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        if self.0.len() < n {
            return Err(WireError::InvalidNetworkField);
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], WireError> {
        Ok(self.take(N)?.try_into().unwrap())
    }
    fn u8(&mut self) -> Result<u8, WireError> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, WireError> {
        Ok(u32::from_be_bytes(self.array()?))
    }
    /// A 3-byte MPLS label / VNI field.
    fn label(&mut self) -> Result<u32, WireError> {
        let b = self.array::<3>()?;
        Ok(u32::from_be_bytes([0, b[0], b[1], b[2]]))
    }
    /// An IP address of the given byte length (4 or 16).
    fn ip(&mut self, len: usize) -> Result<IpAddr, WireError> {
        match len {
            4 => Ok(Ipv4Addr::from(self.array::<4>()?).into()),
            16 => Ok(Ipv6Addr::from(self.array::<16>()?).into()),
            _ => Err(WireError::InvalidNetworkField),
        }
    }
    /// An IP Address Length octet in bits (RFC 7432 §7.3, §7.4: 32 or 128)
    /// and the address it announces; any other value is malformed.
    fn ip_bits(&mut self) -> Result<IpAddr, WireError> {
        match self.u8()? {
            32 => self.ip(4),
            128 => self.ip(16),
            _ => Err(WireError::InvalidNetworkField),
        }
    }
    /// RFC 9251 `Source Len, Source, Group Len, Group, Orig Len, Orig`: source
    /// length 0 (wildcard) / 32 / 128, group and originator 32 / 128, and
    /// source and group in one family.
    fn group(&mut self) -> Result<McastGroup, WireError> {
        let source = match self.u8()? {
            0 => None,
            32 => Some(self.ip(4)?),
            128 => Some(self.ip(16)?),
            _ => return Err(WireError::InvalidNetworkField),
        };
        // RFC 9625 §4.1: `(*,*)` has group length 0 too (wildcard group,
        // kept as the unspecified address of the originator's family).
        let group = match self.u8()? {
            0 if source.is_none() => None,
            32 => Some(self.ip(4)?),
            128 => Some(self.ip(16)?),
            _ => return Err(WireError::InvalidNetworkField),
        };
        if let (Some(s), Some(g)) = (source, group)
            && s.is_ipv4() != g.is_ipv4()
        {
            return Err(WireError::InvalidNetworkField);
        }
        let origin = match self.u8()? {
            32 => self.ip(4)?,
            128 => self.ip(16)?,
            _ => return Err(WireError::InvalidNetworkField),
        };
        let group = group.unwrap_or(if origin.is_ipv4() {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        });
        Ok(McastGroup {
            source,
            group,
            origin,
        })
    }
    /// An RFC 6625 wildcard-able address: length 0 (`None`), 32 or 128.
    fn opt_ip(&mut self) -> Result<Option<IpAddr>, WireError> {
        match self.u8()? {
            0 => Ok(None),
            32 => Ok(Some(self.ip(4)?)),
            128 => Ok(Some(self.ip(16)?)),
            _ => Err(WireError::InvalidNetworkField),
        }
    }
    /// Every byte of the body must have been consumed.
    fn finish(&self) -> Result<(), WireError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(WireError::InvalidNetworkField)
        }
    }
}

/// Decodes a concatenated run of EVPN NLRIs (the tail of an `MP_REACH_NLRI` /
/// whole of an `MP_UNREACH_NLRI` for AFI 25 / SAFI 70).
///
/// # Errors
/// `InvalidNetworkField` when a length octet runs past the data (framing);
/// a malformed body under a good length is skipped and logged.
pub fn decode_nlris(mut data: &[u8]) -> Result<Vec<EvpnNlri>, WireError> {
    let mut out = Vec::new();
    while !data.is_empty() {
        if data.len() < 2 {
            return Err(WireError::InvalidNetworkField);
        }
        let (route_type, len) = (data[0], usize::from(data[1]));
        if data.len() < 2 + len {
            return Err(WireError::InvalidNetworkField);
        }
        // RFC 7606 §5.3 / RFC 9135 §9.1.1: a bad body under a good length
        // octet is skipped (it has no key, so "withdraw" = never stored).
        if let Ok(n) = decode_one(route_type, &data[2..2 + len]) {
            out.push(n);
        } else {
            tracing::warn!(
                route_type,
                len,
                evt = "evpn-nlri-malformed-skipped",
                "evpn nlri malformed: skipped"
            );
        }
        data = &data[2 + len..];
    }
    Ok(out)
}

fn decode_one(route_type: u8, body: &[u8]) -> Result<EvpnNlri, WireError> {
    let mut r = Reader(body);
    let nlri = match route_type {
        ROUTE_ETHERNET_AD => EvpnNlri::EthernetAd {
            rd: r.array()?,
            esi: r.array()?,
            tag: r.u32()?,
            label: r.label()?,
        },
        ROUTE_MAC_IP => {
            let (rd, esi, tag) = (r.array()?, r.array()?, r.u32()?);
            if r.u8()? != 48 {
                return Err(WireError::InvalidNetworkField);
            }
            let mac = r.array()?;
            let ip = match r.u8()? {
                0 => None,
                32 => Some(r.ip(4)?),
                128 => Some(r.ip(16)?),
                _ => return Err(WireError::InvalidNetworkField),
            };
            // One label, or two when an IP-VRF label follows the MAC-VRF one.
            let count = match r.0.len() {
                3 => 1,
                6 => 2,
                _ => return Err(WireError::InvalidNetworkField),
            };
            let labels = (0..count).map(|_| r.label()).collect::<Result<_, _>>()?;
            EvpnNlri::MacIp {
                rd,
                esi,
                tag,
                mac,
                ip,
                labels,
            }
        }
        ROUTE_INCLUSIVE_MULTICAST => {
            let (rd, tag) = (r.array()?, r.u32()?);
            EvpnNlri::InclusiveMulticast {
                rd,
                tag,
                origin: r.ip_bits()?,
            }
        }
        ROUTE_ETHERNET_SEGMENT => {
            let (rd, esi) = (r.array()?, r.array()?);
            EvpnNlri::EthernetSegment {
                rd,
                esi,
                origin: r.ip_bits()?,
            }
        }
        ROUTE_IP_PREFIX => {
            let (rd, esi, tag, plen) = (r.array()?, r.array()?, r.u32()?, r.u8()?);
            // RFC 9136 §3.1: the body is 34 (IPv4) or 58 (IPv6) bytes, so the
            // address family is implied by the total length.
            let addr_len = match body.len() {
                34 => 4,
                58 => 16,
                _ => return Err(WireError::InvalidNetworkField),
            };
            let prefix = IpNet::new(r.ip(addr_len)?, plen)
                .map_err(|_| WireError::InvalidNetworkField)?
                .trunc();
            EvpnNlri::IpPrefix {
                rd,
                esi,
                tag,
                prefix,
                gateway: r.ip(addr_len)?,
                label: r.label()?,
            }
        }
        ROUTE_SELECTIVE_MULTICAST => EvpnNlri::SelectiveMulticast {
            rd: r.array()?,
            tag: r.u32()?,
            grp: r.group()?,
            flags: r.u8()?,
        },
        ROUTE_MCAST_MEMBERSHIP_SYNC => EvpnNlri::McastMembershipSync {
            rd: r.array()?,
            esi: r.array()?,
            tag: r.u32()?,
            grp: r.group()?,
            flags: r.u8()?,
        },
        ROUTE_MCAST_LEAVE_SYNC => EvpnNlri::McastLeaveSync {
            rd: r.array()?,
            esi: r.array()?,
            tag: r.u32()?,
            grp: r.group()?,
            reserved: r.u32()?,
            max_resp: r.u8()?,
            flags: r.u8()?,
        },
        ROUTE_S_PMSI_AD => {
            let (rd, tag, source, group) = (r.array()?, r.u32()?, r.opt_ip()?, r.opt_ip()?);
            if let (Some(s), Some(g)) = (source, group)
                && s.is_ipv4() != g.is_ipv4()
            {
                return Err(WireError::InvalidNetworkField);
            }
            EvpnNlri::SPmsiAd {
                rd,
                tag,
                source,
                group,
                origin: r.ip_bits()?,
            }
        }
        _ => {
            return Ok(EvpnNlri::Unknown {
                route_type,
                body: body.to_vec(),
            })
        }
    };
    r.finish()?;
    Ok(nlri)
}

// ---- encode ---------------------------------------------------------------

fn put_ip(out: &mut Vec<u8>, ip: IpAddr) {
    match ip {
        IpAddr::V4(a) => out.extend_from_slice(&a.octets()),
        IpAddr::V6(a) => out.extend_from_slice(&a.octets()),
    }
}

fn put_label(out: &mut Vec<u8>, label: u32) {
    out.extend_from_slice(&label.to_be_bytes()[1..]);
}

/// IP-length-in-bits byte followed by the address.
fn put_ip_with_len(out: &mut Vec<u8>, ip: IpAddr) {
    out.push(if ip.is_ipv4() { 32 } else { 128 });
    put_ip(out, ip);
}

fn put_group(out: &mut Vec<u8>, g: &McastGroup) {
    match g.source {
        Some(s) => put_ip_with_len(out, s),
        None => out.push(0),
    }
    if g.group.is_unspecified() {
        out.push(0);
    } else {
        put_ip_with_len(out, g.group);
    }
    put_ip_with_len(out, g.origin);
}

/// Appends `nlri` in wire form.
///
/// # Panics
/// Never for anything `decode_nlris` produces; a hand-built `MacIp` with a
/// label count other than 1 or 2 is a caller bug, as is an `IpPrefix` whose
/// `prefix`/`gateway` families differ.
pub fn encode_nlri(nlri: &EvpnNlri, out: &mut Vec<u8>) {
    let mut body = Vec::new();
    match nlri {
        EvpnNlri::EthernetAd {
            rd,
            esi,
            tag,
            label,
        } => {
            body.extend_from_slice(rd);
            body.extend_from_slice(esi);
            body.extend_from_slice(&tag.to_be_bytes());
            put_label(&mut body, *label);
        }
        EvpnNlri::MacIp {
            rd,
            esi,
            tag,
            mac,
            ip,
            labels,
        } => {
            assert!((1..=2).contains(&labels.len()), "MacIp needs 1 or 2 labels");
            body.extend_from_slice(rd);
            body.extend_from_slice(esi);
            body.extend_from_slice(&tag.to_be_bytes());
            body.push(48);
            body.extend_from_slice(mac);
            match ip {
                Some(ip) => put_ip_with_len(&mut body, *ip),
                None => body.push(0),
            }
            for l in labels {
                put_label(&mut body, *l);
            }
        }
        EvpnNlri::InclusiveMulticast { rd, tag, origin } => {
            body.extend_from_slice(rd);
            body.extend_from_slice(&tag.to_be_bytes());
            put_ip_with_len(&mut body, *origin);
        }
        EvpnNlri::EthernetSegment { rd, esi, origin } => {
            body.extend_from_slice(rd);
            body.extend_from_slice(esi);
            put_ip_with_len(&mut body, *origin);
        }
        EvpnNlri::IpPrefix {
            rd,
            esi,
            tag,
            prefix,
            gateway,
            label,
        } => {
            assert_eq!(
                prefix.addr().is_ipv4(),
                gateway.is_ipv4(),
                "IpPrefix families differ"
            );
            body.extend_from_slice(rd);
            body.extend_from_slice(esi);
            body.extend_from_slice(&tag.to_be_bytes());
            body.push(prefix.prefix_len());
            put_ip(&mut body, prefix.addr());
            put_ip(&mut body, *gateway);
            put_label(&mut body, *label);
        }
        EvpnNlri::SelectiveMulticast {
            rd,
            tag,
            grp,
            flags,
        } => {
            body.extend_from_slice(rd);
            body.extend_from_slice(&tag.to_be_bytes());
            put_group(&mut body, grp);
            body.push(*flags);
        }
        EvpnNlri::McastMembershipSync {
            rd,
            esi,
            tag,
            grp,
            flags,
        } => {
            body.extend_from_slice(rd);
            body.extend_from_slice(esi);
            body.extend_from_slice(&tag.to_be_bytes());
            put_group(&mut body, grp);
            body.push(*flags);
        }
        EvpnNlri::McastLeaveSync {
            rd,
            esi,
            tag,
            grp,
            reserved,
            max_resp,
            flags,
        } => {
            body.extend_from_slice(rd);
            body.extend_from_slice(esi);
            body.extend_from_slice(&tag.to_be_bytes());
            put_group(&mut body, grp);
            body.extend_from_slice(&reserved.to_be_bytes());
            body.push(*max_resp);
            body.push(*flags);
        }
        EvpnNlri::SPmsiAd {
            rd,
            tag,
            source,
            group,
            origin,
        } => {
            body.extend_from_slice(rd);
            body.extend_from_slice(&tag.to_be_bytes());
            for a in [source, group] {
                match a {
                    Some(a) => put_ip_with_len(&mut body, *a),
                    None => body.push(0),
                }
            }
            put_ip_with_len(&mut body, *origin);
        }
        EvpnNlri::Unknown { body: raw, .. } => body.extend_from_slice(raw),
    }
    out.push(nlri.route_type());
    out.push(u8::try_from(body.len()).expect("EVPN NLRI body fits in one length byte"));
    out.extend_from_slice(&body);
}

/// Renders an RFC 4360 / RFC 5668 / RFC 7432 extended community for `show`:
/// Route Target / Route Origin as `RT:65000:10000`, VXLAN-style Encapsulation
/// as `encap:8`, a colour as `color:100` (`color:100:1` with a Color-Only type), ES-Import
/// as `ES-Import:…`, an ESI Label as
/// `esi-label:single-active|all-active`, the §7.8 Default Gateway flag as
/// `default-gw`, an RFC 8584 DF Election as `df-election:modulo|hrw|preference|lowest-preference|alg<N>`
/// (`,ac-df` when that capability is set), an RFC 9135 Router's MAC as
/// `rmac:aa:bb:cc:dd:ee:ff`; anything else as raw hex.
#[must_use]
pub fn format_ext_community(c: u64) -> String {
    let b = c.to_be_bytes();
    let kind = match b[1] {
        0x02 => Some("RT"),
        0x03 => Some("RO"),
        _ => None,
    };
    match (b[0], kind) {
        (0x00, Some(k)) => format!(
            "{k}:{}:{}",
            u16::from_be_bytes([b[2], b[3]]),
            u32::from_be_bytes([b[4], b[5], b[6], b[7]])
        ),
        (0x01, Some(k)) => format!(
            "{k}:{}:{}",
            Ipv4Addr::new(b[2], b[3], b[4], b[5]),
            u16::from_be_bytes([b[6], b[7]])
        ),
        (0x02, Some(k)) => format!(
            "{k}:{}:{}",
            u32::from_be_bytes([b[2], b[3], b[4], b[5]]),
            u16::from_be_bytes([b[6], b[7]])
        ),
        // #1783 link bandwidth: `lb:<AS>:<bytes per second>`.
        _ if nos_rpl::vm::is_link_bandwidth(c) => {
            let (asn, bw) = nos_rpl::vm::link_bandwidth(&[c]).unwrap_or_default();
            format!("lb:{asn}:{bw}")
        }
        // RFC 9012 section 4.3 (#2059): `color:<n>`.
        _ if nos_proto::SrColor::from_ext_community(c).is_some() => {
            nos_proto::SrColor::from_ext_community(c).map_or_default(|c| c.to_string())
        }
        (0x03, _) if b[1] == 0x0c => format!("encap:{}", u16::from_be_bytes([b[6], b[7]])),
        // RFC 7432 §7.8: an all-zero-value flag, no fields to render.
        (0x03, _) if b[1] == 0x0d => "default-gw".to_string(),
        // RFC 7432 §7.6: the ESI's value bytes 1..7.
        (0x06, _) if b[1] == 0x02 => format!("ES-Import:{}", hex(&b[2..])),
        // RFC 7432 §7.5: the flags octet's bit 0 is Single-Active.
        (0x06, _) if b[1] == 0x01 => format!(
            "esi-label:{}",
            if b[2] & 1 == 1 {
                "single-active"
            } else {
                "all-active"
            }
        ),
        // RFC 9135 §8.1 Router's MAC.
        (0x06, _) if b[1] == 0x03 => format!(
            "rmac:{}",
            nos_proto::evpn_id::format_mac(&[b[2], b[3], b[4], b[5], b[6], b[7]])
        ),
        (0x06, _) if b[1] == 0x06 => {
            let alg = match b[2] & 0x1f {
                0 => "modulo".to_string(),
                1 => "hrw".to_string(),
                // RFC 9785: the DF Preference rides in octets 6-7.
                2 => "preference".to_string(),
                3 => "lowest-preference".to_string(),
                n => format!("alg{n}"),
            };
            let ac_df = if b[3] & 0x40 != 0 { ",ac-df" } else { "" };
            let dp = if b[3] & 0x80 != 0 { ",dp" } else { "" };
            let pref = if matches!(b[2] & 0x1f, 2 | 3) {
                format!(",pref={}", u16::from_be_bytes([b[6], b[7]]))
            } else {
                String::new()
            };
            format!("df-election:{alg}{ac_df}{dp}{pref}")
        }
        // RFC 9251 §9.4 / RFC 9625 §8.1 Multicast Flags (all bits 0 is
        // malformed: raw).
        (0x06, _) if nos_proto::evpn_id::parse_multicast_flags_bits(c).is_some() => {
            use nos_proto::evpn_id::imet_flags as m;
            let f = nos_proto::evpn_id::parse_multicast_flags_bits(c).unwrap_or_default();
            let names = [
                (m::IGMP_PROXY, "igmp-proxy"),
                (m::MLD_PROXY, "mld-proxy"),
                (m::OISM, "oism"),
                (m::SBD, "oism-sbd"),
                (m::IPMG, "ipmg"),
                (m::MEG, "meg"),
                (m::PEG, "peg"),
            ];
            let known = names.iter().fold(0, |a, (b, _)| a | b);
            let mut v: Vec<String> = names
                .iter()
                .filter(|(b, _)| f & b != 0)
                .map(|(_, n)| (*n).to_string())
                .collect();
            if f & !known != 0 {
                v.push(format!("0x{:04x}", f & !known));
            }
            format!("mcast-flags:{}", v.join(","))
        }
        // RFC 9251 §9.5 EVI-RT, rendered like the RT it stands for.
        (0x06, _) if nos_proto::evpn_id::parse_evi_rt(c).is_some() => {
            let rt = nos_proto::evpn_id::parse_evi_rt(c).unwrap_or_default();
            format!(
                "evi-rt:{}",
                format_ext_community(rt).trim_start_matches("RT:")
            )
        }
        _ => format!("0x{c:016x}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RD: Rd = [0, 0, 0xfd, 0xe8, 0, 0, 0, 1]; // 65000:1
    const ESI: Esi = [0; 10];

    fn samples() -> Vec<EvpnNlri> {
        let v4: IpAddr = "192.0.2.1".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        vec![
            EvpnNlri::EthernetAd {
                rd: RD,
                esi: [1; 10],
                tag: 0xffff_ffff,
                label: 10_000,
            },
            EvpnNlri::MacIp {
                rd: RD,
                esi: ESI,
                tag: 0,
                mac: [0xaa, 0xbb, 0xcc, 0, 0, 1],
                ip: None,
                labels: vec![10_000],
            },
            EvpnNlri::MacIp {
                rd: RD,
                esi: ESI,
                tag: 0,
                mac: [0xaa, 0xbb, 0xcc, 0, 0, 1],
                ip: Some(v4),
                labels: vec![10_000],
            },
            EvpnNlri::MacIp {
                rd: RD,
                esi: ESI,
                tag: 0,
                mac: [1; 6],
                ip: Some(v6),
                labels: vec![10_000, 20_000],
            },
            EvpnNlri::InclusiveMulticast {
                rd: RD,
                tag: 0,
                origin: v4,
            },
            EvpnNlri::InclusiveMulticast {
                rd: RD,
                tag: 0,
                origin: v6,
            },
            EvpnNlri::EthernetSegment {
                rd: RD,
                esi: [7; 10],
                origin: v4,
            },
            EvpnNlri::IpPrefix {
                rd: RD,
                esi: ESI,
                tag: 0,
                prefix: "10.1.0.0/16".parse().unwrap(),
                gateway: v4,
                label: 5000,
            },
            EvpnNlri::IpPrefix {
                rd: RD,
                esi: ESI,
                tag: 0,
                prefix: "2001:db8:1::/48".parse().unwrap(),
                gateway: v6,
                label: 5000,
            },
            EvpnNlri::Unknown {
                route_type: 9,
                body: vec![1, 2, 3],
            },
            EvpnNlri::SPmsiAd {
                rd: RD,
                tag: 0,
                source: None,
                group: None,
                origin: v4,
            },
            EvpnNlri::SPmsiAd {
                rd: RD,
                tag: 3,
                source: Some("2001:db8::5".parse().unwrap()),
                group: Some("ff0e::1".parse().unwrap()),
                origin: v6,
            },
        ]
    }

    #[test]
    fn every_route_type_roundtrips() {
        for n in samples() {
            let mut wire = Vec::new();
            encode_nlri(&n, &mut wire);
            assert_eq!(decode_nlris(&wire).unwrap(), vec![n]);
        }
    }

    #[test]
    fn concatenated_nlris_decode_in_order() {
        let all = samples();
        let mut wire = Vec::new();
        for n in &all {
            encode_nlri(n, &mut wire);
        }
        assert_eq!(decode_nlris(&wire).unwrap(), all);
    }

    #[test]
    fn type2_wire_layout_matches_rfc7432() {
        // MAC-only Type 2: 8 RD + 10 ESI + 4 tag + 1 + 6 MAC + 1 iplen + 3 label = 33.
        let mut wire = Vec::new();
        encode_nlri(&samples()[1], &mut wire);
        assert_eq!(&wire[..2], &[2, 33]);
        assert_eq!(wire.len(), 2 + 33);
        assert_eq!(&wire[2..10], &RD);
        assert_eq!(wire[24], 48); // MAC length in bits
        assert_eq!(wire[31], 0); // no IP
        assert_eq!(&wire[32..35], &[0, 0x27, 0x10]); // label 10000
    }

    /// RFC 9135 §5.1 symmetric IRB: Label1 the L2 VNI, Label2 the L3 VNI.
    #[test]
    fn type2_with_two_labels_matches_rfc9135() {
        let nlri = EvpnNlri::MacIp {
            rd: [0, 0, 0xfd, 0xe8, 0, 0, 0, 1],
            esi: [0; 10],
            tag: 0,
            mac: [0x02, 0x42, 0x0a, 0x48, 0x00, 0x14],
            ip: Some(Ipv4Addr::new(10, 72, 0, 20).into()),
            labels: vec![10_300, 5000],
        };
        let mut wire = Vec::new();
        encode_nlri(&nlri, &mut wire);
        #[rustfmt::skip]
        let expected = [
            0x02, 0x28,
            0x00, 0x00, 0xfd, 0xe8, 0x00, 0x00, 0x00, 0x01,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0,
            0x30, 0x02, 0x42, 0x0a, 0x48, 0x00, 0x14,
            0x20, 0x0a, 0x48, 0x00, 0x14,
            0x00, 0x28, 0x3c,
            0x00, 0x13, 0x88,
        ];
        assert_eq!(wire, expected);
        assert_eq!(decode_nlris(&wire).unwrap(), vec![nlri]);
    }

    #[test]
    fn route_key_drops_attributes_only() {
        let s = samples();
        for n in &s {
            let k = n.route_key();
            assert_eq!(k.route_type(), n.route_type());
            assert_eq!(k.rd(), n.rd());
            assert_eq!(k.route_key(), k);
        }
        let EvpnNlri::MacIp { labels, esi, .. } = s[1].route_key() else {
            panic!()
        };
        assert_eq!((labels, esi), (vec![], [0; 10]));
    }

    /// #1789: a bad body under a good length octet is skipped; its valid
    /// neighbours still decode.
    #[test]
    fn bad_nlri_between_valid_ones_is_skipped() {
        let (mut t3, mut t2) = (Vec::new(), Vec::new());
        encode_nlri(&samples()[4], &mut t3);
        encode_nlri(&samples()[1], &mut t2);
        let mut bad_mac = t2.clone();
        bad_mac[24] = 47;
        let mut bad_ip = t2.clone();
        bad_ip[24 + 7] = 33;
        let mut t5_40 = vec![5, 40];
        t5_40.extend_from_slice(&[0; 40]);
        for bad in [bad_mac, bad_ip, t5_40] {
            let wire = [t3.clone(), bad, t2.clone()].concat();
            let got = decode_nlris(&wire).unwrap();
            assert_eq!(got.len(), 2);
            assert_eq!(got[0].route_type(), samples()[4].route_type());
        }
        // A length octet past the data is still a framing error.
        assert!(decode_nlris(&[2, 200, 0]).is_err());
    }

    #[test]
    fn malformed_is_rejected() {
        let mut good = Vec::new();
        encode_nlri(&samples()[4], &mut good);
        // Truncated body, truncated header, length overrunning the buffer.
        assert!(decode_nlris(&good[..good.len() - 1]).is_err());
        assert!(decode_nlris(&[3]).is_err());
        // Trailing byte inside a body whose declared length includes it.
        let mut extra = good.clone();
        extra[1] += 1;
        extra.push(0);
        assert_eq!(decode_nlris(&extra).unwrap(), vec![]);
        // Type 2 with a MAC length other than 48, and with 2 stray label bytes.
        let mut bad_mac = Vec::new();
        encode_nlri(&samples()[1], &mut bad_mac);
        bad_mac[24] = 32;
        assert_eq!(decode_nlris(&bad_mac).unwrap(), vec![]);
        let mut bad_labels = Vec::new();
        encode_nlri(&samples()[1], &mut bad_labels);
        bad_labels[1] += 2;
        bad_labels.extend_from_slice(&[0, 0]);
        assert_eq!(decode_nlris(&bad_labels).unwrap(), vec![]);
        // Type 3 with an impossible IP length.
        let mut bad_ip = good.clone();
        bad_ip[2 + 12] = 24;
        assert_eq!(decode_nlris(&bad_ip).unwrap(), vec![]);
        // RFC 7432 §7.3: only 32 or 128 bits; 0, 33 and 39 (read as IPv4
        // before) and 129 are malformed.
        for bits in [0, 33, 39, 129] {
            let mut b = good.clone();
            b[2 + 12] = bits;
            assert_eq!(decode_nlris(&b).unwrap(), vec![], "bits {bits}");
        }
        assert_eq!(decode_nlris(&good).unwrap().len(), 1);
    }

    #[test]
    fn display_and_rd_formatting() {
        assert_eq!(format_rd(&RD), "65000:1");
        assert_eq!(format_rd(&[0, 1, 192, 0, 2, 1, 0, 7]), "192.0.2.1:7");
        assert_eq!(format_rd(&[0, 2, 0, 1, 0, 0, 0, 9]), "65536:9");
        assert_eq!(format_ext_community(0x030b_0000_0000_0064), "color:100");
        assert_eq!(format_ext_community(0x030b_4000_0000_0064), "color:100:1");
        assert_eq!(
            format_ext_community(0x0002_fde8_0000_2710),
            "RT:65000:10000"
        );
        assert_eq!(
            format_ext_community(0x0102_c000_0201_0007),
            "RT:192.0.2.1:7"
        );
        assert_eq!(format_ext_community(0x0203_0001_0000_0009), "RO:65536:9");
        assert_eq!(format_ext_community(0x030c_0000_0000_0008), "encap:8");
        // #1783: link bandwidth, both type bytes, AS then bytes per second.
        assert_eq!(
            format_ext_community(0x4004_fde9_0000_0000 | u64::from(1.25e8f32.to_bits())),
            "lb:65001:125000000"
        );
        assert_eq!(
            format_ext_community(0x0004_0007_0000_0000 | u64::from(3000f32.to_bits())),
            "lb:7:3000"
        );
        assert_eq!(format_ext_community(0x030d_0000_0000_0000), "default-gw");
        assert_eq!(
            format_ext_community(0x0603_0211_2233_4455),
            "rmac:02:11:22:33:44:55"
        );
        assert_eq!(
            format_ext_community(0x0600_0000_0000_0001),
            "0x0600000000000001"
        );
        assert_eq!(
            format_ext_community(0x0601_0100_0000_0000),
            "esi-label:single-active"
        );
        assert_eq!(
            format_ext_community(0x0601_0000_0000_0000),
            "esi-label:all-active"
        );
        assert_eq!(
            format_ext_community(0x0606_0140_0000_0000),
            "df-election:hrw,ac-df"
        );
        assert_eq!(
            format_ext_community(0x0606_0000_0000_0000),
            "df-election:modulo"
        );
        assert_eq!(
            format_ext_community(0x0606_0440_0000_0000),
            "df-election:alg4,ac-df"
        );
        assert_eq!(
            format_ext_community(0x0606_02c0_0000_c350),
            "df-election:preference,ac-df,dp,pref=50000"
        );
        assert_eq!(
            format_ext_community(0x0606_0300_0000_0001),
            "df-election:lowest-preference,pref=1"
        );
        assert_eq!(samples()[4].to_string(), "[3]:[65000:1]:[0]:[192.0.2.1]");
    }

    #[test]
    fn type5_host_bits_are_truncated() {
        // #603: 10.0.15.0/20 on the wire decodes to 10.0.0.0/20.
        let padded: IpNet = "10.0.15.0/20".parse().unwrap();
        let mut buf = Vec::new();
        encode_nlri(
            &EvpnNlri::IpPrefix {
                rd: RD,
                esi: ESI,
                tag: 0,
                prefix: padded,
                gateway: "0.0.0.0".parse().unwrap(),
                label: 100,
            },
            &mut buf,
        );
        let EvpnNlri::IpPrefix { prefix, .. } = &decode_nlris(&buf).unwrap()[0] else {
            panic!("not a type 5");
        };
        assert_eq!(*prefix, "10.0.0.0/20".parse::<IpNet>().unwrap());
    }

    fn grp(v6: bool, wildcard: bool) -> McastGroup {
        let (s, g, o): (IpAddr, IpAddr, IpAddr) = if v6 {
            (
                "2001:db8::5".parse().unwrap(),
                "ff0e::1".parse().unwrap(),
                "2001:db8::1".parse().unwrap(),
            )
        } else {
            (
                "10.0.0.5".parse().unwrap(),
                "232.1.1.1".parse().unwrap(),
                "192.0.2.1".parse().unwrap(),
            )
        };
        McastGroup {
            source: (!wildcard).then_some(s),
            group: g,
            origin: o,
        }
    }

    fn mcast_samples() -> Vec<EvpnNlri> {
        let mut v = Vec::new();
        for (v6, wild) in [(false, false), (true, false), (false, true), (true, true)] {
            v.push(EvpnNlri::SelectiveMulticast {
                rd: RD,
                tag: 7,
                grp: grp(v6, wild),
                flags: 0x0a,
            });
            v.push(EvpnNlri::McastMembershipSync {
                rd: RD,
                esi: [1; 10],
                tag: 0,
                grp: grp(v6, wild),
                flags: 0x02,
            });
            v.push(EvpnNlri::McastLeaveSync {
                rd: RD,
                esi: [1; 10],
                tag: 0,
                grp: grp(v6, wild),
                reserved: 0,
                max_resp: 30,
                flags: 0x02,
            });
        }
        v
    }

    #[test]
    fn mcast_types_roundtrip_and_match_the_rfc9251_layout() {
        for n in mcast_samples() {
            let mut wire = Vec::new();
            encode_nlri(&n, &mut wire);
            assert_eq!(decode_nlris(&wire).unwrap(), vec![n]);
        }
        // Type 6 IPv4 (S,G): RD 8 + tag 4 + (1+4) + (1+4) + (1+4) + flags 1 = 28.
        let mut wire = Vec::new();
        encode_nlri(&mcast_samples()[0], &mut wire);
        #[rustfmt::skip]
        let expected = [
            6, 28,
            0, 0, 0xfd, 0xe8, 0, 0, 0, 1,
            0, 0, 0, 7,
            32, 10, 0, 0, 5,
            32, 232, 1, 1, 1,
            32, 192, 0, 2, 1,
            0x0a,
        ];
        assert_eq!(wire, expected);
        // (*,G) has source length 0 and no address bytes.
        let mut wild = Vec::new();
        encode_nlri(&mcast_samples()[6], &mut wild);
        assert_eq!(wild[1], 28 - 4);
        assert_eq!(wild[2 + 12], 0);
        // Type 8 ends Reserved(4) MaxResp(1) Flags(1) after the originator.
        let mut t8 = Vec::new();
        encode_nlri(&mcast_samples()[2], &mut t8);
        assert_eq!(&t8[t8.len() - 6..], &[0, 0, 0, 0, 30, 2]);
    }

    /// RFC 9625 §4.1 (#1834): `(*,*)` is source and group length 0.
    #[test]
    fn wildcard_group_smet_round_trips() {
        let n = EvpnNlri::SelectiveMulticast {
            rd: RD,
            tag: 0,
            grp: McastGroup {
                source: None,
                group: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                origin: "192.0.2.1".parse().unwrap(),
            },
            flags: 0x0e,
        };
        let mut wire = Vec::new();
        encode_nlri(&n, &mut wire);
        assert_eq!(&wire[14..17], &[0, 0, 32]);
        assert_eq!(decode_nlris(&wire).unwrap(), vec![n.clone()]);
        assert!(n.to_string().contains(":[*]:[*]:[192.0.2.1]"));
        // A group of length 0 with a source is malformed.
        let mut bad = wire.clone();
        bad.splice(14..15, [32, 10, 0, 0, 1]);
        bad[1] += 4;
        assert_eq!(decode_nlris(&bad).unwrap(), vec![]);
        let v6 = EvpnNlri::SelectiveMulticast {
            rd: RD,
            tag: 0,
            grp: McastGroup {
                source: None,
                group: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                origin: "2001:db8::1".parse().unwrap(),
            },
            flags: 0x0a,
        };
        let mut w6 = Vec::new();
        encode_nlri(&v6, &mut w6);
        assert_eq!(decode_nlris(&w6).unwrap(), vec![v6]);
    }

    #[test]
    fn mcast_bad_lengths_and_families_are_rejected() {
        let mut ok = Vec::new();
        encode_nlri(&mcast_samples()[0], &mut ok);
        for (off, val) in [(14, 24), (14, 128), (19, 24), (24, 0)] {
            let mut bad = ok.clone();
            bad[off] = val;
            assert_eq!(decode_nlris(&bad).unwrap(), vec![], "{off} {val}");
        }
        // IPv4 source with an IPv6 group.
        let mut mixed = Vec::new();
        let g = McastGroup {
            source: Some("10.0.0.5".parse().unwrap()),
            group: "ff0e::1".parse().unwrap(),
            origin: "192.0.2.1".parse().unwrap(),
        };
        encode_nlri(
            &EvpnNlri::SelectiveMulticast {
                rd: RD,
                tag: 0,
                grp: g,
                flags: 2,
            },
            &mut mixed,
        );
        assert_eq!(decode_nlris(&mixed).unwrap(), vec![]);
        assert!(decode_nlris(&ok[..ok.len() - 1]).is_err());
    }

    #[test]
    fn mcast_route_key_ignores_flags_reserved_and_max_resp() {
        let s = mcast_samples();
        for (a, b) in [(0, 0), (1, 1), (2, 2)] {
            let mut x = s[a].clone();
            match &mut x {
                EvpnNlri::SelectiveMulticast { flags, .. }
                | EvpnNlri::McastMembershipSync { flags, .. } => *flags = 0x04,
                EvpnNlri::McastLeaveSync {
                    flags,
                    max_resp,
                    reserved,
                    ..
                } => (*flags, *max_resp, *reserved) = (4, 99, 5),
                _ => unreachable!(),
            }
            assert_eq!(x.route_key(), s[b].route_key());
            assert_eq!(x.rd(), Some(RD));
        }
    }

    #[test]
    fn mcast_flags_malformed_per_family() {
        let t6 = |v6, flags| EvpnNlri::SelectiveMulticast {
            rd: RD,
            tag: 0,
            grp: grp(v6, false),
            flags,
        };
        let t7 = |v6, flags| EvpnNlri::McastMembershipSync {
            rd: RD,
            esi: [1; 10],
            tag: 0,
            grp: grp(v6, false),
            flags,
        };
        assert_eq!(t6(false, 0x02).flags_malformed(), None);
        assert_eq!(t6(false, 0x0c).flags_malformed(), None);
        // IGMPv1-only: Type 6 ignores the bit, Types 7/8 are invalid.
        assert_eq!(t6(false, 0x01).flags_malformed(), None);
        assert_eq!(t7(false, 0x01).flags_malformed(), Some("IGMPv1-only"));
        // No version bit at all.
        assert!(t6(false, 0).flags_malformed().is_some());
        assert!(t7(true, 0x08).flags_malformed().is_some());
        // IPv6: bit 0x01 is MLDv1 (valid), 0x04 is invalid.
        assert_eq!(t7(true, 0x01).flags_malformed(), None);
        assert_eq!(t7(true, 0x0a).flags_malformed(), None);
        assert_eq!(
            t6(true, 0x06).flags_malformed(),
            Some("IPv6 route with the v3 bit")
        );
        assert_eq!(samples()[4].flags_malformed(), None);
    }

    #[test]
    fn evi_rt_count_decides_ext_malformed() {
        let es = nos_proto::evpn_id::es_import_rt(&[1; 10]);
        let evi = nos_proto::evpn_id::evi_rt_ext(0x0002_fde8_0000_0001).unwrap();
        let t7 = mcast_samples()[1].clone();
        assert_eq!(t7.ext_malformed(&[es, evi]), None);
        assert!(t7.ext_malformed(&[es]).is_some());
        assert!(t7.ext_malformed(&[es, evi, evi]).is_some());
        assert!(t7.ext_malformed(&[evi]).is_some());
        // Type 6 uses the EVI's normal RTs.
        assert_eq!(mcast_samples()[0].ext_malformed(&[]), None);
    }

    #[test]
    fn mcast_display_and_ext_community_rendering() {
        use nos_proto::evpn_id::{imet_flags as m, multicast_flags_bits_ext as f};
        assert_eq!(
            mcast_samples()[0].to_string(),
            "[6]:[65000:1]:[7]:[10.0.0.5]:[232.1.1.1]:[192.0.2.1]:[v2,ie]"
        );
        assert_eq!(
            mcast_samples()[4].to_string(),
            "[7]:[65000:1]:[01:01:01:01:01:01:01:01:01:01]:[0]:[2001:db8::5]:[ff0e::1]:[2001:db8::1]:[mldv2]"
        );
        assert!(mcast_samples()[2].to_string().ends_with(":[max-resp=30]"));
        assert!(mcast_samples()[6].to_string().contains(":[*]:"));
        assert_eq!(
            format_ext_community(nos_proto::evpn_id::multicast_flags_ext(true, true)),
            "mcast-flags:igmp-proxy,mld-proxy"
        );
        assert_eq!(
            format_ext_community(nos_proto::evpn_id::multicast_flags_ext(false, true)),
            "mcast-flags:mld-proxy"
        );
        assert_eq!(
            format_ext_community(nos_proto::evpn_id::multicast_flags_ext(false, false)),
            "0x0609000000000000"
        );
        assert_eq!(
            format_ext_community(0x060a_fde8_0000_0001),
            "evi-rt:65000:1"
        );
        assert_eq!(
            format_ext_community(0x060d_0000_0000_0001),
            "0x060d000000000001"
        );
        assert_eq!(
            format_ext_community(f(m::OISM | m::SBD | m::IPMG | m::PEG)),
            "mcast-flags:oism,oism-sbd,ipmg,peg"
        );
        assert_eq!(
            format_ext_community(f(m::IGMP_PROXY | m::MEG | 0x8000)),
            "mcast-flags:igmp-proxy,meg,0x8000"
        );
    }

    /// RFC 9572 §3.1: RD, tag, source, group (length 0 = wildcard), originator.
    #[test]
    fn s_pmsi_ad_wire_layout_and_display() {
        let wild = EvpnNlri::SPmsiAd {
            rd: RD,
            tag: 0,
            source: None,
            group: None,
            origin: "192.0.2.1".parse().unwrap(),
        };
        let mut wire = Vec::new();
        encode_nlri(&wild, &mut wire);
        #[rustfmt::skip]
        let expected = [
            10, 19,
            0, 0, 0xfd, 0xe8, 0, 0, 0, 1,
            0, 0, 0, 0,
            0, 0,
            32, 192, 0, 2, 1,
        ];
        assert_eq!(wire, expected);
        assert_eq!(wild.to_string(), "[10]:[65000:1]:[0]:[*]:[*]:[192.0.2.1]");
        assert_eq!(wild.route_key(), wild);
        // Mixed families and a bad length are malformed (skipped).
        let mixed = EvpnNlri::SPmsiAd {
            rd: RD,
            tag: 0,
            source: Some("10.0.0.1".parse().unwrap()),
            group: Some("ff0e::1".parse().unwrap()),
            origin: "192.0.2.1".parse().unwrap(),
        };
        let mut w = Vec::new();
        encode_nlri(&mixed, &mut w);
        assert_eq!(decode_nlris(&w).unwrap(), vec![]);
        let mut bad = wire.clone();
        bad[14] = 7;
        assert_eq!(decode_nlris(&bad).unwrap(), vec![]);
    }
}
