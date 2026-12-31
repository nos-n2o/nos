//! BGP SR Policy (RFC 9830, SAFI 73, #2061): the NLRI, and what the Tunnel
//! Encapsulation attribute of a candidate path says. Pure. The RIB holds the
//! NLRI and the attribute as opaque bytes (`rib::opaque`) and passes them on
//! unchanged; [`candidate`] reads the best path for `nos-ribd`, which decides
//! whether it is valid and active.
//!
//! ponytail: receive and reflect only, nothing here originates a policy.
//! ENLP and Priority are checked and not used; an `SRv6` Binding SID and the
//! segment types other than A and B make a path unusable.

use std::net::{IpAddr, Ipv4Addr};

use bytes::Bytes;
use nos_proto::{BgpSrList, BgpSrPath, BgpSrSegment, BgpSrSid};
use tracing::{debug, warn};

use crate::message::{RawAttribute, WireError, COMMUNITY_NO_ADVERTISE};
use crate::rib::RibRoute;

pub(crate) const SAFI_SR_POLICY: u8 = 73;
pub(crate) const ATTR_TUNNEL_ENCAP: u8 = 23;
const TUNNEL_SR_POLICY: u16 = 15;
/// RFC 9256 section 2.7.
const DEFAULT_PREFERENCE: u32 = 100;
/// Bytes of a name that are shown.
const NAME_BYTES: usize = 64;

/// Whether an MP attribute is of the SR Policy families.
pub(crate) fn is_sr_policy(afi: u16, safi: u8) -> bool {
    safi == SAFI_SR_POLICY && matches!(afi, 1 | 2)
}

/// Cuts an MP attribute's NLRI field into whole NLRIs (length octet
/// included). A length that runs over the end is an error (the family is
/// disabled); an NLRI of a wrong length or of colour 0 is left out: it names
/// no route, so there is nothing to withdraw.
///
/// # Errors
/// `MalformedMpAttribute`.
pub fn split_nlris(afi: u16, data: &[u8]) -> Result<Vec<Bytes>, WireError> {
    let mut out = Vec::new();
    let mut left = data;
    while let Some(&bits) = left.first() {
        let (one, rest) = left
            .split_at_checked(1 + usize::from(bits).div_ceil(8))
            .ok_or(WireError::MalformedMpAttribute)?;
        if parse_nlri(afi, one).is_some() {
            out.push(Bytes::copy_from_slice(one));
        } else {
            warn!(
                afi,
                bits,
                evt = "malformed-sr-policy-nlri-discarded",
                "malformed sr policy nlri discarded"
            );
        }
        left = rest;
    }
    Ok(out)
}

/// (distinguisher, colour, endpoint).
fn parse_nlri(afi: u16, nlri: &[u8]) -> Option<(u32, u32, IpAddr)> {
    let (&bits, v) = nlri.split_first()?;
    let endpoint: IpAddr = match (afi, bits) {
        (1, 96) => <[u8; 4]>::try_from(v.get(8..)?).ok()?.into(),
        (2, 192) => <[u8; 16]>::try_from(v.get(8..)?).ok()?.into(),
        _ => return None,
    };
    let color = be32(v.get(4..8)?)?;
    (color != 0).then_some((be32(v.get(..4)?)?, color, endpoint))
}

fn be32(v: &[u8]) -> Option<u32> {
    Some(u32::from_be_bytes(v.try_into().ok()?))
}

/// The attribute as it is stored, and sent again: nothing of it changes.
pub(crate) fn raw_attribute(flags: u8, value: Bytes) -> RawAttribute {
    RawAttribute {
        flags,
        attr_type: ATTR_TUNNEL_ENCAP,
        value,
    }
}

/// Whether an announcement is well-formed (RFC 9830 section 4.2.1): one SR
/// Policy tunnel of valid syntax, and `NO_ADVERTISE` or a Route Target of the
/// IPv4 address format. Otherwise it is treat-as-withdraw.
#[must_use]
pub fn well_formed(attribute: Option<&[u8]>, communities: &[u32], ext: &[u64]) -> bool {
    let reason = if attribute.and_then(parse_attribute).is_none() {
        "tunnel encapsulation attribute missing or malformed"
    } else if !communities.contains(&COMMUNITY_NO_ADVERTISE) && targets(ext).next().is_none() {
        "neither NO_ADVERTISE nor an IPv4 route target"
    } else {
        return true;
    };
    warn!(
        reason,
        evt = "malformed-sr-policy-route",
        "malformed sr policy route, treated as withdrawn"
    );
    false
}

/// The nodes of the IPv4-address-format Route Targets.
fn targets(ext: &[u64]) -> impl Iterator<Item = Ipv4Addr> + '_ {
    ip_communities(ext, 0x02)
}

/// The address of each transitive IPv4-address-specific extended community of
/// `subtype`.
fn ip_communities(ext: &[u64], subtype: u8) -> impl Iterator<Item = Ipv4Addr> + '_ {
    ext.iter().filter_map(move |c| match c.to_be_bytes() {
        [1, s, ip @ .., _, _] if s == subtype => Some(Ipv4Addr::from(ip)),
        _ => None,
    })
}

/// What the attribute says.
#[derive(Debug, Default, PartialEq, Eq)]
struct Attribute {
    preference: Option<u32>,
    /// The flags and the label.
    binding_sid: Option<(u8, Option<u32>)>,
    path_name: Option<String>,
    policy_name: Option<String>,
    lists: Vec<BgpSrList>,
    /// Something this router cannot honour: the path is not usable.
    unsupported: Option<&'static str>,
}

/// `None`: a syntax error.
fn parse_attribute(value: &[u8]) -> Option<Attribute> {
    let (head, v) = value.split_at_checked(4)?;
    let kind = u16::from_be_bytes([head[0], head[1]]);
    // Exactly one TLV: another tunnel type, or a second one, is malformed.
    if kind != TUNNEL_SR_POLICY || usize::from(u16::from_be_bytes([head[2], head[3]])) != v.len() {
        return None;
    }
    let mut out = Attribute::default();
    // The policy name, ENLP and Priority too count once, their first one.
    let mut left = v;
    while !left.is_empty() {
        let (kind, v, rest) = sub_tlv(left, true)?;
        left = rest;
        match kind {
            12 if v.len() == 6 => {
                out.preference.get_or_insert(be32(&v[2..])?);
            }
            13 if matches!(v.len(), 2 | 6 | 18) => {
                if v.len() == 18 {
                    out.unsupported = Some("an SRv6 binding SID");
                }
                let label = (v.len() == 6).then(|| be32(&v[2..])).flatten();
                out.binding_sid
                    .get_or_insert((v[0], label.map(|l| l >> 12)));
            }
            // ENLP and Priority.
            14 if v.len() == 3 => {}
            15 if v.len() == 2 => {}
            20 if matches!(v.len(), 18 | 26) => out.unsupported = Some("an SRv6 binding SID"),
            128 => {
                let (list, unsupported) = segment_list(v)?;
                out.lists.push(list);
                out.unsupported = out.unsupported.or(unsupported);
            }
            129 => {
                out.path_name.get_or_insert(name(v.get(1..)?));
            }
            130 => {
                out.policy_name.get_or_insert(name(v.get(1..)?));
            }
            12..=15 | 20 => return None,
            // The sub-TLVs of RFC 9012 and its first users mean nothing here.
            1..=11 => {}
            _ => out.unsupported = Some("an unknown sub-tlv"),
        }
    }
    Some(out)
}

/// The first sub-TLV of `v`: type, value, the rest. A type of 128 or more has
/// a length of two octets when `wide`.
fn sub_tlv(v: &[u8], wide: bool) -> Option<(u8, &[u8], &[u8])> {
    let (&kind, v) = v.split_first()?;
    let (len, v) = if wide && kind >= 128 {
        let (len, v) = v.split_at_checked(2)?;
        (usize::from(u16::from_be_bytes([len[0], len[1]])), v)
    } else {
        let (&len, v) = v.split_first()?;
        (usize::from(len), v)
    };
    let (value, rest) = v.split_at_checked(len)?;
    Some((kind, value, rest))
}

fn segment_list(v: &[u8]) -> Option<(BgpSrList, Option<&'static str>)> {
    let mut left = v.get(1..)?;
    let mut weight = None;
    let mut segments = Vec::new();
    let mut unsupported = None;
    while !left.is_empty() {
        let (kind, v, rest) = sub_tlv(left, false)?;
        left = rest;
        let sid = match kind {
            9 if v.len() == 6 => {
                weight.get_or_insert(be32(&v[2..])?);
                continue;
            }
            1 if v.len() == 6 => BgpSrSid::Label(be32(&v[2..])? >> 12),
            // The endpoint behaviour is for the headend's checks: not used.
            13 if matches!(v.len(), 18 | 26) => {
                BgpSrSid::Srv6(<[u8; 16]>::try_from(&v[2..18]).ok()?.into())
            }
            1 | 9 | 13 => return None,
            _ => {
                unsupported = Some("a segment type other than A and B");
                continue;
            }
        };
        segments.push(BgpSrSegment {
            sid,
            verify: v[0] & 0x80 != 0,
        });
    }
    let list = BgpSrList {
        weight: weight.unwrap_or(1),
        segments,
    };
    Some((list, unsupported))
}

/// A peer's text, safe to print.
fn name(v: &[u8]) -> String {
    let text = String::from_utf8_lossy(&v[..v.len().min(NAME_BYTES)]);
    text.escape_default().to_string()
}

/// The candidate path of a best route when this router may use it (RFC 9830
/// section 4.2.2): a Route Target names it, or there is none and the route
/// has `NO_ADVERTISE`.
#[must_use]
pub fn candidate(
    afi: u16,
    nlri: &[u8],
    route: &RibRoute,
    local_as: u32,
    router_id: Ipv4Addr,
) -> Option<BgpSrPath> {
    let (discriminator, color, endpoint) = parse_nlri(afi, nlri)?;
    let ext = &route.extended_communities;
    let ours = if targets(ext).next().is_none() {
        route.communities.contains(&COMMUNITY_NO_ADVERTISE)
    } else {
        targets(ext).any(|t| t == router_id)
    };
    if !ours {
        return None;
    }
    let mut raw = route.unknown.iter();
    let raw = raw.find(|a| a.attr_type == ATTR_TUNNEL_ENCAP)?;
    let a = parse_attribute(&raw.value)?;
    if let Some(reason) = a.unsupported {
        debug!(color, endpoint = %endpoint, reason, evt = "sr-policy-path-not-usable", "sr policy path not usable");
        return None;
    }
    let (flags, binding_sid) = a.binding_sid.unwrap_or_default();
    // RFC 9830 section 2.1: the Route Origin community, else the originator.
    let node = ip_communities(ext, 0x03)
        .next()
        .or(route.originator_id)
        .or(route.router_id);
    Some(BgpSrPath {
        color,
        endpoint,
        discriminator,
        originator: (
            crate::rpki::origin_as(&route.as_path, local_as).unwrap_or(0),
            node.unwrap_or(Ipv4Addr::UNSPECIFIED),
        ),
        preference: a.preference.unwrap_or(DEFAULT_PREFERENCE),
        binding_sid,
        binding_sid_only: flags & 0x80 != 0,
        drop_upon_invalid: flags & 0x40 != 0,
        name: a.path_name.or(a.policy_name),
        segment_lists: a.lists,
    })
}

#[cfg(test)]
#[path = "sr_policy_tests.rs"]
mod tests;
