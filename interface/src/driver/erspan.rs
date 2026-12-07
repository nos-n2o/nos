//! ERSPAN tunnel devices of the `mirror-session`s (#1777). `nos-interfaced`
//! only creates the device (`netlink-packet-route` cannot build `erspan`: the
//! `IFLA_GRE_*` data is hand-encoded here); `nos-acld` owns every tc filter
//! that mirrors into it and finds it through `LinkState.mirror_session`.
//!
//! The device name is a stable hash of the session name (`er` + 8 hex), the
//! alias `nos:erspan:<signature>` marks it ours and detects a changed
//! session (recreate). The underlay lookup uses `IFLA_GRE_LINK` = the VRF
//! device, so the routing table of the session decides the route (spike:
//! the ARP for the collector leaves through the VRF slave).

use std::net::IpAddr;

use nos_proto::Config;

/// The alias prefix of a device this module owns.
pub const ALIAS_PREFIX: &str = "nos:erspan:";

// include/uapi/linux/if_tunnel.h, `IFLA_GRE_*`.
const IFLA_GRE_LINK: u16 = 1;
const IFLA_GRE_IFLAGS: u16 = 2;
const IFLA_GRE_OFLAGS: u16 = 3;
const IFLA_GRE_IKEY: u16 = 4;
const IFLA_GRE_OKEY: u16 = 5;
const IFLA_GRE_LOCAL: u16 = 6;
const IFLA_GRE_REMOTE: u16 = 7;
const IFLA_GRE_TTL: u16 = 8;
const IFLA_GRE_ERSPAN_INDEX: u16 = 21;
const IFLA_GRE_ERSPAN_VER: u16 = 22;
const IFLA_GRE_ERSPAN_DIR: u16 = 23;
const IFLA_GRE_ERSPAN_HWID: u16 = 24;

/// `GRE_KEY` and `GRE_SEQ` of `include/uapi/linux/if_tunnel.h`, big-endian on the wire.
const GRE_KEY: u16 = 0x2000;
const GRE_SEQ: u16 = 0x1000;

/// One ERSPAN session's tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErspanSpec {
    pub session: String,
    pub local: IpAddr,
    pub remote: IpAddr,
    /// The routing table (VRF) of the underlay; `None`: the default VRF.
    pub table: Option<String>,
    pub id: u16,
    /// The kernel's `erspan_ver`: 1 (II) or 2 (III).
    pub version: u8,
}

impl ErspanSpec {
    /// The link kind: `erspan` over IPv4, `ip6erspan` over IPv6.
    pub fn kind(&self) -> &'static str {
        if self.local.is_ipv4() {
            "erspan"
        } else {
            "ip6erspan"
        }
    }

    /// The kernel device name: `er` + 8 hex of the session name's FNV-1a.
    pub fn device(&self) -> String {
        device_name(&self.session)
    }

    /// A signature of everything that needs a new device when it changes.
    pub fn signature(&self) -> String {
        let text = format!(
            "{}|{}|{}|{:?}|{}|{}",
            self.session, self.local, self.remote, self.table, self.id, self.version
        );
        format!("{:08x}", fnv1a(text.as_bytes()))
    }

    /// The `IFLA_ALIAS` of the device: marker and signature.
    pub fn alias(&self) -> String {
        format!("{ALIAS_PREFIX}{}", self.signature())
    }
}

fn fnv1a(b: &[u8]) -> u32 {
    b.iter().fold(0x811c_9dc5u32, |h, c| {
        (h ^ u32::from(*c)).wrapping_mul(0x0100_0193)
    })
}

/// The kernel device name of `session`'s ERSPAN tunnel.
pub fn device_name(session: &str) -> String {
    format!("er{:08x}", fnv1a(session.as_bytes()))
}

/// Every ERSPAN session of `cfg` that parses (validation already holds).
pub fn specs(cfg: &Config) -> Vec<ErspanSpec> {
    cfg.mirror_sessions
        .iter()
        .filter_map(|s| {
            Some(ErspanSpec {
                session: s.name.clone(),
                local: s.erspan_source.as_deref()?.parse().ok()?,
                remote: s.erspan_destination.as_deref()?.parse().ok()?,
                table: s.erspan_routing_table.clone(),
                id: s.erspan_id,
                version: s.erspan_version.kernel(),
            })
        })
        .collect()
}

fn nla(out: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    let len = u16::try_from(4 + payload.len()).expect("small attribute");
    out.extend_from_slice(&len.to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(payload);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

/// The `IFLA_INFO_DATA` payload (nested `IFLA_GRE_*`): `link` is the ifindex
/// of the VRF device that carries the underlay lookup.
pub fn info_data(spec: &ErspanSpec, link: Option<u32>) -> Vec<u8> {
    let mut out = Vec::new();
    if let Some(l) = link {
        nla(&mut out, IFLA_GRE_LINK, &l.to_ne_bytes());
    }
    // Both flag fields are big-endian __be16; the key is the ERSPAN session id.
    let flags = (GRE_KEY | GRE_SEQ).to_be_bytes();
    nla(&mut out, IFLA_GRE_IFLAGS, &GRE_KEY.to_be_bytes());
    nla(&mut out, IFLA_GRE_OFLAGS, &flags);
    nla(&mut out, IFLA_GRE_IKEY, &u32::from(spec.id).to_be_bytes());
    nla(&mut out, IFLA_GRE_OKEY, &u32::from(spec.id).to_be_bytes());
    match (spec.local, spec.remote) {
        (IpAddr::V4(l), IpAddr::V4(r)) => {
            nla(&mut out, IFLA_GRE_LOCAL, &l.octets());
            nla(&mut out, IFLA_GRE_REMOTE, &r.octets());
        }
        (IpAddr::V6(l), IpAddr::V6(r)) => {
            nla(&mut out, IFLA_GRE_LOCAL, &l.octets());
            nla(&mut out, IFLA_GRE_REMOTE, &r.octets());
        }
        // Validation refuses mixed families.
        _ => {}
    }
    nla(&mut out, IFLA_GRE_TTL, &[64]);
    nla(&mut out, IFLA_GRE_ERSPAN_VER, &[spec.version]);
    if spec.version == 1 {
        // Host order, 20 bits (a big-endian 1 is out of range).
        nla(&mut out, IFLA_GRE_ERSPAN_INDEX, &1u32.to_ne_bytes());
    } else {
        nla(&mut out, IFLA_GRE_ERSPAN_DIR, &[0]);
        nla(&mut out, IFLA_GRE_ERSPAN_HWID, &0u16.to_ne_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn specs_come_from_the_erspan_sessions_only() {
        use nos_proto::schema::{ErspanVersion, MirrorSession};
        let cfg = Config {
            mirror_sessions: vec![
                MirrorSession {
                    name: "span".into(),
                    destination_interface: Some("eth1".into()),
                    ..Default::default()
                },
                MirrorSession {
                    name: "tun".into(),
                    erspan_source: Some("10.0.0.1".into()),
                    erspan_destination: Some("10.0.0.2".into()),
                    erspan_routing_table: Some("mgmt".into()),
                    erspan_id: 9,
                    erspan_version: ErspanVersion::Iii,
                    ..Default::default()
                },
                MirrorSession {
                    name: "bad".into(),
                    erspan_source: Some("nope".into()),
                    erspan_destination: Some("10.0.0.2".into()),
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let s = specs(&cfg);
        assert_eq!(s.len(), 1);
        assert_eq!((s[0].id, s[0].version), (9, 2));
        assert_eq!(s[0].table.as_deref(), Some("mgmt"));
    }

    use super::*;

    fn spec(local: &str, remote: &str, version: u8) -> ErspanSpec {
        ErspanSpec {
            session: "s1".into(),
            local: local.parse().unwrap(),
            remote: remote.parse().unwrap(),
            table: Some("mgmt".into()),
            id: 7,
            version,
        }
    }

    /// `(kind, payload)` of every attribute.
    fn parse(mut b: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let mut v = Vec::new();
        while !b.is_empty() {
            let len = usize::from(u16::from_ne_bytes([b[0], b[1]]));
            let kind = u16::from_ne_bytes([b[2], b[3]]);
            v.push((kind, b[4..len].to_vec()));
            b = &b[len.div_ceil(4) * 4..];
        }
        v
    }

    #[test]
    fn type_ii_over_ipv4_carries_key_seq_addresses_and_index() {
        let a = parse(&info_data(&spec("10.0.0.1", "10.0.0.2", 1), Some(9)));
        let get = |k| a.iter().find(|(x, _)| *x == k).map(|(_, p)| p.clone());
        assert_eq!(get(IFLA_GRE_LINK), Some(9u32.to_ne_bytes().to_vec()));
        assert_eq!(get(IFLA_GRE_LOCAL), Some(vec![10, 0, 0, 1]));
        assert_eq!(get(IFLA_GRE_REMOTE), Some(vec![10, 0, 0, 2]));
        assert_eq!(get(IFLA_GRE_OKEY), Some(7u32.to_be_bytes().to_vec()));
        assert_eq!(get(IFLA_GRE_OFLAGS), Some(vec![0x30, 0x00]));
        assert_eq!(get(IFLA_GRE_IFLAGS), Some(vec![0x20, 0x00]));
        assert_eq!(get(IFLA_GRE_ERSPAN_VER), Some(vec![1]));
        assert!(get(IFLA_GRE_ERSPAN_HWID).is_none());
    }

    #[test]
    fn type_iii_over_ipv6_has_hwid_and_direction_and_no_link_without_a_vrf() {
        let s = spec("2001:db8::1", "2001:db8::2", 2);
        assert_eq!(s.kind(), "ip6erspan");
        let a = parse(&info_data(&s, None));
        let get = |k| a.iter().find(|(x, _)| *x == k).map(|(_, p)| p.clone());
        assert_eq!(get(IFLA_GRE_LINK), None);
        assert_eq!(get(IFLA_GRE_LOCAL).unwrap().len(), 16);
        assert_eq!(get(IFLA_GRE_ERSPAN_VER), Some(vec![2]));
        assert_eq!(get(IFLA_GRE_ERSPAN_HWID), Some(vec![0, 0]));
        assert!(get(IFLA_GRE_ERSPAN_DIR).is_some());
    }

    #[test]
    fn the_device_name_is_stable_short_and_the_signature_tracks_the_fields() {
        let a = spec("10.0.0.1", "10.0.0.2", 1);
        assert_eq!(a.device(), device_name("s1"));
        assert!(a.device().len() <= 15 && a.device().starts_with("er"));
        let mut b = a.clone();
        b.id = 8;
        assert_ne!(a.alias(), b.alias());
        assert!(a.alias().starts_with(ALIAS_PREFIX));
        assert_eq!(a.kind(), "erspan");
    }
}
