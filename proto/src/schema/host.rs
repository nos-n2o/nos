//! `Host`: a server address that is an IP or a DNS name (#1773). It has one
//! text form (an IP literal, else an RFC 1123 name), so a config written
//! when the field was an `IpAddr` still loads. A name needs `Config.dns`.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::cli::{CliValue, Kind};

/// A server address: an IP literal or a DNS name.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Host {
    /// An IP literal.
    Ip(IpAddr),
    /// A DNS name (RFC 1123, at most 253 bytes).
    Name(String),
}

/// Whether `name` is an RFC 1123 hostname: labels of 1 to 63 letters, digits
/// and hyphens, none starting or ending with a hyphen, at most 253 bytes in
/// all, and not all digits and dots (so `1.2.3` stays an error).
pub fn valid_dns_name(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    let labels_ok = name.split('.').all(|l| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
    });
    labels_ok && name.bytes().any(|c| c.is_ascii_alphabetic())
}

/// `Host::from_str` failed: not an IP and not a DNS name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostError(pub String);

impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for HostError {}

impl FromStr for Host {
    type Err = HostError;
    fn from_str(s: &str) -> Result<Self, HostError> {
        if let Ok(ip) = s.parse::<IpAddr>() {
            return Ok(Host::Ip(ip));
        }
        if valid_dns_name(s) {
            return Ok(Host::Name(s.to_string()));
        }
        Err(HostError(format!(
            "'{s}' is neither an IP address nor a DNS name"
        )))
    }
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Host::Ip(ip) => ip.fmt(f),
            Host::Name(n) => f.write_str(n),
        }
    }
}

impl Host {
    /// The IP literal, if this is one.
    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            Host::Ip(ip) => Some(*ip),
            Host::Name(_) => None,
        }
    }
}

impl From<IpAddr> for Host {
    fn from(ip: IpAddr) -> Self {
        Host::Ip(ip)
    }
}

impl Default for Host {
    fn default() -> Self {
        Host::Ip(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
    }
}

impl Serialize for Host {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Host {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

impl CliValue for Host {
    fn kind() -> Kind {
        Kind::Str
    }
}

#[cfg(feature = "arbitrary")]
impl<'a> arbitrary::Arbitrary<'a> for Host {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        Ok(Host::Ip(IpAddr::arbitrary(u)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_and_name_round_trip() {
        for s in ["192.0.2.1", "2001:db8::1", "ntp.example.com", "a-b.c1"] {
            let h: Host = s.parse().unwrap();
            assert_eq!(h.to_string(), s);
            let j = serde_json::to_string(&h).unwrap();
            assert_eq!(serde_json::from_str::<Host>(&j).unwrap(), h);
            let p = postcard::to_allocvec(&h).unwrap();
            assert_eq!(postcard::from_bytes::<Host>(&p).unwrap(), h);
        }
        assert!(matches!("192.0.2.1".parse::<Host>(), Ok(Host::Ip(_))));
        assert!(matches!("x.example".parse::<Host>(), Ok(Host::Name(_))));
    }

    #[test]
    fn bad_names_are_refused() {
        let long = "a".repeat(64);
        for s in [
            "", "-a.com", "a-.com", "a..b", "1.2.3", "a b", "a_b.com", &long,
        ] {
            assert!(s.parse::<Host>().is_err(), "{s:?}");
        }
        assert!(valid_dns_name("example.com."));
    }
}
