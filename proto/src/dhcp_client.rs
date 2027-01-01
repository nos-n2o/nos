//! `nos-dhcpcd`'s IPC query protocol (#2068): backs `show dhcp client` and the
//! REST `GET /v1/dhcp-client`. A one-shot request/event pair framed by
//! `IpcCodec` over a Unix socket resolved through the watchdog broker
//! (`ServiceRef::DhcpClient`). The leased address goes to `nos-interfaced`
//! (`InterfaceRequest::PushDhcpLease`), the routes to `nos-ribd`
//! (`RibRequest::PushDhcpRoutes`).

use std::net::IpAddr;

use ipnet::{IpNet, Ipv4Net};
use nos_proto_derive::View;
use serde::{Deserialize, Serialize};

/// One leased address, with what is left of its lifetimes.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, View)]
pub struct DhcpLeaseAddress {
    /// The address, with the prefix length of the link.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[cfg_attr(feature = "arbitrary", arbitrary(with = crate::arbitrary_support::ip_net))]
    #[view(brief, text)]
    pub address: IpNet,
    /// Seconds until the address must go (`u32::MAX`: never).
    #[view(brief, unit = secs)]
    pub valid_secs: u32,
    /// Seconds until the address is deprecated (`u32::MAX`: never).
    #[view(unit = secs)]
    pub preferred_secs: u32,
}

/// One route of a v4 lease (option 3 or option 121).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DhcpRoute {
    /// The prefix; `0.0.0.0/0` for the default route.
    pub prefix: Ipv4Net,
    /// The router, on the link of the lease.
    pub gateway: std::net::Ipv4Addr,
    /// `distance` of the client profile; `None`: the table's.
    pub distance: Option<u8>,
}

/// The state of a DHCP client (RFC 2131 section 4.4; the v6 client uses the
/// state with the same meaning).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DhcpClientState {
    /// The link is not there, or has no carrier.
    #[default]
    NoLink,
    /// Waits before the next try.
    Init,
    /// Asks for an offer.
    Selecting,
    /// Asks for the offered address.
    Requesting,
    /// Asks the server to confirm an address held before a restart.
    Rebooting,
    /// Has a lease.
    Bound,
    /// Past T1: asks its own server to extend the lease.
    Renewing,
    /// Past T2: asks any server.
    Rebinding,
}

/// One DHCP client: a subinterface and an address family.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, View)]
pub struct DhcpClientLinkStatus {
    /// The link as the config names it (`eth1.0`).
    #[view(brief, text, sort)]
    pub interface: String,
    /// `v4` or `v6`.
    #[view(brief, text)]
    pub family: String,
    /// The `dhcp-client-profile` attached to it.
    #[view(brief, text)]
    pub profile: String,
    /// Where the client stands.
    #[view(brief, text)]
    pub state: DhcpClientState,
    /// The leased address.
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    #[cfg_attr(feature = "arbitrary", arbitrary(with = crate::arbitrary_support::opt_ip_net))]
    #[view(brief, text)]
    pub address: Option<IpNet>,
    /// The server of the lease: its address (v4) or DUID (v6).
    #[view(brief, text)]
    pub server: Option<String>,
    /// Seconds until the lease ends; none for a lease without end.
    #[view(brief, unit = secs)]
    pub expires_in_secs: Option<u32>,
    /// Seconds until T1, the next renewal.
    #[view(unit = secs)]
    pub renew_in_secs: Option<u32>,
    /// Seconds until T2, when any server is asked.
    #[view(unit = secs)]
    pub rebind_in_secs: Option<u32>,
    /// Routes of the lease, as `<prefix> via <router>`.
    #[view(text)]
    pub routes: Vec<String>,
    /// DNS servers of the lease (`request-dns`); shown, not applied.
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    #[view(text)]
    pub dns_servers: Vec<IpAddr>,
    /// NTP servers of the lease (`request-ntp`); shown, not applied.
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    #[view(text)]
    pub ntp_servers: Vec<IpAddr>,
    /// Leases obtained from nothing.
    #[view(unit = count)]
    pub binds: u64,
    /// Leases extended.
    #[view(brief, unit = count)]
    pub renewals: u64,
    /// Times the server refused (a v4 NAK, a v6 status code).
    #[view(unit = count)]
    pub naks: u64,
    /// Leases that ended without a renewal.
    #[view(unit = count)]
    pub expiries: u64,
    /// Addresses refused because the router has them already.
    #[view(unit = count)]
    pub declines: u64,
    /// Packets dropped: not valid, or a lease this router does not accept.
    #[view(unit = count)]
    pub rejected: u64,
    /// Why the last packet, lease or send was refused.
    #[view(text)]
    pub last_error: Option<String>,
}

/// What `show dhcp client` prints.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, View)]
pub struct DhcpClientStatus {
    /// One row per subinterface and family.
    #[view(nested)]
    pub clients: Vec<DhcpClientLinkStatus>,
}

/// Messages sent from a client to `nos-dhcpcd`'s IPC socket.
///
/// New variants must always be appended, never inserted: `postcard` encodes
/// enum variants by index.
#[derive(Debug, Serialize, Deserialize)]
pub enum DhcpClientRequest {
    /// One-shot: the current state.
    Status,
}

/// Messages sent from `nos-dhcpcd` to a query client.
#[derive(Debug, Serialize, Deserialize)]
pub enum DhcpClientEvent {
    /// Reply to `Status`.
    Status(DhcpClientStatus),
}

/// The name of a client link: tag 0 is the interface itself. The same on
/// both sides of `RibRequest::PushDhcpRoutes`.
pub fn link_name(interface: &str, tag: u16) -> String {
    if tag == 0 {
        interface.to_string()
    } else {
        format!("{interface}.{tag}")
    }
}
