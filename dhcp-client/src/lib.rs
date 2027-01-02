//! `nos-dhcpcd`: the DHCP client of an interface, `DHCPv4` (RFC 2131, 2132,
//! 3442) and `DHCPv6` addresses (RFC 8415), #2068. See `dhcp-client/CLAUDE.md`.

pub mod lease;
pub mod link;
pub mod link_client;
pub mod machine;
pub mod publish;
pub mod reconcile;
pub mod server;
pub mod socket;
pub mod state;
pub mod v4;
pub mod v6;
