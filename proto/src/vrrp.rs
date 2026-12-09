//! `nos-vrrpd`'s IPC query protocol (#1766): backs `nos-cli`'s `show vrrp`
//! and the REST `GET /v1/vrrp`. A one-shot request/event pair framed by
//! `IpcCodec` over a Unix socket resolved via the watchdog broker
//! (`ServiceRef::Vrrp`).

use std::net::IpAddr;

use nos_proto_derive::View;
use serde::{Deserialize, Serialize};

/// RFC 9568 s6.4 state of one virtual router.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum VrrpState {
    /// Waiting for its link (absent, down, or no source address yet).
    #[default]
    Initialize,
    /// Listening to the Active router.
    Backup,
    /// Forwarding for the virtual addresses.
    Active,
}

impl std::fmt::Display for VrrpState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Initialize => "initialize",
            Self::Backup => "backup",
            Self::Active => "active",
        })
    }
}

/// One virtual router (one group, one family) as `nos-vrrpd` runs it.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, View)]
pub struct VrrpRouterStatus {
    /// Where the group is configured (`eth1.10`, `broadcast-domain d`).
    #[view(brief, sort)]
    pub attach: String,
    /// Kernel device it runs on (empty while unresolved).
    #[view(brief)]
    pub device: String,
    /// Virtual Router Identifier.
    #[view(brief)]
    pub vrid: u8,
    /// `ipv4` or `ipv6`.
    #[view(brief)]
    pub family: String,
    /// Current state.
    #[view(brief, text)]
    pub state: VrrpState,
    /// Configured priority.
    #[view()]
    pub priority: u8,
    /// Priority after tracking, the one advertised.
    #[view(brief)]
    pub effective_priority: u8,
    /// Primary address of the current Active router (ours while Active);
    /// `None` while unknown.
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    #[view(brief, text)]
    pub active_address: Option<IpAddr>,
    /// Advertisement interval in use, centiseconds (the Active's while Backup).
    #[view()]
    pub advertisement_interval: u16,
    /// Virtual addresses.
    #[cfg_attr(feature = "openapi", schema(value_type = Vec<String>))]
    #[view(text)]
    pub virtual_addresses: Vec<IpAddr>,
    /// Whether packets to the virtual addresses are accepted.
    #[view(unit = bool)]
    pub accept_mode: bool,
    /// Packets to a virtual address dropped while `accept_mode` is off.
    #[view(unit = count)]
    pub accept_drops: u64,
    /// State changes since the virtual router started.
    #[view(unit = count)]
    pub transitions: u64,
    /// Advertisements sent.
    #[view(unit = count)]
    pub adverts_sent: u64,
    /// Valid advertisements received.
    #[view(unit = count)]
    pub adverts_received: u64,
    /// Advertisements discarded (bad TTL, checksum, version, length).
    #[view(unit = count)]
    pub adverts_invalid: u64,
}

/// Messages sent from a client to `nos-vrrpd`'s IPC socket. New variants
/// must be appended (postcard indexes by position).
#[derive(Debug, Serialize, Deserialize)]
pub enum VrrpRequest {
    /// One-shot: every virtual router.
    GetRouters,
}

/// Role classification of `nos-vrrpd`'s requests, with no wildcard arm.
#[must_use]
pub fn allowed(role: crate::Role, request: &VrrpRequest) -> bool {
    match request {
        VrrpRequest::GetRouters => matches!(role, crate::Role::User | crate::Role::Restd),
    }
}

/// Messages sent from `nos-vrrpd` to a query client.
#[derive(Debug, Serialize, Deserialize)]
pub enum VrrpEvent {
    /// Reply to `GetRouters`, sorted by attach point, vrid, family.
    Routers(Vec<VrrpRouterStatus>),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Role;

    #[test]
    fn only_people_query() {
        for role in Role::ALL {
            assert_eq!(
                allowed(role, &VrrpRequest::GetRouters),
                matches!(role, Role::User | Role::Restd)
            );
        }
    }

    #[test]
    fn state_names() {
        assert_eq!(VrrpState::default().to_string(), "initialize");
        assert_eq!(VrrpState::Backup.to_string(), "backup");
        assert_eq!(VrrpState::Active.to_string(), "active");
    }
}
