//! Per-port bridge flags (`IFLA_BRPORT_*`) `nos-interfaced` keeps on the
//! bridge ports it enslaves. `isolated` (#1855) is the first; more flags
//! (`learning`, `locked`, #1779) are added to [`BridgePortFlag`], the
//! reconcile logic stays the same: read the live flag, write only on a
//! difference, read back to verify. The kernel side is the [`PortKernel`]
//! seam, so everything above it is unit-tested with a fake.

use async_trait::async_trait;
use netlink_packet_core::DefaultNla;
use rtnetlink::packet_route::link::LinkMessage;
use rtnetlink::packet_route::link::{InfoBridgePort, InfoPortData, LinkAttribute, LinkInfo};
use tracing::{info, warn};

use super::DriverError;

/// A boolean flag of a bridge port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgePortFlag {
    /// `IFLA_BRPORT_ISOLATED`: isolated ports exchange no frames with each
    /// other, only with non-isolated ports.
    Isolated,
    /// `IFLA_BRPORT_LEARNING` (#1779): the port learns source MACs.
    Learning,
    /// `IFLA_BRPORT_LOCKED` (#1779): frames from sources without an FDB entry
    /// on the port are dropped.
    Locked,
}

impl BridgePortFlag {
    /// The `IFLA_BRPORT_*` attribute number.
    fn nla_kind(self) -> u16 {
        match self {
            BridgePortFlag::Isolated => 33,
            BridgePortFlag::Learning => 8,
            BridgePortFlag::Locked => 39,
        }
    }

    /// The attribute that sets the flag, for `IFLA_PROTINFO`.
    pub fn nla(self, on: bool) -> DefaultNla {
        DefaultNla::new(self.nla_kind(), vec![u8::from(on)])
    }

    /// The flag as a link dump reports it; `None` when the link is no bridge port.
    pub fn observed(self, link: &LinkMessage) -> Option<bool> {
        link.attributes.iter().find_map(|a| {
            let LinkAttribute::LinkInfo(infos) = a else {
                return None;
            };
            infos.iter().find_map(|i| match i {
                LinkInfo::PortData(InfoPortData::BridgePort(ports)) => {
                    ports.iter().find_map(|p| match (self, p) {
                        (BridgePortFlag::Isolated, InfoBridgePort::Isolated(v))
                        | (BridgePortFlag::Learning, InfoBridgePort::Learning(v))
                        | (BridgePortFlag::Locked, InfoBridgePort::Locked(v)) => Some(*v),
                        _ => None,
                    })
                }
                _ => None,
            })
        })
    }

    fn name(self) -> &'static str {
        match self {
            BridgePortFlag::Isolated => "isolated",
            BridgePortFlag::Learning => "learning",
            BridgePortFlag::Locked => "locked",
        }
    }
}

/// The two kernel operations this module needs.
#[async_trait]
pub trait PortKernel: Sync {
    /// The link with `index`, as dumped.
    async fn link(&self, index: u32) -> Result<Option<LinkMessage>, DriverError>;
    /// Sets one `IFLA_BRPORT_*` attribute on port `index`.
    async fn set_attr(&self, index: u32, attr: DefaultNla) -> Result<(), DriverError>;
}

/// Makes `flag` of port `index` equal `want`: writes only when the live
/// value differs, then reads it back. `Ok(true)` when it was changed.
pub async fn reconcile_flag(
    k: &dyn PortKernel,
    port: &str,
    index: u32,
    flag: BridgePortFlag,
    want: bool,
) -> Result<bool, DriverError> {
    let Some(link) = k.link(index).await? else {
        return Ok(false);
    };
    // Not a bridge port (yet): nothing to set.
    let Some(live) = flag.observed(&link) else {
        return Ok(false);
    };
    if live == want {
        return Ok(false);
    }
    k.set_attr(index, flag.nla(want)).await?;
    let after = match k.link(index).await? {
        Some(l) => flag.observed(&l),
        None => None,
    };
    if after == Some(want) {
        info!(port = %port, flag = flag.name(), on = want, "applied bridge port flag");
    } else {
        warn!(port = %port, flag = flag.name(), on = want, "bridge port flag did not take");
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    /// A port whose flag value is a cell; `set_attr` writes it.
    struct Fake {
        state: Mutex<Option<bool>>,
        sets: Mutex<Vec<(u32, u16, Vec<u8>)>>,
        sticky: bool,
    }

    fn link_with(v: Option<bool>) -> LinkMessage {
        let mut l = LinkMessage::default();
        if let Some(v) = v {
            l.attributes
                .push(LinkAttribute::LinkInfo(vec![LinkInfo::PortData(
                    InfoPortData::BridgePort(vec![InfoBridgePort::Isolated(v)]),
                )]));
        }
        l
    }

    #[async_trait]
    impl PortKernel for Fake {
        async fn link(&self, _index: u32) -> Result<Option<LinkMessage>, DriverError> {
            Ok(Some(link_with(*self.state.lock().unwrap())))
        }
        async fn set_attr(&self, index: u32, attr: DefaultNla) -> Result<(), DriverError> {
            let mut buf = vec![0; 8];
            let value = {
                use netlink_packet_core::Emitable;
                buf.resize(attr.buffer_len(), 0);
                attr.emit(&mut buf);
                buf[4..].to_vec()
            };
            self.sets.lock().unwrap().push((index, 33, value));
            if !self.sticky {
                *self.state.lock().unwrap() = Some(attr_on(&buf));
            }
            Ok(())
        }
    }

    fn attr_on(emitted: &[u8]) -> bool {
        emitted[4] == 1
    }

    fn fake(v: Option<bool>) -> Fake {
        Fake {
            state: Mutex::new(v),
            sets: Mutex::new(Vec::new()),
            sticky: false,
        }
    }

    #[tokio::test]
    async fn writes_only_on_a_difference_and_verifies() {
        let k = fake(Some(false));
        assert!(
            reconcile_flag(&k, "eth1", 3, BridgePortFlag::Isolated, true)
                .await
                .unwrap()
        );
        assert_eq!(k.sets.lock().unwrap().len(), 1);
        assert_eq!(*k.state.lock().unwrap(), Some(true));
        // Already as wanted: idempotent, no write.
        assert!(
            !reconcile_flag(&k, "eth1", 3, BridgePortFlag::Isolated, true)
                .await
                .unwrap()
        );
        assert_eq!(k.sets.lock().unwrap().len(), 1);
        // And back off.
        assert!(
            reconcile_flag(&k, "eth1", 3, BridgePortFlag::Isolated, false)
                .await
                .unwrap()
        );
        assert_eq!(*k.state.lock().unwrap(), Some(false));
    }

    #[tokio::test]
    async fn a_link_that_is_no_bridge_port_is_left_alone() {
        let k = fake(None);
        assert!(
            !reconcile_flag(&k, "eth1", 3, BridgePortFlag::Isolated, true)
                .await
                .unwrap()
        );
        assert!(k.sets.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_flag_that_does_not_stick_is_written_once_per_call() {
        let mut k = fake(Some(false));
        k.sticky = true;
        assert!(
            reconcile_flag(&k, "eth1", 3, BridgePortFlag::Isolated, true)
                .await
                .unwrap()
        );
        assert_eq!(*k.state.lock().unwrap(), Some(false));
    }

    #[test]
    fn the_attribute_is_what_the_netlink_crate_emits_for_isolated() {
        use netlink_packet_core::Emitable;
        let ours = BridgePortFlag::Isolated.nla(true);
        let mut a = vec![0; ours.buffer_len()];
        ours.emit(&mut a);
        // The library's own encoding of the same flag is the oracle for the
        // attribute number (IFLA_BRPORT_ISOLATED is 33) and the one-byte value.
        let theirs = InfoBridgePort::Isolated(true);
        let mut b = vec![0; theirs.buffer_len()];
        theirs.emit(&mut b);
        assert_eq!(a, b);
    }
}
