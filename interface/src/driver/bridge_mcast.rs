//! Bridge multicast attributes (#1576): `mcast_snooping`, `mcast_querier`,
//! IGMP/MLD version of a domain's bridge, applied in place by one
//! `RTM_NEWLINK` on the existing ifindex (never a rebuild: it would flush the
//! SVI and every port). The kernel has a single snooping flag for both
//! families, so it is `igmp || mld`. Snooping is written 0 when off, since a
//! new Linux bridge snoops by default.

use async_trait::async_trait;
use futures::StreamExt;
use netlink_packet_core::{NetlinkMessage, NetlinkPayload, NLM_F_ACK, NLM_F_REQUEST};
use rtnetlink::packet_route::link::{
    BridgeMulticastRouterType, InfoBridge, InfoData, InfoKind, LinkAttribute, LinkInfo, LinkMessage,
};
use rtnetlink::packet_route::RouteNetlinkMessage;
use rtnetlink::Handle;
use tracing::{info, warn};

use super::DriverError;
use crate::state::BroadcastDomainState;

/// Kernel default IGMP version, also what an unset version resolves to.
pub const DEFAULT_IGMP_VERSION: u8 = 2;
/// Kernel default MLD version, also what an unset version resolves to.
pub const DEFAULT_MLD_VERSION: u8 = 1;

/// The four kernel bridge attributes this module owns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mcast {
    pub snooping: bool,
    pub querier: bool,
    pub igmp_version: u8,
    pub mld_version: u8,
    /// The bridge device is a permanent multicast router port (`mcast_router 2`).
    pub router: bool,
}

const KERNEL_DEFAULT: Mcast = Mcast {
    snooping: false,
    querier: false,
    igmp_version: DEFAULT_IGMP_VERSION,
    mld_version: DEFAULT_MLD_VERSION,
    router: false,
};

/// What `d` asks of the kernel.
pub fn desired_mcast(d: &BroadcastDomainState) -> Mcast {
    Mcast {
        snooping: d.igmp_snooping || d.mld_snooping,
        querier: d.multicast_querier,
        igmp_version: d.igmp_version,
        mld_version: d.mld_version,
        router: d.mcast_router,
    }
}

/// `Some(desired)` when the kernel differs, `None` when nothing is to be written.
pub fn mcast_diff(read: Mcast, desired: Mcast) -> Option<Mcast> {
    (read != desired).then_some(desired)
}

/// The kernel operations this module needs; `Handle` is the real one.
#[async_trait]
pub trait McastKernel: Sync {
    /// The bridge's current values.
    async fn read(&self, index: u32) -> Result<Mcast, DriverError>;
    /// Writes all four, versions first, snooping last.
    async fn write(&self, index: u32, m: Mcast) -> Result<(), DriverError>;
}

/// Extracts the four values from a bridge link; absent ones read as the
/// kernel defaults.
pub fn mcast_of(link: &LinkMessage) -> Mcast {
    let mut m = KERNEL_DEFAULT;
    for a in &link.attributes {
        let LinkAttribute::LinkInfo(infos) = a else {
            continue;
        };
        for i in infos {
            if let LinkInfo::Data(InfoData::Bridge(opts)) = i {
                for o in opts {
                    match o {
                        InfoBridge::MulticastSnooping(v) => m.snooping = *v,
                        InfoBridge::MulticastQuerier(v) => m.querier = *v,
                        InfoBridge::MulticastIgmpVersion(v) => m.igmp_version = *v,
                        InfoBridge::MulticastMldVersion(v) => m.mld_version = *v,
                        InfoBridge::MulticastRouter(v) => {
                            m.router = *v == BridgeMulticastRouterType::Permanent;
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    m
}

fn write_msg(index: u32, m: Mcast) -> LinkMessage {
    let mut msg = LinkMessage::default();
    msg.header.index = index;
    msg.attributes.push(LinkAttribute::LinkInfo(vec![
        LinkInfo::Kind(InfoKind::Bridge),
        LinkInfo::Data(InfoData::Bridge(vec![
            InfoBridge::MulticastIgmpVersion(m.igmp_version),
            InfoBridge::MulticastMldVersion(m.mld_version),
            InfoBridge::MulticastQuerier(m.querier),
            InfoBridge::MulticastRouter(if m.router {
                BridgeMulticastRouterType::Permanent
            } else {
                BridgeMulticastRouterType::TempQuery
            }),
            InfoBridge::MulticastSnooping(m.snooping),
        ])),
    ]));
    msg
}

#[async_trait]
impl McastKernel for Handle {
    async fn read(&self, index: u32) -> Result<Mcast, DriverError> {
        let mut links = self.link().get().match_index(index).execute();
        let link = links.next().await.transpose()?;
        Ok(link.as_ref().map_or(KERNEL_DEFAULT, mcast_of))
    }

    async fn write(&self, index: u32, m: Mcast) -> Result<(), DriverError> {
        // RTM_NEWLINK without CREATE: RTM_SETLINK ignores IFLA_LINKINFO.
        let mut req = NetlinkMessage::from(RouteNetlinkMessage::NewLink(write_msg(index, m)));
        req.header.flags = NLM_F_REQUEST | NLM_F_ACK;
        let mut response = self.clone().request(req)?;
        while let Some(r) = response.next().await {
            if let NetlinkPayload::Error(e) = r.payload
                && e.raw_code() != 0
            {
                return Err(rtnetlink::Error::NetlinkError(e).into());
            }
        }
        Ok(())
    }
}

/// Brings the bridge `index` to `desired`'s multicast attributes, only when
/// the kernel differs. A failed write is a warning, never a rebuild. The
/// `applied` line carries the values read back after the write.
pub async fn reconcile_mcast(
    k: &dyn McastKernel,
    desired: &BroadcastDomainState,
    bridge: &str,
    index: u32,
) {
    let res: Result<Option<Mcast>, DriverError> = async {
        let want = desired_mcast(desired);
        let Some(w) = mcast_diff(k.read(index).await?, want) else {
            return Ok(None);
        };
        k.write(index, w).await?;
        Ok(Some(k.read(index).await?))
    }
    .await;
    match res {
        Ok(Some(now)) => {
            info!(domain = %desired.name, bridge = %bridge, igmp = desired.igmp_snooping,
                mld = desired.mld_snooping, snooping = now.snooping, querier = now.querier,
                igmp_version = now.igmp_version, mld_version = now.mld_version,
                evt = "multicast-snooping-applied", "multicast snooping applied"
            );
        }
        Ok(None) => {}
        Err(e) => {
            warn!(domain = %desired.name, bridge = %bridge, error = %e, "failed to apply multicast snooping");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn state(igmp: bool, mld: bool, q: bool, iv: u8, mv: u8) -> BroadcastDomainState {
        BroadcastDomainState {
            anycast_mac: None,
            description: None,
            name: "bd".into(),
            addresses: vec![],
            routing_table: None,
            bridge_name: None,
            link_local_address: None,
            mtu: None,
            vlan_aware: false,
            igmp_snooping: igmp,
            mld_snooping: mld,
            multicast_querier: q,
            igmp_version: iv,
            mld_version: mv,
            mcast_router: false,
        }
    }

    struct Fake {
        m: Mutex<Mcast>,
        writes: Mutex<u32>,
        fail: bool,
    }

    #[async_trait]
    impl McastKernel for Fake {
        async fn read(&self, _: u32) -> Result<Mcast, DriverError> {
            Ok(*self.m.lock().unwrap())
        }
        async fn write(&self, _: u32, m: Mcast) -> Result<(), DriverError> {
            if self.fail {
                return Err(DriverError::LinkNotFoundAfterCreate("x".into()));
            }
            *self.writes.lock().unwrap() += 1;
            *self.m.lock().unwrap() = m;
            Ok(())
        }
    }

    fn fake(snooping: bool, fail: bool) -> Fake {
        Fake {
            m: Mutex::new(Mcast {
                snooping,
                ..KERNEL_DEFAULT
            }),
            writes: Mutex::new(0),
            fail,
        }
    }

    #[test]
    fn desired_ors_the_two_families_and_diff_is_none_when_equal() {
        let d = desired_mcast(&state(false, true, true, 2, 2));
        assert!(d.snooping && d.querier);
        assert_eq!(mcast_diff(d, d), None);
        let mut other = d;
        other.querier = false;
        assert_eq!(mcast_diff(other, d), Some(d));
    }

    #[test]
    fn mcast_of_reads_attributes_and_defaults() {
        assert_eq!(mcast_of(&LinkMessage::default()), KERNEL_DEFAULT);
        let m = Mcast {
            router: false,
            snooping: true,
            querier: true,
            igmp_version: 3,
            mld_version: 2,
        };
        assert_eq!(mcast_of(&write_msg(7, m)), m);
        let r = Mcast { router: true, ..m };
        assert_eq!(mcast_of(&write_msg(7, r)), r);
        let mut s = state(true, false, false, 2, 1);
        s.mcast_router = true;
        assert!(desired_mcast(&s).router);
    }

    #[tokio::test]
    async fn off_on_a_snooping_bridge_writes_zero_then_is_quiet() {
        let k = fake(true, false);
        let d = state(false, false, false, 2, 1);
        reconcile_mcast(&k, &d, "br1", 3).await;
        assert!(!k.m.lock().unwrap().snooping);
        reconcile_mcast(&k, &d, "br1", 3).await;
        assert_eq!(*k.writes.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn enable_writes_all_values_and_a_failed_write_is_swallowed() {
        let k = fake(false, false);
        reconcile_mcast(&k, &state(true, true, true, 3, 2), "br1", 3).await;
        assert_eq!(
            *k.m.lock().unwrap(),
            Mcast {
                router: false,
                snooping: true,
                querier: true,
                igmp_version: 3,
                mld_version: 2
            }
        );
        let bad = fake(false, true);
        reconcile_mcast(&bad, &state(true, false, false, 2, 1), "br1", 3).await;
        assert!(!bad.m.lock().unwrap().snooping);
    }
}
