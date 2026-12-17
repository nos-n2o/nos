//! The tagged bridge VLAN table of `vx<vni>` for Q-in-VNI domains (#1569):
//! `nos-interfaced` makes the bridge VLAN-aware and gives its ports their
//! VLANs (#1589) but never touches the VXLAN port, which is ours. Hand-sent
//! `AF_BRIDGE` requests (no `bridge` CLI, #228); the kernel behind a trait so
//! the planning is unit-tested with a fake.

use async_trait::async_trait;
use futures::StreamExt;
use netlink_packet_core::{NetlinkMessage, NetlinkPayload, NLM_F_ACK, NLM_F_DUMP, NLM_F_REQUEST};
use rtnetlink::packet_route::link::{
    AfSpecBridge, BridgeVlanInfo, BridgeVlanInfoFlags, LinkAttribute, LinkExtentMask, LinkMessage,
};
use rtnetlink::packet_route::{AddressFamily, RouteNetlinkMessage};
use rtnetlink::Handle;
use tracing::info;

use super::DriverError;

/// The kernel's default bridge PVID: never deleted (the bridge owns it).
const DEFAULT_PVID: u16 = 1;

/// The two kernel operations the VLAN table needs.
#[async_trait]
pub trait PortVlans: Sync {
    /// The VLAN ids of bridge port `index`.
    async fn link_vlans(&self, index: u32) -> Result<Vec<u16>, DriverError>;
    /// Adds or deletes one tagged VLAN on port `index`.
    async fn vlan_change(&self, index: u32, vid: u16, add: bool) -> Result<(), DriverError>;
}

/// `(add, del)` to turn the port's `have` VLANs into `want`.
pub fn plan(have: &[u16], want: &[u16]) -> (Vec<u16>, Vec<u16>) {
    let add = want.iter().copied().filter(|v| !have.contains(v)).collect();
    let del = have
        .iter()
        .copied()
        .filter(|v| *v != DEFAULT_PVID && !want.contains(v))
        .collect();
    (add, del)
}

/// Makes port `index`'s tagged VLAN table exactly `want` (plus VID 1).
pub async fn reconcile(
    k: &dyn PortVlans,
    port: &str,
    index: u32,
    want: &[u16],
) -> Result<(), DriverError> {
    let (add, del) = plan(&k.link_vlans(index).await?, want);
    for v in &add {
        k.vlan_change(index, *v, true).await?;
    }
    for v in &del {
        k.vlan_change(index, *v, false).await?;
    }
    if !add.is_empty() || !del.is_empty() {
        info!(evt = "vxlan-port-vlans-applied", port = %port, vlans = ?want, "vxlan port vlans applied");
    }
    Ok(())
}

fn change_msg(index: u32, vid: u16) -> LinkMessage {
    let mut msg = LinkMessage::default();
    msg.header.interface_family = AddressFamily::Bridge;
    msg.header.index = index;
    msg.attributes
        .push(LinkAttribute::AfSpecBridge(vec![AfSpecBridge::VlanInfo(
            BridgeVlanInfo {
                flags: BridgeVlanInfoFlags::empty(),
                vid,
            },
        )]));
    msg
}

fn dump_msg() -> LinkMessage {
    let mut msg = LinkMessage::default();
    msg.header.interface_family = AddressFamily::Bridge;
    msg.attributes
        .push(LinkAttribute::ExtMask(vec![LinkExtentMask::Brvlan]));
    msg
}

/// The VLAN ids `links` (an `AF_BRIDGE` dump) report for port `index`.
fn vlans_of(links: &[LinkMessage], index: u32) -> Vec<u16> {
    let mut vids: Vec<u16> = links
        .iter()
        .filter(|l| l.header.index == index)
        .flat_map(|l| &l.attributes)
        .filter_map(|a| match a {
            LinkAttribute::AfSpecBridge(v) => Some(v),
            _ => None,
        })
        .flatten()
        .filter_map(|a| match a {
            AfSpecBridge::VlanInfo(v) => Some(v.vid),
            _ => None,
        })
        .collect();
    vids.sort_unstable();
    vids.dedup();
    vids
}

async fn request(
    handle: &Handle,
    msg: RouteNetlinkMessage,
    dump: bool,
) -> Result<Vec<LinkMessage>, DriverError> {
    let mut req = NetlinkMessage::from(msg);
    req.header.flags = NLM_F_REQUEST | if dump { NLM_F_DUMP } else { NLM_F_ACK };
    let mut response = handle.clone().request(req)?;
    let mut out = Vec::new();
    while let Some(m) = response.next().await {
        match m.payload {
            NetlinkPayload::Error(e) if e.raw_code() != 0 => {
                return Err(rtnetlink::Error::NetlinkError(e).into());
            }
            NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(l)) => out.push(l),
            _ => {}
        }
    }
    Ok(out)
}

#[async_trait]
impl PortVlans for Handle {
    // ponytail: one dump of every bridge port per call, once per tick per
    // VLAN-aware domain; a per-port GETLINK if a box has thousands of ports.
    async fn link_vlans(&self, index: u32) -> Result<Vec<u16>, DriverError> {
        let links = request(self, RouteNetlinkMessage::GetLink(dump_msg()), true).await?;
        Ok(vlans_of(&links, index))
    }

    async fn vlan_change(&self, index: u32, vid: u16, add: bool) -> Result<(), DriverError> {
        let msg = change_msg(index, vid);
        let msg = if add {
            RouteNetlinkMessage::SetLink(msg)
        } else {
            RouteNetlinkMessage::DelLink(msg)
        };
        request(self, msg, false).await.map(drop)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    #[test]
    fn plan_adds_missing_and_keeps_vid_1() {
        assert_eq!(plan(&[1, 100, 300], &[100, 200]), (vec![200], vec![300]));
        assert_eq!(plan(&[1], &[]), (vec![], vec![]));
    }

    #[test]
    fn the_dump_reports_one_ports_vlans() {
        let link = |index, vids: &[u16]| {
            let mut l = LinkMessage::default();
            l.header.index = index;
            l.attributes.push(LinkAttribute::AfSpecBridge(
                vids.iter()
                    .map(|&vid| {
                        AfSpecBridge::VlanInfo(BridgeVlanInfo {
                            flags: BridgeVlanInfoFlags::empty(),
                            vid,
                        })
                    })
                    .collect(),
            ));
            l
        };
        let dump = [link(4, &[200, 100, 100]), link(5, &[7])];
        assert_eq!(vlans_of(&dump, 4), vec![100, 200]);
        assert_eq!(vlans_of(&dump, 9), Vec::<u16>::new());
        let m = change_msg(4, 100);
        assert_eq!(m.header.index, 4);
        assert_eq!(dump_msg().header.interface_family, AddressFamily::Bridge);
    }

    struct Fake(Mutex<Vec<u16>>);

    #[async_trait]
    impl PortVlans for Fake {
        async fn link_vlans(&self, _: u32) -> Result<Vec<u16>, DriverError> {
            Ok(self.0.lock().unwrap().clone())
        }
        async fn vlan_change(&self, _: u32, vid: u16, add: bool) -> Result<(), DriverError> {
            let mut v = self.0.lock().unwrap();
            if add {
                v.push(vid);
            } else {
                v.retain(|x| *x != vid);
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn reconcile_converges_and_is_idempotent() {
        let k = Fake(Mutex::new(vec![1, 300]));
        reconcile(&k, "vx1", 4, &[100, 200]).await.unwrap();
        let mut got = k.0.lock().unwrap().clone();
        got.sort_unstable();
        assert_eq!(got, vec![1, 100, 200]);
        reconcile(&k, "vx1", 4, &[100, 200]).await.unwrap();
        assert_eq!(k.0.lock().unwrap().len(), 3);
    }
}
