//! Bridge VLAN filtering for Q-in-VNI domains (#1589): `vlan_filtering` on the
//! domain's bridge and the tagged VLAN table of each port `nos-interfaced`
//! enslaves. Hand-sent `AF_BRIDGE` requests (no `bridge` CLI, #228).
//! `vx<vni>` belongs to `nos-fdbd` and is never touched here.

use futures::StreamExt;
use netlink_packet_core::{NetlinkMessage, NetlinkPayload, NLM_F_ACK, NLM_F_DUMP, NLM_F_REQUEST};
use rtnetlink::packet_route::link::{
    AfSpecBridge, BridgeVlanInfo, BridgeVlanInfoFlags, InfoBridge, InfoData, InfoKind,
    LinkAttribute, LinkExtentMask, LinkInfo, LinkMessage,
};
use rtnetlink::packet_route::{AddressFamily, RouteNetlinkMessage};
use rtnetlink::Handle;
use tracing::{info, warn};

use super::DriverError;

/// The kernel's default bridge PVID (`vlan_default_pvid`).
const DEFAULT_PVID: u16 = 1;

/// The `(vlan_filtering, vlan_default_pvid)` a bridge link reports.
pub fn observed_filtering(link: &LinkMessage) -> (bool, u16) {
    let (mut on, mut pvid) = (false, DEFAULT_PVID);
    for a in &link.attributes {
        let LinkAttribute::LinkInfo(infos) = a else {
            continue;
        };
        for i in infos {
            if let LinkInfo::Data(InfoData::Bridge(opts)) = i {
                for o in opts {
                    match o {
                        InfoBridge::VlanFiltering(v) => on = *v,
                        InfoBridge::VlanDefaultPvid(p) => pvid = *p,
                        _ => {}
                    }
                }
            }
        }
    }
    (on, pvid)
}

/// Makes bridge `link` VLAN-aware (no default PVID, so untagged ingress is
/// dropped: the host frames are always C-tagged) or plain again, only when the
/// live link differs.
pub async fn reconcile_filtering(
    handle: &Handle,
    domain: &str,
    bridge: &str,
    link: &LinkMessage,
    aware: bool,
) -> Result<(), DriverError> {
    let want_pvid = if aware { 0 } else { DEFAULT_PVID };
    if observed_filtering(link) == (aware, want_pvid) {
        return Ok(());
    }
    let msg = filtering_msg(link.header.index, aware);
    // RTM_NEWLINK without CREATE: RTM_SETLINK (`link().set`) ignores IFLA_LINKINFO.
    request(handle, RouteNetlinkMessage::NewLink(msg), false).await?;
    info!(domain = %domain, bridge = %bridge, enabled = aware, "bridge vlan filtering applied");
    Ok(())
}

fn filtering_msg(index: u32, aware: bool) -> LinkMessage {
    let mut msg = LinkMessage::default();
    msg.header.index = index;
    msg.attributes.push(LinkAttribute::LinkInfo(vec![
        LinkInfo::Kind(InfoKind::Bridge),
        LinkInfo::Data(InfoData::Bridge(vec![
            InfoBridge::VlanDefaultPvid(if aware { 0 } else { DEFAULT_PVID }),
            InfoBridge::VlanFiltering(aware),
        ])),
    ]));
    msg
}

/// `(add, del)` to turn the port's `have` VLANs into `want`. VID 1 is the
/// kernel's own default PVID entry and is never deleted.
pub fn plan_port_vlans(have: &[u16], want: &[u16]) -> (Vec<u16>, Vec<u16>) {
    let add = want.iter().copied().filter(|v| !have.contains(v)).collect();
    let del = have
        .iter()
        .copied()
        .filter(|v| *v != DEFAULT_PVID && !want.contains(v))
        .collect();
    (add, del)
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

/// The VLAN ids of bridge port `index`, sorted (`RTM_GETLINK` dump, `AF_BRIDGE`,
/// `RTEXT_FILTER_BRVLAN`).
// ponytail: one dump of every bridge port per call; a per-port GETLINK if a
// box ever has thousands of bridge ports.
pub async fn port_vlans(handle: &Handle, index: u32) -> Result<Vec<u16>, DriverError> {
    let mut msg = LinkMessage::default();
    msg.header.interface_family = AddressFamily::Bridge;
    msg.attributes
        .push(LinkAttribute::ExtMask(vec![LinkExtentMask::Brvlan]));
    let links = request(handle, RouteNetlinkMessage::GetLink(msg), true).await?;
    Ok(vlans_of(&links, index))
}

/// The sorted VLAN ids `links` (an `AF_BRIDGE` dump) report for port `index`.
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

/// One VLAN entry of port `index` as an `AF_BRIDGE` request payload.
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

async fn change(handle: &Handle, index: u32, vid: u16, add: bool) -> Result<(), DriverError> {
    let msg = change_msg(index, vid);
    let msg = if add {
        RouteNetlinkMessage::SetLink(msg)
    } else {
        RouteNetlinkMessage::DelLink(msg)
    };
    request(handle, msg, false).await.map(drop)
}

/// Makes port `index`'s tagged VLAN table exactly `want` (plus the kernel's
/// own VID 1), logs on change, then reads the table back (`bridge port vlans
/// verified`, kernel truth) and warns on a mismatch.
pub async fn reconcile_port_vlans(
    handle: &Handle,
    bridge: &str,
    port: &str,
    index: u32,
    want: &[u16],
) -> Result<(), DriverError> {
    let mut want = want.to_vec();
    want.sort_unstable();
    let have = port_vlans(handle, index).await?;
    let (add, del) = plan_port_vlans(&have, &want);
    if add.is_empty() && del.is_empty() {
        return Ok(());
    }
    for v in &add {
        change(handle, index, *v, true).await?;
    }
    for v in &del {
        change(handle, index, *v, false).await?;
    }
    if !add.is_empty() {
        info!(bridge = %bridge, port = %port, vlans = ?want, "bridge port vlans applied");
    }
    if !del.is_empty() {
        info!(bridge = %bridge, port = %port, vlans = ?del, "bridge port vlans removed");
    }
    let now: Vec<u16> = port_vlans(handle, index)
        .await?
        .into_iter()
        .filter(|v| *v != DEFAULT_PVID)
        .collect();
    let wanted: Vec<u16> = want
        .iter()
        .copied()
        .filter(|v| *v != DEFAULT_PVID)
        .collect();
    if now == wanted {
        info!(bridge = %bridge, port = %port, vlans = ?now, "bridge port vlans verified");
    } else {
        warn!(bridge = %bridge, port = %port, want = ?wanted, have = ?now, "bridge port vlans mismatch");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plan_adds_missing_and_deletes_extras_but_never_vid_1() {
        assert_eq!(
            plan_port_vlans(&[1, 100, 300], &[100, 200]),
            (vec![200], vec![300])
        );
        assert_eq!(plan_port_vlans(&[1], &[]), (vec![], vec![]));
        assert_eq!(plan_port_vlans(&[], &[5]), (vec![5], vec![]));
    }

    fn port_link(index: u32, vids: &[u16]) -> LinkMessage {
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
    }

    #[test]
    fn a_dump_is_filtered_to_the_port_and_sorted() {
        let links = [port_link(3, &[200, 100, 100]), port_link(4, &[7])];
        assert_eq!(vlans_of(&links, 3), [100, 200]);
        assert_eq!(vlans_of(&links, 9), [] as [u16; 0]);
    }

    #[test]
    fn request_payloads_carry_the_wanted_attributes() {
        let m = change_msg(5, 300);
        assert_eq!(m.header.index, 5);
        assert_eq!(m.header.interface_family, AddressFamily::Bridge);
        assert_eq!(vlans_of(&[port_link(5, &[300])], 5), [300]);
        let on = filtering_msg(2, true);
        let mut probe = on.clone();
        assert_eq!(observed_filtering(&probe), (true, 0));
        probe = filtering_msg(2, false);
        assert_eq!(observed_filtering(&probe), (false, 1));
    }

    #[test]
    fn filtering_is_read_from_the_bridge_link_info() {
        let mut l = LinkMessage::default();
        assert_eq!(observed_filtering(&l), (false, 1));
        l.attributes
            .push(LinkAttribute::LinkInfo(vec![LinkInfo::Data(
                InfoData::Bridge(vec![
                    InfoBridge::VlanFiltering(true),
                    InfoBridge::VlanDefaultPvid(0),
                ]),
            )]));
        assert_eq!(observed_filtering(&l), (true, 0));
    }
}
