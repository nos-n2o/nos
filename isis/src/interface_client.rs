//! One-shot query of `nos-interfaced` for the addresses and MTU of one attach
//! point (an interface, or one of its VLAN subinterfaces).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use std::path::Path;

use nos_daemon::ipc::one_shot;
use nos_proto::{InterfaceEvent, InterfaceRequest, InterfaceStatus, Role};

/// What the circuit advertises and sizes its hellos from.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AttachInfo {
    /// Effective MTU of the attach point.
    pub mtu: u32,
    /// Configured IPv4 addresses (TLV 132).
    pub ipv4: Vec<Ipv4Addr>,
    /// The kernel's IPv6 link-local address (TLV 232), if observed.
    pub ipv6_link_local: Option<Ipv6Addr>,
    /// The connected prefixes to advertise (TLV 135, 236): every address
    /// but a loopback or IPv6 link-local one, host bits kept (they are the
    /// interface addresses of TLV 132 and 232; the prefix is the truncation).
    pub prefixes: Vec<IpNet>,
}

fn advertised(addresses: &[nos_proto::InterfaceAddress]) -> Vec<IpNet> {
    let mut v: Vec<IpNet> = addresses
        .iter()
        .filter(|a| match a.address.addr() {
            IpAddr::V4(x) => !x.is_loopback(),
            IpAddr::V6(x) => !x.is_loopback() && !x.is_unicast_link_local(),
        })
        .map(|a| a.address)
        .collect();
    v.sort();
    v.dedup();
    v
}

/// Picks `tag`'s subinterface out of `status`; `None` when it is not listed.
#[must_use]
pub fn attach_info(status: &InterfaceStatus, tag: u16) -> Option<AttachInfo> {
    let Some(sub) = status.subinterfaces.iter().find(|s| s.tag == tag) else {
        // The untagged attach point of a plain interface (a loopback): its own
        // addresses.
        return (tag == 0).then(|| AttachInfo {
            mtu: status.mtu,
            ipv4: status
                .addresses
                .iter()
                .filter_map(|a| match a.address.addr() {
                    IpAddr::V4(v4) => Some(v4),
                    IpAddr::V6(_) => None,
                })
                .collect(),
            ipv6_link_local: status.link_local_address,
            prefixes: advertised(&status.addresses),
        });
    };
    Some(AttachInfo {
        mtu: sub.mtu,
        prefixes: advertised(&sub.addresses),
        ipv4: sub
            .addresses
            .iter()
            .filter_map(|a| match a.address.addr() {
                IpAddr::V4(v4) => Some(v4),
                IpAddr::V6(_) => None,
            })
            .collect(),
        ipv6_link_local: sub.link_local_address,
    })
}

/// Best-effort: "no answer" is normal while `nos-interfaced` starts or the
/// interface is not applied yet; the caller retries on its next tick.
pub async fn get_attach_info(socket: &Path, interface: &str, tag: u16) -> Option<AttachInfo> {
    let req = InterfaceRequest::GetInterface {
        name: interface.to_string(),
    };
    match one_shot(socket, Role::Interfaced, req).await {
        Some(InterfaceEvent::Interface(status)) => attach_info(&status, tag),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_proto::{InterfaceAddress, SubinterfaceStatus};

    #[test]
    fn picks_the_subinterface_and_only_ipv4_addresses() {
        let sub = |tag, mtu| SubinterfaceStatus {
            dhcp_leases: Vec::new(),
            tag,
            addresses: vec![
                InterfaceAddress {
                    address: "10.0.0.1/24".parse().unwrap(),
                    label: None,
                },
                InterfaceAddress {
                    address: "2001:db8::1/64".parse().unwrap(),
                    label: None,
                },
            ],
            routing_table: Some("rt".into()),
            mtu,
            link_local_address: Some("fe80::1".parse().unwrap()),
            link: None,
            shutdown: false,
            description: None,
        };
        let status = InterfaceStatus {
            name: "eth1".into(),
            addresses: vec![],
            routing_table: None,
            switching_profile: None,
            port_aggregate: None,
            mtu: 1500,
            subinterfaces: vec![sub(0, 1500), sub(100, 1400)],
            link_local_address: None,
            err_disabled: false,
            speed_mbps: None,
            link: None,
            shutdown: false,
            description: None,
            err_disable_sources: vec![],
        };
        let i = attach_info(&status, 100).unwrap();
        assert_eq!(i.mtu, 1400);
        assert_eq!(i.ipv4, vec!["10.0.0.1".parse::<Ipv4Addr>().unwrap()]);
        assert_eq!(i.ipv6_link_local, Some("fe80::1".parse().unwrap()));
        assert!(attach_info(&status, 7).is_none());
        // Link-local and loopback addresses are not advertised.
        assert_eq!(
            i.prefixes,
            vec![
                "10.0.0.1/24".parse::<IpNet>().unwrap(),
                "2001:db8::1/64".parse().unwrap()
            ]
        );
        // A plain interface answers for tag 0 with its own addresses.
        let mut plain = status.clone();
        plain.subinterfaces.clear();
        plain.addresses = vec![InterfaceAddress {
            address: "192.0.2.1/32".parse().unwrap(),
            label: None,
        }];
        let p = attach_info(&plain, 0).unwrap();
        assert_eq!(p.prefixes, vec!["192.0.2.1/32".parse::<IpNet>().unwrap()]);
        assert_eq!(p.ipv4, vec!["192.0.2.1".parse::<Ipv4Addr>().unwrap()]);
    }

    #[tokio::test]
    async fn get_attach_info_reads_the_reply_and_tolerates_silence() {
        use futures::{SinkExt, StreamExt};
        use nos_proto::IpcCodec;
        use tokio_util::codec::{FramedRead, FramedWrite};
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("interface.sock");
        let listener = nos_pki::testing::shared()
            .identity("interfaced", "")
            .listen(&path)
            .unwrap();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap().handshake().await.unwrap();
            let (r, w) = tokio::io::split(stream);
            let mut reader = FramedRead::new(r, IpcCodec::<InterfaceRequest>::default());
            let mut writer = FramedWrite::new(w, IpcCodec::<InterfaceEvent>::default());
            let _ = reader.next().await;
            let _ = writer.send(InterfaceEvent::NotFound).await;
        });
        assert_eq!(get_attach_info(&path, "eth1", 0).await, None);
        assert_eq!(
            get_attach_info(&tmp.path().join("missing.sock"), "eth1", 0).await,
            None
        );
    }
}
