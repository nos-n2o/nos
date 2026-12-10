//! The hand-encoded ERSPAN data against the real kernel (#1777), in a user
//! and network namespace: `unshare -Urn cargo test -p nos-interface --test
//! erspan_kernel -- --ignored` (needs `ip`).
#![allow(
    clippy::disallowed_types,
    reason = "runs the independent oracle `ip` in a test"
)]

use std::process::Command;

use futures::TryStreamExt;
use nos_interface::driver::erspan::{info_data, ErspanSpec};
use rtnetlink::packet_route::link::{InfoData, InfoKind, LinkAttribute, LinkInfo, LinkMessage};

fn ip(args: &[&str]) -> String {
    let o = Command::new("ip").args(args).output().expect("ip runs");
    assert!(
        o.status.success(),
        "ip {args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[tokio::test]
#[ignore = "talks to the kernel; needs CAP_NET_ADMIN in a netns"]
async fn the_kernel_accepts_every_erspan_flavour() {
    ip(&["link", "add", "vrf1", "type", "vrf", "table", "100"]);
    ip(&["link", "set", "vrf1", "up"]);
    let vrf = ip(&["-o", "link", "show", "vrf1"]);
    let vrf_index: u32 = vrf.split(':').next().unwrap().trim().parse().unwrap();
    let (conn, handle, _) = rtnetlink::new_connection().unwrap();
    tokio::spawn(conn);
    for (i, (local, remote, version)) in [
        ("10.77.0.1", "10.77.0.2", 1u8),
        ("10.77.0.1", "10.77.0.2", 2),
        ("fd77::1", "fd77::2", 1),
        ("fd77::1", "fd77::2", 2),
    ]
    .into_iter()
    .enumerate()
    {
        let spec = ErspanSpec {
            session: format!("s{i}"),
            local: local.parse().unwrap(),
            remote: remote.parse().unwrap(),
            table: Some("vrf1".into()),
            id: 7 + u16::try_from(i).unwrap(),
            version,
        };
        let mut msg = LinkMessage::default();
        msg.attributes.push(LinkAttribute::IfName(spec.device()));
        msg.attributes.push(LinkAttribute::LinkInfo(vec![
            LinkInfo::Kind(InfoKind::Other(spec.kind().to_string())),
            LinkInfo::Data(InfoData::Other(info_data(&spec, Some(vrf_index)))),
        ]));
        handle
            .link()
            .add(msg)
            .execute()
            .await
            .unwrap_or_else(|e| panic!("{} v{version}: {e}", spec.kind()));
        let shown = ip(&["-d", "link", "show", &spec.device()]);
        println!("{shown}");
        assert!(shown.contains(&format!("erspan_ver {version}")), "{shown}");
        assert!(shown.contains("vrf1"), "{shown}");
    }
    let _ = handle.link().get().execute().try_next().await;
}
