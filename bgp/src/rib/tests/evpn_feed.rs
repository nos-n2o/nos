//! The EVPN push feeds (#1892): the timing of one full snapshot.

use super::*;

/// Type-5 `i` of table `t`: a /32 under RD `65000:t`, label `5000 + t`.
fn t5(t: u8, i: u32) -> EvpnNlri {
    let [_, _, b, c] = i.to_be_bytes();
    EvpnNlri::IpPrefix {
        rd: [0, 0, 0xfd, 0xe8, 0, 0, 0, t],
        esi: [0; 10],
        tag: 0,
        prefix: prefix(&format!("10.{}.{b}.{c}/32", 100 + t)),
        gateway: addr("0.0.0.0"),
        label: 5000 + u32::from(t),
    }
}

/// `evpn-l3-chunked`'s burst: 75 000 Type-5 routes in six tables, the
/// first 12 500 with 65 extended communities (`CHUNKED_EXTRA_RTS` + 1).
fn chunked_burst() -> BgpRib {
    let mut rib = new_rib(65000);
    let peer = addr("10.0.0.2");
    let _rx = register_peer(&mut rib, peer, false, addr("10.0.0.254"));
    for t in 0..6u8 {
        let nlris: Vec<_> = (0..12_500).map(|i| t5(t, i)).collect();
        for chunk in nlris.chunks(500) {
            let mut u = evpn_reach(chunk.to_vec(), vec![65002]);
            if t == 0 {
                u.attributes.as_mut().unwrap().extended_communities =
                    (0..65).map(|i| 0x0002_fde8_0000_2328 + i).collect();
            }
            rib.handle_update(peer, false, v4("10.0.0.2"), &u, &deny_all_policy());
        }
    }
    rib
}

/// The cost of one full EVPN copy at the `evpn-l3-chunked` volume. Run:
/// `cargo test --release -p nos-bgp evpn_push_snapshot_timing -- --ignored --nocapture`.
#[test]
#[ignore = "timing, release build"]
fn evpn_push_snapshot_timing() {
    let rib = chunked_burst();
    let start = std::time::Instant::now();
    let n = rib.evpn_push_snapshot().len();
    eprintln!("evpn_push_snapshot: {n} routes in {:?}", start.elapsed());
    assert_eq!(n, 75_000);
}
