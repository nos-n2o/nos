#![no_main]
use libfuzzer_sys::fuzz_target;
use std::net::{Ipv4Addr, Ipv6Addr};

fuzz_target!(|data: &[u8]| {
    let _ = nos_dhcp::options(data);
    let agent = nos_dhcp::agent::AgentInfo {
        circuit_id: b"eth1".to_vec(),
        ..Default::default()
    };
    let own = [Ipv4Addr::new(192, 0, 2, 1)];
    let _ = nos_dhcp::agent::relay_request(
        data,
        &nos_dhcp::agent::Request {
            giaddr: Ipv4Addr::new(192, 0, 2, 1),
            own: &own,
            max_hops: 8,
            agent: Some(&agent),
            max_len: 1472,
        },
    );
    let _ = nos_dhcp::agent::parse_reply(data);
    let _ = nos_dhcp::v6::relay_forward(
        data,
        Ipv6Addr::LOCALHOST,
        Ipv6Addr::LOCALHOST,
        Some(b"eth1"),
        8,
    );
    let _ = nos_dhcp::v6::parse_reply(data);
    let _ = nos_dhcp::v4::parse(data);
    let _ = nos_dhcp::v4::classless_routes(data);
    if let Some(m) = nos_dhcp::v6_client::parse(data) {
        let _ = m.encode();
    }
});
