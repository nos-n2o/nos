#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = nos_bgp::link_state::attribute_well_formed(data);
    // The same bytes as the BGP-LS attribute: `show` text of untrusted TLVs.
    for nlri in nos_bgp::link_state::split_nlris(data).unwrap_or_default() {
        let _ = nos_bgp::link_state::describe(&nlri, Some(data));
    }
    // SR Policy (SAFI 73): its NLRIs, and the bytes as Tunnel Encapsulation.
    let _ = nos_bgp::sr_policy::split_nlris(1, data);
    let _ = nos_bgp::sr_policy::well_formed(Some(data), &[], &[0x0102_0000_0001_0000]);
});
