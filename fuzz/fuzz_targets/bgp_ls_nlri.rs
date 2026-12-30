#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = nos_bgp::link_state::attribute_well_formed(data);
    // The same bytes as the BGP-LS attribute: `show` text of untrusted TLVs.
    for nlri in nos_bgp::link_state::split_nlris(data).unwrap_or_default() {
        let _ = nos_bgp::link_state::describe(&nlri, Some(data));
    }
});
