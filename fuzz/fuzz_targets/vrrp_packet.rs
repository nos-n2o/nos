#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = nos_vrrp::packet::decode(data, false);
    let _ = nos_vrrp::packet::decode(data, true);
});
