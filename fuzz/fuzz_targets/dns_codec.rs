#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for ty in [nos_dns::codec::TYPE_A, nos_dns::codec::TYPE_AAAA] {
        let _ = nos_dns::codec::parse(0, "h.example", ty, data);
    }
});
