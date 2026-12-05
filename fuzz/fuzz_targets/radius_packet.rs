#![no_main]
use libfuzzer_sys::fuzz_target;
use nos_radius::Packet;

fuzz_target!(|data: &[u8]| {
    let _ = Packet::decode(data);
    let _ = Packet::request_ma_valid(data, b"secret");
    for require_ma in [false, true] {
        let _ = Packet::reply_is_genuine(data, b"secret", &[7; 16], require_ma);
    }
});
