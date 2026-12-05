#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(b) = nos_stp::bpdu::decode(data) {
        let _ = nos_stp::bpdu::decode(&nos_stp::bpdu::encode(&b));
    }
    let _ = nos_stp::bpdu::decode_any(data);
    let _ = nos_stp::bpdu::decode_frame(data);
    let _ = nos_stp::bpdu::decode_frame_any(data);
});
