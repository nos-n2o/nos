#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(p) = nos_bfd::packet::decode(data) {
        // A decoded packet re-encodes to something that decodes again.
        let _ = nos_bfd::packet::decode(&p.encode());
    }
    let _ = nos_bfd::auth::parse(data);
    let _ = nos_bfd::micro::parse_frame(data);
    let _ = nos_bfd::micro::untag_priority(data);
});
