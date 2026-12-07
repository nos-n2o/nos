#![no_main]
use libfuzzer_sys::fuzz_target;
use nos_isis::packet::decode;

fuzz_target!(|data: &[u8]| {
    // Decoding never panics; whatever decoded re-encodes into bytes that
    // decode again (TLV grouping may differ, so no equality).
    if let Ok(pdu) = decode(data) {
        decode(&pdu.encode()).expect("an encoded PDU decodes");
    }
});
