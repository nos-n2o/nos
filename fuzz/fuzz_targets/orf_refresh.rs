#![no_main]
use libfuzzer_sys::fuzz_target;

// RFC 5291 ORF: a ROUTE-REFRESH body and a capability value from a peer never panic,
// and a decoded refresh survives the encoder.
fuzz_target!(|data: &[u8]| {
    let _ = nos_bgp::orf::decode_cap(data);
    if let Some(r) = nos_bgp::orf::decode_refresh(data) {
        let _ = nos_bgp::orf::encode_refresh(&r);
        let mut list = nos_bgp::orf::OrfList::default();
        for b in &r.blocks {
            list.apply(b.entries.as_deref());
        }
    }
});
