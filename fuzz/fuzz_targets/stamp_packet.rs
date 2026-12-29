#![no_main]
use libfuzzer_sys::fuzz_target;
use nos_stamp::packet::{decode_reply, probe, reflect, Auth, Key};

fuzz_target!(|data: &[u8]| {
    for auth in [Auth::Open, Auth::Keyed(Key::new("k"))] {
        let _ = decode_reply(data, &auth);
        // An answer is never larger than its probe (above the base size), and
        // the sender reads it back.
        if let Ok(r) = reflect(data, &auth, 255, 1, || 2) {
            assert_eq!(r.len(), data.len().max(probe(0, 1, &auth).unwrap().len()));
            let got = decode_reply(&r, &auth).expect("our own answer decodes");
            assert_eq!((got.t2, got.t3), (1, 2));
        }
    }
});
