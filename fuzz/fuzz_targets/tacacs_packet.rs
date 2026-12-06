#![no_main]
use libfuzzer_sys::fuzz_target;
use nos_tacacs::packet::*;

fuzz_target!(|data: &[u8]| {
    let Some((head, body)) = data.split_first_chunk::<HEADER>() else {
        return;
    };
    let h = Header::decode(head);
    let mut body = body.to_vec();
    open(&h, b"key", &mut body);
    let _ = parse_authen_start(&body);
    let _ = parse_authen_continue(&body);
    let _ = parse_authen_reply(&body);
    let _ = parse_authen_prompt(&body);
    let _ = parse_request(&body, false);
    let _ = parse_request(&body, true);
    let _ = parse_author_response(&body);
    let _ = parse_acct_reply(&body);
});
