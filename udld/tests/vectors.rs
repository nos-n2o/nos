//! Golden frames from `gen_vectors.py` (scapy framing, RFC 5171 checksum):
//! each must decode, and our encoder must reproduce it byte for byte.

use nos_udld::packet::{Opcode, Pdu};

const SRC: [u8; 6] = [2, 0, 0, 0, 0, 0xa1];

fn vectors() -> Vec<(String, Vec<u8>)> {
    include_str!("vectors.txt")
        .lines()
        .map(|l| {
            let (name, hex) = l.split_once(' ').unwrap();
            let bytes = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect();
            (name.to_string(), bytes)
        })
        .collect()
}

#[test]
fn every_vector_decodes_and_re_encodes_identically() {
    let all = vectors();
    assert_eq!(all.len(), 4);
    for (name, frame) in all {
        let pdu = Pdu::decode_frame(&frame).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(pdu.frame(SRC), frame, "{name}");
    }
}

#[test]
fn the_vectors_say_what_the_generator_built() {
    let get = |n: &str| {
        let f = vectors().into_iter().find(|(k, _)| k == n).unwrap().1;
        Pdu::decode_frame(&f).unwrap()
    };
    let p = get("probe-resync");
    assert!(p.rsy && !p.rt && p.opcode == Opcode::Probe);
    assert_eq!(
        (p.device_id.as_str(), p.port_id.as_str()),
        ("0200000000a1", "eth1")
    );
    assert_eq!(
        (p.message_interval, p.timeout_interval, p.sequence),
        (7, Some(5), Some(1))
    );
    let e = get("echo-reply");
    assert_eq!(e.opcode, Opcode::Echo);
    assert_eq!(e.echo, [("0200000000b2".to_string(), "eth2".to_string())]);
    let f = get("flush-odd-length");
    assert_eq!(f.opcode, Opcode::Flush);
    // An odd PDU length exercises the "odd byte is the low half" rule.
    let frame = vectors()
        .into_iter()
        .find(|(k, _)| k == "flush-odd-length")
        .unwrap()
        .1;
    assert_eq!((frame.len() - 22) % 2, 1);
}
