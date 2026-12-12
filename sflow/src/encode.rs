//! sFlow v5 (<https://sflow.org/sflow_version_5.txt>) datagram encoding by
//! hand: XDR is big-endian 4-byte words, opaque data padded to a word.
//! Pure; the encoder only ever sees our own bounded input.

use std::net::IpAddr;

/// "Not available" of a 32-bit counter field (all ones, as the spec says).
pub const NA32: u32 = u32::MAX;
/// "Not available" of a 64-bit counter field.
pub const NA64: u64 = u64::MAX;
/// Most header bytes a flow sample carries.
pub const MAX_HEADER: usize = 128;

const FLOW_SAMPLE_EXPANDED: u32 = 3;
const COUNTERS_SAMPLE_EXPANDED: u32 = 4;
const RECORD_RAW_HEADER: u32 = 1;
const RECORD_GENERIC_COUNTERS: u32 = 1;
const PROTO_ETHERNET: u32 = 1;
/// `ifType` of Ethernet (`ethernetCsmacd`).
const IF_TYPE_ETHERNET: u32 = 6;

struct Words(Vec<u8>);

impl Words {
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    /// Opaque data padded with zeros to a word.
    fn opaque(&mut self, b: &[u8]) {
        self.0.extend_from_slice(b);
        let pad = (4 - b.len() % 4) % 4;
        self.0.extend_from_slice(&[0; 3][..pad]);
    }
    /// `tag`, the length of `body`, the body.
    fn tagged(&mut self, tag: u32, body: &[u8]) {
        self.u32(tag);
        self.u32(body.len() as u32);
        self.0.extend_from_slice(body);
    }
}

/// One sampled packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowSample<'a> {
    /// The per-source sample sequence number.
    pub seq: u32,
    /// The source: the ifIndex of the sampled device.
    pub source_ifindex: u32,
    /// One in `rate` packets is sampled.
    pub rate: u32,
    /// Estimate of the packets seen (sum of the rate over the samples).
    pub pool: u32,
    /// Samples the kernel lost.
    pub drops: u32,
    /// The ifIndex the packet came in on.
    pub input: u32,
    /// Length of the packet on the wire.
    pub frame_len: u32,
    /// The packet from its Ethernet header; cut to `MAX_HEADER`.
    pub header: &'a [u8],
}

/// An expanded flow sample (format 3) with one raw packet header record.
pub fn flow_sample(s: &FlowSample<'_>) -> Vec<u8> {
    let header = &s.header[..s.header.len().min(MAX_HEADER)];
    let mut rec = Words(Vec::new());
    rec.u32(PROTO_ETHERNET);
    rec.u32(s.frame_len);
    rec.u32(0); // stripped: the tail is cut, nothing is removed in front
    rec.u32(header.len() as u32);
    rec.opaque(header);
    let mut body = Words(Vec::new());
    body.u32(s.seq);
    body.u32(0); // source id type: ifIndex
    body.u32(s.source_ifindex);
    body.u32(s.rate);
    body.u32(s.pool);
    body.u32(s.drops);
    body.u32(0); // input: a single interface
    body.u32(s.input);
    body.u32(0); // output: a single interface ...
    body.u32(0); // ... unknown (ingress sampling only)
    body.u32(1); // one flow record
    body.tagged(RECORD_RAW_HEADER, &rec.0);
    let mut out = Words(Vec::new());
    out.tagged(FLOW_SAMPLE_EXPANDED, &body.0);
    out.0
}

/// The generic interface counters record (format 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IfCounters {
    /// ifSpeed, bits per second.
    pub speed_bps: u64,
    /// Bit 0 admin up, bit 1 oper up.
    pub status: u32,
    pub in_octets: u64,
    pub in_packets: u32,
    pub in_discards: u32,
    pub in_errors: u32,
    pub out_octets: u64,
    pub out_packets: u32,
    pub out_discards: u32,
    pub out_errors: u32,
}

/// An expanded counter sample (format 4) with one generic record.
pub fn counter_sample(seq: u32, ifindex: u32, c: &IfCounters) -> Vec<u8> {
    let mut rec = Words(Vec::new());
    rec.u32(ifindex);
    rec.u32(IF_TYPE_ETHERNET);
    rec.u64(c.speed_bps);
    rec.u32(0); // ifDirection: unknown
    rec.u32(c.status);
    rec.u64(c.in_octets);
    rec.u32(c.in_packets);
    rec.u32(NA32); // multicast
    rec.u32(NA32); // broadcast
    rec.u32(c.in_discards);
    rec.u32(c.in_errors);
    rec.u32(NA32); // unknown protos
    rec.u64(c.out_octets);
    rec.u32(c.out_packets);
    rec.u32(NA32);
    rec.u32(NA32);
    rec.u32(c.out_discards);
    rec.u32(c.out_errors);
    rec.u32(NA32); // promiscuous mode
    let mut body = Words(Vec::new());
    body.u32(seq);
    body.u32(0);
    body.u32(ifindex);
    body.u32(1);
    body.tagged(RECORD_GENERIC_COUNTERS, &rec.0);
    let mut out = Words(Vec::new());
    out.tagged(COUNTERS_SAMPLE_EXPANDED, &body.0);
    out.0
}

/// Bytes of a datagram header for `agent`.
pub fn header_len(agent: IpAddr) -> usize {
    28 + if agent.is_ipv6() { 12 } else { 0 }
}

/// A datagram: the header, then `samples` (each from [`flow_sample`] or
/// [`counter_sample`]).
pub fn datagram(
    agent: IpAddr,
    sub_agent: u32,
    seq: u32,
    uptime_ms: u32,
    samples: &[Vec<u8>],
) -> Vec<u8> {
    let mut w = Words(Vec::new());
    w.u32(5);
    match agent {
        IpAddr::V4(a) => {
            w.u32(1);
            w.0.extend_from_slice(&a.octets());
        }
        IpAddr::V6(a) => {
            w.u32(2);
            w.0.extend_from_slice(&a.octets());
        }
    }
    w.u32(sub_agent);
    w.u32(seq);
    w.u32(uptime_ms);
    w.u32(samples.len() as u32);
    for s in samples {
        w.0.extend_from_slice(s);
    }
    w.0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn word(b: &[u8], at: usize) -> u32 {
        u32::from_be_bytes(b[at..at + 4].try_into().unwrap())
    }

    fn counters() -> IfCounters {
        IfCounters {
            speed_bps: 10_000_000_000,
            status: 3,
            in_octets: 1 << 40,
            in_packets: 7,
            in_discards: 1,
            in_errors: 2,
            out_octets: 99,
            out_packets: 5,
            out_discards: 3,
            out_errors: 4,
        }
    }

    #[test]
    fn flow_sample_layout() {
        let frame: Vec<u8> = (0..150u8).collect();
        let s = flow_sample(&FlowSample {
            seq: 9,
            source_ifindex: 7,
            rate: 4096,
            pool: 8192,
            drops: 1,
            input: 7,
            frame_len: 1514,
            header: &frame,
        });
        assert_eq!(word(&s, 0), 3, "expanded flow sample");
        assert_eq!(word(&s, 4) as usize, s.len() - 8, "length covers the body");
        assert_eq!(s.len() % 4, 0);
        let b = &s[8..];
        let want = [9, 0, 7, 4096, 8192, 1, 0, 7, 0, 0, 1];
        for (i, w) in want.iter().enumerate() {
            assert_eq!(word(b, i * 4), *w, "word {i}");
        }
        let rec = &b[44..];
        assert_eq!((word(rec, 0), word(rec, 4) as usize), (1, rec.len() - 8));
        assert_eq!(word(rec, 8), 1, "ethernet");
        assert_eq!(word(rec, 12), 1514, "frame length");
        assert_eq!(word(rec, 16), 0, "stripped");
        assert_eq!(word(rec, 20), 128, "header cut to 128 bytes");
        assert_eq!(&rec[24..], &frame[..128]);
    }

    #[test]
    fn header_is_padded_to_a_word() {
        let s = flow_sample(&FlowSample {
            seq: 0,
            source_ifindex: 1,
            rate: 1,
            pool: 1,
            drops: 0,
            input: 1,
            frame_len: 5,
            header: &[1, 2, 3, 4, 5],
        });
        assert_eq!(s.len() % 4, 0);
        let rec = &s[8 + 44..];
        assert_eq!(word(rec, 20), 5, "the length is the real one");
        assert_eq!(&rec[24..], &[1, 2, 3, 4, 5, 0, 0, 0]);
        // An empty header is legal.
        let e = flow_sample(&FlowSample {
            seq: 0,
            source_ifindex: 1,
            rate: 1,
            pool: 1,
            drops: 0,
            input: 1,
            frame_len: 0,
            header: &[],
        });
        assert_eq!(word(&e[8 + 44..], 20), 0);
    }

    #[test]
    fn counter_sample_layout() {
        let s = counter_sample(3, 7, &counters());
        assert_eq!(word(&s, 0), 4, "expanded counter sample");
        let b = &s[8..];
        assert_eq!(
            (word(b, 0), word(b, 4), word(b, 8), word(b, 12)),
            (3, 0, 7, 1)
        );
        let rec = &b[16..];
        assert_eq!((word(rec, 0), word(rec, 4)), (1, 88), "generic, 88 bytes");
        assert_eq!(rec.len(), 8 + 88);
        let r = &rec[8..];
        assert_eq!((word(r, 0), word(r, 4)), (7, 6), "ifIndex, ethernet");
        assert_eq!(
            u64::from_be_bytes(r[8..16].try_into().unwrap()),
            10_000_000_000
        );
        assert_eq!(word(r, 20), 3, "status");
        assert_eq!(u64::from_be_bytes(r[24..32].try_into().unwrap()), 1 << 40);
        assert_eq!(word(r, 32), 7, "in packets");
        assert_eq!(word(r, 36), NA32, "in multicast: not available");
        assert_eq!(word(r, 44), 1, "in discards");
        assert_eq!(word(r, 48), 2, "in errors");
        assert_eq!(u64::from_be_bytes(r[56..64].try_into().unwrap()), 99);
        assert_eq!(word(r, 84), NA32, "promiscuous: not available");
    }

    #[test]
    fn datagram_header_v4_and_v6() {
        let one = vec![counter_sample(0, 1, &counters())];
        let d = datagram("192.0.2.1".parse().unwrap(), 0, 5, 1000, &one);
        assert_eq!(
            d.len(),
            header_len("192.0.2.1".parse().unwrap()) + one[0].len()
        );
        let want = [5, 1, 0xc000_0201, 0, 5, 1000, 1];
        for (i, w) in want.iter().enumerate() {
            assert_eq!(word(&d, i * 4), *w, "word {i}");
        }
        let a6: IpAddr = "2001:db8::1".parse().unwrap();
        let d = datagram(a6, 0, 6, 2000, &one);
        assert_eq!(d.len(), header_len(a6) + one[0].len());
        assert_eq!((word(&d, 4), word(&d, 28), word(&d, 32)), (2, 6, 2000));
        assert_eq!(word(&d, 36), 1);
    }
}
