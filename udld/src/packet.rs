//! UDLD PDU codec (RFC 5171, Cisco `UniDirectional` Link Detection): the
//! frame (802.3 + LLC/SNAP, `01:00:0C:CC:CC:CC`), the 4-byte header with its
//! IP-style checksum, and the TLV list. `decode` is the one place untrusted
//! bytes are parsed: it never panics and rejects anything the RFC says to
//! discard (bad version, checksum, TLV length, missing required TLV).
//!
//! The Echo TLV value layout is not in the RFC. Here it is `count:u16`, then
//! per pair `len:u8 device-id`, `len:u8 port-id` (ponytail: our own layout,
//! only proven NOS to NOS; a Cisco peer's Echo is not parsed the same way).

use thiserror::Error;

/// The UDLD destination MAC.
pub const DEST_MAC: [u8; 6] = [0x01, 0x00, 0x0c, 0xcc, 0xcc, 0xcc];
/// LLC `AA AA 03`, org id `00 00 0C`, protocol `0x0111`.
pub const SNAP: [u8; 8] = [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x0c, 0x01, 0x11];
/// Bytes before the PDU in a frame: two MACs, length, LLC and SNAP.
pub const HEADER_LEN: usize = 14 + 8;
/// UDLD PDU version.
pub const VERSION: u8 = 1;
/// Most Echo pairs a PDU carries or accepts (the input is untrusted).
pub const MAX_ECHO_PAIRS: usize = 64;
/// Longest Device-ID, Port-ID or Device Name.
pub const MAX_ID_LEN: usize = 255;

const T_DEVICE_ID: u16 = 1;
const T_PORT_ID: u16 = 2;
const T_ECHO: u16 = 3;
const T_MESSAGE_INTERVAL: u16 = 4;
const T_TIMEOUT_INTERVAL: u16 = 5;
const T_DEVICE_NAME: u16 = 6;
const T_SEQUENCE: u16 = 7;

/// Opcode of a PDU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Opcode {
    /// Periodic advertisement.
    Probe,
    /// Reply to a newly heard neighbour.
    Echo,
    /// The sender disables UDLD: neighbours drop its cache entry.
    Flush,
}

impl Opcode {
    fn code(self) -> u8 {
        match self {
            Opcode::Probe => 1,
            Opcode::Echo => 2,
            Opcode::Flush => 3,
        }
    }
}

/// A decoded UDLD PDU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pdu {
    /// Probe, echo or flush.
    pub opcode: Opcode,
    /// Recommended Timeout flag.
    pub rt: bool,
    /// `ReSynch` flag: the sender restarted detection.
    pub rsy: bool,
    /// Sender's Device-ID.
    pub device_id: String,
    /// Sender's Port-ID.
    pub port_id: String,
    /// `(device-id, port-id)` pairs the sender heard on this port.
    pub echo: Vec<(String, String)>,
    /// Sender's message interval, seconds.
    pub message_interval: u8,
    /// Sender's timeout interval, seconds (optional TLV).
    pub timeout_interval: Option<u8>,
    /// Sender's Device Name (hostname).
    pub device_name: String,
    /// Sender's sequence number (optional, informational).
    pub sequence: Option<u32>,
}

/// Why a PDU was discarded.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum DecodeError {
    /// Not a UDLD frame (destination, LLC or SNAP differ).
    #[error("not a UDLD frame")]
    NotUdld,
    /// Shorter than the fixed header.
    #[error("truncated")]
    Truncated,
    /// Version other than 1.
    #[error("unsupported version {0}")]
    Version(u8),
    /// Reserved or unknown opcode.
    #[error("unknown opcode {0}")]
    Opcode(u8),
    /// The checksum does not match.
    #[error("bad checksum")]
    Checksum,
    /// A TLV shorter than 4 bytes or running past the PDU.
    #[error("corrupt TLV")]
    Tlv,
    /// A required TLV is absent or malformed.
    #[error("missing or malformed required TLV")]
    Required,
}

/// The RFC 5171 checksum of `data`: ones complement of the ones complement
/// sum of 16-bit words; an odd trailing byte is the LOW 8 bits of an extra
/// word (unlike IP).
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for c in data.chunks(2) {
        let w = if let [a, b] = c {
            u16::from_be_bytes([*a, *b])
        } else {
            // ponytail: the RFC text; real Cisco images may differ.
            u16::from(c[0])
        };
        sum += u32::from(w);
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !u16::try_from(sum).unwrap_or(0xffff)
}

fn printable(s: &str) -> bool {
    !s.is_empty() && s.len() <= MAX_ID_LEN && s.bytes().all(|b| (0x20..0x7f).contains(&b))
}

fn tlv(out: &mut Vec<u8>, kind: u16, value: &[u8]) {
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&((value.len() + 4) as u16).to_be_bytes());
    out.extend_from_slice(value);
}

impl Pdu {
    /// The PDU bytes (header, checksum, TLVs).
    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        tlv(&mut body, T_DEVICE_ID, self.device_id.as_bytes());
        tlv(&mut body, T_PORT_ID, self.port_id.as_bytes());
        let mut echo = (self.echo.len() as u16).to_be_bytes().to_vec();
        for (d, p) in &self.echo {
            echo.push(d.len() as u8);
            echo.extend_from_slice(d.as_bytes());
            echo.push(p.len() as u8);
            echo.extend_from_slice(p.as_bytes());
        }
        tlv(&mut body, T_ECHO, &echo);
        tlv(&mut body, T_MESSAGE_INTERVAL, &[self.message_interval]);
        if let Some(t) = self.timeout_interval {
            tlv(&mut body, T_TIMEOUT_INTERVAL, &[t]);
        }
        tlv(&mut body, T_DEVICE_NAME, self.device_name.as_bytes());
        if let Some(s) = self.sequence {
            tlv(&mut body, T_SEQUENCE, &s.to_be_bytes());
        }
        let flags = u8::from(self.rt) | (u8::from(self.rsy) << 1);
        let mut out = vec![(VERSION << 5) | self.opcode.code(), flags, 0, 0];
        out.extend_from_slice(&body);
        let sum = checksum(&out);
        out[2..4].copy_from_slice(&sum.to_be_bytes());
        out
    }

    /// The Ethernet frame to send from `src`.
    pub fn frame(&self, src: [u8; 6]) -> Vec<u8> {
        let pdu = self.encode();
        let mut f = Vec::with_capacity(HEADER_LEN + pdu.len());
        f.extend_from_slice(&DEST_MAC);
        f.extend_from_slice(&src);
        f.extend_from_slice(&((SNAP.len() + pdu.len()) as u16).to_be_bytes());
        f.extend_from_slice(&SNAP);
        f.extend_from_slice(&pdu);
        f
    }

    /// Parses a whole frame; trailing NIC padding past the length field is ignored.
    pub fn decode_frame(frame: &[u8]) -> Result<Pdu, DecodeError> {
        if frame.len() < HEADER_LEN || frame[..6] != DEST_MAC || frame[14..22] != SNAP {
            return Err(DecodeError::NotUdld);
        }
        let len = usize::from(u16::from_be_bytes([frame[12], frame[13]]));
        let end = (14 + len).min(frame.len());
        if len < SNAP.len() || end < HEADER_LEN {
            return Err(DecodeError::Truncated);
        }
        Pdu::decode(&frame[HEADER_LEN..end])
    }

    /// Parses the PDU (everything after the SNAP header).
    pub fn decode(b: &[u8]) -> Result<Pdu, DecodeError> {
        if b.len() < 4 {
            return Err(DecodeError::Truncated);
        }
        let version = b[0] >> 5;
        if version != VERSION {
            return Err(DecodeError::Version(version));
        }
        let opcode = match b[0] & 0x1f {
            1 => Opcode::Probe,
            2 => Opcode::Echo,
            3 => Opcode::Flush,
            o => return Err(DecodeError::Opcode(o)),
        };
        let mut copy = b.to_vec();
        copy[2] = 0;
        copy[3] = 0;
        if checksum(&copy).to_be_bytes() != [b[2], b[3]] {
            return Err(DecodeError::Checksum);
        }
        let mut p = Pdu {
            opcode,
            rt: b[1] & 1 != 0,
            rsy: b[1] & 2 != 0,
            device_id: String::new(),
            port_id: String::new(),
            echo: Vec::new(),
            message_interval: 0,
            timeout_interval: None,
            device_name: String::new(),
            sequence: None,
        };
        let (mut got_dev, mut got_port, mut got_echo, mut got_interval, mut got_name) =
            (false, false, false, false, false);
        let mut rest = &b[4..];
        while !rest.is_empty() {
            if rest.len() < 4 {
                return Err(DecodeError::Tlv);
            }
            let kind = u16::from_be_bytes([rest[0], rest[1]]);
            let len = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
            if len < 4 || len > rest.len() {
                return Err(DecodeError::Tlv);
            }
            let v = &rest[4..len];
            rest = &rest[len..];
            match kind {
                T_DEVICE_ID => {
                    p.device_id = ascii(v)?;
                    got_dev = true;
                }
                T_PORT_ID => {
                    p.port_id = ascii(v)?;
                    got_port = true;
                }
                T_ECHO => {
                    p.echo = decode_echo(v)?;
                    got_echo = true;
                }
                T_MESSAGE_INTERVAL => {
                    p.message_interval = *v
                        .first()
                        .filter(|_| v.len() == 1)
                        .ok_or(DecodeError::Required)?;
                    got_interval = true;
                }
                T_TIMEOUT_INTERVAL => {
                    p.timeout_interval = v.first().copied().filter(|_| v.len() == 1);
                }
                T_DEVICE_NAME => {
                    p.device_name = ascii(v)?;
                    got_name = true;
                }
                T_SEQUENCE => {
                    p.sequence = <[u8; 4]>::try_from(v).ok().map(u32::from_be_bytes);
                }
                // Unknown types are skipped by their length.
                _ => {}
            }
        }
        // Echo is not required in a flush.
        let echo_ok = got_echo || opcode == Opcode::Flush;
        if !(got_dev && got_port && echo_ok && got_interval && got_name) {
            return Err(DecodeError::Required);
        }
        Ok(p)
    }
}

fn ascii(v: &[u8]) -> Result<String, DecodeError> {
    let s = std::str::from_utf8(v).map_err(|_| DecodeError::Required)?;
    if printable(s) {
        Ok(s.to_string())
    } else {
        Err(DecodeError::Required)
    }
}

fn decode_echo(v: &[u8]) -> Result<Vec<(String, String)>, DecodeError> {
    let bad = DecodeError::Required;
    let count = usize::from(u16::from_be_bytes([
        *v.first().ok_or(DecodeError::Required)?,
        *v.get(1).ok_or(DecodeError::Required)?,
    ]));
    if count > MAX_ECHO_PAIRS {
        return Err(bad);
    }
    let mut rest = &v[2..];
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let mut two = [String::new(), String::new()];
        for slot in &mut two {
            let n = usize::from(*rest.first().ok_or(DecodeError::Required)?);
            let s = rest.get(1..=n).ok_or(DecodeError::Required)?;
            *slot = ascii(s)?;
            rest = &rest[1 + n..];
        }
        let [d, p] = two;
        out.push((d, p));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Pdu {
        Pdu {
            opcode: Opcode::Probe,
            rt: false,
            rsy: true,
            device_id: "0200000000a1".into(),
            port_id: "eth1".into(),
            echo: vec![("0200000000b2".into(), "eth2".into())],
            message_interval: 7,
            timeout_interval: Some(5),
            device_name: "router-a".into(),
            sequence: Some(9),
        }
    }

    #[test]
    fn round_trip_and_frame() {
        let p = sample();
        assert_eq!(Pdu::decode(&p.encode()).unwrap(), p);
        let f = p.frame([2, 0, 0, 0, 0, 0xa1]);
        assert_eq!(&f[..6], &DEST_MAC);
        assert_eq!(Pdu::decode_frame(&f).unwrap(), p);
        // NIC padding past the length field is ignored.
        let mut padded = f.clone();
        padded.extend_from_slice(&[0; 20]);
        assert_eq!(Pdu::decode_frame(&padded).unwrap(), p);
    }

    #[test]
    fn checksum_of_a_valid_pdu_is_zero_sum() {
        let b = sample().encode();
        // Summing a PDU with its checksum in place folds to 0xffff (negated 0).
        assert_eq!(checksum(&b), 0);
    }

    #[test]
    fn rejects_what_the_rfc_says_to_discard() {
        let good = sample().encode();
        let mut b = good.clone();
        b[4] ^= 0xff;
        assert_eq!(Pdu::decode(&b), Err(DecodeError::Checksum));
        assert_eq!(Pdu::decode(&good[..3]), Err(DecodeError::Truncated));
        let mut v2 = good.clone();
        v2[0] = (2 << 5) | 1;
        assert_eq!(Pdu::decode(&v2), Err(DecodeError::Version(2)));
        let mut op = good.clone();
        op[0] = (1 << 5) | 9;
        assert_eq!(Pdu::decode(&op), Err(DecodeError::Opcode(9)));
        assert_eq!(Pdu::decode_frame(&good), Err(DecodeError::NotUdld));
    }

    #[test]
    fn corrupt_tlvs_are_refused() {
        // A TLV length below 4 and one past the end, each with a valid checksum.
        for bad in [[0u8, 1, 0, 3], [0, 1, 0, 40]] {
            let mut b = vec![(VERSION << 5) | 1, 0, 0, 0];
            b.extend_from_slice(&bad);
            let s = checksum(&b);
            b[2..4].copy_from_slice(&s.to_be_bytes());
            assert_eq!(Pdu::decode(&b), Err(DecodeError::Tlv));
        }
    }

    #[test]
    fn a_missing_required_tlv_is_refused_and_flush_needs_no_echo() {
        let mut p = sample();
        p.opcode = Opcode::Flush;
        let mut b = vec![(VERSION << 5) | 3, 0, 0, 0];
        tlv(&mut b, T_DEVICE_ID, p.device_id.as_bytes());
        tlv(&mut b, T_PORT_ID, p.port_id.as_bytes());
        tlv(&mut b, T_MESSAGE_INTERVAL, &[7]);
        tlv(&mut b, T_DEVICE_NAME, b"r");
        let s = checksum(&b);
        b[2..4].copy_from_slice(&s.to_be_bytes());
        assert_eq!(Pdu::decode(&b).unwrap().opcode, Opcode::Flush);
        // The same without the Device-ID.
        let mut n = vec![(VERSION << 5) | 1, 0, 0, 0];
        tlv(&mut n, T_PORT_ID, b"eth1");
        let s = checksum(&n);
        n[2..4].copy_from_slice(&s.to_be_bytes());
        assert_eq!(Pdu::decode(&n), Err(DecodeError::Required));
    }

    #[test]
    fn unknown_tlvs_are_skipped_and_echo_is_bounded() {
        let mut b = sample().encode();
        b.extend_from_slice(&[0x00, 0x42, 0x00, 0x06, 1, 2]);
        b[2] = 0;
        b[3] = 0;
        let s = checksum(&b);
        b[2..4].copy_from_slice(&s.to_be_bytes());
        assert_eq!(Pdu::decode(&b).unwrap(), sample());
        let mut p = sample();
        p.echo = (0..=MAX_ECHO_PAIRS)
            .map(|i| (format!("d{i}"), "p".to_string()))
            .collect();
        assert_eq!(Pdu::decode(&p.encode()), Err(DecodeError::Required));
    }

    #[test]
    fn decode_never_panics_on_prefixes_and_bit_flips() {
        let good = sample().frame([2, 0, 0, 0, 0, 1]);
        for n in 0..good.len() {
            let _ = Pdu::decode_frame(&good[..n]);
        }
        for i in 0..good.len() {
            let mut b = good.clone();
            b[i] ^= 0x5a;
            let _ = Pdu::decode_frame(&b);
        }
    }
}
