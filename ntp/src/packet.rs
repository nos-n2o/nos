//! RFC 5905 packet: the 48-byte header, extension fields, and the client's
//! reply checks (offset, delay, bogus packets, Kiss-o'-Death).

/// Header length.
pub const HEADER_LEN: usize = 48;
/// Seconds between 1900-01-01 and 1970-01-01.
const UNIX_DELTA: i128 = 2_208_988_800;
const ERA: i128 = 1 << 32;

/// An NTP 64-bit timestamp (32.32 fixed point, seconds since 1900).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Ts(pub u64);

impl Ts {
    /// From Unix nanoseconds.
    pub fn from_unix_nanos(ns: i128) -> Ts {
        let secs = ns.div_euclid(1_000_000_000) + UNIX_DELTA;
        let frac = (ns.rem_euclid(1_000_000_000) << 32) / 1_000_000_000;
        Ts((((secs & 0xFFFF_FFFF) as u64) << 32) | frac as u64)
    }

    /// To Unix nanoseconds. Era 0 up to 2036, era 1 after (a value below the
    /// Unix epoch is read as era 1).
    pub fn to_unix_nanos(self) -> i128 {
        let mut secs = i128::from(self.0 >> 32);
        if secs < UNIX_DELTA {
            secs += ERA;
        }
        let frac = i128::from(self.0 & 0xFFFF_FFFF);
        (secs - UNIX_DELTA) * 1_000_000_000 + ((frac * 1_000_000_000) >> 32)
    }

    /// Zero means "not set".
    pub fn is_zero(self) -> bool {
        self.0 == 0
    }
}

/// The NTP header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Header {
    /// Leap indicator (3 = clock unsynchronised).
    pub li: u8,
    /// Version.
    pub vn: u8,
    /// Mode (3 client, 4 server).
    pub mode: u8,
    /// Stratum (0 = kiss-o'-death).
    pub stratum: u8,
    /// Poll exponent.
    pub poll: i8,
    /// Precision exponent.
    pub precision: i8,
    /// Root delay (16.16).
    pub root_delay: u32,
    /// Root dispersion (16.16).
    pub root_dispersion: u32,
    /// Reference id (KoD ASCII code at stratum 0).
    pub ref_id: [u8; 4],
    /// Reference timestamp.
    pub reference: Ts,
    /// Origin timestamp (T1 echoed).
    pub origin: Ts,
    /// Receive timestamp (T2).
    pub receive: Ts,
    /// Transmit timestamp (T3).
    pub transmit: Ts,
}

/// Why a packet is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PacketError {
    /// Shorter than 48 bytes, or a bad extension field.
    #[error("malformed packet")]
    Malformed,
    /// Not a server-mode reply of version 3 or 4.
    #[error("not a server reply")]
    NotServer,
    /// The origin timestamp is not our transmit timestamp (off-path or replay).
    #[error("origin timestamp mismatch")]
    Origin,
    /// Duplicate transmit timestamp, zero transmit, bad stratum or LI = 3.
    #[error("bogus packet")]
    Bogus,
    /// Kiss-o'-Death with this code.
    #[error("kiss-o'-death {0}")]
    Kod(String),
}

impl Header {
    /// A client request carrying `transmit`.
    pub fn client(transmit: Ts, poll: i8) -> Header {
        Header {
            li: 3,
            vn: 4,
            mode: 3,
            poll,
            transmit,
            ..Header::default()
        }
    }

    /// Wire form.
    pub fn encode(&self) -> [u8; HEADER_LEN] {
        let mut b = [0u8; HEADER_LEN];
        b[0] = (self.li << 6) | (self.vn << 3) | self.mode;
        b[1] = self.stratum;
        b[2] = self.poll as u8;
        b[3] = self.precision as u8;
        b[4..8].copy_from_slice(&self.root_delay.to_be_bytes());
        b[8..12].copy_from_slice(&self.root_dispersion.to_be_bytes());
        b[12..16].copy_from_slice(&self.ref_id);
        b[16..24].copy_from_slice(&self.reference.0.to_be_bytes());
        b[24..32].copy_from_slice(&self.origin.0.to_be_bytes());
        b[32..40].copy_from_slice(&self.receive.0.to_be_bytes());
        b[40..48].copy_from_slice(&self.transmit.0.to_be_bytes());
        b
    }

    /// Parse the first 48 bytes.
    pub fn decode(b: &[u8]) -> Result<Header, PacketError> {
        if b.len() < HEADER_LEN {
            return Err(PacketError::Malformed);
        }
        let u64_at = |i: usize| Ts(u64::from_be_bytes(b[i..i + 8].try_into().expect("8 bytes")));
        let u32_at = |i: usize| u32::from_be_bytes(b[i..i + 4].try_into().expect("4 bytes"));
        Ok(Header {
            li: b[0] >> 6,
            vn: (b[0] >> 3) & 7,
            mode: b[0] & 7,
            stratum: b[1],
            poll: b[2] as i8,
            precision: b[3] as i8,
            root_delay: u32_at(4),
            root_dispersion: u32_at(8),
            ref_id: b[12..16].try_into().expect("4 bytes"),
            reference: u64_at(16),
            origin: u64_at(24),
            receive: u64_at(32),
            transmit: u64_at(40),
        })
    }

    /// The KoD code of a stratum-0 reply.
    pub fn kod(&self) -> Option<String> {
        (self.stratum == 0).then(|| {
            self.ref_id
                .iter()
                .take_while(|c| **c != 0)
                .map(|c| char::from(*c))
                .collect()
        })
    }
}

/// One offset/delay measurement, nanoseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sample {
    /// Server minus us.
    pub offset_ns: i64,
    /// Round trip.
    pub delay_ns: i64,
    /// Stratum of the server.
    pub stratum: u8,
}

/// Offset and delay (RFC 5905 §8). `t1` is the time we sent (as the exact
/// `Ts` we put on the wire), `t4` the Unix nanoseconds we received at.
/// A negative delay is clamped to `precision_ns`.
pub fn measure(
    reply: &Header,
    t1: Ts,
    t4_ns: i128,
    precision_ns: i64,
) -> Result<Sample, PacketError> {
    if reply.mode != 4 || !(3..=4).contains(&reply.vn) {
        return Err(PacketError::NotServer);
    }
    if reply.origin != t1 {
        return Err(PacketError::Origin);
    }
    if let Some(code) = reply.kod() {
        return Err(PacketError::Kod(code));
    }
    if reply.li == 3 || reply.stratum > 15 || reply.transmit.is_zero() || reply.receive.is_zero() {
        return Err(PacketError::Bogus);
    }
    let (t1n, t2, t3) = (
        t1.to_unix_nanos(),
        reply.receive.to_unix_nanos(),
        reply.transmit.to_unix_nanos(),
    );
    let offset = i128::midpoint(t2 - t1n, t3 - t4_ns);
    let delay = ((t4_ns - t1n) - (t3 - t2)).max(i128::from(precision_ns));
    Ok(Sample {
        offset_ns: i64::try_from(offset).map_err(|_| PacketError::Bogus)?,
        delay_ns: i64::try_from(delay).map_err(|_| PacketError::Bogus)?,
        stratum: reply.stratum,
    })
}

/// An extension field (RFC 7822): type and body.
pub fn push_ext(out: &mut Vec<u8>, ty: u16, body: &[u8]) {
    let len = (4 + body.len()).next_multiple_of(4).max(16);
    out.extend_from_slice(&ty.to_be_bytes());
    out.extend_from_slice(&(len as u16).to_be_bytes());
    out.extend_from_slice(body);
    out.resize(out.len() + len - 4 - body.len(), 0);
}

/// `(type, body, start offset)` of one extension field.
pub type Ext<'a> = (u16, &'a [u8], usize);

/// Split what follows the header into `(type, body, start offset)`; offsets
/// are relative to the whole packet. A MAC trailer (no NTS) is not parsed.
pub fn ext_fields(packet: &[u8]) -> Result<Vec<Ext<'_>>, PacketError> {
    if packet.len() < HEADER_LEN {
        return Err(PacketError::Malformed);
    }
    ext_seq(&packet[HEADER_LEN..], HEADER_LEN)
}

/// A bare sequence of extension fields starting at `base` in some packet.
pub fn ext_seq(buf: &[u8], base: usize) -> Result<Vec<Ext<'_>>, PacketError> {
    let mut at = 0;
    let mut v = Vec::new();
    while at < buf.len() {
        let rest = &buf[at..];
        if rest.len() < 16 {
            return Err(PacketError::Malformed);
        }
        let ty = u16::from_be_bytes([rest[0], rest[1]]);
        let len = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
        if len < 16 || len % 4 != 0 || len > rest.len() {
            return Err(PacketError::Malformed);
        }
        v.push((ty, &rest[4..len], base + at));
        at += len;
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_round_trip() {
        for ns in [0i128, 1_700_000_000_123_456_789, 2_500_000_000_000_000_000] {
            let back = Ts::from_unix_nanos(ns).to_unix_nanos();
            assert!((back - ns).abs() <= 1, "{ns} {back}");
        }
    }

    #[test]
    fn header_round_trip() {
        let h = Header::client(Ts(0x1234_5678_9abc_def0), 6);
        assert_eq!(Header::decode(&h.encode()).unwrap(), h);
        assert!(Header::decode(&[0; 47]).is_err());
    }

    fn reply(t1: Ts, t2_ns: i128, t3_ns: i128) -> Header {
        Header {
            li: 0,
            vn: 4,
            mode: 4,
            stratum: 2,
            origin: t1,
            receive: Ts::from_unix_nanos(t2_ns),
            transmit: Ts::from_unix_nanos(t3_ns),
            ..Header::default()
        }
    }

    #[test]
    fn offset_and_delay() {
        let base = 1_700_000_000_000_000_000i128;
        let t1 = Ts::from_unix_nanos(base);
        // Server is 1 s ahead; 20 ms each way; 2 ms in the server.
        let t2 = base + 1_000_000_000 + 20_000_000;
        let t3 = t2 + 2_000_000;
        let t4 = base + 42_000_000;
        let s = measure(&reply(t1, t2, t3), t1, t4, 1000).unwrap();
        assert!((s.offset_ns - 1_000_000_000).abs() < 10, "{s:?}");
        assert!((s.delay_ns - 40_000_000).abs() < 10, "{s:?}");
    }

    #[test]
    fn bogus_replies() {
        let base = 1_700_000_000_000_000_000i128;
        let t1 = Ts::from_unix_nanos(base);
        let good = reply(t1, base, base);
        assert!(measure(&good, t1, base + 1000, 1).is_ok());
        let mut r = good;
        r.origin = Ts(1);
        assert_eq!(measure(&r, t1, base, 1), Err(PacketError::Origin));
        let mut r = good;
        r.li = 3;
        assert_eq!(measure(&r, t1, base, 1), Err(PacketError::Bogus));
        let mut r = good;
        r.stratum = 16;
        assert_eq!(measure(&r, t1, base, 1), Err(PacketError::Bogus));
        let mut r = good;
        r.mode = 3;
        assert_eq!(measure(&r, t1, base, 1), Err(PacketError::NotServer));
        let mut r = good;
        r.stratum = 0;
        r.ref_id = *b"RATE";
        assert_eq!(
            measure(&r, t1, base, 1),
            Err(PacketError::Kod("RATE".into()))
        );
    }

    #[test]
    fn negative_delay_is_clamped() {
        let base = 1_700_000_000_000_000_000i128;
        let t1 = Ts::from_unix_nanos(base);
        let s = measure(
            &reply(t1, base, base + 5_000_000),
            t1,
            base + 1_000_000,
            500,
        )
        .unwrap();
        assert_eq!(s.delay_ns, 500);
    }

    #[test]
    fn extension_fields() {
        let mut p = vec![0u8; HEADER_LEN];
        push_ext(&mut p, 0x0104, &[7; 32]);
        push_ext(&mut p, 0x0304, &[0; 5]);
        let f = ext_fields(&p).unwrap();
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].0, 0x0104);
        assert_eq!(f[0].1.len(), 32);
        assert_eq!(f[1].1.len(), 12);
        assert!(ext_fields(&p[..p.len() - 1]).is_err());
    }
}
