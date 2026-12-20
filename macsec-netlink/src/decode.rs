//! Pure decoding of the `GET_TXSC` dump and of acknowledgements.

use std::io;

use crate::encode::{
    ATTR_IFINDEX, ATTR_RXSC_LIST, ATTR_SECY, ATTR_TXSA_LIST, CTRL_ATTR_FAMILY_ID, HEADER,
    RXSC_ATTR_ACTIVE, RXSC_ATTR_SA_LIST, RXSC_ATTR_SCI, SA_ATTR_ACTIVE, SA_ATTR_AN, SA_ATTR_KEYID,
    SA_ATTR_PN, SA_ATTR_STATS, SECY_ATTR_ENCODING_SA, SECY_ATTR_SCI, STATS_IN_PKTS_OK,
    STATS_OUT_PKTS_ENCRYPTED,
};

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;

/// One association with its counters.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Sa {
    /// Association number.
    pub an: u8,
    /// Active.
    pub active: bool,
    /// Next packet number.
    pub next_pn: u64,
    /// The key identifier.
    pub key_id: [u8; 16],
    /// Packets encrypted (transmit) or received valid (receive).
    pub packets: u64,
}

/// A receive channel.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RxSc {
    /// The peer SCI.
    pub sci: [u8; 8],
    /// Active.
    pub active: bool,
    /// Its associations.
    pub sas: Vec<Sa>,
}

/// One MACsec device of the dump.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Secy {
    /// The device.
    pub ifindex: u32,
    /// Our SCI.
    pub sci: [u8; 8],
    /// The transmit association in use.
    pub encoding_sa: u8,
    /// Transmit associations.
    pub tx_sas: Vec<Sa>,
    /// Receive channels.
    pub rx_scs: Vec<RxSc>,
}

fn bad(m: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m.to_string())
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_ne_bytes([b[at], b[at + 1]])
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_ne_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// The attributes of a buffer as `(type without flags, payload)`.
fn attrs(mut b: &[u8]) -> io::Result<Vec<(u16, &[u8])>> {
    let mut v = Vec::new();
    while b.len() >= 4 {
        let len = usize::from(u16_at(b, 0));
        if len < 4 || len > b.len() {
            return Err(bad("truncated attribute"));
        }
        v.push((u16_at(b, 2) & 0x3fff, &b[4..len]));
        b = &b[len.next_multiple_of(4).min(b.len())..];
    }
    Ok(v)
}

fn find<'a>(a: &[(u16, &'a [u8])], kind: u16) -> Option<&'a [u8]> {
    a.iter().find(|(k, _)| *k == kind).map(|(_, v)| *v)
}

fn uint(v: &[u8]) -> u64 {
    match v.len() {
        1 => u64::from(v[0]),
        2 => u64::from(u16_at(v, 0)),
        4 => u64::from(u32_at(v, 0)),
        8.. => u64::from(u32_at(v, 0)) | (u64::from(u32_at(v, 4)) << 32),
        _ => 0,
    }
}

fn sa(item: &[u8], counter: u16) -> io::Result<Sa> {
    let a = attrs(item)?;
    let stats = find(&a, SA_ATTR_STATS)
        .map(attrs)
        .transpose()?
        .unwrap_or_default();
    let mut key_id = [0u8; 16];
    if let Some(k) = find(&a, SA_ATTR_KEYID).filter(|k| k.len() == 16) {
        key_id.copy_from_slice(k);
    }
    Ok(Sa {
        an: find(&a, SA_ATTR_AN).map_or(0, |v| v[0]),
        active: find(&a, SA_ATTR_ACTIVE).is_some_and(|v| v[0] != 0),
        next_pn: find(&a, SA_ATTR_PN).map_or(0, uint),
        key_id,
        packets: find(&stats, counter).map_or(0, uint),
    })
}

fn sci(v: &[u8]) -> [u8; 8] {
    let mut s = [0u8; 8];
    if v.len() >= 8 {
        s.copy_from_slice(&v[..8]);
    }
    s
}

fn secy(body: &[u8]) -> io::Result<Secy> {
    let a = attrs(body)?;
    let mut out = Secy {
        ifindex: find(&a, ATTR_IFINDEX)
            .filter(|v| v.len() >= 4)
            .map_or(0, |v| u32_at(v, 0)),
        ..Secy::default()
    };
    let s = find(&a, ATTR_SECY)
        .map(attrs)
        .transpose()?
        .unwrap_or_default();
    out.sci = find(&s, SECY_ATTR_SCI).map_or_default(sci);
    out.encoding_sa = find(&s, SECY_ATTR_ENCODING_SA).map_or(0, |v| v[0]);
    for (_, item) in attrs(find(&a, ATTR_TXSA_LIST).unwrap_or_default())? {
        out.tx_sas.push(sa(item, STATS_OUT_PKTS_ENCRYPTED)?);
    }
    for (_, item) in attrs(find(&a, ATTR_RXSC_LIST).unwrap_or_default())? {
        let r = attrs(item)?;
        let mut sc = RxSc {
            sci: find(&r, RXSC_ATTR_SCI).map_or_default(sci),
            active: find(&r, RXSC_ATTR_ACTIVE).is_some_and(|v| v[0] != 0),
            sas: Vec::new(),
        };
        for (_, it) in attrs(find(&r, RXSC_ATTR_SA_LIST).unwrap_or_default())? {
            sc.sas.push(sa(it, STATS_IN_PKTS_OK)?);
        }
        out.rx_scs.push(sc);
    }
    Ok(out)
}

/// Splits a received buffer into netlink messages.
fn messages(buf: &[u8]) -> io::Result<Vec<&[u8]>> {
    let mut v = Vec::new();
    let mut at = 0;
    while at + 16 <= buf.len() {
        let len = usize::try_from(u32_at(buf, at)).unwrap_or(usize::MAX);
        if len < 16 || at + len > buf.len() {
            return Err(bad("truncated netlink message"));
        }
        v.push(&buf[at..at + len]);
        at += len.next_multiple_of(4);
    }
    Ok(v)
}

fn errno(msg: &[u8]) -> io::Result<()> {
    let e = i32::from_ne_bytes([msg[16], msg[17], msg[18], msg[19]]);
    if e == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(-e))
    }
}

/// The result of an acknowledged request: `Ok` for a zero error.
pub(crate) fn ack(buf: &[u8]) -> io::Result<()> {
    match messages(buf)?.first() {
        Some(m) if u16_at(m, 4) == NLMSG_ERROR && m.len() >= 20 => errno(m),
        Some(_) => Err(bad("not an acknowledgement")),
        None => Err(bad("empty reply")),
    }
}

/// The family id of a `CTRL_CMD_GETFAMILY` reply (`ENOENT` when absent).
pub(crate) fn family_id(buf: &[u8]) -> io::Result<u16> {
    let msg = *messages(buf)?.first().ok_or_else(|| bad("empty reply"))?;
    if u16_at(msg, 4) == NLMSG_ERROR && msg.len() >= 20 {
        errno(msg)?;
        return Err(bad("unexpected acknowledgement"));
    }
    if msg.len() < HEADER {
        return Err(bad("short genl message"));
    }
    let a = attrs(&msg[HEADER..])?;
    find(&a, CTRL_ATTR_FAMILY_ID)
        .filter(|v| v.len() >= 2)
        .map(|v| u16_at(v, 0))
        .ok_or_else(|| bad("no family id"))
}

/// Adds the devices of one received dump buffer; true at `NLMSG_DONE`.
pub(crate) fn dump_part(buf: &[u8], out: &mut Vec<Secy>) -> io::Result<bool> {
    for msg in messages(buf)? {
        match u16_at(msg, 4) {
            NLMSG_DONE => return Ok(true),
            NLMSG_ERROR if msg.len() >= 20 => {
                errno(msg)?;
            }
            _ if msg.len() >= HEADER => out.push(secy(&msg[HEADER..])?),
            _ => {}
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encode::{nla, SA_ATTR_KEY};

    fn nest(out: &mut Vec<u8>, kind: u16, f: impl FnOnce(&mut Vec<u8>)) {
        let mut i = Vec::new();
        f(&mut i);
        nla(out, kind | 0x8000, &i);
    }

    fn sa_item(an: u8, pn: u32, pkts: u32, stat: u16) -> Vec<u8> {
        let mut v = Vec::new();
        nla(&mut v, SA_ATTR_AN, &[an]);
        nla(&mut v, SA_ATTR_ACTIVE, &[1]);
        nla(&mut v, SA_ATTR_PN, &pn.to_ne_bytes());
        nla(&mut v, SA_ATTR_KEYID, &[4; 16]);
        nest(&mut v, SA_ATTR_STATS, |s| nla(s, stat, &pkts.to_ne_bytes()));
        let _ = SA_ATTR_KEY;
        v
    }

    fn dump_message() -> Vec<u8> {
        let mut b = Vec::new();
        nla(&mut b, ATTR_IFINDEX, &5u32.to_ne_bytes());
        nest(&mut b, ATTR_SECY, |s| {
            nla(s, SECY_ATTR_SCI, &[1, 2, 3, 4, 5, 6, 0, 1]);
            nla(s, SECY_ATTR_ENCODING_SA, &[2]);
        });
        nest(&mut b, ATTR_TXSA_LIST, |l| {
            nest(l, 1, |i| {
                i.extend(sa_item(2, 9, 77, STATS_OUT_PKTS_ENCRYPTED));
            });
        });
        nest(&mut b, ATTR_RXSC_LIST, |l| {
            nest(l, 1, |i| {
                nla(i, RXSC_ATTR_SCI, &[9, 8, 7, 6, 5, 4, 0, 1]);
                nla(i, RXSC_ATTR_ACTIVE, &[1]);
                nest(i, RXSC_ATTR_SA_LIST, |sl| {
                    nest(sl, 1, |x| x.extend(sa_item(2, 3, 12, STATS_IN_PKTS_OK)));
                });
            });
        });
        crate::encode::message(30, 0, 0, 1, &b)
    }

    #[test]
    fn a_dump_message_decodes() {
        let mut out = Vec::new();
        let mut buf = dump_message();
        // NLMSG_DONE after it.
        buf.extend_from_slice(&[20, 0, 0, 0, 3, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert!(dump_part(&buf, &mut out).unwrap());
        let s = &out[0];
        assert_eq!((s.ifindex, s.encoding_sa, s.sci[7]), (5, 2, 1));
        assert_eq!(
            (s.tx_sas[0].an, s.tx_sas[0].next_pn, s.tx_sas[0].packets),
            (2, 9, 77)
        );
        assert_eq!(s.rx_scs[0].sci[0], 9);
        assert_eq!(s.rx_scs[0].sas[0].packets, 12);
        assert_eq!(s.rx_scs[0].sas[0].key_id, [4; 16]);
    }

    #[test]
    fn garbage_never_panics() {
        let good = dump_message();
        for n in 0..good.len() {
            let mut out = Vec::new();
            let _ = dump_part(&good[..n], &mut out);
        }
        let mut junk = good.clone();
        for i in (20..junk.len()).step_by(3) {
            junk[i] = junk[i].wrapping_mul(31).wrapping_add(7);
            let _ = dump_part(&junk, &mut Vec::new());
        }
    }

    #[test]
    fn a_family_reply_gives_the_id_and_an_error_the_errno() {
        let mut b = Vec::new();
        nla(&mut b, CTRL_ATTR_FAMILY_ID, &30u16.to_ne_bytes());
        let reply = crate::encode::message(0x10, 1, 0, 1, &b);
        assert_eq!(family_id(&reply).unwrap(), 30);
        assert!(family_id(&crate::encode::message(0x10, 1, 0, 1, &[])).is_err());
        let mut e = vec![36, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0];
        e.extend_from_slice(&(-2i32).to_ne_bytes());
        e.extend_from_slice(&[0; 16]);
        assert_eq!(family_id(&e).unwrap_err().raw_os_error(), Some(2));
        assert!(family_id(&[]).is_err());
        assert!(ack(&[]).is_err());
        assert!(ack(&reply).is_err(), "not an acknowledgement");
    }

    #[test]
    fn an_ack_error_is_an_errno() {
        let mut m = vec![36, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0];
        m.extend_from_slice(&(-16i32).to_ne_bytes());
        m.extend_from_slice(&[0; 16]);
        assert_eq!(ack(&m).unwrap_err().raw_os_error(), Some(16));
        m[16..20].copy_from_slice(&0i32.to_ne_bytes());
        assert!(ack(&m).is_ok());
    }
}
