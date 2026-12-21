//! Pure message encoding. Header: `nlmsghdr` (16) + `genlmsghdr` (4).

use crate::SaSpec;

pub(crate) const GENL_ID_CTRL: u16 = 0x10;
pub(crate) const CTRL_CMD_GETFAMILY: u8 = 3;
pub(crate) const CTRL_ATTR_FAMILY_ID: u16 = 1;
pub(crate) const CTRL_ATTR_FAMILY_NAME: u16 = 2;
pub(crate) const NLM_F_REQUEST: u16 = 1;
pub(crate) const NLM_F_ACK: u16 = 4;
pub(crate) const NLM_F_DUMP: u16 = 0x300;
pub(crate) const HEADER: usize = 20;

pub(crate) const CMD_GET_TXSC: u8 = 0;
pub(crate) const CMD_ADD_RXSC: u8 = 1;
pub(crate) const CMD_DEL_RXSC: u8 = 2;
pub(crate) const CMD_ADD_TXSA: u8 = 4;
pub(crate) const CMD_DEL_TXSA: u8 = 5;
pub(crate) const CMD_UPD_TXSA: u8 = 6;
pub(crate) const CMD_ADD_RXSA: u8 = 7;
pub(crate) const CMD_DEL_RXSA: u8 = 8;
pub(crate) const CMD_UPD_RXSA: u8 = 9;

pub(crate) const ATTR_IFINDEX: u16 = 1;
pub(crate) const ATTR_RXSC_CONFIG: u16 = 2;
pub(crate) const ATTR_SA_CONFIG: u16 = 3;
pub(crate) const ATTR_SECY: u16 = 4;
pub(crate) const ATTR_TXSA_LIST: u16 = 5;
pub(crate) const ATTR_RXSC_LIST: u16 = 6;

pub(crate) const SECY_ATTR_SCI: u16 = 1;
pub(crate) const SECY_ATTR_ENCODING_SA: u16 = 2;

pub(crate) const RXSC_ATTR_SCI: u16 = 1;
pub(crate) const RXSC_ATTR_ACTIVE: u16 = 2;
pub(crate) const RXSC_ATTR_SA_LIST: u16 = 3;

pub(crate) const SA_ATTR_AN: u16 = 1;
pub(crate) const SA_ATTR_ACTIVE: u16 = 2;
pub(crate) const SA_ATTR_PN: u16 = 3;
pub(crate) const SA_ATTR_KEY: u16 = 4;
pub(crate) const SA_ATTR_KEYID: u16 = 5;
pub(crate) const SA_ATTR_STATS: u16 = 6;
pub(crate) const SA_ATTR_SSCI: u16 = 8;
pub(crate) const SA_ATTR_SALT: u16 = 9;

pub(crate) const STATS_IN_PKTS_OK: u16 = 1;
pub(crate) const STATS_OUT_PKTS_ENCRYPTED: u16 = 7;

const NLA_F_NESTED: u16 = 0x8000;

pub(crate) fn nla(out: &mut Vec<u8>, kind: u16, payload: &[u8]) {
    let len = u16::try_from(4 + payload.len()).expect("a macsec attribute is small");
    out.extend_from_slice(&len.to_ne_bytes());
    out.extend_from_slice(&kind.to_ne_bytes());
    out.extend_from_slice(payload);
    out.resize(out.len().next_multiple_of(4), 0);
}

fn nested(out: &mut Vec<u8>, kind: u16, f: impl FnOnce(&mut Vec<u8>)) {
    let mut inner = Vec::new();
    f(&mut inner);
    nla(out, kind | NLA_F_NESTED, &inner);
}

pub(crate) fn message(family: u16, cmd: u8, flags: u16, seq: u32, body: &[u8]) -> Vec<u8> {
    let len = u32::try_from(HEADER + body.len()).expect("a macsec message is small");
    let mut out = Vec::with_capacity(HEADER + body.len());
    out.extend_from_slice(&len.to_ne_bytes());
    out.extend_from_slice(&family.to_ne_bytes());
    out.extend_from_slice(&flags.to_ne_bytes());
    out.extend_from_slice(&seq.to_ne_bytes());
    out.extend_from_slice(&0u32.to_ne_bytes());
    out.extend_from_slice(&[cmd, 1, 0, 0]);
    out.extend_from_slice(body);
    out
}

/// `CTRL_CMD_GETFAMILY` for `macsec`.
pub(crate) fn family_request(seq: u32) -> Vec<u8> {
    let mut body = Vec::new();
    nla(&mut body, CTRL_ATTR_FAMILY_NAME, b"macsec\0");
    message(GENL_ID_CTRL, CTRL_CMD_GETFAMILY, NLM_F_REQUEST, seq, &body)
}

pub(crate) fn dump_request(family: u16, seq: u32) -> Vec<u8> {
    message(family, CMD_GET_TXSC, NLM_F_REQUEST | NLM_F_DUMP, seq, &[])
}

fn sa_attrs(out: &mut Vec<u8>, sa: &SaSpec) {
    nla(out, SA_ATTR_AN, &[sa.an]);
    nla(out, SA_ATTR_ACTIVE, &[u8::from(sa.active)]);
    if sa.xpn.is_some() {
        nla(out, SA_ATTR_PN, &sa.pn.to_ne_bytes());
    } else {
        nla(
            out,
            SA_ATTR_PN,
            &u32::try_from(sa.pn).unwrap_or(u32::MAX).to_ne_bytes(),
        );
    }
    nla(out, SA_ATTR_KEY, &sa.key);
    nla(out, SA_ATTR_KEYID, &sa.key_id);
    if let Some((ssci, salt)) = sa.xpn {
        nla(out, SA_ATTR_SSCI, &ssci.to_ne_bytes());
        nla(out, SA_ATTR_SALT, &salt);
    }
}

fn base(ifindex: u32) -> Vec<u8> {
    let mut b = Vec::new();
    nla(&mut b, ATTR_IFINDEX, &ifindex.to_ne_bytes());
    b
}

fn rxsc(b: &mut Vec<u8>, sci: [u8; 8]) {
    nested(b, ATTR_RXSC_CONFIG, |n| nla(n, RXSC_ATTR_SCI, &sci));
}

/// `ADD_RXSC` / `DEL_RXSC` for `sci`.
pub(crate) fn rx_sc(cmd: u8, family: u16, ifindex: u32, sci: [u8; 8], seq: u32) -> Vec<u8> {
    let mut b = base(ifindex);
    nested(&mut b, ATTR_RXSC_CONFIG, |n| {
        nla(n, RXSC_ATTR_SCI, &sci);
        if cmd == CMD_ADD_RXSC {
            nla(n, RXSC_ATTR_ACTIVE, &[1]);
        }
    });
    message(family, cmd, NLM_F_REQUEST | NLM_F_ACK, seq, &b)
}

/// `ADD_TXSA`.
pub(crate) fn add_tx_sa(family: u16, ifindex: u32, sa: &SaSpec, seq: u32) -> Vec<u8> {
    let mut b = base(ifindex);
    nested(&mut b, ATTR_SA_CONFIG, |n| sa_attrs(n, sa));
    message(family, CMD_ADD_TXSA, NLM_F_REQUEST | NLM_F_ACK, seq, &b)
}

/// `ADD_RXSA` under `sci`.
pub(crate) fn add_rx_sa(family: u16, ifindex: u32, sci: [u8; 8], sa: &SaSpec, seq: u32) -> Vec<u8> {
    let mut b = base(ifindex);
    rxsc(&mut b, sci);
    nested(&mut b, ATTR_SA_CONFIG, |n| sa_attrs(n, sa));
    message(family, CMD_ADD_RXSA, NLM_F_REQUEST | NLM_F_ACK, seq, &b)
}

/// `UPD_TXSA` / `UPD_RXSA` (`sci` for rx) / `DEL_*SA`: `active` is sent for an update only.
pub(crate) fn sa_cmd(
    cmd: u8,
    family: u16,
    ifindex: u32,
    sci: Option<[u8; 8]>,
    an: u8,
    active: Option<bool>,
    seq: u32,
) -> Vec<u8> {
    let mut b = base(ifindex);
    if let Some(sci) = sci {
        rxsc(&mut b, sci);
    }
    nested(&mut b, ATTR_SA_CONFIG, |n| {
        nla(n, SA_ATTR_AN, &[an]);
        if let Some(a) = active {
            nla(n, SA_ATTR_ACTIVE, &[u8::from(a)]);
        }
    });
    message(family, cmd, NLM_F_REQUEST | NLM_F_ACK, seq, &b)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sa(xpn: bool) -> SaSpec {
        SaSpec {
            an: 1,
            key: vec![7; 16],
            key_id: [9; 16],
            pn: 5,
            xpn: xpn.then_some((2, [3; 12])),
            active: true,
        }
    }

    #[test]
    fn the_family_request_is_a_getfamily_for_macsec() {
        let m = family_request(9);
        assert_eq!(
            u32::from_ne_bytes(m[0..4].try_into().unwrap()) as usize,
            m.len()
        );
        assert_eq!(
            u16::from_ne_bytes(m[4..6].try_into().unwrap()),
            GENL_ID_CTRL
        );
        assert_eq!(m[16], CTRL_CMD_GETFAMILY);
        assert_eq!(
            &m[20..],
            &[11, 0, 2, 0, b'm', b'a', b'c', b's', b'e', b'c', 0, 0]
        );
    }

    #[test]
    fn an_rx_sc_add_carries_the_sci_and_active() {
        let m = rx_sc(CMD_ADD_RXSC, 30, 7, [1, 2, 3, 4, 5, 6, 0, 1], 1);
        assert_eq!(m[16], CMD_ADD_RXSC);
        // ifindex attribute, then the nested config.
        assert_eq!(&m[20..28], &[8, 0, 1, 0, 7, 0, 0, 0]);
        assert_eq!(
            u16::from_ne_bytes(m[30..32].try_into().unwrap()),
            ATTR_RXSC_CONFIG | NLA_F_NESTED
        );
        assert_eq!(&m[32..40], &[12, 0, 1, 0, 1, 2, 3, 4]);
        let del = rx_sc(CMD_DEL_RXSC, 30, 7, [1, 2, 3, 4, 5, 6, 0, 1], 1);
        assert!(del.len() < m.len());
    }

    #[test]
    fn the_pn_is_32_bit_without_xpn_and_64_with_it() {
        let plain = add_tx_sa(30, 3, &sa(false), 1);
        let xpn = add_tx_sa(30, 3, &sa(true), 1);
        // xpn adds 4 bytes of PN, the 8-byte SSCI attribute and the 16-byte salt attribute.
        assert_eq!(xpn.len(), plain.len() + 4 + 8 + 16);
        assert_eq!(plain[16], CMD_ADD_TXSA);
        assert!(plain.windows(16).any(|w| w == [9; 16]));
    }

    #[test]
    fn an_update_sends_active_and_a_delete_does_not() {
        let upd = sa_cmd(CMD_UPD_TXSA, 30, 3, None, 2, Some(false), 1);
        let del = sa_cmd(CMD_DEL_TXSA, 30, 3, None, 2, None, 1);
        assert_eq!(upd.len(), del.len() + 8);
    }

    #[test]
    fn an_rx_sa_names_its_channel_and_a_delete_carries_it() {
        let sci = [1, 2, 3, 4, 5, 6, 0, 1];
        let add = add_rx_sa(30, 3, sci, &sa(false), 1);
        assert_eq!(add[16], CMD_ADD_RXSA);
        assert!(add.windows(8).any(|w| w == sci));
        let del = sa_cmd(CMD_DEL_RXSA, 30, 3, Some(sci), 1, None, 1);
        assert_eq!(del[16], CMD_DEL_RXSA);
        assert!(del.windows(8).any(|w| w == sci));
        let upd = sa_cmd(CMD_UPD_RXSA, 30, 3, Some(sci), 1, Some(true), 1);
        assert_eq!(upd.len(), del.len() + 8);
        assert!(format!("{:?}", sa(true)).contains("<hidden>"));
    }

    #[test]
    fn the_dump_request_has_the_dump_flags() {
        let m = dump_request(30, 1);
        assert_eq!(
            u16::from_ne_bytes(m[6..8].try_into().unwrap()),
            NLM_F_REQUEST | NLM_F_DUMP
        );
        assert_eq!(m.len(), HEADER);
    }
}
