//! The request bytes. Pure: no I/O.

use crate::consts::*;

/// `RTM_GETMDB` dump of the bridge `ifindex` (`0` = every bridge; the kernel
/// of today ignores the index, so [`crate::dump`] also filters).
pub(crate) fn dump_request(ifindex: u32, seq: u32) -> Vec<u8> {
    let mut m = Vec::with_capacity(24);
    m.extend_from_slice(&24u32.to_ne_bytes());
    m.extend_from_slice(&RTM_GETMDB.to_ne_bytes());
    m.extend_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    m.extend_from_slice(&seq.to_ne_bytes());
    m.extend_from_slice(&0u32.to_ne_bytes());
    // struct br_port_msg { u8 family; u32 ifindex }
    m.extend_from_slice(&[AF_BRIDGE, 0, 0, 0]);
    m.extend_from_slice(&ifindex.to_ne_bytes());
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_bytes() {
        let m = dump_request(5, 1);
        assert_eq!(m.len(), 24);
        assert_eq!(u32::from_ne_bytes(m[0..4].try_into().unwrap()), 24);
        assert_eq!(u16::from_ne_bytes([m[4], m[5]]), 86);
        assert_eq!(u16::from_ne_bytes([m[6], m[7]]), 0x301);
        assert_eq!(m[16], 7);
        assert_eq!(u32::from_ne_bytes(m[20..24].try_into().unwrap()), 5);
    }
}
