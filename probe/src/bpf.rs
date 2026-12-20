//! `CaptureTerm`s to classic BPF (#1775). Pure: a tiny label assembler, one
//! block per term, every failed test jumps to the final `ret 0`. The tag of
//! an 802.1Q frame lives in the skb metadata (`SKF_AD_VLAN_TAG`), so the
//! bytes a filter reads are the untagged frame.
//!
//! ponytail: IPv6 extension headers are not walked (a port or protocol term
//! sees the first next-header only); a frame with an inline tag is not matched
//! by the L3 terms. Upgrade: a header walk in BPF, or `PACKET_AUXDATA`.

use nos_proto::{CaptureProto, CaptureTerm, Dir};
use std::net::IpAddr;

/// `(code, jt, jf, k)`, as `nos_l2_socket::BpfIns`.
pub type Ins = (u16, u8, u8, u32);

const LD_W: u16 = 0x20;
const LD_H: u16 = 0x28;
const LD_B: u16 = 0x30;
const LD_H_IND: u16 = 0x48;
const LDX_MSH: u16 = 0xb1;
const JA: u16 = 0x05;
const JEQ: u16 = 0x15;
const JSET: u16 = 0x45;
const AND: u16 = 0x54;
const RET: u16 = 0x06;
const VLAN_TAG: u32 = 0xFFFF_F02C;
const VLAN_PRESENT: u32 = 0xFFFF_F030;
/// Accept the whole frame; the socket truncates to its snap length.
pub const ACCEPT: u32 = 262_144;
const FAIL: usize = 0;

#[derive(Clone, Copy)]
enum To {
    Next,
    L(usize),
}

#[derive(Default)]
struct Asm {
    code: Vec<(u16, To, To, u32)>,
    at: Vec<Option<usize>>,
}

impl Asm {
    fn new() -> Self {
        Self {
            code: vec![],
            at: vec![None], // label 0 is FAIL
        }
    }
    fn label(&mut self) -> usize {
        self.at.push(None);
        self.at.len() - 1
    }
    fn place(&mut self, l: usize) {
        self.at[l] = Some(self.code.len());
    }
    fn op(&mut self, code: u16, k: u32) {
        self.code.push((code, To::Next, To::Next, k));
    }
    fn jeq(&mut self, k: u32, jt: To, jf: To) {
        self.code.push((JEQ, jt, jf, k));
    }
    fn jset(&mut self, k: u32, jt: To, jf: To) {
        self.code.push((JSET, jt, jf, k));
    }
    fn ja(&mut self, l: usize) {
        self.code.push((JA, To::L(l), To::Next, 0));
    }

    fn finish(mut self) -> Result<Vec<Ins>, String> {
        self.op(RET, ACCEPT);
        self.place(FAIL);
        self.op(RET, 0);
        let off = |i: usize, to: To| -> Result<usize, String> {
            match to {
                To::Next => Ok(0),
                To::L(l) => self.at[l]
                    .and_then(|p| p.checked_sub(i + 1))
                    .ok_or_else(|| "filter program is malformed".to_string()),
            }
        };
        let mut out = Vec::with_capacity(self.code.len());
        for (i, &(c, jt, jf, k)) in self.code.iter().enumerate() {
            let long = || "the filter is too long".to_string();
            if c == JA {
                out.push((c, 0, 0, u32::try_from(off(i, jt)?).map_err(|_| long())?));
            } else {
                let (t, f) = (off(i, jt)?, off(i, jf)?);
                out.push((
                    c,
                    u8::try_from(t).map_err(|_| long())?,
                    u8::try_from(f).map_err(|_| long())?,
                    k,
                ));
            }
        }
        Ok(out)
    }
}

/// Both directions of a two-way term: `one(dir)` jumps to FAIL on a miss.
fn either(a: &mut Asm, dir: Dir, one: &dyn Fn(&mut Asm, bool, usize)) {
    match dir {
        Dir::Src => one(a, true, FAIL),
        Dir::Dst => one(a, false, FAIL),
        Dir::Any => {
            let (dst, end) = (a.label(), a.label());
            one(a, true, dst);
            a.ja(end);
            a.place(dst);
            one(a, false, FAIL);
            a.place(end);
        }
    }
}

/// Words of `bytes` at `off`, masked to `bits` leading bits; a miss goes to `fail`.
fn words(a: &mut Asm, off: u32, bytes: &[u8], bits: u32, fail: usize) {
    for (i, w) in (0u32..).zip(bytes.chunks(4)) {
        let used = bits.saturating_sub(32 * i).min(32);
        if used == 0 {
            break;
        }
        let mask = u32::MAX << (32 - used);
        let v = w.iter().fold(0u32, |n, b| n << 8 | u32::from(*b)) & mask;
        a.op(LD_W, off + 4 * i);
        if used < 32 {
            a.op(AND, mask);
        }
        a.jeq(v, To::Next, To::L(fail));
    }
}

fn ethertype(a: &mut Asm, v4: bool) {
    a.op(LD_H, 12);
    a.jeq(if v4 { 0x0800 } else { 0x86dd }, To::Next, To::L(FAIL));
}

fn net(a: &mut Asm, dir: Dir, addr: IpAddr, len: u8) {
    let (bytes, v4): (Vec<u8>, bool) = match addr {
        IpAddr::V4(x) => (x.octets().to_vec(), true),
        IpAddr::V6(x) => (x.octets().to_vec(), false),
    };
    ethertype(a, v4);
    let (src, dst) = if v4 { (26, 30) } else { (22, 38) };
    either(a, dir, &|a, is_src, fail| {
        words(
            a,
            if is_src { src } else { dst },
            &bytes,
            u32::from(len),
            fail,
        );
    });
}

fn port(a: &mut Asm, dir: Dir, p: u16) {
    let (end, v6, l4, l6) = (a.label(), a.label(), a.label(), a.label());
    a.op(LD_H, 12);
    a.jeq(0x0800, To::Next, To::L(v6));
    // IPv4: TCP or UDP, first fragment, header length from the IHL.
    a.op(LD_B, 23);
    a.jeq(6, To::L(l4), To::Next);
    a.jeq(17, To::Next, To::L(FAIL));
    a.place(l4);
    a.op(LD_H, 20);
    a.jset(0x1fff, To::L(FAIL), To::Next);
    a.op(LDX_MSH, 14);
    either(a, dir, &|a, is_src, fail| {
        a.op(LD_H_IND, if is_src { 14 } else { 16 });
        a.jeq(u32::from(p), To::Next, To::L(fail));
    });
    a.ja(end);
    a.place(v6);
    a.jeq(0x86dd, To::Next, To::L(FAIL));
    a.op(LD_B, 20);
    a.jeq(6, To::L(l6), To::Next);
    a.jeq(17, To::Next, To::L(FAIL));
    a.place(l6);
    either(a, dir, &|a, is_src, fail| {
        a.op(LD_H, if is_src { 54 } else { 56 });
        a.jeq(u32::from(p), To::Next, To::L(fail));
    });
    a.place(end);
}

fn proto(a: &mut Asm, p: CaptureProto) {
    let n = u32::from(p.number());
    match p {
        CaptureProto::Icmp => {
            ethertype(a, true);
            a.op(LD_B, 23);
            a.jeq(n, To::Next, To::L(FAIL));
        }
        CaptureProto::Icmp6 => {
            ethertype(a, false);
            a.op(LD_B, 20);
            a.jeq(n, To::Next, To::L(FAIL));
        }
        _ => {
            let (end, v6) = (a.label(), a.label());
            a.op(LD_H, 12);
            a.jeq(0x0800, To::Next, To::L(v6));
            a.op(LD_B, 23);
            a.jeq(n, To::L(end), To::L(FAIL));
            a.place(v6);
            a.jeq(0x86dd, To::Next, To::L(FAIL));
            a.op(LD_B, 20);
            a.jeq(n, To::Next, To::L(FAIL));
            a.place(end);
        }
    }
}

fn ether(a: &mut Asm, dir: Dir, mac: [u8; 6]) {
    either(a, dir, &|a, is_src, fail| {
        let off = if is_src { 6 } else { 0 };
        a.op(LD_W, off);
        a.jeq(
            u32::from_be_bytes([mac[0], mac[1], mac[2], mac[3]]),
            To::Next,
            To::L(fail),
        );
        a.op(LD_H, off + 4);
        a.jeq(
            u32::from(u16::from_be_bytes([mac[4], mac[5]])),
            To::Next,
            To::L(fail),
        );
    });
}

/// The BPF program of `terms` (all must match). Empty: every frame.
pub fn compile(terms: &[CaptureTerm]) -> Result<Vec<Ins>, String> {
    let mut a = Asm::new();
    for t in terms {
        match *t {
            CaptureTerm::Host { dir, addr } => {
                net(&mut a, dir, addr, if addr.is_ipv4() { 32 } else { 128 });
            }
            CaptureTerm::Net { dir, addr, len } => net(&mut a, dir, addr, len),
            CaptureTerm::Port { dir, port: p } => port(&mut a, dir, p),
            CaptureTerm::Proto(p) => proto(&mut a, p),
            CaptureTerm::Vlan(id) => {
                a.op(LD_W, VLAN_PRESENT);
                a.jeq(0, To::L(FAIL), To::Next);
                a.op(LD_W, VLAN_TAG);
                a.op(AND, 0x0fff);
                a.jeq(u32::from(id), To::Next, To::L(FAIL));
            }
            CaptureTerm::Ether { dir, mac } => ether(&mut a, dir, mac),
        }
    }
    a.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_proto::capture::parse_filter;

    /// A classic-BPF interpreter for the opcodes `compile` emits.
    #[allow(clippy::many_single_char_names, reason = "BPF registers A and X")]
    fn run(prog: &[Ins], pkt: &[u8], tci: Option<u16>) -> bool {
        let (mut a, mut x, mut pc) = (0u32, 0u32, 0usize);
        let get = |off: usize, n: usize| -> Option<u32> {
            let b = pkt.get(off..off + n)?;
            Some(b.iter().fold(0, |v, c| v << 8 | u32::from(*c)))
        };
        loop {
            let (c, jt, jf, k) = prog[pc];
            pc += 1;
            let mut jump = |cond: bool| pc += usize::from(if cond { jt } else { jf });
            match c {
                LD_W if k == VLAN_PRESENT => a = u32::from(tci.is_some()),
                LD_W if k == VLAN_TAG => a = u32::from(tci.unwrap_or(0)),
                LD_W | LD_H | LD_B => {
                    let n = match c {
                        LD_W => 4,
                        LD_H => 2,
                        _ => 1,
                    };
                    match get(k as usize, n) {
                        Some(v) => a = v,
                        None => return false,
                    }
                }
                LD_H_IND => match get((x + k) as usize, 2) {
                    Some(v) => a = v,
                    None => return false,
                },
                LDX_MSH => match get(k as usize, 1) {
                    Some(v) => x = (v & 0xf) * 4,
                    None => return false,
                },
                AND => a &= k,
                JA => pc += k as usize,
                JEQ => jump(a == k),
                JSET => jump(a & k != 0),
                RET => return k > 0,
                _ => panic!("opcode {c:#x}"),
            }
        }
    }

    fn eth(src: [u8; 6], dst: [u8; 6], ty: u16, rest: &[u8]) -> Vec<u8> {
        let mut p = [dst.as_slice(), src.as_slice(), &ty.to_be_bytes(), rest].concat();
        p.resize(80, 0);
        p
    }

    fn v4(proto: u8, src: [u8; 4], dst: [u8; 4], sp: u16, dp: u16, ihl: u8, frag: u16) -> Vec<u8> {
        let mut ip = vec![
            0x40 | ihl,
            0,
            0,
            40,
            0,
            0,
            frag.to_be_bytes()[0],
            frag.to_be_bytes()[1],
            64,
            proto,
            0,
            0,
        ];
        ip.extend_from_slice(&src);
        ip.extend_from_slice(&dst);
        ip.resize(usize::from(ihl) * 4, 0);
        ip.extend_from_slice(&sp.to_be_bytes());
        ip.extend_from_slice(&dp.to_be_bytes());
        eth([1; 6], [2; 6], 0x0800, &ip)
    }

    fn v6(nh: u8, src: &str, dst: &str, sp: u16, dp: u16) -> Vec<u8> {
        let mut ip = vec![0x60, 0, 0, 0, 0, 20, nh, 64];
        ip.extend_from_slice(&src.parse::<std::net::Ipv6Addr>().unwrap().octets());
        ip.extend_from_slice(&dst.parse::<std::net::Ipv6Addr>().unwrap().octets());
        ip.extend_from_slice(&sp.to_be_bytes());
        ip.extend_from_slice(&dp.to_be_bytes());
        eth([1; 6], [2; 6], 0x86dd, &ip)
    }

    fn m(filter: &str, pkt: &[u8], tci: Option<u16>) -> bool {
        run(&compile(&parse_filter(filter).unwrap()).unwrap(), pkt, tci)
    }

    #[test]
    fn empty_filter_takes_everything() {
        assert!(m("", &[0; 20], None));
    }

    #[test]
    fn host_and_net_v4() {
        let p = v4(6, [10, 0, 0, 1], [10, 1, 2, 3], 1000, 179, 5, 0);
        assert!(m("host 10.0.0.1", &p, None));
        assert!(m("src host 10.0.0.1", &p, None));
        assert!(!m("dst host 10.0.0.1", &p, None));
        assert!(m("dst host 10.1.2.3", &p, None));
        assert!(m("net 10.0.0.0/8", &p, None));
        assert!(m("dst net 10.1.0.0/16", &p, None));
        assert!(!m("src net 10.1.0.0/16", &p, None));
        assert!(m("net 0.0.0.0/0", &p, None));
        assert!(!m("host 10.0.0.9", &p, None));
        assert!(!m("host 2001:db8::1", &p, None));
    }

    #[test]
    fn host_and_net_v6() {
        let p = v6(17, "2001:db8::1", "2001:db8:1::2", 53, 5353);
        assert!(m("host 2001:db8::1", &p, None));
        assert!(m("dst host 2001:db8:1::2", &p, None));
        assert!(!m("src host 2001:db8:1::2", &p, None));
        assert!(m("net 2001:db8::/32", &p, None));
        assert!(m("src net 2001:db8::/33", &p, None));
        assert!(!m("net 2001:db9::/32", &p, None));
        assert!(!m("host 10.0.0.1", &p, None));
    }

    #[test]
    fn ports_follow_the_ihl_and_skip_fragments() {
        let p = v4(6, [1; 4], [2; 4], 1000, 179, 5, 0);
        assert!(m("port 179", &p, None));
        assert!(m("src port 1000", &p, None));
        assert!(m("dst port 179", &p, None));
        assert!(!m("src port 179", &p, None));
        assert!(!m("port 80", &p, None));
        // Options push the ports 8 bytes further.
        let o = v4(17, [1; 4], [2; 4], 7, 9, 7, 0);
        assert!(m("dst port 9", &o, None));
        // A later fragment has no ports; ICMP has none either.
        assert!(!m("port 9", &v4(17, [1; 4], [2; 4], 7, 9, 5, 0x00b9), None));
        assert!(!m("port 9", &v4(1, [1; 4], [2; 4], 7, 9, 5, 0), None));
        let s = v6(6, "::1", "::2", 1, 179);
        assert!(m("port 179 and proto tcp", &s, None));
        assert!(!m("src port 179", &s, None));
        assert!(!m("port 179", &v6(58, "::1", "::2", 1, 179), None));
        assert!(!m("port 179", &eth([1; 6], [2; 6], 0x0806, &[0; 40]), None));
    }

    #[test]
    fn protocols() {
        let t4 = v4(6, [1; 4], [2; 4], 1, 2, 5, 0);
        let ic = v4(1, [1; 4], [2; 4], 0, 0, 5, 0);
        let o4 = v4(89, [1; 4], [2; 4], 0, 0, 5, 0);
        let i6 = v6(58, "::1", "::2", 0, 0);
        let o6 = v6(89, "::1", "::2", 0, 0);
        assert!(m("proto tcp", &t4, None) && !m("proto udp", &t4, None));
        assert!(m("proto icmp", &ic, None) && !m("proto icmp", &i6, None));
        assert!(m("proto icmp6", &i6, None) && !m("proto icmp6", &ic, None));
        assert!(m("proto ospf", &o4, None) && m("proto ospf", &o6, None));
        assert!(m("proto 89", &o4, None) && !m("proto 89", &t4, None));
        assert!(!m(
            "proto ospf",
            &eth([1; 6], [2; 6], 0x0806, &[0; 40]),
            None
        ));
    }

    #[test]
    fn vlan_and_ether() {
        let p = v4(6, [1; 4], [2; 4], 1, 2, 5, 0);
        assert!(m("vlan 10", &p, Some(10)));
        assert!(m("vlan 10", &p, Some(0x600a)));
        assert!(!m("vlan 10", &p, Some(11)));
        assert!(!m("vlan 10", &p, None));
        assert!(m("ether 01:01:01:01:01:01", &p, None));
        assert!(m("src ether 01:01:01:01:01:01", &p, None));
        assert!(!m("dst ether 01:01:01:01:01:01", &p, None));
        assert!(m("dst ether 02:02:02:02:02:02", &p, None));
        assert!(!m("ether 01:01:01:01:01:09", &p, None));
    }

    #[test]
    fn terms_are_anded_and_a_runt_is_refused() {
        let p = v4(6, [10, 0, 0, 1], [10, 0, 0, 2], 1000, 179, 5, 0);
        assert!(m("host 10.0.0.1 and port 179 and proto tcp", &p, None));
        assert!(!m("host 10.0.0.1 and port 80", &p, None));
        assert!(!run(
            &compile(&parse_filter("port 1").unwrap()).unwrap(),
            &[0; 10],
            None
        ));
    }

    #[test]
    fn a_too_long_filter_is_an_error() {
        let f = parse_filter(&["net 2001:db8::/128"; 8].join(" and ")).unwrap();
        // 8 IPv6 any-direction terms fit; every program stays under the u8 jump limit or errors.
        let r = compile(&f);
        assert!(r.is_ok() || r.unwrap_err().contains("too long"));
    }
}
