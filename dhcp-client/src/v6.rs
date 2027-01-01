//! The `DHCPv6` client state machine for one address (`IA_NA`), RFC 8415
//! section 18.2. Pure. The states have the names of the v4 ones: Solicit is
//! SELECTING, Request REQUESTING, the Rebind after a restart REBOOTING.

use std::net::{IpAddr, Ipv6Addr};
use std::time::{Duration, Instant};

use nos_dhcp::v6_client::{
    self as wire, duid_ll, Ia, IaAddr, Message, ADVERTISE, DECLINE, REBIND, RELEASE, RENEW, REPLY,
    REQUEST, SOLICIT, STATUS_NOT_ON_LINK, STATUS_NO_BINDING, STATUS_SUCCESS,
};
use nos_proto::DhcpClientState as State;

use crate::lease::{from_v6, Lease, ServerId};
use crate::machine::{Core, Machine, Packet, Rand};

/// REQUESTs before the client looks for another server (`REQ_MAX_RC`).
const REQUEST_TRIES: u32 = 10;
/// How long the Rebind after a restart waits for an answer.
const REBOOT_WAIT: Duration = Duration::from_secs(10);
/// Shortest wait after a Decline, as v4.
const DECLINE_WAIT: Duration = Duration::from_secs(10);

/// What the profile and the link say.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Params {
    /// The association: unique among the links with this MAC address.
    pub iaid: u32,
    /// Ask for DNS servers.
    pub dns: bool,
    /// Ask for NTP servers.
    pub ntp: bool,
}

/// The client.
pub struct Client {
    core: Core,
    params: Params,
    duid: Vec<u8>,
    rand: Rand,
    taken: Vec<Ipv6Addr>,
    xid: u32,
    /// The best Advertise so far: preference, server, address.
    best: Option<(u8, Vec<u8>, Ipv6Addr)>,
    since: Option<Instant>,
    tries: u32,
    /// The last retransmission time.
    rt: Duration,
    fails: u32,
    reboot_end: Option<Instant>,
}

impl Client {
    /// A client that has `held` from before, if any.
    pub fn new(params: Params, held: Option<Lease>, rand: Rand) -> Self {
        Self {
            core: Core {
                held,
                ..Core::default()
            },
            duid: Vec::new(),
            params,
            rand,
            taken: Vec::new(),
            xid: 0,
            best: None,
            since: None,
            tries: 0,
            rt: Duration::ZERO,
            fails: 0,
            reboot_end: None,
        }
    }

    fn held_addr(&self) -> Option<Ipv6Addr> {
        match self.core.held.as_ref()?.address.addr() {
            IpAddr::V6(a) => Some(a),
            IpAddr::V4(_) => None,
        }
    }

    fn server(&self) -> Option<Vec<u8>> {
        match self.core.held.as_ref()?.server.as_ref()? {
            ServerId::V6(d) => Some(d.clone()),
            ServerId::V4(_) => None,
        }
    }

    fn enter(&mut self, state: State) {
        self.core.state = state;
        self.xid = (self.rand)() & 0x00ff_ffff;
        self.tries = 0;
        self.rt = Duration::ZERO;
        self.since = None;
    }

    /// RFC 8415 s15: the first time, then double, with 10 % either way, at
    /// most `max` seconds.
    fn next_rt(&self, first: u64, max: u64) -> Duration {
        let percent = 90 + (self.rand)() % 21;
        let base = if self.rt.is_zero() {
            Duration::from_secs(first)
        } else {
            (self.rt * 2).min(Duration::from_secs(max))
        };
        base * percent / 100
    }

    fn message(&self, kind: u8, server_id: Option<Vec<u8>>, address: Option<Ipv6Addr>) -> Message {
        let addresses = address.map(|address| IaAddr {
            address,
            preferred: 0,
            valid: 0,
        });
        Message {
            kind,
            xid: self.xid,
            client_id: Some(self.duid.clone()),
            server_id,
            elapsed: Some(0),
            ias: vec![Ia {
                iaid: self.params.iaid,
                addresses: addresses.into_iter().collect(),
                ..Ia::default()
            }],
            ..Message::default()
        }
    }

    /// The message of the current state, and the timer to send it again.
    fn send(&mut self, now: Instant) -> Vec<Packet> {
        let held = self.held_addr();
        let lease = self.core.held.as_ref();
        let (mut m, (first, max), end) = match self.core.state {
            State::Selecting => (self.message(SOLICIT, None, held), (1, 3600), None),
            State::Requesting => {
                let Some((_, server, address)) = self.best.clone() else {
                    return Vec::new();
                };
                let m = self.message(REQUEST, Some(server), Some(address));
                (m, (1, 30), None)
            }
            State::Renewing => (
                self.message(RENEW, self.server(), held),
                (10, 600),
                lease.and_then(|l| l.rebind_at),
            ),
            State::Rebinding => (self.message(REBIND, None, held), (10, 600), None),
            State::Rebooting => (self.message(REBIND, None, held), (1, 10), self.reboot_end),
            State::NoLink | State::Init | State::Bound => return Vec::new(),
        };
        m.oro.extend(self.params.dns.then_some(wire::OPT_DNS));
        m.oro.extend(self.params.ntp.then_some(wire::OPT_NTP));
        // Hundredths of a second, all ones when it does not fit (RFC 8415 s21.9).
        let since = *self.since.get_or_insert(now);
        let elapsed = now.saturating_duration_since(since).as_millis() / 10;
        m.elapsed = Some(u16::try_from(elapsed).unwrap_or(u16::MAX));
        self.rt = self.next_rt(first, max);
        self.tries += 1;
        let again = now + self.rt;
        self.core.timer = Some(end.map_or(again, |e| again.min(e)));
        vec![Packet {
            bytes: m.encode(),
            to: None,
        }]
    }

    fn solicit(&mut self, now: Instant) -> Vec<Packet> {
        self.reboot_end = None;
        self.best = None;
        self.enter(State::Selecting);
        self.send(now)
    }

    fn request(&mut self, now: Instant) -> Vec<Packet> {
        self.enter(State::Requesting);
        self.send(now)
    }

    /// Waits before the next Solicit: 4 s doubling to 64 s, as v4.
    fn pause(&mut self, now: Instant, at_least: Duration) {
        self.enter(State::Init);
        self.reboot_end = None;
        let wait = crate::machine::jitter(4 << self.fails.min(4), self.rand);
        self.core.timer = Some(now + wait.max(at_least));
        self.fails += 1;
    }

    fn decline(&mut self, now: Instant, addr: Ipv6Addr, server: Vec<u8>) -> Vec<Packet> {
        self.core.declines += 1;
        self.core.last_error = Some(format!("{addr} is an address of this router already"));
        self.core.held = None;
        self.xid = (self.rand)() & 0x00ff_ffff;
        let bytes = self.message(DECLINE, Some(server), Some(addr)).encode();
        self.pause(now, DECLINE_WAIT);
        vec![Packet { bytes, to: None }]
    }

    fn on_advertise(&mut self, now: Instant, m: &Message, ia: &Ia) -> Vec<Packet> {
        let lease = match from_v6(m, ia, now) {
            Ok(l) => l,
            Err(why) => {
                self.core.reject(why);
                return Vec::new();
            }
        };
        let (Some(server), IpAddr::V6(addr)) = (m.server_id.clone(), lease.address.addr()) else {
            return Vec::new();
        };
        let pref = m.preference.unwrap_or(0);
        if self.best.as_ref().is_none_or(|(p, ..)| pref > *p) {
            self.best = Some((pref, server, addr));
        }
        // RFC 8415 s18.2.1: wait for other servers for the first
        // retransmission time, except for the highest preference.
        if pref == u8::MAX || self.tries > 1 {
            return self.request(now);
        }
        Vec::new()
    }

    fn on_reply(&mut self, now: Instant, m: &Message, ia: Option<&Ia>) -> Vec<Packet> {
        let requesting = self.core.state == State::Requesting;
        if requesting && m.server_id.as_ref() != self.best.as_ref().map(|(_, s, _)| s) {
            self.core.reject("a Reply of another server");
            return Vec::new();
        }
        let status = |s: Option<u16>| s.filter(|s| *s != STATUS_SUCCESS);
        let refused = status(m.status).or_else(|| status(ia.and_then(|i| i.status)));
        if let Some(code) = refused {
            self.core.naks += 1;
            self.core.last_error = Some(format!("the server refused: status {code}"));
            // The address is wrong here; without a binding it may still be right.
            if code == STATUS_NOT_ON_LINK {
                self.core.held = None;
            }
            if requesting {
                self.pause(now, Duration::ZERO);
                return Vec::new();
            }
            if matches!(code, STATUS_NOT_ON_LINK | STATUS_NO_BINDING) {
                return self.solicit(now);
            }
            return Vec::new();
        }
        let Some(ia) = ia else {
            self.core.reject("a Reply without the association");
            return Vec::new();
        };
        let lease = match from_v6(m, ia, now) {
            Ok(l) => l,
            Err(why) => {
                self.core.reject(why);
                let held = self.held_addr();
                // A valid lifetime of 0 takes the address back (RFC 8415 s18.2.10.1).
                let gone = |a: &IaAddr| Some(a.address) == held && a.valid == 0;
                if ia.addresses.iter().any(gone) {
                    self.core.held = None;
                    return self.solicit(now);
                }
                if requesting {
                    self.pause(now, Duration::ZERO);
                }
                return Vec::new();
            }
        };
        if let (IpAddr::V6(a), Some(server)) = (lease.address.addr(), &m.server_id)
            && self.taken.contains(&a)
        {
            return self.decline(now, a, server.clone());
        }
        self.fails = 0;
        self.reboot_end = None;
        self.best = None;
        self.core.bind(lease);
        Vec::new()
    }
}

impl Machine for Client {
    fn core(&self) -> &Core {
        &self.core
    }
    fn core_mut(&mut self) -> &mut Core {
        &mut self.core
    }

    fn set_mac(&mut self, mac: [u8; 6]) {
        self.duid = duid_ll(mac);
    }

    fn start(&mut self, now: Instant) -> Vec<Packet> {
        if self.core.held.is_none() {
            return self.solicit(now);
        }
        self.enter(State::Rebooting);
        self.reboot_end = Some(now + REBOOT_WAIT);
        self.send(now)
    }

    fn on_timer(&mut self, now: Instant) -> Vec<Packet> {
        if self.core.expire(now)
            && matches!(
                self.core.state,
                State::Bound | State::Renewing | State::Rebinding | State::Rebooting
            )
        {
            return self.solicit(now);
        }
        if self.core.timer.is_none_or(|t| t > now) {
            return Vec::new();
        }
        let past = |t: Option<Instant>| t.is_some_and(|t| t <= now);
        match self.core.state {
            State::Init => self.solicit(now),
            State::Selecting if self.best.is_some() => self.request(now),
            State::Rebooting if past(self.reboot_end) => self.solicit(now),
            State::Requesting if self.tries >= REQUEST_TRIES => self.solicit(now),
            State::Bound => {
                self.enter(State::Renewing);
                self.send(now)
            }
            State::Renewing if past(self.core.held.as_ref().and_then(|l| l.rebind_at)) => {
                self.enter(State::Rebinding);
                self.send(now)
            }
            _ => self.send(now),
        }
    }

    fn on_packet(&mut self, now: Instant, pkt: &[u8]) -> Vec<Packet> {
        let Some(m) = wire::parse(pkt) else {
            self.core.reject("a malformed packet");
            return Vec::new();
        };
        if m.xid != self.xid || m.client_id.as_ref() != Some(&self.duid) || m.server_id.is_none() {
            return Vec::new();
        }
        let ia = m.ias.iter().find(|i| i.iaid == self.params.iaid);
        match (m.kind, self.core.state) {
            (ADVERTISE, State::Selecting) => match ia {
                Some(ia) => self.on_advertise(now, &m, ia),
                None => Vec::new(),
            },
            (REPLY, State::Requesting | State::Renewing | State::Rebinding | State::Rebooting) => {
                self.on_reply(now, &m, ia)
            }
            _ => Vec::new(),
        }
    }

    fn set_taken(&mut self, now: Instant, taken: &[IpAddr]) -> Vec<Packet> {
        let v6 = taken.iter().filter_map(|a| match a {
            IpAddr::V6(a) => Some(*a),
            IpAddr::V4(_) => None,
        });
        self.taken = v6.collect();
        let held = self.held_addr().filter(|a| self.taken.contains(a));
        match (held, self.server()) {
            (Some(a), Some(s)) if self.core.state != State::NoLink => self.decline(now, a, s),
            _ => Vec::new(),
        }
    }

    fn release(&mut self) -> Vec<Packet> {
        let (addr, server) = (self.held_addr(), self.server());
        let linked = self.core.state != State::NoLink;
        self.core.held = None;
        self.core.state = State::Init;
        self.core.timer = None;
        let (Some(addr), Some(server), true) = (addr, server, linked) else {
            return Vec::new();
        };
        self.xid = (self.rand)() & 0x00ff_ffff;
        // ponytail: sent once, the Reply is not waited for; a lost Release
        // leaves the address to the server's timer.
        let bytes = self.message(RELEASE, Some(server), Some(addr)).encode();
        vec![Packet { bytes, to: None }]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_proto::DhcpLeaseAddress;

    const NO_PACKET: [Packet; 0] = [];
    const S: fn(u64) -> Duration = Duration::from_secs;
    const ADDR: &str = "2001:db8::50";

    fn params() -> Params {
        Params {
            iaid: 100,
            dns: true,
            ntp: true,
        }
    }

    /// 10 makes each retransmission time 100 % of its base.
    fn with(held: Option<Lease>) -> Client {
        let mut c = Client::new(params(), held, || 10);
        c.set_mac([2, 0, 0, 0, 0, 1]);
        c
    }

    fn client() -> Client {
        with(None)
    }

    fn lease(address: &str) -> Ia {
        Ia {
            iaid: 100,
            t1: 400,
            t2: 600,
            status: None,
            addresses: vec![IaAddr {
                address: address.parse().unwrap(),
                preferred: 800,
                valid: 1000,
            }],
        }
    }

    fn answer(c: &Client, kind: u8, server: u8, ia: Ia) -> Message {
        Message {
            kind,
            xid: c.xid,
            client_id: Some(c.duid.clone()),
            server_id: Some(vec![server]),
            ias: vec![ia],
            ..Message::default()
        }
    }

    fn sent(p: &[Packet]) -> Message {
        let [p] = p else { panic!("{p:?}") };
        assert_eq!(p.to, None);
        wire::parse(&p.bytes).unwrap()
    }

    fn tick(c: &mut Client) -> (Instant, Vec<Packet>) {
        let t = c.core.deadline().unwrap();
        (t, c.on_timer(t))
    }

    fn requesting(now: Instant) -> Client {
        let mut c = client();
        let m = sent(&c.start(now));
        assert_eq!((m.kind, m.server_id.clone()), (SOLICIT, None));
        assert_eq!(m.oro, vec![wire::OPT_DNS, wire::OPT_NTP]);
        assert_eq!((m.ias[0].iaid, m.ias[0].addresses.len()), (100, 0));
        let mut adv = answer(&c, ADVERTISE, 1, lease(ADDR));
        adv.preference = Some(255);
        let m = sent(&c.on_packet(now, &adv.encode()));
        assert_eq!((m.kind, m.server_id), (REQUEST, Some(vec![1])));
        assert_eq!(m.ias[0].addresses[0].address.to_string(), ADDR);
        c
    }

    fn bound(now: Instant) -> Client {
        let mut c = requesting(now);
        let r = answer(&c, REPLY, 1, lease(ADDR)).encode();
        assert_eq!(c.on_packet(now, &r), NO_PACKET);
        assert_eq!((c.core.state, c.core.binds), (State::Bound, 1));
        c
    }

    #[test]
    fn a_lease_is_renewed_rebound_and_ends() {
        let now = Instant::now();
        let mut c = bound(now);
        let (t, packets) = tick(&mut c);
        assert_eq!(t, now + S(400));
        let m = sent(&packets);
        assert_eq!((m.kind, m.server_id), (RENEW, Some(vec![1])));
        let r = answer(&c, REPLY, 1, lease(ADDR)).encode();
        c.on_packet(t, &r);
        assert_eq!((c.core.state, c.core.renewals), (State::Bound, 1));
        // Silence from T1: Renew until T2, Rebind until the end.
        let from = t;
        let (t, _) = tick(&mut c);
        assert_eq!(t, from + S(400));
        let (t, packets) = tick(&mut c);
        assert_eq!(t, from + S(410));
        let m = sent(&packets);
        assert_eq!((m.kind, m.elapsed), (RENEW, Some(1000)));
        let mut last = (t, Vec::new());
        while c.core.state == State::Renewing {
            last = tick(&mut c);
        }
        assert_eq!(last.0, from + S(600));
        let m = sent(&last.1);
        assert_eq!((m.kind, m.server_id), (REBIND, None));
        assert_eq!(c.core.state, State::Rebinding);
        while c.core.held.is_some() {
            last = tick(&mut c);
        }
        assert_eq!(last.0, from + S(1000));
        assert_eq!(sent(&last.1).kind, SOLICIT);
        assert_eq!(c.core.expiries, 1);
    }

    #[test]
    fn the_best_preference_of_the_first_second_wins() {
        let now = Instant::now();
        let mut c = client();
        c.start(now);
        for (server, pref) in [(1, None), (2, Some(9)), (3, Some(9))] {
            let mut a = answer(&c, ADVERTISE, server, lease(ADDR));
            a.preference = pref;
            assert_eq!(c.on_packet(now, &a.encode()), NO_PACKET);
        }
        let (t, p) = tick(&mut c);
        assert_eq!(t, now + S(1));
        assert_eq!(sent(&p).server_id, Some(vec![2]));
        // Later than that, the first answer is taken.
        let mut c = client();
        c.start(now);
        assert_eq!(sent(&tick(&mut c).1).kind, SOLICIT);
        let a = answer(&c, ADVERTISE, 1, lease(ADDR)).encode();
        assert_eq!(sent(&c.on_packet(now, &a)).kind, REQUEST);
    }

    #[test]
    fn solicit_backs_off_to_an_hour_and_request_gives_up() {
        let now = Instant::now();
        let mut c = client();
        c.start(now);
        let mut at = now;
        let mut gaps = Vec::new();
        for _ in 0..14 {
            let (t, _) = tick(&mut c);
            gaps.push((t - at).as_secs());
            at = t;
        }
        assert_eq!(gaps[..4], [1, 2, 4, 8]);
        assert_eq!(gaps[12..], [3600, 3600]);
        let mut c = requesting(now);
        for _ in 1..REQUEST_TRIES {
            assert_eq!(sent(&tick(&mut c).1).kind, REQUEST);
        }
        assert_eq!(sent(&tick(&mut c).1).kind, SOLICIT);
    }

    #[test]
    fn answers_that_are_not_for_this_exchange_change_nothing() {
        type Set = fn(&mut Message);
        let now = Instant::now();
        let mut c = client();
        c.start(now);
        let good = answer(&c, ADVERTISE, 1, lease(ADDR));
        let bad: [Set; 5] = [
            |m| m.xid += 1,
            |m| m.client_id = Some(vec![9]),
            |m| m.server_id = None,
            |m| m.ias[0].iaid = 7,
            |m| m.kind = REPLY,
        ];
        for set in bad {
            let mut m = good.clone();
            set(&mut m);
            assert_eq!(c.on_packet(now, &m.encode()), NO_PACKET);
            assert!(c.best.is_none());
        }
        assert_eq!(c.core.rejected, 0);
        c.on_packet(now, &[7]);
        let m = answer(&c, ADVERTISE, 1, lease("fe80::1")).encode();
        c.on_packet(now, &m);
        assert_eq!((c.core.rejected, c.best.is_none()), (2, true));
        // A Reply of a server that was not asked.
        let mut c = requesting(now);
        let r = answer(&c, REPLY, 2, lease(ADDR)).encode();
        c.on_packet(now, &r);
        assert_eq!((c.core.state, c.core.rejected), (State::Requesting, 1));
    }

    #[test]
    fn refusals_of_the_server() {
        let now = Instant::now();
        let refuse = |code| Ia {
            iaid: 100,
            status: Some(code),
            ..Ia::default()
        };
        // To a Request (no address left, and no association): wait.
        for ia in [
            refuse(2),
            Ia {
                iaid: 100,
                ..Ia::default()
            },
        ] {
            let mut c = requesting(now);
            let r = answer(&c, REPLY, 1, ia).encode();
            assert_eq!(c.on_packet(now, &r), NO_PACKET);
            assert_eq!(c.core.state, State::Init);
            assert_eq!(sent(&tick(&mut c).1).kind, SOLICIT);
        }
        // To a Renew: no binding keeps the address, not on link drops it.
        for (code, keeps) in [(STATUS_NO_BINDING, true), (STATUS_NOT_ON_LINK, false)] {
            let mut c = bound(now);
            tick(&mut c);
            let r = answer(&c, REPLY, 1, refuse(code)).encode();
            let m = sent(&c.on_packet(now, &r));
            assert_eq!(m.kind, SOLICIT);
            assert_eq!(c.core.held.is_some(), keeps);
            assert_eq!(c.core.naks, 1);
        }
        // Any other status, and a Reply without the association: go on.
        let mut c = bound(now);
        tick(&mut c);
        let r = answer(&c, REPLY, 1, refuse(1)).encode();
        assert_eq!(c.on_packet(now, &r), NO_PACKET);
        let mut r = answer(&c, REPLY, 1, refuse(1));
        r.ias.clear();
        assert_eq!(c.on_packet(now, &r.encode()), NO_PACKET);
        assert_eq!(c.core.state, State::Renewing);
        // A valid lifetime of 0 takes the address back.
        let mut ia = lease(ADDR);
        ia.addresses[0].valid = 0;
        ia.addresses[0].preferred = 0;
        let r = answer(&c, REPLY, 1, ia).encode();
        assert_eq!(sent(&c.on_packet(now, &r)).kind, SOLICIT);
        assert!(c.core.held.is_none());
    }

    fn held() -> Lease {
        let a = DhcpLeaseAddress {
            address: format!("{ADDR}/128").parse().unwrap(),
            valid_secs: 600,
            preferred_secs: 600,
        };
        Lease::held(&a, Instant::now())
    }

    #[test]
    fn a_restart_rebinds_the_address_and_keeps_it_without_an_answer() {
        let now = Instant::now();
        let mut c = with(Some(held()));
        let m = sent(&c.start(now));
        assert_eq!((m.kind, m.server_id), (REBIND, None));
        assert_eq!(m.ias[0].addresses[0].address.to_string(), ADDR);
        assert!(c.release().is_empty(), "the server is not known");
        let mut c = with(Some(held()));
        c.start(now);
        let r = answer(&c, REPLY, 4, lease(ADDR)).encode();
        c.on_packet(now, &r);
        assert_eq!((c.core.state, c.core.renewals), (State::Bound, 1));
        let mut c = with(Some(held()));
        c.start(now);
        let mut last = now;
        while c.core.state == State::Rebooting {
            last = tick(&mut c).0;
        }
        assert_eq!(last, now + REBOOT_WAIT);
        assert_eq!(c.core.state, State::Selecting);
        assert!(c.core.held.is_some());
    }

    #[test]
    fn an_address_of_the_router_is_declined() {
        let now = Instant::now();
        let taken: [IpAddr; 2] = [ADDR.parse().unwrap(), "10.0.0.1".parse().unwrap()];
        let mut c = requesting(now);
        assert_eq!(c.set_taken(now, &taken), NO_PACKET);
        let r = answer(&c, REPLY, 1, lease(ADDR)).encode();
        let m = sent(&c.on_packet(now, &r));
        assert_eq!((m.kind, m.server_id), (DECLINE, Some(vec![1])));
        assert_eq!(c.core.deadline(), Some(now + DECLINE_WAIT));
        let mut c = bound(now);
        assert_eq!(sent(&c.set_taken(now, &taken)).kind, DECLINE);
        assert_eq!((c.core.state, c.core.declines), (State::Init, 1));
    }

    #[test]
    fn release_names_the_server_and_the_address() {
        let now = Instant::now();
        let mut c = bound(now);
        let m = sent(&c.release());
        assert_eq!((m.kind, m.server_id), (RELEASE, Some(vec![1])));
        assert_eq!(m.ias[0].addresses[0].address.to_string(), ADDR);
        assert!(c.core.held.is_none() && c.core.deadline().is_none());
        let mut c = bound(now);
        c.core_mut().link_down();
        assert_eq!(c.release(), NO_PACKET);
        assert!(c.core().held.is_none());
    }
}
