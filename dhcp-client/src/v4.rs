//! The `DHCPv4` client state machine (RFC 2131 section 4.4). Pure.

use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use nos_dhcp::v4::{self, Message, Reply};
use nos_dhcp::{
    MsgType, OPT_CLASSLESS_ROUTES, OPT_DNS, OPT_LEASE_TIME, OPT_NTP, OPT_REBIND_TIME,
    OPT_RENEW_TIME, OPT_ROUTER, OPT_SUBNET_MASK,
};
use nos_proto::DhcpClientState as State;

use crate::lease::{from_v4, Lease, ServerId};
use crate::machine::{jitter, Core, Machine, Packet, Rand};

/// REQUESTs for one offer before the client looks for another.
const REQUEST_TRIES: u32 = 4;
/// How long INIT-REBOOT waits for an answer.
const REBOOT_WAIT: Duration = Duration::from_secs(10);
/// Shortest wait after a DECLINE (RFC 2131 s3.1).
const DECLINE_WAIT: Duration = Duration::from_secs(10);
/// Shortest time between two REQUESTs of RENEWING and REBINDING (RFC 2131 s4.4.5).
const RENEW_RETRY: Duration = Duration::from_secs(60);

/// What the profile and the link say.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Params {
    /// Option 61 as text; `None`: the MAC address.
    pub client_id: Option<String>,
    /// Option 12, or empty.
    pub hostname: String,
    /// Ask for DNS servers.
    pub dns: bool,
    /// Ask for NTP servers.
    pub ntp: bool,
}

/// The client.
pub struct Client {
    core: Core,
    params: Params,
    mac: [u8; 6],
    /// Option 61 with its type octet.
    option_61: Vec<u8>,
    rand: Rand,
    taken: Vec<Ipv4Addr>,
    xid: u32,
    /// The address asked for and the server that offered it.
    offer: Option<(Ipv4Addr, Ipv4Addr)>,
    /// Packets sent in this state.
    tries: u32,
    /// Failed exchanges in a row: they space out the next DISCOVER.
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
            params,
            mac: [0; 6],
            option_61: Vec::new(),
            rand,
            taken: Vec::new(),
            xid: 0,
            offer: None,
            tries: 0,
            fails: 0,
            reboot_end: None,
        }
    }

    /// 4 s doubling to 64 s (RFC 2131 s4.1).
    fn backoff(&self, n: u32) -> Duration {
        jitter(4 << n.min(4), self.rand)
    }

    fn held_addr(&self) -> Option<Ipv4Addr> {
        match self.core.held.as_ref()?.address.addr() {
            IpAddr::V4(a) => Some(a),
            IpAddr::V6(_) => None,
        }
    }

    fn enter(&mut self, state: State) {
        self.core.state = state;
        self.tries = 0;
        // RFC 2131 s4.4.1: the REQUEST for an offer keeps its xid.
        if state != State::Requesting {
            self.xid = (self.rand)();
        }
    }

    fn message(&self, kind: MsgType) -> Message<'_> {
        Message {
            client_id: &self.option_61,
            ..Message::new(kind, self.xid, self.mac)
        }
    }

    /// The DISCOVER or REQUEST of the current state, and the timer to send it again.
    fn send(&mut self, now: Instant) -> Vec<Packet> {
        let mut params = vec![
            OPT_SUBNET_MASK,
            // Before option 3 (RFC 3442).
            OPT_CLASSLESS_ROUTES,
            OPT_ROUTER,
            OPT_LEASE_TIME,
            OPT_RENEW_TIME,
            OPT_REBIND_TIME,
        ];
        params.extend(self.params.dns.then_some(OPT_DNS));
        params.extend(self.params.ntp.then_some(OPT_NTP));
        let held = self.held_addr();
        let ciaddr = held.unwrap_or(Ipv4Addr::UNSPECIFIED);
        let mut m = self.message(MsgType::Request);
        m.hostname = &self.params.hostname;
        m.params = &params;
        let mut to = None;
        let wait = self.backoff(self.tries);
        let mut again = now + wait;
        // Half of what is left, not below a minute.
        let half = |end: Option<Instant>| {
            let left = end.map_or(RENEW_RETRY, |e| e.saturating_duration_since(now));
            let t = now + (left / 2).max(RENEW_RETRY);
            end.map_or(t, |e| t.min(e))
        };
        let lease = self.core.held.as_ref();
        match self.core.state {
            State::Selecting => {
                m.kind = MsgType::Discover;
                m.requested = held;
            }
            State::Requesting => {
                m.requested = self.offer.map(|(a, _)| a);
                m.server_id = self.offer.map(|(_, s)| s);
            }
            State::Rebooting => m.requested = held,
            State::Renewing => {
                m.ciaddr = ciaddr;
                if let Some(ServerId::V4(s)) = lease.and_then(|l| l.server.as_ref()) {
                    to = Some(*s);
                }
                again = half(lease.and_then(|l| l.rebind_at));
            }
            State::Rebinding => {
                m.ciaddr = ciaddr;
                again = half(lease.and_then(|l| l.valid_until));
            }
            State::NoLink | State::Init | State::Bound => return Vec::new(),
        }
        let bytes = v4::encode(&m);
        self.tries += 1;
        self.core.timer = Some(self.reboot_end.map_or(again, |e| again.min(e)));
        vec![Packet { bytes, to }]
    }

    fn discover(&mut self, now: Instant) -> Vec<Packet> {
        self.reboot_end = None;
        self.offer = None;
        self.enter(State::Selecting);
        self.send(now)
    }

    /// INIT: a new DISCOVER after `at_least` and the back-off.
    fn pause(&mut self, now: Instant, at_least: Duration) {
        self.enter(State::Init);
        self.reboot_end = None;
        self.core.timer = Some(now + self.backoff(self.fails).max(at_least));
        self.fails += 1;
    }

    fn decline(&mut self, now: Instant, addr: Ipv4Addr, server: Ipv4Addr) -> Vec<Packet> {
        self.core.declines += 1;
        self.core.last_error = Some(format!("{addr} is an address of this router already"));
        self.core.held = None;
        let m = Message {
            requested: Some(addr),
            server_id: Some(server),
            ..self.message(MsgType::Decline)
        };
        let bytes = v4::encode(&m);
        self.pause(now, DECLINE_WAIT);
        vec![Packet { bytes, to: None }]
    }

    fn on_offer(&mut self, now: Instant, r: &Reply) -> Vec<Packet> {
        match from_v4(r, now) {
            Ok(_) => {
                self.offer = r.server_id.map(|s| (r.yiaddr, s));
                self.enter(State::Requesting);
                self.send(now)
            }
            Err(why) => {
                self.core.reject(why);
                Vec::new()
            }
        }
    }

    fn on_ack(&mut self, now: Instant, r: &Reply) -> Vec<Packet> {
        let (asked, server) = match (self.core.state, self.offer) {
            (State::Requesting, Some((a, s))) => (Some(a), Some(s)),
            _ => (self.held_addr(), None),
        };
        if Some(r.yiaddr) != asked || (server.is_some() && r.server_id != server) {
            self.core.reject("an ACK for another address or server");
            return Vec::new();
        }
        let lease = match from_v4(r, now) {
            Ok(l) => l,
            Err(why) => {
                self.core.reject(why);
                if self.core.state == State::Requesting {
                    self.pause(now, Duration::ZERO);
                }
                return Vec::new();
            }
        };
        if let (true, Some(s)) = (self.taken.contains(&r.yiaddr), r.server_id) {
            return self.decline(now, r.yiaddr, s);
        }
        self.fails = 0;
        self.reboot_end = None;
        self.offer = None;
        self.core.bind(lease);
        Vec::new()
    }

    fn on_nak(&mut self, now: Instant, r: &Reply) -> Vec<Packet> {
        let requesting = self.core.state == State::Requesting;
        if requesting && r.server_id != self.offer.map(|(_, s)| s) {
            self.core.reject("a NAK of another server");
            return Vec::new();
        }
        self.core.naks += 1;
        self.core.last_error = Some("the server refused the address (NAK)".into());
        self.core.held = None;
        if requesting {
            // The server offered it a moment ago: do not ask again at once.
            self.pause(now, Duration::ZERO);
            return Vec::new();
        }
        self.discover(now)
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
        self.mac = mac;
        // RFC 2132 s9.14: type 1 is a MAC address, 0 anything else.
        self.option_61 = match &self.params.client_id {
            Some(id) => [&[0], id.as_bytes()].concat(),
            None => [&[1], &mac[..]].concat(),
        };
    }

    fn start(&mut self, now: Instant) -> Vec<Packet> {
        if self.core.held.is_none() {
            return self.discover(now);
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
            return self.discover(now);
        }
        if self.core.timer.is_none_or(|t| t > now) {
            return Vec::new();
        }
        let past = |t: Option<Instant>| t.is_some_and(|t| t <= now);
        match self.core.state {
            State::Init => self.discover(now),
            State::Rebooting if past(self.reboot_end) => self.discover(now),
            State::Requesting if self.tries >= REQUEST_TRIES => self.discover(now),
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
        let Some(r) = v4::parse(pkt) else {
            self.core.reject("a malformed packet");
            return Vec::new();
        };
        // Another client's answer: every host of the link gets the broadcasts.
        if r.chaddr != self.mac || r.xid != self.xid {
            return Vec::new();
        }
        let asks = matches!(
            self.core.state,
            State::Requesting | State::Rebooting | State::Renewing | State::Rebinding
        );
        match r.kind {
            Some(MsgType::Offer) if self.core.state == State::Selecting => self.on_offer(now, &r),
            Some(MsgType::Ack) if asks => self.on_ack(now, &r),
            Some(MsgType::Nak) if asks => self.on_nak(now, &r),
            _ => Vec::new(),
        }
    }

    fn set_taken(&mut self, now: Instant, taken: &[IpAddr]) -> Vec<Packet> {
        let v4 = taken.iter().filter_map(|a| match a {
            IpAddr::V4(a) => Some(*a),
            IpAddr::V6(_) => None,
        });
        self.taken = v4.collect();
        let held = self.held_addr().filter(|a| self.taken.contains(a));
        let server = self.core.held.as_ref().and_then(|l| l.server.clone());
        match (held, server) {
            (Some(a), Some(ServerId::V4(s))) if self.core.state != State::NoLink => {
                self.decline(now, a, s)
            }
            _ => Vec::new(),
        }
    }

    fn release(&mut self) -> Vec<Packet> {
        let lease = self.core.held.take();
        let linked = self.core.state != State::NoLink;
        self.core.state = State::Init;
        self.core.timer = None;
        let Some(Lease {
            address,
            server: Some(ServerId::V4(s)),
            ..
        }) = lease
        else {
            return Vec::new();
        };
        let (IpAddr::V4(ciaddr), true) = (address.addr(), linked) else {
            return Vec::new();
        };
        self.xid = (self.rand)();
        let m = Message {
            ciaddr,
            server_id: Some(s),
            ..self.message(MsgType::Release)
        };
        let bytes = v4::encode(&m);
        vec![Packet { bytes, to: Some(s) }]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lease::INFINITE;
    use nos_proto::DhcpLeaseAddress;

    const NO_PACKET: [Packet; 0] = [];
    const MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const IP: fn(u8) -> Ipv4Addr = |n| Ipv4Addr::new(10, 0, 0, n);
    const S: fn(u64) -> Duration = Duration::from_secs;

    fn params() -> Params {
        Params {
            client_id: None,
            hostname: "r1".into(),
            dns: true,
            ntp: false,
        }
    }

    fn with(held: Option<Lease>) -> Client {
        let mut c = Client::new(params(), held, || 1000);
        c.set_mac(MAC);
        c
    }

    fn client() -> Client {
        with(None)
    }

    fn lease(yiaddr: Ipv4Addr) -> Reply {
        Reply {
            yiaddr,
            server_id: Some(IP(1)),
            subnet_mask: Some(Ipv4Addr::new(255, 255, 255, 0)),
            routers: vec![IP(1)],
            lease_secs: Some(1000),
            ..Reply::default()
        }
    }

    fn reply(c: &Client, kind: MsgType, r: &Reply) -> Vec<u8> {
        v4::encode_reply(kind, c.xid, MAC, r)
    }

    /// `(type, destination, ciaddr, option 50, option 54)` of the only packet.
    type Sent = (
        MsgType,
        Option<Ipv4Addr>,
        Ipv4Addr,
        Option<Ipv4Addr>,
        Option<Ipv4Addr>,
    );
    fn sent(p: &[Packet]) -> Sent {
        let [p] = p else { panic!("{p:?}") };
        let b = &p.bytes;
        let opts = nos_dhcp::options(b).unwrap();
        let get = |code| {
            let v = opts.iter().find(|(c, _)| *c == code)?.1;
            Some(Ipv4Addr::from(<[u8; 4]>::try_from(v).unwrap()))
        };
        let ciaddr = Ipv4Addr::new(b[12], b[13], b[14], b[15]);
        let kind = v4::parse_request(b).unwrap().2;
        (kind, p.to, ciaddr, get(50), get(54))
    }

    const NONE: Ipv4Addr = Ipv4Addr::UNSPECIFIED;

    fn bound(now: Instant, r: &Reply) -> Client {
        let mut c = client();
        assert_eq!(
            sent(&c.start(now)),
            (MsgType::Discover, None, NONE, None, None)
        );
        let offer = reply(&c, MsgType::Offer, r);
        assert_eq!(
            sent(&c.on_packet(now, &offer)),
            (MsgType::Request, None, NONE, Some(r.yiaddr), Some(IP(1)))
        );
        let ack = reply(&c, MsgType::Ack, r);
        assert_eq!(c.on_packet(now, &ack), NO_PACKET);
        assert_eq!(c.core.state, State::Bound);
        c
    }

    /// Runs the timer at its own instant.
    fn tick(c: &mut Client) -> (Instant, Vec<Packet>) {
        let t = c.core.deadline().unwrap();
        (t, c.on_timer(t))
    }

    #[test]
    fn a_lease_is_renewed_rebound_and_ends() {
        let now = Instant::now();
        let mut c = bound(now, &lease(IP(50)));
        assert_eq!(c.core.binds, 1);
        // T1: unicast, with the address in ciaddr and no options 50 and 54.
        let (t, p) = tick(&mut c);
        assert_eq!(t, now + S(500));
        assert_eq!(
            sent(&p),
            (MsgType::Request, Some(IP(1)), IP(50), None, None)
        );
        assert_eq!(c.core.state, State::Renewing);
        let ack = reply(&c, MsgType::Ack, &lease(IP(50)));
        assert_eq!(c.on_packet(t, &ack), NO_PACKET);
        assert_eq!((c.core.renewals, c.core.binds), (1, 1));
        assert_eq!(c.core.held.as_ref().unwrap().valid_until, Some(t + S(1000)));
        // Silence: sent again after half of the rest, not below a minute, then
        // T2, broadcast, then the end.
        let from = t;
        let (t, _) = tick(&mut c);
        assert_eq!(t, from + S(500));
        let (t, p) = tick(&mut c);
        assert_eq!((t, sent(&p).1), (from + S(685), Some(IP(1))));
        let mut last = t;
        while c.core.state == State::Renewing {
            last = tick(&mut c).0;
        }
        assert_eq!(last, from + S(870));
        assert_eq!(c.core.state, State::Rebinding);
        let (t, p) = tick(&mut c);
        assert_eq!(t, from + S(935));
        assert_eq!(sent(&p), (MsgType::Request, None, IP(50), None, None));
        let (t, p) = tick(&mut c);
        assert_eq!(t, from + S(995));
        assert_eq!(sent(&p).0, MsgType::Request);
        let (t, p) = tick(&mut c);
        assert_eq!(t, from + S(1000));
        assert_eq!(sent(&p).0, MsgType::Discover);
        assert!(c.core.held.is_none());
        assert_eq!(c.core.expiries, 1);
    }

    #[test]
    fn a_rebind_takes_the_answer_of_another_server() {
        let now = Instant::now();
        let mut c = bound(now, &lease(IP(50)));
        while c.core.state != State::Rebinding {
            tick(&mut c);
        }
        let other = Reply {
            server_id: Some(IP(2)),
            ..lease(IP(50))
        };
        let t = now + S(880);
        let ack = reply(&c, MsgType::Ack, &other);
        c.on_packet(t, &ack);
        assert_eq!(c.core.state, State::Bound);
        let (_, p) = tick(&mut c);
        assert_eq!(sent(&p).1, Some(IP(2)));
    }

    #[test]
    fn the_wait_doubles_to_64_seconds() {
        let now = Instant::now();
        let mut c = client();
        c.start(now);
        let mut at = now;
        for want in [4, 8, 16, 32, 64, 64] {
            let (t, p) = tick(&mut c);
            assert_eq!(t - at, S(want));
            assert_eq!(sent(&p).0, MsgType::Discover);
            at = t;
        }
        // Before the timer nothing is sent.
        assert_eq!(c.on_timer(at), NO_PACKET);
    }

    #[test]
    fn an_offer_without_an_ack_is_given_up() {
        let now = Instant::now();
        let mut c = client();
        c.start(now);
        let offer = reply(&c, MsgType::Offer, &lease(IP(50)));
        c.on_packet(now, &offer);
        for _ in 1..REQUEST_TRIES {
            assert_eq!(sent(&tick(&mut c).1).0, MsgType::Request);
        }
        assert_eq!(sent(&tick(&mut c).1).0, MsgType::Discover);
    }

    #[test]
    fn packets_that_are_not_for_this_exchange_change_nothing() {
        let now = Instant::now();
        let mut c = client();
        c.start(now);
        let good = lease(IP(50));
        for p in [
            v4::encode_reply(MsgType::Offer, c.xid + 1, MAC, &good),
            v4::encode_reply(MsgType::Offer, c.xid, [9; 6], &good),
            reply(&c, MsgType::Ack, &good),
            reply(&c, MsgType::Nak, &good),
        ] {
            assert_eq!(c.on_packet(now, &p), NO_PACKET);
        }
        assert_eq!((c.core.state, c.core.rejected), (State::Selecting, 0));
        // Malformed, or a lease that is not acceptable: counted.
        c.on_packet(now, &[2, 1, 6]);
        let bad = reply(&c, MsgType::Offer, &lease(Ipv4Addr::new(224, 0, 0, 1)));
        assert_eq!(c.on_packet(now, &bad), NO_PACKET);
        assert_eq!((c.core.state, c.core.rejected), (State::Selecting, 2));
        assert!(c.core.last_error.is_some());
        // REQUESTING: another address, another server.
        let offer = reply(&c, MsgType::Offer, &good);
        c.on_packet(now, &offer);
        let other = Reply {
            server_id: Some(IP(2)),
            ..good.clone()
        };
        for (kind, r) in [
            (MsgType::Ack, &lease(IP(51))),
            (MsgType::Ack, &other),
            (MsgType::Nak, &other),
        ] {
            let p = reply(&c, kind, r);
            assert_eq!(c.on_packet(now, &p), NO_PACKET);
            assert_eq!(c.core.state, State::Requesting);
        }
        // The ACK breaks what the OFFER promised.
        let zero = Reply {
            lease_secs: Some(0),
            ..good
        };
        let p = reply(&c, MsgType::Ack, &zero);
        c.on_packet(now, &p);
        assert_eq!((c.core.state, c.core.rejected), (State::Init, 6));
    }

    #[test]
    fn a_nak_drops_the_lease_and_starts_again() {
        let now = Instant::now();
        let mut c = bound(now, &lease(IP(50)));
        let (t, _) = tick(&mut c);
        let nak = reply(&c, MsgType::Nak, &Reply::default());
        assert_eq!(sent(&c.on_packet(t, &nak)).0, MsgType::Discover);
        assert!(c.core.held.is_none());
        assert_eq!(c.core.naks, 1);
        // A NAK to the REQUEST of an offer waits: no loop at line rate.
        for wait in [4, 8] {
            let offer = reply(&c, MsgType::Offer, &lease(IP(50)));
            c.on_packet(t, &offer);
            let nak = reply(&c, MsgType::Nak, &lease(IP(50)));
            assert_eq!(c.on_packet(t, &nak), NO_PACKET);
            assert_eq!(c.core.state, State::Init);
            assert_eq!(c.core.deadline(), Some(t + S(wait)));
            c.on_timer(t + S(wait));
        }
    }

    fn held(secs: u32) -> Lease {
        let a = DhcpLeaseAddress {
            address: "10.0.0.50/24".parse().unwrap(),
            valid_secs: secs,
            preferred_secs: secs,
        };
        Lease::held(&a, Instant::now())
    }

    #[test]
    fn a_restart_asks_to_confirm_the_address() {
        let now = Instant::now();
        let mut c = with(Some(held(600)));
        let p = c.start(now);
        // INIT-REBOOT: option 50, no ciaddr, no server id.
        assert_eq!(sent(&p), (MsgType::Request, None, NONE, Some(IP(50)), None));
        assert_eq!(c.core.state, State::Rebooting);
        let ack = reply(&c, MsgType::Ack, &lease(IP(50)));
        c.on_packet(now, &ack);
        assert_eq!((c.core.state, c.core.renewals), (State::Bound, 1));
        assert_eq!(c.core.held.unwrap().routes.len(), 1);
    }

    #[test]
    fn a_restart_without_an_answer_keeps_the_address_to_its_end() {
        let now = Instant::now();
        let mut c = with(Some(held(600)));
        c.start(now);
        assert_eq!(tick(&mut c).0, now + S(4));
        let (t, p) = tick(&mut c);
        assert_eq!(t, now + REBOOT_WAIT);
        // It asks for the same address again.
        assert_eq!(
            sent(&p),
            (MsgType::Discover, None, NONE, Some(IP(50)), None)
        );
        assert!(c.core.held.is_some());
        while c.core.held.is_some() {
            tick(&mut c);
        }
        assert_eq!((c.core.expiries, c.core.state), (1, State::Selecting));
        // A NAK drops it at once.
        let mut c = with(Some(held(600)));
        c.start(now);
        let nak = reply(&c, MsgType::Nak, &Reply::default());
        c.on_packet(now, &nak);
        assert!(c.core.held.is_none());
    }

    #[test]
    fn an_address_of_the_router_is_declined() {
        let now = Instant::now();
        let mut c = client();
        assert_eq!(
            c.set_taken(now, &[IP(50).into(), "::1".parse().unwrap()]),
            NO_PACKET
        );
        c.start(now);
        let offer = reply(&c, MsgType::Offer, &lease(IP(50)));
        c.on_packet(now, &offer);
        let ack = reply(&c, MsgType::Ack, &lease(IP(50)));
        let p = c.on_packet(now, &ack);
        assert_eq!(
            sent(&p),
            (MsgType::Decline, None, NONE, Some(IP(50)), Some(IP(1)))
        );
        assert_eq!((c.core.state, c.core.declines), (State::Init, 1));
        assert_eq!(c.core.deadline(), Some(now + DECLINE_WAIT));
        // The same when the static address comes after the lease.
        let mut c = bound(now, &lease(IP(50)));
        assert_eq!(c.set_taken(now, &[IP(51).into()]), NO_PACKET);
        assert_eq!(
            sent(&c.set_taken(now, &[IP(50).into()])).0,
            MsgType::Decline
        );
        assert!(c.core.held.is_none());
    }

    #[test]
    fn the_client_id_is_the_mac_or_the_text_of_the_profile() {
        let mut c = client();
        assert_eq!(c.option_61, [1, 2, 0, 0, 0, 0, 1]);
        c.params.client_id = Some("ab".into());
        c.set_mac(MAC);
        assert_eq!(c.option_61, [0, b'a', b'b']);
    }

    #[test]
    fn a_lease_without_an_end_is_never_renewed() {
        let now = Instant::now();
        let r = Reply {
            lease_secs: Some(INFINITE),
            ..lease(IP(50))
        };
        assert_eq!(bound(now, &r).core.deadline(), None);
    }

    #[test]
    fn release_goes_to_the_server_of_a_confirmed_lease() {
        let now = Instant::now();
        let mut c = bound(now, &lease(IP(50)));
        assert_eq!(
            sent(&c.release()),
            (MsgType::Release, Some(IP(1)), IP(50), None, Some(IP(1)))
        );
        assert!(c.core.held.is_none() && c.core.deadline().is_none());
        assert_eq!(c.release(), NO_PACKET);
        let mut c = with(Some(held(600)));
        c.start(now);
        assert!(c.release().is_empty(), "the server is not known");
        let mut c = bound(now, &lease(IP(50)));
        c.core.link_down();
        assert!(c.release().is_empty(), "no link to send on");
    }

    #[test]
    fn a_link_that_comes_back_confirms_the_lease_and_a_down_one_still_ends_it() {
        let now = Instant::now();
        let mut c = bound(now, &lease(IP(50)));
        c.core.link_down();
        assert_eq!(c.core.deadline(), Some(now + S(1000)));
        let p = c.start(now + S(5));
        assert_eq!(sent(&p).3, Some(IP(50)));
        assert_eq!(c.core.state, State::Rebooting);
        c.core.link_down();
        assert_eq!(c.on_timer(now + S(1000)), NO_PACKET);
        assert_eq!((c.core.state, c.core.expiries), (State::NoLink, 1));
        assert!(c.core.held.is_none());
    }
}
