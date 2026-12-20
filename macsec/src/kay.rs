//! The key agreement entity (IEEE 802.1X-2010 clause 9, MKA clause 11) of one
//! MACsec link: peer discovery by the three-way live-peer exchange, key server
//! election (lowest priority, then lowest SCI), SAK generation and wrapped
//! distribution, and the hitless install order (receive first, transmit once
//! every live peer receives, old key retired once every live peer transmits).
//!
//! Pure: time comes in as `Instant`, randomness as a closure, frames in and
//! out as byte vectors. The daemon owns the socket and the timers.

use std::time::{Duration, Instant};

use nos_proto::schema::MacsecCipher;
use nos_proto::{MacsecPeer, MacsecPeerStatus, MacsecSa, MacsecState};

use crate::kdf::{self, KeyLength, Keys};
use crate::mkpdu::{self, Basic, DistSak, KeyUse, Ki, Mkpdu, PeerId, SakUse};

/// MKA Hello Time (802.1X-2010 Table 9-2).
pub const HELLO: Duration = Duration::from_secs(2);
/// MKA Life Time.
pub const LIFE: Duration = Duration::from_secs(6);

/// What a link needs to run MKA.
#[derive(Clone)]
pub struct Params {
    /// The CAK (16 or 32 bytes).
    pub cak: Vec<u8>,
    /// The CKN.
    pub ckn: Vec<u8>,
    /// The cipher suite.
    pub cipher: MacsecCipher,
    /// Key server priority.
    pub priority: u8,
    /// May become the key server.
    pub can_be_key_server: bool,
    /// Our SCI (MAC and port 1).
    pub sci: [u8; 8],
    /// Life time (a test shortens it).
    pub life: Duration,
}

/// Something the daemon reports as a typed event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A peer became live.
    PeerLive([u8; 12]),
    /// A live peer timed out.
    PeerLost([u8; 12]),
    /// The key server changed (`true`: we are it).
    KeyServer([u8; 12], bool),
    /// A SAK was installed for receive.
    SakInstalled(Ki),
    /// Transmit switched to this SAK.
    TxEnabled(Ki),
    /// The previous SAK was removed.
    SakRetired,
}

struct Peer {
    mi: [u8; 12],
    sci: [u8; 8],
    mn: u32,
    priority: u8,
    ks_flag: bool,
    seen: Instant,
    live: bool,
    using: Option<KeyUse>,
}

struct Key {
    ki: Ki,
    an: u8,
    sak: Vec<u8>,
    tx: bool,
    since: Instant,
}

/// Why a frame did not count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Drop {
    /// Not a well formed MKPDU.
    Malformed,
    /// Another CAK, or an ICV that does not match.
    Unauthenticated,
    /// Our own frame looped back.
    Own,
}

/// One link's MKA state.
pub struct Kay {
    p: Params,
    keys_: Keys,
    mi: [u8; 12],
    mn: u32,
    peers: Vec<Peer>,
    elected: Option<[u8; 12]>,
    keys: Vec<Key>,
    next_kn: u32,
    next_an: u8,
    last_dist: Option<Instant>,
    live_at_dist: Vec<[u8; 12]>,
    rekey: bool,
    events: Vec<Event>,
    dirty: bool,
    /// MKPDUs accepted.
    pub rx_ok: u64,
    /// MKPDUs dropped.
    pub rx_dropped: u64,
    /// SAKs installed since start.
    pub rekeys: u64,
}

fn cipher_id(c: MacsecCipher) -> Option<u64> {
    match c {
        MacsecCipher::GcmAes128 => None,
        MacsecCipher::GcmAes256 => Some(0x0080_C200_0100_0002),
        MacsecCipher::GcmAesXpn128 => Some(0x0080_C200_0100_0003),
        MacsecCipher::GcmAesXpn256 => Some(0x0080_C200_0100_0004),
    }
}

impl Kay {
    /// A fresh participant with a random member identifier.
    pub fn new(p: Params, rng: &mut dyn FnMut(&mut [u8])) -> Result<Self, KeyLength> {
        let keys_ = kdf::derive(&p.cak, &p.ckn)?;
        let mut mi = [0u8; 12];
        rng(&mut mi);
        Ok(Self {
            p,
            keys_,
            mi,
            mn: 0,
            peers: Vec::new(),
            elected: None,
            keys: Vec::new(),
            next_kn: 1,
            next_an: 0,
            last_dist: None,
            live_at_dist: Vec::new(),
            rekey: false,
            events: Vec::new(),
            dirty: false,
            rx_ok: 0,
            rx_dropped: 0,
            rekeys: 0,
        })
    }

    /// Our member identifier.
    #[must_use]
    pub fn mi(&self) -> [u8; 12] {
        self.mi
    }

    /// Asks the key server to issue a new SAK as soon as the life time allows.
    pub fn request_rekey(&mut self) {
        self.rekey = true;
    }

    /// Whether a frame should go out now (something changed); clears the flag.
    pub fn take_dirty(&mut self) -> bool {
        std::mem::take(&mut self.dirty)
    }

    /// The events since the last call.
    pub fn drain_events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.events)
    }

    fn live(&self) -> impl Iterator<Item = &Peer> {
        self.peers.iter().filter(|p| p.live)
    }

    fn is_key_server(&self) -> bool {
        self.elected == Some(self.mi)
    }

    /// The SAK in use, as a key identifier.
    #[must_use]
    pub fn latest(&self) -> Option<Ki> {
        self.keys.last().map(|k| k.ki)
    }

    /// Whether transmit is on with the latest SAK.
    #[must_use]
    pub fn transmitting(&self) -> bool {
        self.keys.last().is_some_and(|k| k.tx)
    }

    /// Seconds since the latest SAK was installed.
    #[must_use]
    pub fn sak_age(&self, now: Instant) -> u64 {
        self.keys
            .last()
            .map_or(0, |k| now.saturating_duration_since(k.since).as_secs())
    }

    /// The member identifier of the key server, when elected.
    #[must_use]
    pub fn key_server(&self) -> Option<[u8; 12]> {
        self.elected
    }

    /// The peers for `show macsec`.
    #[must_use]
    pub fn peer_status(&self) -> Vec<MacsecPeerStatus> {
        self.peers
            .iter()
            .map(|p| MacsecPeerStatus {
                mi: hex(&p.mi),
                sci: hex(&p.sci),
                priority: p.priority,
                live: p.live,
            })
            .collect()
    }

    /// Takes one received frame.
    pub fn on_frame(&mut self, now: Instant, frame: &[u8]) -> Result<(), Drop> {
        let r = self.accept(now, frame);
        match r {
            Ok(()) => self.rx_ok += 1,
            Err(Drop::Own) => {}
            Err(_) => self.rx_dropped += 1,
        }
        r
    }

    fn accept(&mut self, now: Instant, frame: &[u8]) -> Result<(), Drop> {
        let d = mkpdu::decode(frame).map_err(|_| Drop::Malformed)?;
        if d.pdu.basic.ckn != self.p.ckn || !mkpdu::verify(frame, &d, &self.keys_.ick) {
            return Err(Drop::Unauthenticated);
        }
        let m = d.pdu;
        if m.basic.mi == self.mi {
            return Err(Drop::Own);
        }
        let sees_me = m
            .live
            .iter()
            .chain(&m.potential)
            .any(|e| e.mi == self.mi && e.mn <= self.mn);
        let at = if let Some(i) = self.peers.iter().position(|p| p.mi == m.basic.mi) {
            i
        } else {
            self.peers.push(Peer {
                mi: m.basic.mi,
                sci: m.basic.sci,
                mn: 0,
                priority: 0,
                ks_flag: false,
                seen: now,
                live: false,
                using: None,
            });
            self.dirty = true;
            self.peers.len() - 1
        };
        let peer = &mut self.peers[at];
        peer.seen = now;
        if m.basic.mn > peer.mn {
            peer.mn = m.basic.mn;
        }
        if (peer.priority, peer.ks_flag) != (m.basic.priority, m.basic.key_server) {
            self.dirty = true;
        }
        peer.priority = m.basic.priority;
        peer.ks_flag = m.basic.key_server;
        peer.sci = m.basic.sci;
        if sees_me && !peer.live {
            peer.live = true;
            self.events.push(Event::PeerLive(peer.mi));
            self.dirty = true;
        }
        if peer.live {
            let using = m.sak_use.as_ref().map(|u| u.latest);
            if peer.using != using {
                peer.using = using;
                self.dirty = true;
            }
        }
        if let Some(d) = &m.dist_sak
            && self.peers[at].live
            && self.elected == Some(self.peers[at].mi)
            && !self.is_key_server()
        {
            self.install_distributed(now, self.peers[at].mi, d);
        }
        Ok(())
    }

    fn install_distributed(&mut self, now: Instant, from: [u8; 12], d: &DistSak) {
        let want = cipher_id(self.p.cipher);
        let sak_len = self.p.cipher.sak_len();
        if d.cipher != want || d.wrapped.len() != sak_len + 8 {
            return;
        }
        let ki = Ki { mi: from, kn: d.kn };
        if self.keys.iter().any(|k| k.ki == ki) {
            return;
        }
        let Some(sak) = kdf::unwrap(&self.keys_.kek, &d.wrapped) else {
            self.rx_dropped += 1;
            return;
        };
        self.push_key(now, ki, d.an & 3, sak);
    }

    fn push_key(&mut self, now: Instant, ki: Ki, an: u8, sak: Vec<u8>) {
        // A key that never started to transmit is superseded.
        self.keys.retain(|k| k.tx);
        self.keys.push(Key {
            ki,
            an,
            sak,
            tx: false,
            since: now,
        });
        self.rekeys += 1;
        self.events.push(Event::SakInstalled(ki));
        self.dirty = true;
    }

    fn elect(&mut self) {
        let me = (self.p.priority, self.p.sci);
        let best = self
            .live()
            .filter(|p| p.ks_flag)
            .min_by_key(|p| (p.priority, p.sci))
            .map(|p| ((p.priority, p.sci), p.mi));
        let elected = match best {
            _ if self.live().next().is_none() => None,
            Some((k, mi)) if !(self.p.can_be_key_server && me < k) => Some(mi),
            _ if self.p.can_be_key_server => Some(self.mi),
            _ => None,
        };
        if elected != self.elected {
            self.elected = elected;
            if let Some(mi) = elected {
                self.events.push(Event::KeyServer(mi, mi == self.mi));
            }
            self.dirty = true;
        }
    }

    /// Timers and decisions: expiry, election, a new SAK, the transmit
    /// switch, retiring the old key. Call after every frame and on the hello tick.
    pub fn poll(&mut self, now: Instant, rng: &mut dyn FnMut(&mut [u8])) {
        let life = self.p.life;
        let mut lost = Vec::new();
        self.peers.retain(|p| {
            let keep = now.saturating_duration_since(p.seen) < life;
            if !keep && p.live {
                lost.push(p.mi);
            }
            keep
        });
        for mi in lost {
            self.events.push(Event::PeerLost(mi));
            self.dirty = true;
        }
        self.elect();
        if self.live().next().is_none() {
            if !self.keys.is_empty() {
                self.keys.clear();
                self.events.push(Event::SakRetired);
                self.dirty = true;
            }
            self.last_dist = None;
            self.live_at_dist.clear();
            return;
        }
        self.maybe_generate(now, rng);
        self.advance_use();
    }

    fn live_mis(&self) -> Vec<[u8; 12]> {
        let mut v: Vec<_> = self.live().map(|p| p.mi).collect();
        v.sort_unstable();
        v
    }

    fn maybe_generate(&mut self, now: Instant, rng: &mut dyn FnMut(&mut [u8])) {
        if !self.is_key_server() {
            return;
        }
        let live = self.live_mis();
        let due = self.keys.is_empty() || self.rekey || live != self.live_at_dist;
        let waited = self
            .last_dist
            .is_none_or(|t| now.saturating_duration_since(t) >= self.p.life);
        if !due || !waited {
            return;
        }
        let mut nonce = vec![0u8; self.p.cipher.sak_len()];
        rng(&mut nonce);
        let Ok(sak) = kdf::sak(&self.p.cak, &nonce, &live, &self.mi, self.next_kn) else {
            return;
        };
        let ki = Ki {
            mi: self.mi,
            kn: self.next_kn,
        };
        let an = self.next_an;
        self.next_kn += 1;
        self.next_an = (an + 1) % 4;
        self.last_dist = Some(now);
        self.live_at_dist = live;
        self.rekey = false;
        self.push_key(now, ki, an, sak);
    }

    /// Whether every live peer reports `ki` (and, when `tx`, transmits with it).
    fn all_use(&self, ki: Ki, tx: bool) -> bool {
        self.live()
            .all(|p| p.using.is_some_and(|u| u.ki == ki && u.rx && (!tx || u.tx)))
    }

    fn advance_use(&mut self) {
        let Some(last) = self.keys.last() else { return };
        let ki = last.ki;
        if !last.tx && self.all_use(ki, false) {
            let n = self.keys.len();
            for k in &mut self.keys[..n - 1] {
                k.tx = false;
            }
            self.keys[n - 1].tx = true;
            self.events.push(Event::TxEnabled(ki));
            self.dirty = true;
        }
        if self.keys.len() > 1 && self.keys.last().is_some_and(|k| k.tx) && self.all_use(ki, true) {
            let n = self.keys.len();
            self.keys.drain(..n - 1);
            self.events.push(Event::SakRetired);
            self.dirty = true;
        }
    }

    /// The next MKPDU to send.
    pub fn build(&mut self) -> Result<Vec<u8>, KeyLength> {
        self.mn += 1;
        let ks = self.is_key_server();
        let lists = |live: bool| {
            self.peers
                .iter()
                .filter(|p| p.live == live)
                .map(|p| PeerId { mi: p.mi, mn: p.mn })
                .collect::<Vec<_>>()
        };
        let use_of = |k: &Key| KeyUse {
            an: k.an,
            tx: k.tx,
            rx: true,
            ki: k.ki,
            lpn: 0,
        };
        let n = self.keys.len();
        let sak_use = self.keys.last().map(|l| SakUse {
            latest: use_of(l),
            old: n.checked_sub(2).map_or_default(|i| use_of(&self.keys[i])),
            plain_tx: false,
            plain_rx: false,
        });
        let dist_sak = match self.keys.last() {
            Some(l) if ks && !self.all_use(l.ki, false) => Some(DistSak {
                an: l.an,
                offset: 0,
                kn: l.ki.kn,
                cipher: cipher_id(self.p.cipher),
                wrapped: kdf::wrap(&self.keys_.kek, &l.sak)?,
            }),
            _ => None,
        };
        let mac: [u8; 6] = self.p.sci[..6].try_into().expect("a SCI starts with a MAC");
        Mkpdu {
            basic: Basic {
                priority: self.p.priority,
                key_server: if self.elected.is_some() {
                    ks
                } else {
                    self.p.can_be_key_server
                },
                macsec_desired: true,
                capability: 2,
                sci: self.p.sci,
                mi: self.mi,
                mn: self.mn,
                ckn: self.p.ckn.clone(),
            },
            live: lists(true),
            potential: lists(false),
            sak_use,
            dist_sak,
        }
        .encode(mac, &self.keys_.ick)
    }

    /// The associations the kernel link must hold now (without the interface name).
    #[must_use]
    pub fn wanted(&self, interface: &str) -> MacsecState {
        let mut scis: Vec<[u8; 8]> = self.live().map(|p| p.sci).collect();
        scis.push(self.p.sci);
        scis.sort_unstable();
        let ssci = |sci: [u8; 8]| {
            u32::try_from(scis.iter().position(|s| *s == sci).unwrap_or(0) + 1).unwrap_or(1)
        };
        let xpn = self.p.cipher.xpn();
        MacsecState {
            interface: interface.to_string(),
            cipher: self.p.cipher,
            peers: self
                .live()
                .map(|p| MacsecPeer {
                    sci: p.sci,
                    ssci: if xpn { ssci(p.sci) } else { 0 },
                })
                .collect(),
            sas: self
                .keys
                .iter()
                .map(|k| MacsecSa {
                    an: k.an,
                    key: k.sak.clone(),
                    key_id: k.ki.bytes(),
                    salt: if xpn {
                        kdf::xpn_salt(&k.sak, &k.ki.bytes()).unwrap_or_default()
                    } else {
                        [0; 12]
                    },
                    tx_ssci: if xpn { ssci(self.p.sci) } else { 0 },
                    tx: k.tx,
                    rx: true,
                })
                .collect(),
        }
    }
}

/// Lowercase hex.
#[must_use]
pub fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

impl Drop {
    /// Short name for logs.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::Unauthenticated => "unauthenticated",
            Self::Own => "own",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rng(seed: u8) -> impl FnMut(&mut [u8]) {
        let mut x = u32::from(seed).wrapping_mul(2_654_435_761).wrapping_add(1);
        move |b: &mut [u8]| {
            for v in b {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                *v = (x >> 24) as u8;
            }
        }
    }

    fn params(mac: u8, prio: u8, ks: bool, cak: u8) -> Params {
        Params {
            cak: vec![cak; 32],
            ckn: vec![1, 2, 3],
            cipher: MacsecCipher::GcmAesXpn256,
            priority: prio,
            can_be_key_server: ks,
            sci: [0, 0, 0, 0, 0, mac, 0, 1],
            life: LIFE,
        }
    }

    type Rng = Box<dyn FnMut(&mut [u8])>;

    struct Pair {
        a: Kay,
        b: Kay,
        ra: Rng,
        rb: Rng,
        now: Instant,
    }

    impl Pair {
        fn new(pa: Params, pb: Params) -> Self {
            let mut ra: Rng = Box::new(rng(1));
            let mut rb: Rng = Box::new(rng(2));
            Self {
                a: Kay::new(pa, &mut ra).unwrap(),
                b: Kay::new(pb, &mut rb).unwrap(),
                ra,
                rb,
                now: Instant::now(),
            }
        }

        /// One hello round: each side polls and sends, the other receives.
        fn round(&mut self, advance: Duration) {
            self.now += advance;
            self.a.poll(self.now, &mut self.ra);
            self.b.poll(self.now, &mut self.rb);
            let fa = self.a.build().unwrap();
            let fb = self.b.build().unwrap();
            let _ = self.b.on_frame(self.now, &fa);
            let _ = self.a.on_frame(self.now, &fb);
        }

        fn run(&mut self, rounds: usize) {
            for _ in 0..rounds {
                self.round(HELLO);
            }
        }
    }

    #[test]
    fn two_participants_agree_on_one_sak_and_both_transmit() {
        let mut p = Pair::new(params(1, 10, true, 7), params(2, 20, true, 7));
        p.run(8);
        assert_eq!(p.a.latest(), p.b.latest());
        assert!(p.a.latest().is_some());
        assert!(p.a.transmitting() && p.b.transmitting());
        // The lower priority value is the key server, and it generated the key.
        assert_eq!(p.a.key_server(), Some(p.a.mi()));
        assert_eq!(p.b.key_server(), Some(p.a.mi()));
        assert_eq!(p.a.latest().unwrap().mi, p.a.mi());
        // The kernel state of both: same key id and key, rx and tx on, one SA.
        let (wa, wb) = (p.a.wanted("m"), p.b.wanted("m"));
        assert_eq!(wa.sas.len(), 1);
        assert_eq!(
            (wa.sas[0].key_id, &wa.sas[0].key),
            (wb.sas[0].key_id, &wb.sas[0].key)
        );
        assert!(wa.sas[0].tx && wb.sas[0].tx);
        assert_eq!(wa.peers.len(), 1);
        // XPN: the SSCIs are complementary and the salts equal.
        assert_ne!(wa.sas[0].tx_ssci, wb.sas[0].tx_ssci);
        assert_eq!(wa.sas[0].tx_ssci, wb.peers[0].ssci);
        assert_eq!(wa.sas[0].salt, wb.sas[0].salt);
    }

    #[test]
    fn the_reports_name_the_peers_the_key_server_and_the_age() {
        let mut p = Pair::new(params(1, 10, true, 7), params(2, 20, true, 7));
        assert_eq!(p.a.sak_age(p.now), 0);
        p.run(8);
        let peers = p.a.peer_status();
        assert_eq!(
            (peers.len(), peers[0].live, peers[0].priority),
            (1, true, 20)
        );
        assert_eq!(peers[0].mi, hex(&p.b.mi()));
        assert_eq!(
            p.a.sak_age(p.now + Duration::from_secs(5)),
            p.a.sak_age(p.now) + 5
        );
        assert!(p.a.rekeys >= 1 && p.a.rx_ok > 0);
        let _ = p.a.take_dirty();
        assert!(!p.a.take_dirty());
        assert_eq!(Drop::Malformed.as_str(), "malformed");
        assert_eq!(Drop::Unauthenticated.as_str(), "unauthenticated");
        assert_eq!(Drop::Own.as_str(), "own");
        assert_eq!(p.a.on_frame(p.now, &[0; 20]), Err(Drop::Malformed));
    }

    #[test]
    fn the_tie_break_is_the_lower_sci() {
        let mut p = Pair::new(params(9, 16, true, 7), params(3, 16, true, 7));
        p.run(8);
        assert_eq!(p.a.key_server(), Some(p.b.mi()));
        assert_eq!(p.b.key_server(), Some(p.b.mi()));
    }

    #[test]
    fn a_peer_that_cannot_be_key_server_never_is() {
        let mut p = Pair::new(params(1, 0, false, 7), params(2, 200, true, 7));
        p.run(8);
        assert_eq!(p.a.key_server(), Some(p.b.mi()));
        assert!(p.a.transmitting() && p.b.transmitting());
        let mut p = Pair::new(params(1, 0, false, 7), params(2, 0, false, 7));
        p.run(8);
        assert!(p.a.latest().is_none(), "nobody can be the key server");
    }

    #[test]
    fn another_cak_never_agrees_and_is_counted() {
        let mut p = Pair::new(params(1, 10, true, 7), params(2, 20, true, 8));
        p.run(8);
        assert!(p.a.latest().is_none() && p.b.latest().is_none());
        assert!(p.a.rx_dropped > 0 && p.b.rx_dropped > 0);
        assert_eq!(p.a.wanted("m").peers.len(), 0);
    }

    #[test]
    fn another_ckn_is_dropped() {
        let mut pb = params(2, 20, true, 7);
        pb.ckn = vec![9];
        let mut p = Pair::new(params(1, 10, true, 7), pb);
        p.run(3);
        assert!(p.a.rx_dropped > 0);
        assert_eq!(p.a.rx_ok, 0);
    }

    #[test]
    fn our_own_frame_is_ignored() {
        let mut p = Pair::new(params(1, 10, true, 7), params(2, 20, true, 7));
        let f = p.a.build().unwrap();
        assert_eq!(p.a.on_frame(p.now, &f), Err(Drop::Own));
        assert_eq!(p.a.rx_dropped, 0);
    }

    #[test]
    fn a_rekey_is_hitless_and_retires_the_old_key() {
        let mut p = Pair::new(params(1, 10, true, 7), params(2, 20, true, 7));
        p.run(8);
        let first = p.a.latest().unwrap();
        p.a.request_rekey();
        // Never a moment without a transmitting key on either side.
        let mut saw_two = false;
        for _ in 0..12 {
            p.round(HELLO);
            assert!(p.a.keys.iter().any(|k| k.tx) && p.b.keys.iter().any(|k| k.tx));
            saw_two |= p.a.keys.len() == 2 && p.b.keys.len() == 2;
        }
        let second = p.a.latest().unwrap();
        assert_ne!(first, second);
        assert_eq!(p.b.latest(), Some(second));
        assert!(saw_two, "both keys were installed for receive at once");
        assert_eq!((p.a.keys.len(), p.b.keys.len()), (1, 1));
        assert!(p.a.transmitting() && p.b.transmitting());
        let ev = p.a.drain_events();
        assert!(ev.contains(&Event::TxEnabled(second)) && ev.contains(&Event::SakRetired));
        // The association numbers rotated.
        assert_ne!(p.a.wanted("m").sas[0].an, 0);
    }

    #[test]
    fn a_lost_peer_removes_every_key() {
        let mut p = Pair::new(params(1, 10, true, 7), params(2, 20, true, 7));
        p.run(8);
        assert!(p.a.latest().is_some());
        // b goes silent: only a polls, past the life time.
        for _ in 0..5 {
            p.now += HELLO;
            p.a.poll(p.now, &mut p.ra);
        }
        assert!(p.a.latest().is_none());
        assert_eq!(p.a.wanted("m").peers.len(), 0);
        assert!(p.a.drain_events().contains(&Event::PeerLost(p.b.mi())));
        // It recovers when b comes back (same MI, as if b only was quiet).
        p.run(10);
        assert!(p.a.transmitting() && p.b.transmitting());
    }

    #[test]
    fn a_forged_frame_with_a_bad_icv_is_dropped() {
        let mut p = Pair::new(params(1, 10, true, 7), params(2, 20, true, 7));
        let mut f = p.a.build().unwrap();
        let n = f.len();
        f[n - 1] ^= 1;
        assert_eq!(p.b.on_frame(p.now, &f), Err(Drop::Unauthenticated));
        assert_eq!(p.b.wanted("m").peers.len(), 0);
        assert_eq!(p.b.peer_status().len(), 0);
    }

    #[test]
    fn a_128_bit_suite_distributes_without_a_cipher_id() {
        let mut pa = params(1, 10, true, 7);
        let mut pb = params(2, 20, true, 7);
        for q in [&mut pa, &mut pb] {
            q.cipher = MacsecCipher::GcmAes128;
            q.cak = vec![7; 16];
        }
        let mut p = Pair::new(pa, pb);
        p.run(8);
        assert!(p.a.transmitting() && p.b.transmitting());
        assert_eq!(p.b.wanted("m").sas[0].key.len(), 16);
        assert_eq!(p.b.wanted("m").sas[0].tx_ssci, 0);
    }
}
