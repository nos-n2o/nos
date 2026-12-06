//! The link-state database of one level: LSPs with their ageing, the
//! SRM flags (ISO 10589 section 7.3.15 to 7.3.17) and the purge rules
//! (RFC 6232). Pure: the clock is injected.
//!
//! Timer values. `MaxAge` 1200 s, `ZeroAgeLifetime` 60 s and
//! `maximumLSPGenerationInterval` 900 s are ISO 10589 clause 7.3 / the
//! ASN.1 of clause 11 numbers. ISO 10589 is not freely available: the
//! values are the ones FRR (`isisd/isis_constants.h`: `MAX_LSP_LIFETIME`
//! 1200, `ZERO_AGE_LIFETIME` 60, `MAX_LSP_GEN_INTERVAL` 900) and Wireshark
//! use, and the lab proves FRR interoperates with them; the clause itself
//! was not read.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use nos_proto::IsisLevel;

use crate::packet::{Lsp, LspEntry, LspId, SystemId, Tlv};

/// The largest remaining lifetime accepted on the wire (`MaxAge`); a larger
/// one is clamped. Not scaled by the test multiplier: a peer's LSP must not
/// age out early because our own timers run fast.
pub const MAX_AGE_WIRE: u16 = 1200;

/// Purge Originator Identification TLV type (RFC 6232 section 3).
pub const TLV_POI: u8 = 13;

/// Every protocol timer; the defaults are the ISO 10589 values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timers {
    /// `MaxAge`, seconds.
    pub max_age: u16,
    /// `ZeroAgeLifetime`, seconds.
    pub zero_age: u16,
    /// `maximumLSPGenerationInterval`: refresh of our own LSPs, seconds.
    pub refresh: u16,
    /// Least time between two regenerations of our LSPs.
    pub min_gen: Duration,
    /// `minimumLSPTransmissionInterval`: retransmission on point-to-point.
    pub retransmit: Duration,
    /// `completeSNPInterval` on a LAN.
    pub csnp: Duration,
    /// `partialSNPInterval` on a LAN.
    pub psnp: Duration,
    /// Hold-down between an LSDB change and the SPF run.
    pub spf_delay: Duration,
}

impl Default for Timers {
    fn default() -> Self {
        Self {
            max_age: 1200,
            zero_age: 60,
            refresh: 900,
            // ponytail: ISO 10589 gives 30 s for minimumLSPGenerationInterval;
            // 5 s keeps convergence tolerable. Raise it if LSP churn matters.
            min_gen: Duration::from_secs(5),
            retransmit: Duration::from_secs(5),
            csnp: Duration::from_secs(10),
            psnp: Duration::from_secs(2),
            spf_delay: Duration::from_millis(200),
        }
    }
}

impl Timers {
    /// The ageing timers divided by `n` (the `--isis-age-multiplier` test
    /// flag), so a lab sees a refresh or a `MaxAge` expiry in seconds.
    #[must_use]
    pub fn aged_by(mut self, n: u16) -> Self {
        let n = n.max(1);
        self.max_age = (self.max_age / n).max(4);
        self.zero_age = (self.zero_age / n).max(2);
        self.refresh = (self.refresh / n).max(2);
        self
    }
}

/// How one LSP header compares to another (ISO 10589 section 7.3.16).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cmp {
    /// The first is newer.
    Newer,
    /// The same instance.
    Same,
    /// The first is older.
    Older,
}

/// Compares `(sequence, remaining lifetime)` of `a` against `b`: a higher
/// sequence is newer; equal, a zero lifetime is newer.
#[must_use]
pub fn compare(a_seq: u32, a_life: u16, b_seq: u32, b_life: u16) -> Cmp {
    if a_seq != b_seq {
        return if a_seq > b_seq {
            Cmp::Newer
        } else {
            Cmp::Older
        };
    }
    match (a_life == 0, b_life == 0) {
        (true, false) => Cmp::Newer,
        (false, true) => Cmp::Older,
        _ => Cmp::Same,
    }
}

/// The hook #1967 fills with the authentication signer.
#[derive(Debug, Clone, Copy)]
pub struct AuthSigner(());

/// A purge of `lsp` (RFC 6232): lifetime 0, no TLVs but the Purge
/// Originator Identification (and the hostname when given). With `auth`
/// the authentication TLV is added by #1967; today `auth` is always `None`.
#[must_use]
pub fn build_purge(
    lsp: &Lsp,
    origin: SystemId,
    hostname: Option<&str>,
    _auth: Option<&AuthSigner>,
) -> Lsp {
    let mut data = vec![1u8];
    data.extend_from_slice(&origin.0);
    let mut tlvs = vec![Tlv::Unknown { ty: TLV_POI, data }];
    if let Some(h) = hostname {
        tlvs.push(Tlv::Hostname(h.to_string()));
    }
    seal(Lsp {
        remaining_lifetime: 0,
        tlvs,
        ..lsp.clone()
    })
    .0
}

/// Encodes `lsp` and stores the checksum the encoder computed in it.
#[must_use]
pub fn seal(mut lsp: Lsp) -> (Lsp, Vec<u8>) {
    let raw = lsp.encode();
    lsp.checksum = u16::from_be_bytes([raw[24], raw[25]]);
    (lsp, raw)
}

/// Whether a received purge is acceptable. Without authentication every
/// purge is (its body is dropped). With it, RFC 5304 section 2.2 and
/// RFC 6232 allow only the authentication TLV, the POI and the hostname.
#[must_use]
pub fn purge_acceptable(lsp: &Lsp, auth_on: bool) -> bool {
    if lsp.remaining_lifetime != 0 {
        return true;
    }
    !auth_on
        || lsp.tlvs.iter().all(|t| {
            matches!(
                t,
                Tlv::Authentication(_) | Tlv::Hostname(_) | Tlv::Unknown { ty: TLV_POI, .. }
            )
        })
}

/// One LSP in the database.
#[derive(Debug, Clone)]
pub struct Entry {
    /// The LSP; `remaining_lifetime` is its value at `at`.
    pub lsp: Lsp,
    /// The PDU as received (or encoded), forwarded byte for byte so a
    /// peer's TLV layout and checksum survive.
    pub raw: Vec<u8>,
    /// When `lsp.remaining_lifetime` was current.
    pub at: Instant,
    /// Originated by this system.
    pub own: bool,
    /// When the LSP reached lifetime 0 (kept for `ZeroAgeLifetime`).
    pub purged_at: Option<Instant>,
    /// Circuits that must still be sent this LSP, with the last send time.
    pub srm: HashMap<String, Option<Instant>>,
    /// When we last (re)originated it, for the refresh.
    pub originated: Instant,
}

impl Entry {
    /// The remaining lifetime at `now`, seconds.
    #[must_use]
    pub fn remaining(&self, now: Instant) -> u16 {
        let gone = now.saturating_duration_since(self.at).as_secs();
        u16::try_from(u64::from(self.lsp.remaining_lifetime).saturating_sub(gone)).unwrap_or(0)
    }

    /// The PDU to send at `now`: the stored bytes with the remaining lifetime
    /// patched in (it is outside the checksum).
    #[must_use]
    pub fn wire(&self, now: Instant) -> Vec<u8> {
        let mut raw = self.raw.clone();
        if raw.len() >= 12 {
            raw[10..12].copy_from_slice(&self.remaining(now).to_be_bytes());
        }
        raw
    }

    /// The SNP entry for it at `now`.
    #[must_use]
    pub fn header(&self, now: Instant) -> LspEntry {
        LspEntry {
            remaining_lifetime: self.remaining(now),
            lsp_id: self.lsp.lsp_id,
            sequence: self.lsp.sequence,
            checksum: self.lsp.checksum,
        }
    }

    /// Whether the LSP holds no body: lifetime 0.
    #[must_use]
    pub fn is_purged(&self) -> bool {
        self.purged_at.is_some()
    }
}

/// The LSDB of one level.
#[derive(Debug)]
pub struct Lsdb {
    /// The level.
    pub level: IsisLevel,
    /// LSPs by ID.
    pub map: BTreeMap<LspId, Entry>,
    /// Most LSPs held; a new one beyond it is dropped.
    pub cap: usize,
}

/// Default most LSPs per level.
pub const DEFAULT_CAP: usize = 100_000;

impl Lsdb {
    /// An empty database.
    #[must_use]
    pub fn new(level: IsisLevel) -> Self {
        Self {
            level,
            map: BTreeMap::new(),
            cap: DEFAULT_CAP,
        }
    }

    /// Installs `lsp` (replacing any older copy), sets SRM on every circuit
    /// in `flood_to` and returns whether it was stored (`false`: over the cap).
    pub fn install(
        &mut self,
        lsp: Lsp,
        raw: Option<Vec<u8>>,
        now: Instant,
        own: bool,
        flood_to: &[String],
    ) -> bool {
        if !self.map.contains_key(&lsp.lsp_id) && self.map.len() >= self.cap {
            return false;
        }
        let purged_at = (lsp.remaining_lifetime == 0).then_some(now);
        let id = lsp.lsp_id;
        let raw = raw.unwrap_or_else(|| lsp.encode());
        let originated = if own {
            now
        } else {
            self.map.get(&id).map_or(now, |e| e.originated)
        };
        self.map.insert(
            id,
            Entry {
                lsp,
                raw,
                at: now,
                own,
                purged_at,
                srm: flood_to.iter().map(|c| (c.clone(), None)).collect(),
                originated,
            },
        );
        true
    }

    /// Ages the database: an LSP whose lifetime ran out becomes a purge (and
    /// is flooded to `all`), a purge older than `ZeroAgeLifetime` is removed.
    /// Returns whether anything changed that routing depends on.
    pub fn age(
        &mut self,
        now: Instant,
        timers: &Timers,
        origin: SystemId,
        hostname: Option<&str>,
        all: &[String],
    ) -> bool {
        let mut changed = false;
        let zero = Duration::from_secs(u64::from(timers.zero_age));
        let mut gone = Vec::new();
        for (id, e) in &mut self.map {
            if let Some(at) = e.purged_at {
                if now.saturating_duration_since(at) >= zero {
                    gone.push(*id);
                }
            } else if e.remaining(now) == 0 {
                e.lsp = build_purge(&e.lsp, origin, hostname, None);
                e.raw = e.lsp.encode();
                e.at = now;
                e.purged_at = Some(now);
                e.srm = all.iter().map(|c| (c.clone(), None)).collect();
                changed = true;
            }
        }
        for id in gone {
            self.map.remove(&id);
        }
        changed
    }

    /// Every header, for a CSNP.
    #[must_use]
    pub fn headers(&self, now: Instant) -> Vec<LspEntry> {
        self.map.values().map(|e| e.header(now)).collect()
    }

    /// The non-purged LSPs of system `sid`, with every pseudonode and fragment.
    pub fn of_system(&self, sid: SystemId) -> impl Iterator<Item = &Entry> {
        let lo = LspId {
            system_id: sid,
            pseudonode: 0,
            fragment: 0,
        };
        let hi = LspId {
            system_id: sid,
            pseudonode: 255,
            fragment: 255,
        };
        self.map.range(lo..=hi).map(|(_, e)| e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lsp(seq: u32, life: u16) -> Lsp {
        Lsp {
            level: IsisLevel::L2,
            remaining_lifetime: life,
            lsp_id: LspId {
                system_id: SystemId([0, 0, 0, 0, 0, 2]),
                pseudonode: 0,
                fragment: 0,
            },
            sequence: seq,
            checksum: 0,
            flags: 3,
            tlvs: vec![Tlv::Hostname("r2".into())],
        }
    }

    #[test]
    fn compare_follows_the_sequence_then_the_zero_lifetime() {
        assert_eq!(compare(5, 100, 4, 100), Cmp::Newer);
        assert_eq!(compare(3, 100, 4, 0), Cmp::Older);
        assert_eq!(compare(4, 0, 4, 100), Cmp::Newer);
        assert_eq!(compare(4, 100, 4, 0), Cmp::Older);
        assert_eq!(compare(4, 100, 4, 5), Cmp::Same);
        assert_eq!(compare(4, 0, 4, 0), Cmp::Same);
    }

    #[test]
    fn remaining_counts_down_and_stops_at_zero() {
        let now = Instant::now();
        let mut db = Lsdb::new(IsisLevel::L2);
        db.install(lsp(1, 100), None, now, false, &[]);
        let e = db.map.values().next().unwrap();
        assert_eq!(e.remaining(now), 100);
        assert_eq!(e.remaining(now + Duration::from_secs(40)), 60);
        assert_eq!(e.remaining(now + Duration::from_secs(500)), 0);
    }

    #[test]
    fn expiry_makes_a_purge_that_is_removed_after_zero_age() {
        let now = Instant::now();
        let t = Timers::default();
        let me = SystemId([0, 0, 0, 0, 0, 1]);
        let mut db = Lsdb::new(IsisLevel::L2);
        db.install(lsp(7, 10), None, now, false, &[]);
        let all = vec!["eth1".to_string()];
        assert!(!db.age(now + Duration::from_secs(5), &t, me, None, &all));
        let later = now + Duration::from_secs(11);
        assert!(db.age(later, &t, me, Some("r1"), &all));
        let e = db.map.values().next().unwrap();
        assert!(e.is_purged());
        assert_eq!(e.lsp.sequence, 7);
        assert_eq!(e.lsp.remaining_lifetime, 0);
        assert!(matches!(&e.lsp.tlvs[0], Tlv::Unknown { ty: TLV_POI, data } if data[0] == 1));
        // The purge stays for the zero-age time, then goes.
        db.age(later + Duration::from_secs(59), &t, me, None, &all);
        assert_eq!(db.map.len(), 1);
        db.age(later + Duration::from_secs(61), &t, me, None, &all);
        assert!(db.map.is_empty());
    }

    #[test]
    fn the_cap_drops_a_new_lsp_but_not_a_replacement() {
        let now = Instant::now();
        let mut db = Lsdb::new(IsisLevel::L1);
        db.cap = 1;
        assert!(db.install(lsp(1, 100), None, now, false, &[]));
        assert!(db.install(lsp(2, 100), None, now, false, &[]));
        let mut other = lsp(1, 100);
        other.lsp_id.fragment = 1;
        assert!(!db.install(other, None, now, false, &[]));
    }

    #[test]
    fn purge_rules() {
        let mut p = build_purge(&lsp(9, 1000), SystemId([0, 0, 0, 0, 0, 1]), None, None);
        assert_eq!(p.remaining_lifetime, 0);
        assert!(purge_acceptable(&p, true));
        assert!(purge_acceptable(&lsp(9, 5), true));
        p.tlvs.push(Tlv::ProtocolsSupported(vec![0xcc]));
        assert!(purge_acceptable(&p, false));
        assert!(!purge_acceptable(&p, true));
    }

    #[test]
    fn aged_by_scales_the_timers() {
        let t = Timers::default().aged_by(100);
        assert_eq!((t.max_age, t.zero_age, t.refresh), (12, 2, 9));
    }
}
