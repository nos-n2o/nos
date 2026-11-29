//! `esi-auto` (#1545): the Type-1 ESI (RFC 7432 section 5) derived from the
//! LACP partner, and the hold-down that keeps it stable across a flap.

use std::time::Duration;

use tokio::time::Instant;

/// How long the last derived ESI stays published after the partner is lost;
/// fixed, not config (owner decision, #1525).
pub const ESI_HOLD: Duration = Duration::from_secs(30);

/// `01 | partner system MAC | partner operational key (big-endian) | 00`.
#[must_use]
pub fn derive_esi(system: [u8; 6], key: u16) -> String {
    let k = key.to_be_bytes();
    nos_proto::evpn_id::format_esi(&[
        0x01, system[0], system[1], system[2], system[3], system[4], system[5], k[0], k[1], 0x00,
    ])
}

/// Publishes a new identity at once and keeps the last one for [`ESI_HOLD`]
/// after it is lost.
#[derive(Debug, Default)]
pub struct EsiTracker {
    published: Option<String>,
    lost_at: Option<Instant>,
}

impl EsiTracker {
    /// Feeds the partner identity seen now (`None` = none) and returns the
    /// ESI to publish.
    pub fn observe(&mut self, identity: Option<([u8; 6], u16)>, now: Instant) -> Option<String> {
        if let Some((system, key)) = identity {
            self.published = Some(derive_esi(system, key));
            self.lost_at = None;
        } else if self.published.is_some() {
            let lost = *self.lost_at.get_or_insert(now);
            if now >= lost + ESI_HOLD {
                self.published = None;
                self.lost_at = None;
            }
        }
        self.published.clone()
    }

    /// When the hold ends and a new `observe` must run; `None` = nothing pending.
    #[must_use]
    pub fn deadline(&self) -> Option<Instant> {
        self.lost_at.map(|t| t + ESI_HOLD)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SYS: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];

    #[test]
    fn layout_is_type1_mac_key_zero() {
        assert_eq!(derive_esi(SYS, 0x0107), "01:02:00:00:00:00:01:01:07:00");
    }

    #[tokio::test(start_paused = true)]
    async fn new_identity_at_once_hold_then_withdraw() {
        let mut t = EsiTracker::default();
        let t0 = Instant::now();
        assert_eq!(t.observe(None, t0), None);
        assert_eq!(t.deadline(), None);
        let a = t.observe(Some((SYS, 7)), t0);
        assert!(a.is_some());
        // Lost: kept during the hold, armed for its end.
        assert_eq!(t.observe(None, t0 + Duration::from_secs(1)), a);
        assert_eq!(t.deadline(), Some(t0 + Duration::from_secs(31)));
        assert_eq!(t.observe(None, t0 + Duration::from_secs(30)), a);
        assert_eq!(t.observe(None, t0 + Duration::from_secs(31)), None);
        assert_eq!(t.deadline(), None);
    }

    #[tokio::test(start_paused = true)]
    async fn flap_within_hold_publishes_nothing_new() {
        let mut t = EsiTracker::default();
        let t0 = Instant::now();
        let a = t.observe(Some((SYS, 7)), t0);
        t.observe(None, t0 + Duration::from_secs(5));
        assert_eq!(t.observe(Some((SYS, 7)), t0 + Duration::from_secs(10)), a);
        assert_eq!(t.deadline(), None);
        // The hold restarts from the next loss, not the first one.
        t.observe(None, t0 + Duration::from_secs(20));
        assert_eq!(t.observe(None, t0 + Duration::from_secs(40)), a);
    }

    #[tokio::test(start_paused = true)]
    async fn a_new_identity_replaces_at_once() {
        let mut t = EsiTracker::default();
        let t0 = Instant::now();
        let a = t.observe(Some((SYS, 7)), t0);
        let b = t.observe(Some((SYS, 8)), t0);
        assert_ne!(a, b);
    }
}
