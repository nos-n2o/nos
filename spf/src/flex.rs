//! IGP flexible algorithms (RFC 9350), the part the three IGPs share: the
//! definition (FAD) and what this router supports of it, the election of the
//! winning definition, and the pruning rule and metric of one link. The byte
//! codecs differ per protocol and stay in the daemons.
//!
//! The rules here decide the graph, so every router must apply them the same
//! way: a FAD counts whatever its originator's own participation (section
//! 5.3), and [`link_metric`] reads the attributes of the link in the path
//! direction only (RFC 9917 section 3).

/// RFC 9350 section 5.1 Metric-Type values.
pub const FAD_METRIC_IGP: u8 = 0;
/// Minimum unidirectional link delay.
pub const FAD_METRIC_DELAY: u8 = 1;
/// TE default metric.
pub const FAD_METRIC_TE: u8 = 2;

/// A Flexible Algorithm Definition. The admin group lists are RFC 7308 words
/// (bit 0 is the least significant bit of the first word).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Fad {
    /// The algorithm number, 128 to 255.
    pub algorithm: u8,
    /// What the algorithm minimises (`FAD_METRIC_*`).
    pub metric_type: u8,
    /// 0 is the shortest path first.
    pub calc_type: u8,
    /// The greatest priority wins the election.
    pub priority: u8,
    /// Links with one of these groups are pruned.
    pub exclude: Vec<u32>,
    /// Links without any of these groups are pruned.
    pub include_any: Vec<u32>,
    /// Links without all of these groups are pruned.
    pub include_all: Vec<u32>,
    /// The Flags sub-TLV octets, empty when absent.
    pub flags: Vec<u8>,
    /// A sub-TLV this router does not build was present: Exclude SRLG, or an
    /// unknown one.
    pub unsupported: bool,
}

impl Fad {
    /// True when this router's rules cover the whole definition: calc-type
    /// SPF, a known metric type, no flag bit at all (the M bit is not built,
    /// the others are unknown) and only sub-TLVs it applies. RFC 9350 sections
    /// 5.3 and 6.4: with any other one the router leaves the algorithm.
    #[must_use]
    pub fn supported(&self) -> bool {
        self.calc_type == 0
            && self.metric_type <= FAD_METRIC_TE
            && !self.unsupported
            && self.flags.iter().all(|f| *f == 0)
    }
}

/// The link attributes a flexible algorithm reads (RFC 9350 section 12): the
/// extended admin group (RFC 7308 words), the TE metric and the minimum
/// unidirectional link delay (24 bits, microseconds).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LinkAttrs {
    /// Admin group words.
    pub admin_groups: Vec<u32>,
    /// TE default metric.
    pub te_metric: Option<u32>,
    /// Minimum and maximum delay; only the minimum is a metric.
    pub delay: Option<(u32, u32)>,
}

impl LinkAttrs {
    /// True when the link carries no attribute.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.admin_groups.is_empty() && self.te_metric.is_none() && self.delay.is_none()
    }
}

/// The minimum and maximum delay of a Min/Max Unidirectional Link Delay value (RFC 7471
/// section 4.2, RFC 8570 section 4.2: A bit, 7 reserved bits, 24-bit minimum,
/// 8 reserved bits, 24-bit maximum). RFC 9350 uses the minimum and has no rule
/// for the A (anomalous) bit, so it is ignored: pruning the link on it would
/// give another graph than a router that keeps it.
#[must_use]
pub fn delays(v: &[u8]) -> Option<(u32, u32)> {
    let v: [u8; 8] = v.try_into().ok()?;
    // Two 32-bit words, each with 24 bits of delay.
    let word = |at: usize| u32::from_be_bytes([0, v[at + 1], v[at + 2], v[at + 3]]);
    Some((word(0), word(4)))
}

/// A Min/Max Unidirectional Link Delay value (24 bits each, A bit clear).
#[must_use]
pub fn delay_value((min, max): (u32, u32)) -> [u8; 8] {
    let word = |us: u32| u64::from(us.min(0x00ff_ffff));
    (word(min) << 32 | word(max)).to_be_bytes()
}

/// The RFC 7308 words of the admin group `bits` (0 to 31 here: one word); empty
/// for no bit.
#[must_use]
pub fn groups_to_words(bits: &[u32]) -> Vec<u32> {
    let w = bits
        .iter()
        .fold(0u32, |w, b| w | 1u32.checked_shl(*b).unwrap_or(0));
    if w == 0 {
        Vec::new()
    } else {
        vec![w]
    }
}

/// The bit numbers set in RFC 7308 `words`.
#[must_use]
pub fn words_to_groups(words: &[u32]) -> Vec<u32> {
    (0u32..)
        .zip(words)
        .flat_map(|(i, w)| {
            (0..32)
                .filter(move |b| w >> b & 1 == 1)
                .map(move |b| i * 32 + b)
        })
        .collect()
}

/// Admin group words as wire octets.
#[must_use]
pub fn words_bytes(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_be_bytes()).collect()
}

/// Admin group words from wire octets; `None` unless a multiple of 4, not 0.
#[must_use]
pub fn bytes_words(v: &[u8]) -> Option<Vec<u32>> {
    let (words, rest) = v.as_chunks::<4>();
    (!words.is_empty() && rest.is_empty())
        .then(|| words.iter().map(|w| u32::from_be_bytes(*w)).collect())
}

/// The winning definition of `algo` (RFC 9350 section 5.3), supported or not:
/// the greatest priority, ties to the greatest router key, among the `fads`
/// whose originator is `reachable` in algorithm 0 (a router that left keeps
/// its LSAs or LSPs for up to an hour). Whether the originator takes part in
/// the algorithm itself does not count.
pub fn winning_fad<'a, K: Copy + Ord>(
    fads: impl IntoIterator<Item = (K, &'a Fad)>,
    reachable: impl Fn(K) -> bool,
    algo: u8,
) -> Option<(K, &'a Fad)> {
    fads.into_iter()
        .filter(|(k, f)| f.algorithm == algo && reachable(*k))
        .max_by_key(|(k, f)| (f.priority, *k))
}

/// [`winning_fad`] when this router can apply it. `Err` is the reason it must
/// leave the algorithm: no definition, or one with something it does not
/// support.
///
/// # Errors
/// `no-fad` or `unsupported-fad`.
pub fn select_fad<'a, K: Copy + Ord>(
    fads: impl IntoIterator<Item = (K, &'a Fad)>,
    reachable: impl Fn(K) -> bool,
    algo: u8,
) -> Result<(K, Fad), &'static str> {
    let (router, fad) = winning_fad(fads, reachable, algo).ok_or("no-fad")?;
    if fad.supported() {
        Ok((router, fad.clone()))
    } else {
        Err("unsupported-fad")
    }
}

/// The admin group rules of RFC 9350 section 13 (Exclude, Include-Any,
/// Include-All) over one link's groups.
fn admits(fad: &Fad, attrs: &LinkAttrs) -> bool {
    let ag = &attrs.admin_groups;
    let word = |i: usize| ag.get(i).copied().unwrap_or(0);
    let any = |m: &[u32]| m.iter().enumerate().any(|(i, w)| word(i) & w != 0);
    if any(&fad.exclude) {
        return false;
    }
    if !fad.include_any.is_empty() && !any(&fad.include_any) {
        return false;
    }
    fad.include_all
        .iter()
        .enumerate()
        .all(|(i, w)| word(i) & w == *w)
}

/// The metric of one directed link under `fad`: `None` when an admin group
/// rule prunes it or it has no value for the metric type. `attrs` are what the
/// router at the tail of the link advertises, never the other end's: both
/// directions of a link are pruned on their own.
#[must_use]
pub fn link_metric(fad: &Fad, igp: u32, attrs: &LinkAttrs) -> Option<u32> {
    if !admits(fad, attrs) {
        return None;
    }
    match fad.metric_type {
        FAD_METRIC_DELAY => attrs.delay.map(|(min, _)| min),
        FAD_METRIC_TE => attrs.te_metric,
        _ => Some(igp),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fad(priority: u8) -> Fad {
        Fad {
            algorithm: 128,
            priority,
            ..Fad::default()
        }
    }

    #[test]
    fn the_greatest_priority_then_the_greatest_router_wins() {
        let (lo, hi) = (fad(100), fad(200));
        let win = |v: &[(u8, &Fad)]| winning_fad(v.iter().copied(), |_| true, 128).map(|(k, _)| k);
        assert_eq!(win(&[(9, &lo), (1, &hi)]), Some(1));
        assert_eq!(win(&[(1, &hi), (2, &hi), (0, &hi)]), Some(2));
        assert_eq!(win(&[]), None);
        assert_eq!(winning_fad([(1u8, &lo)], |_| true, 129), None);
    }

    #[test]
    fn an_unreachable_originator_does_not_count() {
        let (lo, hi) = (fad(100), fad(200));
        let got = select_fad([(1u8, &lo), (2, &hi)], |k| k != 2, 128);
        assert_eq!(got, Ok((1, lo.clone())));
        assert_eq!(select_fad([(1u8, &lo)], |_| false, 128), Err("no-fad"));
    }

    #[test]
    fn an_unsupported_winner_stops_the_algorithm() {
        for bad in [
            Fad {
                unsupported: true,
                ..fad(200)
            },
            Fad {
                flags: vec![0x80],
                ..fad(200)
            },
            // An unknown bit, in the second octet too.
            Fad {
                flags: vec![0x40],
                ..fad(200)
            },
            Fad {
                flags: vec![0, 1],
                ..fad(200)
            },
            Fad {
                metric_type: 3,
                ..fad(200)
            },
            Fad {
                calc_type: 1,
                ..fad(200)
            },
        ] {
            // The supported runner-up does not replace it.
            let r = select_fad([(1u8, &fad(1)), (2, &bad)], |_| true, 128);
            assert_eq!(r, Err("unsupported-fad"), "{bad:?}");
        }
        let zero = Fad {
            flags: vec![0, 0],
            ..fad(1)
        };
        assert!(zero.supported());
    }

    #[test]
    fn link_rules_and_metrics() {
        let f = Fad {
            metric_type: FAD_METRIC_TE,
            exclude: vec![0b10],
            include_all: vec![0b1],
            ..fad(1)
        };
        let at = |g: u32, te| LinkAttrs {
            admin_groups: vec![g],
            te_metric: te,
            delay: Some((7, 70)),
        };
        assert_eq!(link_metric(&f, 10, &at(0b1, Some(4))), Some(4));
        assert_eq!(link_metric(&f, 10, &at(0b1, None)), None);
        assert_eq!(link_metric(&f, 10, &at(0b11, Some(4))), None);
        assert_eq!(link_metric(&f, 10, &at(0, Some(4))), None);
        let any = Fad {
            metric_type: FAD_METRIC_DELAY,
            // Only group 33 satisfies it.
            include_any: vec![0, 2],
            ..fad(1)
        };
        assert_eq!(link_metric(&any, 10, &at(2, None)), None);
        let mut wide = at(0, None);
        wide.admin_groups.push(2);
        assert_eq!(link_metric(&any, 10, &wide), Some(7));
        assert_eq!(link_metric(&fad(1), 10, &LinkAttrs::default()), Some(10));
    }

    #[test]
    fn words_and_delay_values() {
        assert_eq!(groups_to_words(&[]), Vec::<u32>::new());
        assert_eq!(groups_to_words(&[0, 31]), [0x8000_0001]);
        assert_eq!(words_to_groups(&[0x8000_0001, 1]), [0, 31, 32]);
        assert_eq!(
            bytes_words(&words_bytes(&[1, 0x8000_0000])),
            Some(vec![1, 0x8000_0000])
        );
        assert_eq!(bytes_words(&[]), None);
        assert_eq!(bytes_words(&[0, 0, 0]), None);
        assert_eq!(delays(&delay_value((5, 6))), Some((5, 6)));
        assert_eq!(
            delays(&delay_value((u32::MAX, u32::MAX))),
            Some((0x00ff_ffff, 0x00ff_ffff))
        );
        // The A bit is ignored.
        assert_eq!(delays(&[0x80, 0, 0, 5, 0, 0, 0, 9]), Some((5, 9)));
        assert_eq!(delays(&[0; 7]), None);
    }
}
