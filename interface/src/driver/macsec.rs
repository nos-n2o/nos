//! MACsec links (#1847). `nos-interfaced` owns the kernel `macsec` device of
//! every `Interface` with `macsec { parent, profile }` (alias `LINK_ALIAS`) and
//! its secure associations, which `nos-macsecd` hands over whole
//! (`InterfaceRequest::PushMacsec`). [`plan`] is the pure diff the Linux driver
//! executes against a dump of the kernel.

use nos_macsec_netlink::Secy;
use nos_proto::schema::{MacsecCipher, MacsecValidate};
use nos_proto::{Config, MacsecState};
use rtnetlink::packet_route::link::{
    InfoData, InfoMacSec, LinkAttribute, LinkInfo, LinkMessage, MacSecCipherId, MacSecValidate,
};

/// The alias that marks a macsec device as ours (never removed otherwise).
pub const LINK_ALIAS: &str = "nos-macsec";

/// One macsec device the config asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacsecLinkSpec {
    /// The interface (and kernel device) name.
    pub name: String,
    /// The parent device.
    pub parent: String,
    /// The cipher suite.
    pub cipher: MacsecCipher,
    /// Receive validation.
    pub validate: MacsecValidate,
    /// Replay window; `None` is replay protection off.
    pub replay_window: Option<u32>,
    /// SCI in every SecTAG.
    pub include_sci: bool,
}

/// Every configured macsec link with its profile settings.
pub fn specs(cfg: &Config) -> Vec<MacsecLinkSpec> {
    cfg.interfaces
        .iter()
        .filter_map(|i| {
            let (parent, profile) = i.macsec.get()?;
            let p = cfg.macsec_profiles.iter().find(|p| p.name == profile)?;
            Some(MacsecLinkSpec {
                name: i.name.clone(),
                parent: parent.to_string(),
                cipher: p.cipher_suite,
                validate: p.validate,
                replay_window: p.replay_window,
                include_sci: p.include_sci,
            })
        })
        .collect()
}

/// The `IFLA_INFO_DATA` of the device `spec` asks for.
pub fn macsec_info(spec: &MacsecLinkSpec) -> Vec<InfoMacSec> {
    let mut v = vec![
        InfoMacSec::IcvLen(16),
        InfoMacSec::CipherSuite(match spec.cipher {
            MacsecCipher::GcmAes128 => MacSecCipherId::GcmAes128,
            MacsecCipher::GcmAes256 => MacSecCipherId::GcmAes256,
            MacsecCipher::GcmAesXpn128 => MacSecCipherId::GcmAesXpn128,
            MacsecCipher::GcmAesXpn256 => MacSecCipherId::GcmAesXpn256,
        }),
        InfoMacSec::Encrypt(1),
        InfoMacSec::Protect(1),
        InfoMacSec::IncSci(u8::from(spec.include_sci)),
        InfoMacSec::Validation(match spec.validate {
            MacsecValidate::Strict => MacSecValidate::Strict,
            MacsecValidate::Check => MacSecValidate::Check,
            MacsecValidate::Disabled => MacSecValidate::Disabled,
        }),
        InfoMacSec::ReplayProtect(u8::from(spec.replay_window.is_some())),
    ];
    if let Some(w) = spec.replay_window {
        v.push(InfoMacSec::Window(w));
    }
    v
}

/// Whether the existing device already is what `spec` asks for (parent and parameters).
pub fn matches_spec(link: &LinkMessage, spec: &MacsecLinkSpec, parent_index: u32) -> bool {
    let parent = link.attributes.iter().find_map(|a| match a {
        LinkAttribute::Link(i) => Some(*i),
        _ => None,
    });
    let data = link.attributes.iter().find_map(|a| match a {
        LinkAttribute::LinkInfo(infos) => infos.iter().find_map(|i| match i {
            LinkInfo::Data(InfoData::MacSec(d)) => Some(d.clone()),
            _ => None,
        }),
        _ => None,
    });
    parent == Some(parent_index)
        && data.is_some_and(|d| macsec_info(spec).iter().all(|w| d.contains(w)))
}

/// Lowercase hex.
pub fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

/// One kernel change, in the order to run them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Remove a receive channel (and its associations).
    DelRxSc([u8; 8]),
    /// Add a receive channel.
    AddRxSc([u8; 8]),
    /// Remove a receive association.
    DelRxSa([u8; 8], u8),
    /// Add the receive association `an` of `desired.sas` under a peer.
    AddRxSa([u8; 8], u8),
    /// Remove a transmit association.
    DelTxSa(u8),
    /// Add the transmit association `an` of `desired.sas`.
    AddTxSa(u8),
    /// Make `an` the encoding association of the link.
    SetEncoding(u8),
}

/// What turns the kernel's `cur` into `desired`: channels first, receive
/// associations before the transmit one (so a peer that switches first is
/// heard), stale associations last.
pub fn plan(desired: &MacsecState, cur: &Secy) -> Vec<Step> {
    let mut steps = Vec::new();
    let tx = desired.sas.iter().find(|s| s.tx);
    for sc in &cur.rx_scs {
        if !desired.peers.iter().any(|p| p.sci == sc.sci) {
            steps.push(Step::DelRxSc(sc.sci));
        }
    }
    for p in &desired.peers {
        let current = cur.rx_scs.iter().find(|s| s.sci == p.sci);
        if current.is_none() {
            steps.push(Step::AddRxSc(p.sci));
        }
        let sas = current.map_or_default(|c| c.sas.as_slice());
        for sa in sas {
            let same = desired
                .sas
                .iter()
                .any(|d| d.an == sa.an && d.rx && d.key_id == sa.key_id);
            if !same {
                steps.push(Step::DelRxSa(p.sci, sa.an));
            }
        }
        for d in desired.sas.iter().filter(|d| d.rx) {
            if !sas.iter().any(|s| s.an == d.an && s.key_id == d.key_id) {
                steps.push(Step::AddRxSa(p.sci, d.an));
            }
        }
    }
    if let Some(t) = tx {
        match cur.tx_sas.iter().find(|s| s.an == t.an) {
            Some(s) if s.key_id == t.key_id => {}
            Some(_) => {
                steps.push(Step::DelTxSa(t.an));
                steps.push(Step::AddTxSa(t.an));
            }
            None => steps.push(Step::AddTxSa(t.an)),
        }
        if cur.encoding_sa != t.an {
            steps.push(Step::SetEncoding(t.an));
        }
    }
    for s in &cur.tx_sas {
        if tx.is_none_or(|t| t.an != s.an) {
            steps.push(Step::DelTxSa(s.an));
        }
    }
    steps
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_macsec_netlink::{RxSc, Sa};
    use nos_proto::{MacsecPeer, MacsecSa};

    fn sa(an: u8, id: u8, tx: bool, rx: bool) -> MacsecSa {
        MacsecSa {
            an,
            key: vec![1; 16],
            key_id: [id; 16],
            salt: [0; 12],
            tx_ssci: 0,
            tx,
            rx,
        }
    }

    fn state(sas: Vec<MacsecSa>) -> MacsecState {
        MacsecState {
            interface: "macsec0".into(),
            cipher: MacsecCipher::GcmAes128,
            peers: vec![MacsecPeer {
                sci: [1; 8],
                ssci: 0,
            }],
            sas,
        }
    }

    fn ksa(an: u8, id: u8) -> Sa {
        Sa {
            an,
            key_id: [id; 16],
            ..Sa::default()
        }
    }

    #[test]
    fn a_first_push_adds_the_channel_then_both_directions() {
        let p = plan(&state(vec![sa(0, 1, true, true)]), &Secy::default());
        assert_eq!(
            p,
            vec![
                Step::AddRxSc([1; 8]),
                Step::AddRxSa([1; 8], 0),
                Step::AddTxSa(0),
            ]
        );
    }

    #[test]
    fn a_settled_state_plans_nothing() {
        let cur = Secy {
            encoding_sa: 0,
            tx_sas: vec![ksa(0, 1)],
            rx_scs: vec![RxSc {
                sci: [1; 8],
                active: true,
                sas: vec![ksa(0, 1)],
            }],
            ..Secy::default()
        };
        assert_eq!(plan(&state(vec![sa(0, 1, true, true)]), &cur).len(), 0);
    }

    #[test]
    fn a_rekey_installs_receive_first_then_switches_then_removes_the_old() {
        let cur = Secy {
            encoding_sa: 0,
            tx_sas: vec![ksa(0, 1)],
            rx_scs: vec![RxSc {
                sci: [1; 8],
                active: true,
                sas: vec![ksa(0, 1)],
            }],
            ..Secy::default()
        };
        let step1 = plan(
            &state(vec![sa(0, 1, true, true), sa(1, 2, false, true)]),
            &cur,
        );
        assert_eq!(step1, vec![Step::AddRxSa([1; 8], 1)]);
        let step2 = plan(
            &state(vec![sa(0, 1, false, true), sa(1, 2, true, true)]),
            &cur,
        );
        assert_eq!(
            step2,
            vec![
                Step::AddRxSa([1; 8], 1),
                Step::AddTxSa(1),
                Step::SetEncoding(1),
                Step::DelTxSa(0)
            ]
        );
        let step3 = plan(&state(vec![sa(1, 2, true, true)]), &cur);
        assert!(step3.contains(&Step::DelRxSa([1; 8], 0)));
    }

    #[test]
    fn a_lost_peer_removes_its_channel() {
        let cur = Secy {
            rx_scs: vec![RxSc {
                sci: [9; 8],
                active: true,
                sas: vec![],
            }],
            ..Secy::default()
        };
        let mut s = state(vec![]);
        s.peers.clear();
        assert_eq!(plan(&s, &cur), vec![Step::DelRxSc([9; 8])]);
    }

    #[test]
    fn the_link_data_round_trips_through_matches_spec() {
        let spec = MacsecLinkSpec {
            name: "macsec0".into(),
            parent: "eth1".into(),
            cipher: MacsecCipher::GcmAes256,
            validate: MacsecValidate::Check,
            replay_window: Some(4),
            include_sci: true,
        };
        let msg = |parent: u32, data: Vec<InfoMacSec>| {
            let mut m = LinkMessage::default();
            m.attributes.push(LinkAttribute::Link(parent));
            m.attributes
                .push(LinkAttribute::LinkInfo(vec![LinkInfo::Data(
                    InfoData::MacSec(data),
                )]));
            m
        };
        assert!(matches_spec(&msg(7, macsec_info(&spec)), &spec, 7));
        assert!(
            !matches_spec(&msg(8, macsec_info(&spec)), &spec, 7),
            "another parent"
        );
        let other = MacsecLinkSpec {
            cipher: MacsecCipher::GcmAesXpn128,
            ..spec.clone()
        };
        assert!(
            !matches_spec(&msg(7, macsec_info(&other)), &spec, 7),
            "another cipher"
        );
        assert!(!matches_spec(&LinkMessage::default(), &spec, 7));
        let info = macsec_info(&MacsecLinkSpec {
            replay_window: None,
            validate: MacsecValidate::Disabled,
            cipher: MacsecCipher::GcmAes128,
            include_sci: false,
            ..spec
        });
        assert!(info.contains(&InfoMacSec::ReplayProtect(0)));
        assert!(!info.iter().any(|i| matches!(i, InfoMacSec::Window(_))));
        assert_eq!(hex(&[0, 171, 255]), "00abff");
    }

    #[test]
    fn specs_come_from_the_profile() {
        use nos_proto::schema::{Interface, MacsecAttach, MacsecProfile};
        let mut c = Config::default();
        c.macsec_profiles.push(MacsecProfile {
            name: "p".into(),
            replay_window: Some(3),
            ..Default::default()
        });
        c.interfaces.push(Interface {
            name: "macsec0".into(),
            macsec: MacsecAttach {
                parent: Some("eth1".into()),
                profile: Some("p".into()),
            },
            ..Default::default()
        });
        let s = specs(&c);
        assert_eq!(
            (s[0].parent.as_str(), s[0].replay_window),
            ("eth1", Some(3))
        );
    }
}
