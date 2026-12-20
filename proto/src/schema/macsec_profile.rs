//! MACsec (IEEE 802.1AE) with MKA (IEEE 802.1X-2010) key agreement (#1847):
//! `macsec-profile` holds the connectivity association (CAK, CKN, cipher,
//! policy); an `Interface` with `macsec { parent, profile }` is the secure
//! channel device on a physical parent. `nos-macsecd` runs MKA, `nos-interfaced`
//! owns the kernel `macsec` link and its SAs.

use garde::Validate;
use nos_proto_derive::Cli;
use serde::{Deserialize, Serialize};

use crate::validators::unique_key_in;

use super::Config;

/// The cipher suite of the secure channel (the kernel's `IFLA_MACSEC_CIPHER_SUITE`).
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, Cli)]
pub enum MacsecCipher {
    /// AES-GCM, 128-bit key.
    #[cli(words = "gcm-aes-128")]
    GcmAes128,
    /// AES-GCM, 256-bit key.
    #[cli(words = "gcm-aes-256")]
    GcmAes256,
    /// AES-GCM with 64-bit packet numbers, 128-bit key.
    #[cli(words = "gcm-aes-xpn-128")]
    GcmAesXpn128,
    /// AES-GCM with 64-bit packet numbers, 256-bit key (the default).
    #[default]
    #[cli(words = "gcm-aes-xpn-256")]
    GcmAesXpn256,
}

impl MacsecCipher {
    /// The SAK length in bytes.
    #[must_use]
    pub fn sak_len(self) -> usize {
        match self {
            Self::GcmAes128 | Self::GcmAesXpn128 => 16,
            Self::GcmAes256 | Self::GcmAesXpn256 => 32,
        }
    }

    /// Extended packet numbering (64-bit PN, a salt and a short SSCI).
    #[must_use]
    pub fn xpn(self) -> bool {
        matches!(self, Self::GcmAesXpn128 | Self::GcmAesXpn256)
    }
}

/// What the receive side does with a frame that fails the integrity check.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, Cli)]
pub enum MacsecValidate {
    /// Drop frames that are untagged or fail the check (the default).
    #[default]
    Strict,
    /// Accept untagged frames, drop failing ones.
    Check,
    /// Accept everything, only count.
    Disabled,
}

impl MacsecValidate {
    /// The kernel `MACSEC_VALIDATE_*` value.
    #[must_use]
    pub fn kernel(self) -> u8 {
        match self {
            Self::Disabled => 0,
            Self::Check => 1,
            Self::Strict => 2,
        }
    }
}

/// A named MACsec connectivity association and its policy.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Validate, Cli, Default)]
#[garde(context(Config as ctx))]
#[allow(clippy::struct_excessive_bools)] // each bool is an independent schema field
pub struct MacsecProfile {
    /// Profile name, 1 to 64 characters (letters, digits, `_`, `-`); the key.
    #[garde(
        length(min = 1, max = 64),
        custom(|n, _ctx: &Config| crate::validators::name_charset(n)),
        custom(|n, ctx: &Config| unique_key_in(n, &ctx.macsec_profiles, |p| &p.name))
    )]
    #[cli(key)]
    pub name: String,

    /// Label of the admin key holding the CAK as hex (32 or 64 digits, as long as the cipher key).
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = MacsecProfileCakRef, words = "cak-ref")]
    pub cak_ref: Option<String>,

    /// The connectivity association key name, hex, 1 to 32 bytes.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = MacsecProfileCkn, words = "ckn")]
    pub ckn: Option<String>,

    /// The cipher suite; default `gcm-aes-xpn-256`.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = MacsecProfileCipherSuite, words = "cipher-suite")]
    pub cipher_suite: MacsecCipher,

    /// Key server election priority, 0 to 255, lower wins; unset is 16.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = MacsecProfileKeyServerPriority, words = "key-server-priority")]
    pub key_server_priority: Option<u8>,

    /// Take part in the key server election (`false` never becomes the key server).
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = MacsecProfileKeyServer, words = "macsec-key-server")]
    pub macsec_key_server: bool,

    /// Confidentiality offset in bytes: only 0 is built (the kernel has no offset).
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = MacsecProfileConfidentialityOffset, words = "confidentiality-offset")]
    pub confidentiality_offset: Option<u8>,

    /// Replay protection window in packets (0 is strict order); unset is off.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = MacsecProfileReplayWindow, words = "replay-window")]
    pub replay_window: Option<u32>,

    /// What receive does with a frame that fails the check.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = MacsecProfileValidate, words = "validate")]
    pub validate: MacsecValidate,

    /// Put the SCI in every frame's SecTAG.
    #[serde(default)]
    #[garde(skip)]
    #[cli(topic = MacsecProfileIncludeSci, words = "include-sci")]
    pub include_sci: bool,
}

/// The MACsec side of an `Interface`: a secure channel device on `parent`.
/// Both fields set make the interface a MACsec link; both unset (the default)
/// leave it a plain interface.
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "arbitrary", derive(arbitrary::Arbitrary))]
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, Cli)]
pub struct MacsecAttach {
    /// The physical `Interface` the MACsec link sits on.
    #[serde(default)]
    #[cli(topic = InterfaceMacsecParent, words = "parent")]
    pub parent: Option<String>,
    /// The `macsec-profile` to use.
    #[serde(default)]
    #[cli(topic = InterfaceMacsecProfile, words = "profile")]
    pub profile: Option<String>,
}

impl MacsecAttach {
    /// `(parent, profile)` when the interface is a MACsec link.
    #[must_use]
    pub fn get(&self) -> Option<(&str, &str)> {
        Some((self.parent.as_deref()?, self.profile.as_deref()?))
    }
}

/// Decodes a hex string (even length, no separators).
#[must_use]
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

impl MacsecProfile {
    /// The key server priority in effect.
    #[must_use]
    pub fn priority(&self) -> u8 {
        self.key_server_priority.unwrap_or(16)
    }

    /// The decoded CAK and CKN, when the config holds both and they are well formed.
    #[must_use]
    pub fn keys(&self, cfg: &Config) -> Option<(Vec<u8>, Vec<u8>)> {
        let cak = unhex(cfg.key(self.cak_ref.as_deref()?)?)?;
        let ckn = unhex(self.ckn.as_deref()?)?;
        Some((cak, ckn))
    }
}

fn check_profile(p: &MacsecProfile, ctx: &Config) -> Result<(), String> {
    let Some(label) = &p.cak_ref else {
        return Err("needs cak-ref".into());
    };
    let Some(secret) = ctx.key(label) else {
        return Err(format!("cak-ref '{label}' is not an admin key"));
    };
    let Some(cak) = unhex(secret) else {
        return Err("the CAK must be hex".into());
    };
    if cak.len() != p.cipher_suite.sak_len() {
        return Err(format!(
            "the CAK is {} bytes, the cipher suite needs {}",
            cak.len(),
            p.cipher_suite.sak_len()
        ));
    }
    match p.ckn.as_deref().map(unhex) {
        None => return Err("needs ckn".into()),
        Some(Some(c)) if (1..=32).contains(&c.len()) => {}
        _ => return Err("ckn is 1 to 32 bytes of hex".into()),
    }
    if p.confidentiality_offset.is_some_and(|o| o != 0) {
        return Err(
            "confidentiality-offset: only 0 is supported (the kernel has no offset)".into(),
        );
    }
    Ok(())
}

fn check_attach(ctx: &Config) -> Result<(), String> {
    let mut by_parent: Vec<&str> = Vec::new();
    for i in &ctx.interfaces {
        let m = &i.macsec;
        if m.parent.is_some() != m.profile.is_some() {
            return Err(format!(
                "interface {}: macsec needs both parent and profile",
                i.name
            ));
        }
        let Some((parent, profile)) = m.get() else {
            continue;
        };
        if !ctx.macsec_profiles.iter().any(|p| p.name == profile) {
            return Err(format!(
                "interface {}: macsec-profile '{profile}' does not exist",
                i.name
            ));
        }
        let Some(par) = ctx.interfaces.iter().find(|x| x.name == parent) else {
            return Err(format!(
                "interface {}: macsec parent '{parent}' is not an interface",
                i.name
            ));
        };
        if par.macsec.get().is_some()
            || super::loopback_table_name(&par.name).is_some()
            || par.port_aggregate.is_some()
            || par.switching_profile.is_some()
        {
            return Err(format!(
                "interface {}: macsec parent '{parent}' must be a physical interface that is not a bond member, a bridge port, a loopback or a macsec link",
                i.name
            ));
        }
        if by_parent.contains(&parent) {
            return Err(format!(
                "interface {}: parent '{parent}' already carries a macsec link",
                i.name
            ));
        }
        by_parent.push(parent);
    }
    Ok(())
}

/// `Config.macsec_profiles`: each profile is well formed (CAK length against
/// the cipher), and every interface's `macsec` attach points at a physical
/// parent and an existing profile, one link per parent.
pub(crate) fn valid_macsec_profiles(profiles: &[MacsecProfile], ctx: &Config) -> garde::Result {
    for p in profiles {
        // An unused profile may be incomplete only while no interface uses it.
        let used = ctx
            .interfaces
            .iter()
            .any(|i| i.macsec.profile.as_deref() == Some(&p.name));
        if used {
            check_profile(p, ctx)
                .map_err(|m| garde::Error::new(format!("macsec-profile {}: {m}", p.name)))?;
        }
    }
    check_attach(ctx).map_err(garde::Error::new)
}

/// Commit-time warnings (not errors): a profile in use with a 128-bit CAK.
#[must_use]
pub fn weak_cak_profiles(ctx: &Config) -> Vec<&str> {
    ctx.macsec_profiles
        .iter()
        .filter(|p| {
            p.cak_ref
                .as_deref()
                .and_then(|l| ctx.key(l))
                .and_then(unhex)
                .is_some_and(|c| c.len() == 16)
        })
        .map(|p| p.name.as_str())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{AdminKey, Interface};

    fn cfg() -> Config {
        let mut c = Config::default();
        c.admin.keys.push(AdminKey {
            label: "k".into(),
            secret: "00".repeat(32),
        });
        c.macsec_profiles.push(MacsecProfile {
            name: "p".into(),
            cak_ref: Some("k".into()),
            ckn: Some("aabb".into()),
            ..Default::default()
        });
        let parent = Interface {
            name: "eth1".into(),
            ..Default::default()
        };
        let m = Interface {
            name: "macsec0".into(),
            macsec: MacsecAttach {
                parent: Some("eth1".into()),
                profile: Some("p".into()),
            },
            ..Default::default()
        };
        c.interfaces = vec![parent, m];
        c
    }

    fn check(c: &Config) -> Result<(), garde::Error> {
        valid_macsec_profiles(&c.macsec_profiles, c)
    }

    #[test]
    fn a_good_config_passes() {
        assert!(check(&cfg()).is_ok());
    }

    #[test]
    fn the_cak_length_follows_the_cipher() {
        let mut c = cfg();
        c.macsec_profiles[0].cipher_suite = MacsecCipher::GcmAes128;
        assert!(check(&c).is_err());
        c.admin.keys[0].secret = "00".repeat(16);
        assert!(check(&c).is_ok());
        assert_eq!(weak_cak_profiles(&c), vec!["p"]);
    }

    #[test]
    fn bad_attach_points_are_refused() {
        let mut c = cfg();
        c.interfaces[1].macsec.profile = Some("nope".into());
        assert!(check(&c).is_err());
        let mut c = cfg();
        c.interfaces[0].port_aggregate = Some("bond".into());
        assert!(check(&c).is_err());
        let mut c = cfg();
        let mut second = c.interfaces[1].clone();
        second.name = "macsec1".into();
        c.interfaces.push(second);
        assert!(check(&c).is_err());
        let mut c = cfg();
        c.interfaces[1].macsec.parent = None;
        assert!(check(&c).is_err());
    }

    #[test]
    fn ckn_cak_offset_are_checked() {
        let mut c = cfg();
        c.macsec_profiles[0].ckn = Some("zz".into());
        assert!(check(&c).is_err());
        let mut c = cfg();
        c.macsec_profiles[0].confidentiality_offset = Some(30);
        assert!(check(&c).is_err());
        let mut c = cfg();
        c.macsec_profiles[0].cak_ref = None;
        assert!(check(&c).is_err());
    }

    #[test]
    fn the_cipher_and_validate_helpers() {
        assert_eq!(
            [
                MacsecValidate::Disabled,
                MacsecValidate::Check,
                MacsecValidate::Strict
            ]
            .map(MacsecValidate::kernel),
            [0, 1, 2]
        );
        assert_eq!(MacsecCipher::GcmAes128.sak_len(), 16);
        assert_eq!(MacsecCipher::GcmAesXpn256.sak_len(), 32);
        assert!(MacsecCipher::GcmAesXpn128.xpn() && !MacsecCipher::GcmAes256.xpn());
        let c = cfg();
        let p = &c.macsec_profiles[0];
        assert_eq!(p.priority(), 16);
        assert_eq!(
            p.keys(&c).map(|(a, b)| (a.len(), b)),
            Some((32, vec![0xaa, 0xbb]))
        );
        assert_eq!(c.interfaces[1].macsec.get(), Some(("eth1", "p")));
    }

    #[test]
    fn hex_decodes() {
        assert_eq!(unhex("0aFf"), Some(vec![10, 255]));
        assert_eq!(unhex("0"), None);
        assert_eq!(unhex("é"), None);
    }
}
