//! `--isis-*` (#1965): an IS-IS instance bound to `--routing-table`, and a
//! circuit profile attached to `--interface`'s `--subinterface-tag`
//! subinterface. Cumulative, like every provisioning flag.

use anyhow::{anyhow, bail};
use nos_proto::schema::{
    IsisAuth, IsisAuthAlgorithm, IsisAuthKey, IsisGracefulRestart, IsisNetworkType, IsisPrefixSid,
    IsisRestartMode, IsisSegmentRouting, IsisType,
};
use nos_proto::{ConfigOp, IsisInstanceOp, IsisProfileOp, RoutingTableOp, SubinterfaceOp};

use crate::{admin_groups, flex_algorithm, ti_lfa_mode, Args};

/// The IS-IS flags, flattened into [`Args`].
#[derive(clap::Args, Default)]
#[allow(
    clippy::struct_excessive_bools,
    clippy::struct_field_names,
    reason = "one CLI flag per independent toggle; the `isis_` prefix is the flag name"
)]
pub struct IsisArgs {
    /// Creates this IS-IS instance and binds it to `--routing-table`
    /// (`RoutingTableOp::SetIsisInstance`); needs `--isis-net`.
    #[arg(long = "isis-instance")]
    pub isis_instance: Option<String>,
    /// The instance's NET, `area.system-id.00` in hex.
    #[arg(long = "isis-net", requires = "isis_instance")]
    pub isis_net: Option<String>,
    /// The instance's dynamic hostname (RFC 5301).
    #[arg(long = "isis-hostname", requires = "isis_instance")]
    pub isis_hostname: Option<String>,
    /// The instance's levels: `level-1`, `level-2` or `level-1-2`.
    #[arg(long = "isis-type", requires = "isis_instance")]
    pub isis_is_type: Option<String>,
    /// Sets the overload bit of the instance.
    #[arg(long = "isis-overload", requires = "isis_instance")]
    pub isis_overload: bool,
    /// Leaks level 2 routes into level 1 (RFC 5302).
    #[arg(long = "isis-leak-l2-into-l1", requires = "isis_instance")]
    pub isis_leak: bool,
    /// The `--isis-profile` also joins the routing table's loopback (#1966).
    #[arg(long = "isis-loopback", requires = "isis_profile")]
    pub isis_loopback: bool,

    /// Creates this IS-IS profile and attaches it to `--interface`'s
    /// `--subinterface-tag` subinterface (`SubinterfaceOp::SetIsisProfile`).
    #[arg(long = "isis-profile")]
    pub isis_profile: Option<String>,
    /// The profile's circuit type: `level-1`, `level-2` or `level-1-2`.
    #[arg(long = "isis-circuit-type", requires = "isis_profile")]
    pub isis_circuit_type: Option<String>,
    /// The profile's link type: `broadcast` or `point-to-point`.
    #[arg(long = "isis-network-type", requires = "isis_profile")]
    pub isis_network_type: Option<String>,
    /// The profile's metric (both levels).
    #[arg(long = "isis-metric", requires = "isis_profile")]
    pub isis_metric: Option<u32>,
    /// The profile's hello interval in seconds (both levels).
    #[arg(long = "isis-hello-interval", requires = "isis_profile")]
    pub isis_hello_interval: Option<u16>,
    /// The profile's hello multiplier.
    #[arg(long = "isis-hello-multiplier", requires = "isis_profile")]
    pub isis_hello_multiplier: Option<u8>,
    /// The profile's DIS priority (both levels).
    #[arg(long = "isis-priority", requires = "isis_profile")]
    pub isis_priority: Option<u8>,
    /// Makes the circuit passive.
    #[arg(long = "isis-passive", requires = "isis_profile")]
    pub isis_passive: bool,
    /// Turns hello padding off.
    #[arg(long = "isis-no-padding", requires = "isis_profile")]
    pub isis_no_padding: bool,

    /// Area and domain authentication: `<algorithm>:<admin-key-label>`, key id 1 (#1967).
    #[arg(long = "isis-lsp-key", requires = "isis_instance")]
    pub isis_lsp_key: Option<String>,
    /// RFC 8706 mode: `helper`, `restarter` or `off`.
    #[arg(long = "isis-graceful-restart", requires = "isis_instance")]
    pub isis_graceful_restart: Option<String>,
    /// Routes IPv6 in multi-topology 2 (RFC 5120).
    #[arg(long = "isis-multi-topology", requires = "isis_instance")]
    pub isis_multi_topology: bool,
    /// Turns segment routing on with this SRGB, `<start>:<range>` (#1968).
    #[arg(long = "isis-srgb", requires = "isis_instance")]
    pub isis_srgb: Option<String>,
    /// A Prefix-SID, `<prefix>=<index>`; repeatable; needs `--isis-srgb`.
    #[arg(long = "isis-prefix-sid", requires = "isis_srgb")]
    pub isis_prefix_sid: Vec<String>,
    /// Computes loop-free alternates (RFC 5286).
    #[arg(long = "isis-lfa", requires = "isis_instance")]
    pub isis_lfa: bool,
    /// Computes remote LFAs (RFC 7490).
    #[arg(long = "isis-remote-lfa", requires = "isis_instance")]
    pub isis_remote_lfa: bool,
    /// TI-LFA `link`, `node` or `off`; needs segment routing (`--isis-srgb`).
    #[arg(long = "isis-ti-lfa", requires = "isis_instance")]
    pub isis_ti_lfa: Option<String>,
    /// RFC 9350 flexible algorithm, the `--ospf-flex-algorithm` syntax; repeatable.
    #[arg(long = "isis-flex-algorithm", requires = "isis_srgb")]
    pub isis_flex_algorithm: Vec<String>,
    /// A flexible-algorithm Prefix-SID, `<prefix>=<algorithm>:<index>`, of an
    /// `--isis-prefix-sid` prefix; repeatable.
    #[arg(long = "isis-flex-sid", requires = "isis_prefix_sid")]
    pub isis_flex_sid: Vec<String>,
    /// Admin groups `G+G` (0 to 31) of the profile (ASLA, RFC 8919).
    #[arg(long = "isis-admin-groups", requires = "isis_profile")]
    pub isis_admin_groups: Option<String>,
    /// Static TE metric of the profile (ASLA).
    #[arg(long = "isis-te-metric", requires = "isis_profile")]
    pub isis_te_metric: Option<u32>,
    /// Static link delay in microseconds of the profile (ASLA).
    #[arg(long = "isis-delay", requires = "isis_profile")]
    pub isis_delay: Option<u32>,
    /// Shared risk link groups `N+N` of the profile (TI-LFA, local).
    #[arg(long = "isis-srlg", requires = "isis_profile")]
    pub isis_srlg: Option<String>,
    /// Hello authentication of the profile: `<algorithm>:<admin-key-label>`, key id 1.
    #[arg(long = "isis-hello-key", requires = "isis_profile")]
    pub isis_hello_key: Option<String>,
    /// The profile's `bfd-profile` (RFC 6213).
    #[arg(long = "isis-bfd-profile", requires = "isis_profile")]
    pub isis_bfd_profile: Option<String>,
}

/// `<algorithm>:<label>` as a one-key scope, key id 1.
fn auth(s: &str) -> anyhow::Result<IsisAuth> {
    let (alg, key) = s
        .split_once(':')
        .ok_or_else(|| anyhow!("bad key '{s}', want <algorithm>:<admin-key-label>"))?;
    let algorithm = match alg {
        "hmac-md5" => IsisAuthAlgorithm::HmacMd5,
        "hmac-sha1" => IsisAuthAlgorithm::HmacSha1,
        "hmac-sha224" => IsisAuthAlgorithm::HmacSha224,
        "hmac-sha256" => IsisAuthAlgorithm::HmacSha256,
        "hmac-sha384" => IsisAuthAlgorithm::HmacSha384,
        "hmac-sha512" => IsisAuthAlgorithm::HmacSha512,
        _ => bail!("bad algorithm '{alg}', want hmac-md5, hmac-sha1, hmac-sha224, hmac-sha256, hmac-sha384 or hmac-sha512"),
    };
    Ok(IsisAuth {
        keys: vec![IsisAuthKey {
            key_id: 1,
            algorithm,
            key: key.to_string(),
            is_current: true,
        }],
        send_only: false,
    })
}

fn restart_mode(s: &str) -> anyhow::Result<IsisRestartMode> {
    match s {
        "helper" => Ok(IsisRestartMode::Helper),
        "restarter" => Ok(IsisRestartMode::Restarter),
        "off" => Ok(IsisRestartMode::Off),
        _ => bail!("bad graceful-restart mode '{s}', want helper, restarter or off"),
    }
}

fn segment_routing(
    srgb: &str,
    sids: &[String],
    flex: &[String],
    flex_sids: &[String],
) -> anyhow::Result<IsisSegmentRouting> {
    let (start, range) = srgb
        .split_once(':')
        .and_then(|(a, b)| Some((a.parse().ok()?, b.parse().ok()?)))
        .ok_or_else(|| anyhow!("bad srgb '{srgb}', want <start>:<range>"))?;
    let mut prefix_sids: Vec<IsisPrefixSid> = sids
        .iter()
        .map(|s| {
            s.split_once('=')
                .and_then(|(p, i)| {
                    Some(IsisPrefixSid {
                        prefix: p.parse().ok()?,
                        index: i.parse().ok()?,
                        no_php: false,
                        explicit_null: false,
                        flex_sids: Vec::new(),
                    })
                })
                .ok_or_else(|| anyhow!("bad prefix-sid '{s}', want <prefix>=<index>"))
        })
        .collect::<anyhow::Result<_>>()?;
    for s in flex_sids {
        let (prefix, algorithm, index) = s
            .split_once('=')
            .and_then(|(p, r)| Some((p, r.split_once(':')?)))
            .and_then(|(p, (a, i))| Some((p.parse().ok()?, a.parse().ok()?, i.parse().ok()?)))
            .ok_or_else(|| anyhow!("bad flex-sid '{s}', want <prefix>=<algorithm>:<index>"))?;
        prefix_sids
            .iter_mut()
            .find(|p| p.prefix == prefix)
            .ok_or_else(|| anyhow!("--isis-flex-sid {prefix} has no --isis-prefix-sid"))?
            .flex_sids
            .push(nos_proto::OspfFlexSid {
                algorithm,
                index,
                ..Default::default()
            });
    }
    Ok(IsisSegmentRouting {
        enabled: true,
        srgb_start: Some(start),
        srgb_range: Some(range),
        prefix_sids,
        flex_algorithms: flex
            .iter()
            .map(|f| flex_algorithm(f))
            .collect::<anyhow::Result<_>>()?,
    })
}

/// The `--isis-*` flags of #1967 and #1968 on instance `name`.
fn ext_instance_ops(a: &IsisArgs, name: &str) -> anyhow::Result<Vec<IsisInstanceOp>> {
    let name = name.to_string();
    let mut v = Vec::new();
    if let Some(k) = &a.isis_lsp_key {
        let k = auth(k)?;
        v.push(IsisInstanceOp::SetAreaAuthentication {
            name: name.clone(),
            auth: k.clone(),
        });
        v.push(IsisInstanceOp::SetDomainAuthentication {
            name: name.clone(),
            auth: k,
        });
    }
    if let Some(m) = &a.isis_graceful_restart {
        v.push(IsisInstanceOp::SetGracefulRestart {
            name: name.clone(),
            graceful_restart: IsisGracefulRestart {
                mode: restart_mode(m)?,
                ..Default::default()
            },
        });
    }
    if a.isis_multi_topology {
        v.push(IsisInstanceOp::SetMultiTopologyIpv6 {
            name: name.clone(),
            enabled: true,
        });
    }
    if let Some(s) = &a.isis_srgb {
        v.push(IsisInstanceOp::SetSegmentRouting {
            name: name.clone(),
            segment_routing: segment_routing(
                s,
                &a.isis_prefix_sid,
                &a.isis_flex_algorithm,
                &a.isis_flex_sid,
            )?,
        });
    }
    if a.isis_lfa {
        v.push(IsisInstanceOp::SetLfa {
            name: name.clone(),
            enabled: true,
        });
    }
    if a.isis_remote_lfa {
        v.push(IsisInstanceOp::SetRemoteLfa {
            name: name.clone(),
            enabled: true,
        });
    }
    if let Some(m) = &a.isis_ti_lfa {
        v.push(IsisInstanceOp::SetTiLfa {
            name,
            mode: ti_lfa_mode(m)?,
        });
    }
    Ok(v)
}

fn level_type(s: &str) -> anyhow::Result<IsisType> {
    match s {
        "level-1" => Ok(IsisType::Level1),
        "level-2" => Ok(IsisType::Level2),
        "level-1-2" => Ok(IsisType::Level1And2),
        _ => bail!("bad level set '{s}', want level-1, level-2 or level-1-2"),
    }
}

fn network_type(s: &str) -> anyhow::Result<IsisNetworkType> {
    match s {
        "broadcast" => Ok(IsisNetworkType::Broadcast),
        "point-to-point" => Ok(IsisNetworkType::PointToPoint),
        _ => bail!("bad network type '{s}', want broadcast or point-to-point"),
    }
}

/// The `ConfigOp`s of the `--isis-*` flags.
///
/// # Errors
/// A flag value that does not parse, or `--isis-instance` without `--isis-net`.
pub fn ops(args: &Args) -> anyhow::Result<Vec<ConfigOp>> {
    let a = &args.isis;
    let mut v = Vec::new();
    if let Some(name) = &a.isis_instance {
        let net = a
            .isis_net
            .clone()
            .ok_or_else(|| anyhow!("--isis-net is required when --isis-instance is set"))?;
        let i = |op| ConfigOp::IsisInstance(op);
        v.push(i(IsisInstanceOp::Ensure { name: name.clone() }));
        v.push(i(IsisInstanceOp::SetNet {
            name: name.clone(),
            net,
        }));
        if let Some(t) = &a.isis_is_type {
            v.push(i(IsisInstanceOp::SetIsType {
                name: name.clone(),
                is_type: level_type(t)?,
            }));
        }
        if let Some(h) = &a.isis_hostname {
            v.push(i(IsisInstanceOp::SetHostname {
                name: name.clone(),
                hostname: Some(h.clone()),
            }));
        }
        if a.isis_overload {
            v.push(i(IsisInstanceOp::SetOverload {
                name: name.clone(),
                enabled: true,
            }));
        }
        if a.isis_leak {
            v.push(i(IsisInstanceOp::SetLeakLevel2IntoLevel1 {
                name: name.clone(),
                enabled: true,
            }));
        }
        v.extend(ext_instance_ops(a, name)?.into_iter().map(i));
        v.push(ConfigOp::RoutingTable(RoutingTableOp::Ensure {
            name: args.routing_table.clone(),
        }));
        v.push(ConfigOp::RoutingTable(RoutingTableOp::SetIsisInstance {
            name: args.routing_table.clone(),
            isis_instance: name.clone(),
        }));
    }
    if let Some(name) = &a.isis_profile {
        let p = |op| ConfigOp::IsisProfile(op);
        v.push(p(IsisProfileOp::Ensure { name: name.clone() }));
        if let Some(t) = &a.isis_circuit_type {
            v.push(p(IsisProfileOp::SetCircuitType {
                name: name.clone(),
                circuit_type: level_type(t)?,
            }));
        }
        if let Some(t) = &a.isis_network_type {
            v.push(p(IsisProfileOp::SetNetworkType {
                name: name.clone(),
                network_type: network_type(t)?,
            }));
        }
        if let Some(m) = a.isis_metric {
            v.push(p(IsisProfileOp::SetMetric {
                name: name.clone(),
                level_1: m,
                level_2: m,
            }));
        }
        if let Some(s) = a.isis_hello_interval {
            v.push(p(IsisProfileOp::SetHelloInterval {
                name: name.clone(),
                level_1: s,
                level_2: s,
            }));
        }
        if let Some(m) = a.isis_hello_multiplier {
            v.push(p(IsisProfileOp::SetHelloMultiplier {
                name: name.clone(),
                multiplier: m,
            }));
        }
        if let Some(n) = a.isis_priority {
            v.push(p(IsisProfileOp::SetPriority {
                name: name.clone(),
                level_1: n,
                level_2: n,
            }));
        }
        if a.isis_passive {
            v.push(p(IsisProfileOp::SetPassive {
                name: name.clone(),
                enabled: true,
            }));
        }
        if a.isis_no_padding {
            v.push(p(IsisProfileOp::SetPadding {
                name: name.clone(),
                enabled: false,
            }));
        }
        if let Some(k) = &a.isis_hello_key {
            v.push(p(IsisProfileOp::SetHelloAuthentication {
                name: name.clone(),
                auth: auth(k)?,
            }));
        }
        if let Some(b) = &a.isis_bfd_profile {
            v.push(p(IsisProfileOp::SetBfd {
                name: name.clone(),
                bfd: Some(b.clone()),
            }));
        }
        if a.isis_admin_groups.is_some() || a.isis_te_metric.is_some() || a.isis_delay.is_some() {
            v.push(p(IsisProfileOp::SetFlexLinkAttributes {
                name: name.clone(),
                admin_groups: admin_groups(a.isis_admin_groups.as_deref().unwrap_or_default())?,
                te_metric: a.isis_te_metric,
                delay: a.isis_delay,
            }));
        }
        if let Some(s) = &a.isis_srlg {
            v.push(p(IsisProfileOp::SetSrlg {
                name: name.clone(),
                srlg: admin_groups(s)?,
            }));
        }
        v.push(ConfigOp::Subinterface(SubinterfaceOp::SetIsisProfile {
            interface: args.interface.clone(),
            tag: args.subinterface_tag,
            isis_profile: name.clone(),
        }));
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    /// Parsed on a big stack: clap's derive frames for `Args` outgrow a test thread's.
    fn try_args(extra: &[&str]) -> Result<Args, clap::Error> {
        let mut v: Vec<String> = [
            "nos-provision",
            "--address",
            "10.0.0.1/24",
            "--asn",
            "65000",
            "--router-id",
            "1.1.1.1",
            "--remote-as",
            "65001",
            "--peer",
            "10.0.0.2",
        ]
        .map(String::from)
        .into();
        v.extend(extra.iter().map(ToString::to_string));
        std::thread::Builder::new()
            .stack_size(16 << 20)
            .spawn(move || Args::try_parse_from(v))
            .unwrap()
            .join()
            .unwrap()
    }

    fn args(extra: &[&str]) -> Args {
        try_args(extra).unwrap()
    }

    #[test]
    fn no_flags_no_ops() {
        assert_eq!(ops(&args(&[])).unwrap(), []);
    }

    #[test]
    fn instance_and_profile_flags_become_ops() {
        let o = ops(&args(&[
            "--isis-instance",
            "i1",
            "--isis-net",
            "49.0001.0000.0000.0001.00",
            "--isis-type",
            "level-1-2",
            "--isis-hostname",
            "r1",
            "--isis-profile",
            "p1",
            "--isis-network-type",
            "point-to-point",
            "--isis-metric",
            "20",
            "--isis-hello-interval",
            "1",
            "--isis-hello-multiplier",
            "3",
            "--isis-priority",
            "100",
            "--isis-passive",
            "--isis-no-padding",
            "--interface",
            "eth1",
        ]))
        .unwrap();
        let mut cfg = nos_proto::Config::default();
        for op in &o {
            op.apply(&mut cfg).unwrap();
        }
        let i = &cfg.isis_instances[0];
        assert_eq!(
            (i.name.as_str(), i.net.as_str()),
            ("i1", "49.0001.0000.0000.0001.00")
        );
        assert_eq!(i.hostname.as_deref(), Some("r1"));
        let p = &cfg.isis_profiles[0];
        assert_eq!(p.network_type, IsisNetworkType::PointToPoint);
        assert_eq!((p.metric_level_1, p.metric_level_2), (20, 20));
        assert_eq!(p.hello_interval_level_1, 1);
        assert_eq!(p.priority_level_2, 100);
        assert!(p.passive && p.padding == nos_proto::schema::IsisPadding::Disabled);
        assert_eq!(cfg.routing_tables[0].isis_instance.as_deref(), Some("i1"));
        assert_eq!(
            cfg.interfaces[0].subinterfaces[0].isis_profile.as_deref(),
            Some("p1")
        );
    }

    #[test]
    fn errors() {
        assert!(
            ops(&args(&["--isis-instance", "i"])).is_err(),
            "net is required"
        );
        assert!(ops(&args(&[
            "--isis-profile",
            "p",
            "--isis-network-type",
            "lan"
        ]))
        .is_err());
        assert!(ops(&args(&[
            "--isis-instance",
            "i",
            "--isis-net",
            "49.0001.0000.0000.0001.00",
            "--isis-type",
            "level-3"
        ]))
        .is_err());
        assert!(try_args(&["--isis-net", "x"]).is_err());
    }

    #[test]
    fn instance_flags_overload_and_levels() {
        let o = ops(&args(&[
            "--isis-instance",
            "i",
            "--isis-net",
            "49.0001.0000.0000.0002.00",
            "--isis-type",
            "level-2",
            "--isis-overload",
            "--isis-profile",
            "p",
            "--isis-circuit-type",
            "level-1",
            "--isis-network-type",
            "broadcast",
        ]))
        .unwrap();
        let mut cfg = nos_proto::Config::default();
        for op in &o {
            op.apply(&mut cfg).unwrap();
        }
        assert!(cfg.isis_instances[0].overload);
        assert_eq!(cfg.isis_instances[0].is_type, IsisType::Level2);
        assert_eq!(cfg.isis_profiles[0].circuit_type, IsisType::Level1);
        assert_eq!(level_type("level-1-2").unwrap(), IsisType::Level1And2);
    }

    #[test]
    fn extension_flags_become_ops() {
        let o = ops(&args(&[
            "--isis-instance",
            "i",
            "--isis-net",
            "49.0001.0000.0000.0002.00",
            "--isis-lsp-key",
            "hmac-sha256:k",
            "--isis-graceful-restart",
            "restarter",
            "--isis-multi-topology",
            "--isis-srgb",
            "16000:8000",
            "--isis-prefix-sid",
            "10.0.0.1/32=1",
            "--isis-lfa",
            "--isis-remote-lfa",
            "--isis-ti-lfa",
            "node",
            "--isis-flex-algorithm",
            "128,advertise,exclude=1",
            "--isis-flex-sid",
            "10.0.0.1/32=128:101",
            "--isis-profile",
            "p",
            "--isis-admin-groups",
            "1+2",
            "--isis-te-metric",
            "9",
            "--isis-delay",
            "100",
            "--isis-srlg",
            "7",
            "--isis-hello-key",
            "hmac-md5:k",
            "--isis-bfd-profile",
            "b",
        ]))
        .unwrap();
        let mut cfg = nos_proto::Config::default();
        for op in &o {
            op.apply(&mut cfg).unwrap();
        }
        let i = &cfg.isis_instances[0];
        assert_eq!(
            i.area_authentication.keys[0].algorithm,
            IsisAuthAlgorithm::HmacSha256
        );
        assert!(i.domain_authentication.enabled());
        assert_eq!(i.graceful_restart.mode, IsisRestartMode::Restarter);
        assert!(i.multi_topology_ipv6 && i.lfa && i.remote_lfa);
        assert_eq!(i.segment_routing.prefix_sids[0].index, 1);
        assert_eq!(i.ti_lfa, Some(nos_proto::TiLfaMode::Node));
        let fad = &i.segment_routing.flex_algorithms[0];
        assert!(fad.id == 128 && fad.advertise_definition);
        assert_eq!(fad.exclude_admin_groups, [1]);
        let sid = &i.segment_routing.prefix_sids[0].flex_sids[0];
        assert_eq!((sid.algorithm, sid.index), (128, 101));
        let p = &cfg.isis_profiles[0];
        assert_eq!((p.te_metric, p.delay), (Some(9), Some(100)));
        assert!(p.admin_groups == [1, 2] && p.srlg == [7]);
        assert_eq!(p.bfd.as_deref(), Some("b"));
        assert_eq!(
            p.hello_authentication.keys[0].algorithm,
            IsisAuthAlgorithm::HmacMd5
        );
        for a in [
            "hmac-sha1:k",
            "hmac-sha224:k",
            "hmac-sha384:k",
            "hmac-sha512:k",
        ] {
            assert!(auth(a).is_ok());
        }
        assert!(auth("nokey").is_err() && auth("rot13:k").is_err());
        assert_eq!(restart_mode("helper").unwrap(), IsisRestartMode::Helper);
        assert_eq!(restart_mode("off").unwrap(), IsisRestartMode::Off);
        assert!(restart_mode("x").is_err());
        let sr = |srgb: &str, sids: &[&str], flex: &[&str]| {
            let own = |v: &[&str]| v.iter().map(ToString::to_string).collect::<Vec<_>>();
            segment_routing(srgb, &own(sids), &[], &own(flex))
        };
        assert!(sr("16000", &[], &[]).is_err());
        assert!(sr("16000:10", &["10.0.0.1/32"], &[]).is_err());
        assert!(sr("16000:10", &["10.0.0.1/32=1"], &["10.0.0.1/32"]).is_err());
        assert!(sr("16000:10", &["10.0.0.1/32=1"], &["10.0.0.2/32=128:2"]).is_err());
    }
}
