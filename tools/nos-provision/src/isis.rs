//! `--isis-*` (#1965): an IS-IS instance bound to `--routing-table`, and a
//! circuit profile attached to `--interface`'s `--subinterface-tag`
//! subinterface. Cumulative, like every provisioning flag.

use anyhow::{anyhow, bail};
use nos_proto::schema::{IsisNetworkType, IsisType};
use nos_proto::{ConfigOp, IsisInstanceOp, IsisProfileOp, RoutingTableOp, SubinterfaceOp};

use crate::Args;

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
}
