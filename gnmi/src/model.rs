//! What a gNMI path means: the config tree (`origin nos-config`) and the state
//! tree (`origin nos-state`), and how to read either as JSON.
//!
//! Config paths are `nos_proto::config_path` paths (the REST/RESTCONF tree).
//! State is a handful of roots, each fed by one IPC query that `nos-restd`
//! also serves as a `show` route; the reply type is the JSON value.

use std::collections::BTreeMap;

use nos_daemon::pool::{CallError, CallResult, Daemons};
use nos_proto::config_path;
use nos_proto::{
    BgpEvent, BgpRequest, InterfaceEvent, InterfaceRequest, MacsecEvent, MacsecRequest, OspfEvent,
    OspfRequest, QosEvent, QosRequest, Request, ServiceRef, VrrpEvent, VrrpRequest,
};
use serde_json::{json, Value};

use crate::pb;

/// The `origin` of the config tree.
pub const ORIGIN_CONFIG: &str = "nos-config";
/// The `origin` of the state tree.
pub const ORIGIN_STATE: &str = "nos-state";

/// One top-level container of the state tree (`docs/yang/nos-state.yang`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Root {
    /// `interfaces`: `InterfaceRequest::GetInterfaces`.
    Interfaces,
    /// `bgp`: every instance's `GetSummary`.
    Bgp,
    /// `ospf`: every instance's `GetNeighbors`.
    Ospf,
    /// `qos`: `QosRequest::GetStatus`.
    Qos,
    /// `macsec`: `MacsecRequest::GetStatus`.
    Macsec,
    /// `vrrp`: `VrrpRequest::GetRouters`.
    Vrrp,
}

impl Root {
    /// Every root, in the order of the YANG module.
    pub const ALL: [Root; 6] = [
        Root::Interfaces,
        Root::Bgp,
        Root::Ospf,
        Root::Qos,
        Root::Macsec,
        Root::Vrrp,
    ];

    /// The container name in the path.
    pub const fn name(self) -> &'static str {
        match self {
            Root::Interfaces => "interfaces",
            Root::Bgp => "bgp",
            Root::Ospf => "ospf",
            Root::Qos => "qos",
            Root::Macsec => "macsec",
            Root::Vrrp => "vrrp",
        }
    }

    /// The root a path element names.
    pub fn parse(name: &str) -> Option<Root> {
        Root::ALL.into_iter().find(|r| r.name() == name)
    }

    /// Reads the whole root. `Unavailable` when the daemon is not running.
    pub async fn fetch(self, d: &Daemons) -> CallResult<Value> {
        let bad = |ev: &(dyn std::fmt::Debug + Sync)| nos_daemon::pool::unexpected("daemon", &ev);
        Ok(match self {
            Root::Interfaces => match d
                .service(ServiceRef::Interfaces, InterfaceRequest::GetInterfaces)
                .await?
            {
                InterfaceEvent::Interfaces(v) => json!({ "interface": v }),
                other => return Err(bad(&other)),
            },
            Root::Bgp => {
                let mut out = Vec::new();
                for n in d.names(Request::ListBgpInstances).await? {
                    match d
                        .service(ServiceRef::BgpInstance(n.clone()), BgpRequest::GetSummary)
                        .await?
                    {
                        BgpEvent::Summary(v) => out.push(json!({ "name": n, "neighbor": v })),
                        other => return Err(bad(&other)),
                    }
                }
                json!({ "instance": out })
            }
            Root::Ospf => {
                let mut out = Vec::new();
                for n in d.names(Request::ListOspfInstances).await? {
                    match d
                        .service(
                            ServiceRef::OspfInstance(n.clone()),
                            OspfRequest::GetNeighbors,
                        )
                        .await?
                    {
                        OspfEvent::Neighbors(v) => out.push(json!({ "name": n, "neighbor": v })),
                        other => return Err(bad(&other)),
                    }
                }
                json!({ "instance": out })
            }
            Root::Qos => {
                let QosEvent::Status(s) = d.service(ServiceRef::Qos, QosRequest::GetStatus).await?;
                to_json(&s)?
            }
            Root::Macsec => {
                let MacsecEvent::Status(s) = d
                    .service(ServiceRef::Macsec, MacsecRequest::GetStatus)
                    .await?;
                to_json(&s)?
            }
            Root::Vrrp => match d.service(ServiceRef::Vrrp, VrrpRequest::GetRouters).await? {
                VrrpEvent::Routers(r) => json!({ "router": r }),
            },
        })
    }

    /// Whether a push source exists for `ON_CHANGE` (`change_source`).
    pub const fn has_change_source(self) -> bool {
        matches!(self, Root::Bgp | Root::Interfaces)
    }
}

fn to_json<T: serde::Serialize>(v: &T) -> CallResult<Value> {
    serde_json::to_value(v).map_err(|e| CallError::BadGateway(format!("not serializable: {e}")))
}

/// Which tree a path addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Store {
    /// The running config.
    Config,
    /// The state tree; `None` = every root.
    State(Option<Root>),
}

/// A path resolved to a tree and the segments inside it (for state, after
/// the root name).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    /// The tree.
    pub store: Store,
    /// `config_path` segments inside the tree.
    pub segs: Vec<String>,
}

/// Why a path was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum PathFail {
    /// Malformed or unsupported (wildcards): `INVALID_ARGUMENT`.
    Invalid(String),
    /// Unknown `origin`: `INVALID_ARGUMENT`.
    Origin(String),
}

/// The elements of `prefix` then `path` as `config_path` segments: each name,
/// then its key values (a list entry is selected by its key value).
fn segments(prefix: Option<&pb::Path>, path: &pb::Path) -> Result<Vec<String>, PathFail> {
    let mut out = Vec::new();
    for e in prefix.into_iter().chain([path]).flat_map(|p| &p.elem) {
        if e.name == "*" || e.name == "..." || e.key.values().any(|v| v == "*") {
            return Err(PathFail::Invalid("wildcards are not supported".into()));
        }
        out.push(e.name.clone());
        // `key` is a map: sort for a stable order (one key is the norm).
        let keys: BTreeMap<_, _> = e.key.iter().collect();
        out.extend(keys.into_values().cloned());
    }
    Ok(out)
}

/// Resolves a request path (with its prefix) to a `Target`.
pub fn resolve(prefix: Option<&pb::Path>, path: &pb::Path) -> Result<Target, PathFail> {
    let origin = [
        prefix.map(|p| p.origin.as_str()),
        Some(path.origin.as_str()),
    ]
    .into_iter()
    .flatten()
    .find(|o| !o.is_empty())
    .unwrap_or("");
    let mut segs = segments(prefix, path)?;
    let by_name = segs.first().and_then(|s| Root::parse(s));
    match origin {
        ORIGIN_CONFIG => Ok(Target {
            store: Store::Config,
            segs,
        }),
        ORIGIN_STATE | "" if origin == ORIGIN_STATE || by_name.is_some() => {
            if segs.is_empty() {
                return Ok(Target {
                    store: Store::State(None),
                    segs,
                });
            }
            let root = by_name
                .ok_or_else(|| PathFail::Invalid(format!("no state container '{}'", segs[0])))?;
            segs.remove(0);
            Ok(Target {
                store: Store::State(Some(root)),
                segs,
            })
        }
        "" => Ok(Target {
            store: Store::Config,
            segs,
        }),
        other => Err(PathFail::Origin(other.to_string())),
    }
}

/// Why a read failed.
#[derive(Debug)]
pub enum ReadFail {
    /// No node at the path: `NOT_FOUND`.
    NotFound(String),
    /// The path is malformed for this tree: `INVALID_ARGUMENT`.
    Invalid(String),
    /// A daemon could not answer.
    Call(CallError),
}

impl From<CallError> for ReadFail {
    fn from(e: CallError) -> Self {
        ReadFail::Call(e)
    }
}

fn walk(root: &Value, segs: &[String]) -> Result<Value, ReadFail> {
    match config_path::get(root, segs) {
        Ok(v) => Ok(v.clone()),
        Err(e @ config_path::PathError::NotFound(_)) => Err(ReadFail::NotFound(e.to_string())),
        Err(config_path::PathError::Invalid(m)) => Err(ReadFail::Invalid(m)),
    }
}

/// Reads one target as JSON. Config goes through `Config::redacted()`: a
/// secret never leaves as clear text (#507).
pub async fn read(d: &Daemons, t: &Target) -> Result<Value, ReadFail> {
    match t.store {
        Store::Config => {
            let mut doc = d.running_config().await?.redacted();
            nos_proto::yang::strip_hidden(&mut doc);
            walk(&doc, &t.segs)
        }
        Store::State(Some(root)) => walk(&root.fetch(d).await?, &t.segs),
        Store::State(None) => {
            let mut all = serde_json::Map::new();
            for root in Root::ALL {
                // A daemon that is not running has no state to report.
                match root.fetch(d).await {
                    Ok(v) => {
                        all.insert(root.name().to_string(), v);
                    }
                    Err(CallError::Unavailable(_)) => {}
                    Err(e) => return Err(e.into()),
                }
            }
            Ok(Value::Object(all))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(origin: &str, elems: &[(&str, &[(&str, &str)])]) -> pb::Path {
        pb::Path {
            origin: origin.into(),
            elem: elems
                .iter()
                .map(|(n, k)| pb::PathElem {
                    name: (*n).into(),
                    key: k.iter().map(|(a, b)| ((*a).into(), (*b).into())).collect(),
                })
                .collect(),
            ..Default::default()
        }
    }

    #[test]
    fn a_state_root_name_selects_the_state_tree() {
        let t = resolve(
            None,
            &p(
                "",
                &[
                    ("bgp", &[]),
                    ("instance", &[("name", "r1")]),
                    ("neighbor", &[]),
                ],
            ),
        )
        .unwrap();
        assert_eq!(t.store, Store::State(Some(Root::Bgp)));
        assert_eq!(t.segs, ["instance", "r1", "neighbor"]);
    }

    #[test]
    fn everything_else_is_config_and_origin_wins() {
        let t = resolve(None, &p("", &[("routing-table", &[("name", "t1")])])).unwrap();
        assert_eq!(t.store, Store::Config);
        assert_eq!(t.segs, ["routing-table", "t1"]);
        let t = resolve(None, &p(ORIGIN_CONFIG, &[("bgp", &[])])).unwrap();
        assert_eq!(t.store, Store::Config);
        let t = resolve(None, &p(ORIGIN_STATE, &[])).unwrap();
        assert_eq!(t.store, Store::State(None));
        assert!(matches!(
            resolve(None, &p("openconfig", &[])),
            Err(PathFail::Origin(_))
        ));
        assert!(matches!(
            resolve(None, &p(ORIGIN_STATE, &[("nope", &[])])),
            Err(PathFail::Invalid(_))
        ));
    }

    #[test]
    fn the_prefix_comes_first_and_wildcards_are_refused() {
        let prefix = p("", &[("interfaces", &[])]);
        let t = resolve(Some(&prefix), &p("", &[("interface", &[("name", "eth0")])])).unwrap();
        assert_eq!(t.segs, ["interface", "eth0"]);
        assert!(matches!(
            resolve(None, &p("", &[("interfaces", &[]), ("*", &[])])),
            Err(PathFail::Invalid(_))
        ));
    }

    #[test]
    fn a_list_entry_is_walked_by_its_key() {
        let root = json!({ "instance": [{ "name": "r1", "neighbor": [{ "remote_address": "10.0.0.2", "state": "Established" }] }] });
        let v = walk(
            &root,
            &[
                "instance".into(),
                "r1".into(),
                "neighbor".into(),
                "10.0.0.2".into(),
                "state".into(),
            ],
        )
        .unwrap();
        assert_eq!(v, json!("Established"));
        assert!(matches!(
            walk(&root, &["instance".into(), "r9".into()]),
            Err(ReadFail::NotFound(_))
        ));
    }

    /// `docs/yang/nos-state.yang` and `Root` cannot drift: one top-level
    /// container per root, in the same order.
    #[test]
    fn the_state_module_has_one_container_per_root() {
        let yang = include_str!("../../docs/yang/nos-state.yang");
        let top: Vec<&str> = yang
            .lines()
            .filter_map(|l| l.strip_prefix("  container "))
            .map(|l| l.trim_end_matches(" {"))
            .collect();
        let roots: Vec<&str> = Root::ALL.iter().map(|r| r.name()).collect();
        assert_eq!(top, roots);
    }

    #[test]
    fn roots_round_trip_by_name() {
        for r in Root::ALL {
            assert_eq!(Root::parse(r.name()), Some(r));
        }
    }
}
