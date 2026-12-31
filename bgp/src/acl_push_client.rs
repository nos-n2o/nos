//! Pushes this instance's valid best flowspec rules to `nos-acld` (#562),
//! which enforces them on the `flowspec` devices of this instance's routing
//! table. Same shape as `fdb_push_client` (woken by
//! `SessionManager::push_changed`, `HOLD_DOWN`, `FALLBACK_TICK`,
//! `RETRY_DELAY`, one persistent connection watched for EOF). Each wake
//! drains the changed rules (`BgpRib::flowspec_drain`, #1892) into a mirror
//! per table in RFC 8955 section 5.1 order; on a live connection a table gets
//! a change list (`AclRequest::ChangeFlowspec`, removals then puts naming
//! the rule they go before), whatever its length. A new connection, or a
//! table whose last sent set is empty, gets the whole set
//! (`AclRequest::PushFlowspec`). Every request awaits `AclEvent::Ack`; none
//! (`nos-acld` closes on a change it cannot apply) drops the connection and
//! the reconnect sends every table whole.
//!
//! Graceful restart: while the RIB defers selection
//! (`BgpRib::flowspec_drain` is `None`) nothing is pushed, so
//! `nos-acld` keeps what it holds. On shutdown an empty snapshot removes
//! this instance's rules.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use nos_proto::{
    AclEvent, AclRequest, AddressFamily, FlowBitOp, FlowChange, FlowComponent, FlowNumOp, FlowRule,
    FlowRuleAction, FlowspecChanges, FlowspecRuleStatus, FlowspecSet, IpcCodec, Role, ServiceRef,
};
use tokio::io::{ReadHalf, WriteHalf};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::codec::{FramedRead, FramedWrite};
use tracing::{debug, info, warn};

use crate::flowspec::{BitOp, Component, NumOp};
use crate::flowspec_action::{decode_actions, decode_redirect_ipv6, ignored, FlowAction};
use crate::rib::{FlowDrain, FlowspecKey, FlowspecRoute};
use crate::session::SessionManager;
use nos_daemon::ipc::one_shot;
use nos_daemon::watchdog::resolve_once;

/// Safety-net re-check when no change was signalled.
const FALLBACK_TICK: Duration = Duration::from_secs(60);
/// Coalesces a burst of RIB mutations into one snapshot.
const HOLD_DOWN: Duration = Duration::from_millis(50);
/// Reconnect cadence while `nos-acld` is not reachable.
const RETRY_DELAY: Duration = Duration::from_secs(1);
/// How long a push waits for its `Ack` (and the shutdown push for anything).
const ACK_TIMEOUT: Duration = Duration::from_secs(5);

pub fn spawn(
    watchdog_socket: PathBuf,
    sessions: Arc<SessionManager>,
    shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(run(watchdog_socket, sessions, shutdown))
}

struct Conn {
    reader: FramedRead<ReadHalf<nos_pki::Stream>, IpcCodec<AclEvent>>,
    writer: FramedWrite<WriteHalf<nos_pki::Stream>, IpcCodec<AclRequest>>,
}

impl Conn {
    async fn connect(watchdog_socket: &Path) -> Option<Self> {
        let socket = resolve_once(watchdog_socket, &ServiceRef::Acl).await?;
        let stream = match nos_pki::connect(&socket, Role::Acld, "").await {
            Ok(s) => s,
            Err(e) => {
                debug!(error = %e, "nos-acld not reachable yet, retrying");
                return None;
            }
        };
        let (r, w) = tokio::io::split(stream);
        Some(Self {
            reader: FramedRead::new(r, IpcCodec::default()),
            writer: FramedWrite::new(w, IpcCodec::default()),
        })
    }

    /// Sends one set or change list; `true` once `nos-acld` acknowledged
    /// it. A change list it cannot apply closes the connection (#1892).
    async fn request(&mut self, req: AclRequest) -> bool {
        if self.writer.send(req).await.is_err() {
            return false;
        }
        matches!(
            tokio::time::timeout(ACK_TIMEOUT, self.reader.next()).await,
            Ok(Some(Ok(AclEvent::Ack)))
        )
    }
}

fn snapshot(instance: &str, table: Option<String>, rules: Vec<FlowRule>) -> FlowspecSet {
    FlowspecSet {
        instance: instance.to_string(),
        table,
        devices: Vec::new(),
        rules,
    }
}

/// One rule of a table's mirror: its RIB key (the precedence) and the rule.
type Entry = (FlowspecKey, FlowRule);

/// Per table (`None`: the instance's own), the rules `nos-acld` holds, in
/// RFC 8955 section 5.1 order, IPv4 first (#1892).
pub(crate) type Mirror = HashMap<Option<String>, Vec<Entry>>;

fn is_v6(f: AddressFamily) -> bool {
    matches!(
        f,
        AddressFamily::Ipv6Flowspec | AddressFamily::Vpnv6Flowspec
    )
}

/// The order `nos-acld` keeps: IPv4 first, then `cmp_precedence`.
fn precedence(a: &FlowspecKey, b: &FlowspecKey) -> std::cmp::Ordering {
    is_v6(a.0)
        .cmp(&is_v6(b.0))
        .then_with(|| crate::flowspec::cmp_precedence(&a.1, &b.1))
}

/// One table's new mirror after `changed` (with `all`: `changed` is the
/// whole set), and the change list that brings `nos-acld` from `old` to it:
/// removals first, then puts from the lowest precedence up, each naming the
/// rule it goes before, which then exists. Pure, unit-tested.
pub(crate) fn plan(
    old: &[Entry],
    moved: Vec<(FlowspecKey, Option<FlowRule>)>,
    all: bool,
) -> (Vec<Entry>, Vec<FlowChange>) {
    let mut new: Vec<Entry> = if all {
        Vec::new()
    } else {
        old.iter()
            .filter(|(k, _)| !moved.iter().any(|(c, _)| c == k))
            .cloned()
            .collect()
    };
    for (k, rule) in moved {
        if let Some(rule) = rule {
            let at = new
                .binary_search_by(|(e, _)| precedence(e, &k))
                .unwrap_or_else(|i| i);
            new.insert(at, (k, rule));
        }
    }
    let mut list: Vec<FlowChange> = old
        .iter()
        .filter(|(k, _)| !new.iter().any(|(n, _)| n == k))
        .map(|(_, r)| FlowChange::Remove(r.key()))
        .collect();
    for i in (0..new.len()).rev() {
        if !old.contains(&new[i]) {
            list.push(FlowChange::Put {
                rule: new[i].1.clone(),
                before: new.get(i + 1).map(|(_, r)| r.key()),
            });
        }
    }
    (new, list)
}

/// Takes one drain into `mirror` and returns what `nos-acld` must get, own
/// table first: on a `fresh` connection every table whole; else a change
/// list per changed table, or the whole set for a table whose last sent set
/// is empty (`nos-acld` keeps no empty set, #1892 D15). A table that left the
/// VRF set goes to `gone` and is pushed empty (the caller clears `gone` once
/// acknowledged). Pure, unit-tested.
pub(crate) fn absorb(
    mirror: &mut Mirror,
    gone: &mut HashSet<String>,
    d: FlowDrain,
    fresh: bool,
    instance: &str,
) -> Vec<AclRequest> {
    mirror.entry(None).or_default();
    let mut keep: HashSet<Option<String>> = d.tables.iter().cloned().map(Some).collect();
    keep.insert(None);
    for t in mirror.keys().filter(|t| !keep.contains(*t)).flatten() {
        gone.insert(t.clone());
    }
    mirror.retain(|t, _| keep.contains(t));
    let mut per_table: BTreeMap<Option<String>, Vec<(FlowspecKey, Option<FlowRule>)>> =
        keep.into_iter().map(|t| (t, Vec::new())).collect();
    for (t, k, r) in d.entries {
        per_table.entry(t).or_default().push((k, r));
    }
    let mut pushes: Vec<AclRequest> = Vec::new();
    for (table, moved) in per_table {
        if moved.is_empty() && !d.all && !fresh {
            continue;
        }
        let old = mirror.remove(&table).unwrap_or_default();
        let (new, list) = plan(&old, moved, d.all);
        if fresh || old.is_empty() {
            if fresh || !new.is_empty() {
                let rules = new.iter().map(|(_, r)| r.clone()).collect();
                let set = snapshot(instance, table.clone(), rules);
                pushes.push(AclRequest::PushFlowspec(set));
            }
        } else if !list.is_empty() {
            // On a live connection: a change list, whatever its length.
            pushes.push(AclRequest::ChangeFlowspec(FlowspecChanges {
                instance: instance.to_string(),
                table: table.clone(),
                changes: list,
            }));
        }
        mirror.insert(table, new);
    }
    let mut gone_sorted: Vec<&String> = gone.iter().collect();
    gone_sorted.sort();
    for t in gone_sorted {
        let set = snapshot(instance, Some(t.clone()), Vec::new());
        pushes.push(AclRequest::PushFlowspec(set));
    }
    pushes
}

async fn run(
    watchdog_socket: PathBuf,
    sessions: Arc<SessionManager>,
    mut shutdown: watch::Receiver<bool>,
) {
    let instance = sessions.instance().to_string();
    // Subscribed before the first drain: a change after it is never lost.
    let mut changed = sessions.push_changed();
    let mut conn: Option<Conn> = None;
    // What `nos-acld` holds once every push was acknowledged; a failed one
    // drops `conn` and the reconnect sends every table whole.
    let mut mirror = Mirror::new();
    // VRF tables that left the set, still to be pushed empty once (#1086).
    let mut gone: HashSet<String> = HashSet::new();
    // A drain succeeded once: shutdown clears what was pushed.
    let mut seen = false;
    while !*shutdown.borrow() {
        if let Some(d) = sessions.flowspec_drain().await {
            seen = true;
            let fresh = conn.is_none();
            if fresh {
                conn = Conn::connect(&watchdog_socket).await;
            }
            let pushes = absorb(&mut mirror, &mut gone, d, fresh, &instance);
            if let Some(c) = conn.as_mut() {
                if fresh {
                    let own = mirror.get(&None).map_or(0, Vec::len);
                    info!(instance = %instance, routes = own, evt = "acl-push-connected", "connected to nos-acld, pushing flowspec rules");
                }
                let mut ok = true;
                for p in pushes {
                    if !c.request(p).await {
                        ok = false;
                        break;
                    }
                }
                if ok {
                    gone.clear();
                    debug!(instance = %instance, routes = mirror.get(&None).map_or(0, Vec::len), "flowspec push");
                } else {
                    warn!(instance = %instance, "flowspec push to nos-acld failed, reconnecting");
                    conn = None;
                }
            }
        } else {
            // Deferring: `nos-acld` keeps what it holds; the end of the
            // deferral reconnects and sends every table whole.
            mirror.clear();
            conn = None;
        }
        let tick = if seen && conn.is_none() {
            RETRY_DELAY
        } else {
            FALLBACK_TICK
        };
        // `nos-acld` only writes in answer to a push: anything else read
        // here (EOF included) means the connection is gone.
        let lost = async {
            match conn.as_mut() {
                Some(c) => {
                    c.reader.next().await;
                }
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            () = tokio::time::sleep(tick) => {}
            r = changed.changed() => {
                if r.is_ok() {
                    tokio::time::sleep(HOLD_DOWN).await;
                    // Covered by the snapshot taken next.
                    changed.borrow_and_update();
                }
            }
            () = lost => conn = None,
            _ = shutdown.changed() => {}
        }
    }
    if seen {
        let clear = async {
            let mut c = match conn {
                Some(c) => c,
                None => Conn::connect(&watchdog_socket).await?,
            };
            let mut tables: Vec<Option<String>> = mirror.into_keys().collect();
            tables.extend(gone.into_iter().map(Some));
            if !tables.contains(&None) {
                tables.push(None);
            }
            tables.sort();
            for table in tables {
                let set = snapshot(&instance, table, Vec::new());
                if !c.request(AclRequest::PushFlowspec(set)).await {
                    return None;
                }
            }
            Some(())
        };
        if let Ok(Some(())) = tokio::time::timeout(ACK_TIMEOUT, clear).await {
            info!(instance = %instance, "flowspec rules withdrawn from nos-acld");
        } else {
            warn!(instance = %instance, "could not withdraw the flowspec rules from nos-acld");
        }
    }
}

/// `nos-acld`'s view of every flow rule (`AclRequest::ShowFlowspec`), for
/// `show bgp flowspec`; `None` when it cannot be asked.
pub async fn show(watchdog_socket: &Path) -> Option<Vec<FlowspecRuleStatus>> {
    let socket = resolve_once(watchdog_socket, &ServiceRef::Acl).await?;
    match one_shot(&socket, Role::Acld, AclRequest::ShowFlowspec).await? {
        AclEvent::Flowspec(rows) => Some(rows),
        _ => None,
    }
}

/// The `dataplane` column of a selected rule (of `table`, a VRF, for a
/// SAFI 134 one; `None` for the instance's own): `installed`, `unsupported
/// (<why>)` or `not-attached` (no `flowspec` device, or not pushed yet), and
/// `unknown` while `nos-acld` cannot be asked.
pub fn dataplane(
    instance: &str,
    table: Option<&str>,
    flow: &str,
    acld: Option<&[FlowspecRuleStatus]>,
) -> String {
    let Some(rows) = acld else {
        return "unknown".to_string();
    };
    match rows
        .iter()
        .find(|r| r.instance == instance && r.table.as_deref() == table && r.flow == flow)
    {
        Some(FlowspecRuleStatus {
            unsupported: None, ..
        }) => "installed".to_string(),
        Some(FlowspecRuleStatus {
            unsupported: Some(why),
            ..
        }) if why != "not attached" => format!("unsupported ({why})"),
        _ => "not-attached".to_string(),
    }
}

/// `r` as `nos-acld` lowers it: the components mirrored one to one, the
/// actions in attribute order without a shadowed traffic-rate (RFC 8955
/// section 7.7, `flowspec_action::ignored`), a redirect as `Redirect`.
pub fn flow_rule(r: &FlowspecRoute) -> FlowRule {
    let a = &r.attributes;
    let mut actions = match decode_actions(&a.extended_communities) {
        Ok(decoded) => decoded
            .iter()
            .zip(ignored(&decoded))
            .filter(|(_, ign)| !ign)
            .map(|(x, _)| action(x))
            .collect(),
        // The UPDATE parser treats this as withdraw; never install it.
        Err(e) => vec![FlowRuleAction::Unsupported(e.to_string())],
    };
    actions.extend(
        a.ipv6_extended_communities
            .iter()
            .filter_map(decode_redirect_ipv6)
            .map(|x| action(&x)),
    );
    FlowRule {
        flow: r.nlri.to_string(),
        ipv6: r.family == AddressFamily::Ipv6Flowspec,
        components: r.nlri.components.iter().map(component).collect(),
        actions,
    }
}

fn action(a: &FlowAction) -> FlowRuleAction {
    match *a {
        FlowAction::RateBytes(r) => FlowRuleAction::RateBytes(r),
        FlowAction::RatePackets(r) => FlowRuleAction::RatePackets(r),
        FlowAction::TrafficAction { sample, terminal } => {
            FlowRuleAction::TrafficAction { sample, terminal }
        }
        FlowAction::Dscp(d) => FlowRuleAction::Dscp(d),
        // `Display` is "redirect rt <rt>" / "redirect ipv6 <[addr]:n>".
        FlowAction::RedirectRt { .. } => FlowRuleAction::Redirect {
            rt: a.to_string().trim_start_matches("redirect rt ").to_string(),
        },
        FlowAction::RedirectIpv6 { addr, local } => FlowRuleAction::Redirect {
            rt: format!("[{addr}]:{local}"),
        },
    }
}

fn nums(ops: &[NumOp]) -> Vec<FlowNumOp> {
    ops.iter()
        .map(|o| FlowNumOp {
            and: o.and,
            lt: o.lt,
            gt: o.gt,
            eq: o.eq,
            value: o.value,
        })
        .collect()
}

fn bits(ops: &[BitOp]) -> Vec<FlowBitOp> {
    ops.iter()
        .map(|o| FlowBitOp {
            and: o.and,
            not: o.not,
            m: o.m,
            value: o.value,
        })
        .collect()
}

fn component(c: &Component) -> FlowComponent {
    match c {
        Component::Dest(p) => FlowComponent::Dest {
            prefix: p.net,
            offset: p.offset,
        },
        Component::Source(p) => FlowComponent::Source {
            prefix: p.net,
            offset: p.offset,
        },
        Component::Protocol(o) => FlowComponent::Protocol(nums(o)),
        Component::Port(o) => FlowComponent::Port(nums(o)),
        Component::DstPort(o) => FlowComponent::DstPort(nums(o)),
        Component::SrcPort(o) => FlowComponent::SrcPort(nums(o)),
        Component::IcmpType(o) => FlowComponent::IcmpType(nums(o)),
        Component::IcmpCode(o) => FlowComponent::IcmpCode(nums(o)),
        Component::TcpFlags(o) => FlowComponent::TcpFlags(bits(o)),
        Component::PacketLen(o) => FlowComponent::PacketLen(nums(o)),
        Component::Dscp(o) => FlowComponent::Dscp(nums(o)),
        Component::Fragment(o) => FlowComponent::Fragment(bits(o)),
        Component::FlowLabel(o) => FlowComponent::FlowLabel(nums(o)),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use nos_test_support::{serve, FakeWatchdog, Reply};

    use super::*;
    use crate::flowspec::{FlowSpec, Prefix};
    use crate::flowspec_action::{MARKING, RATE_BYTES, REDIRECT_AS2, TRAFFIC_ACTION};
    use crate::message::{Origin, PathAttributes};

    fn comm(t: u16, rest: [u8; 6]) -> u64 {
        let mut b = [0u8; 8];
        b[..2].copy_from_slice(&t.to_be_bytes());
        b[2..].copy_from_slice(&rest);
        u64::from_be_bytes(b)
    }

    fn route(family: AddressFamily, components: Vec<Component>, ext: Vec<u64>) -> FlowspecRoute {
        let mut redirect6 = [0u8; 20];
        redirect6[1] = 0x0d;
        FlowspecRoute {
            family,
            nlri: FlowSpec { components },
            attributes: PathAttributes {
                origin: Origin::Igp,
                as_path: vec![65001].into(),
                next_hop: "0.0.0.0".parse().unwrap(),
                local_pref: None,
                med: None,
                originator_id: None,
                cluster_list: vec![],
                communities: vec![],
                extended_communities: ext,
                large_communities: vec![],
                ipv6_extended_communities: if family == AddressFamily::Ipv6Flowspec {
                    vec![redirect6]
                } else {
                    vec![]
                },
                pmsi: None,
                pmsi_raw: None,
                atomic_aggregate: false,
                aggregator: None,
                otc: None,
                unknown: std::sync::Arc::default(),
            },
            learned_via_ibgp: false,
            router_id: "2.2.2.2".parse().unwrap(),
            received_at: Instant::now(),
            validity: None,
        }
    }

    fn num(value: u64) -> NumOp {
        NumOp {
            and: false,
            lt: false,
            gt: false,
            eq: true,
            value,
        }
    }

    #[test]
    fn a_route_mirrors_into_a_flow_rule() {
        let bit = BitOp {
            and: true,
            not: true,
            m: false,
            value: 2,
        };
        let comps = vec![
            Component::Dest(Prefix::v4("192.0.2.1/32".parse().unwrap())),
            Component::Source(Prefix::v4("198.51.100.0/24".parse().unwrap())),
            Component::Protocol(vec![num(6)]),
            Component::Port(vec![num(1)]),
            Component::DstPort(vec![num(8080)]),
            Component::SrcPort(vec![num(2)]),
            Component::IcmpType(vec![num(3)]),
            Component::IcmpCode(vec![num(4)]),
            Component::TcpFlags(vec![bit]),
            Component::PacketLen(vec![num(64)]),
            Component::Dscp(vec![num(10)]),
            Component::Fragment(vec![bit]),
        ];
        let rate = |r: f32| {
            let b = r.to_be_bytes();
            comm(RATE_BYTES, [0, 0, b[0], b[1], b[2], b[3]])
        };
        let ext = vec![
            rate(0.0),
            rate(100.0), // shadowed: left out
            comm(TRAFFIC_ACTION, [0, 0, 0, 0, 0, 0x03]),
            comm(MARKING, [0, 0, 0, 0, 0, 46]),
            comm(REDIRECT_AS2, [0xfd, 0xe8, 0, 0, 0, 1]),
            0x0003_0000_0000_0000, // not an action
        ];
        let r = route(AddressFamily::Ipv4Flowspec, comps, ext);
        let rule = flow_rule(&r);
        assert_eq!(rule.flow, r.nlri.to_string());
        assert!(!rule.ipv6);
        assert_eq!(rule.components.len(), 12);
        assert_eq!(
            rule.components[0],
            FlowComponent::Dest {
                prefix: "192.0.2.1/32".parse().unwrap(),
                offset: 0
            }
        );
        assert_eq!(
            rule.components[8],
            FlowComponent::TcpFlags(vec![FlowBitOp {
                and: true,
                not: true,
                m: false,
                value: 2
            }])
        );
        assert_eq!(
            rule.components[4],
            FlowComponent::DstPort(vec![FlowNumOp {
                and: false,
                lt: false,
                gt: false,
                eq: true,
                value: 8080
            }])
        );
        assert_eq!(
            rule.actions,
            [
                FlowRuleAction::RateBytes(0.0),
                FlowRuleAction::TrafficAction {
                    sample: true,
                    terminal: true
                },
                FlowRuleAction::Dscp(46),
                FlowRuleAction::Redirect {
                    rt: "65000:1".into()
                },
            ]
        );
        // IPv6: flow label, the RFC 5701 redirect, a packets rate.
        let b = 5.0f32.to_be_bytes();
        let ext = vec![comm(
            crate::flowspec_action::RATE_PACKETS,
            [0, 0, b[0], b[1], b[2], b[3]],
        )];
        let r = route(
            AddressFamily::Ipv6Flowspec,
            vec![Component::FlowLabel(vec![num(7)])],
            ext,
        );
        let rule = flow_rule(&r);
        assert!(rule.ipv6);
        assert_eq!(
            rule.components,
            [FlowComponent::FlowLabel(vec![FlowNumOp {
                and: false,
                lt: false,
                gt: false,
                eq: true,
                value: 7
            }])]
        );
        assert_eq!(rule.actions[0], FlowRuleAction::RatePackets(5.0));
        assert!(
            matches!(&rule.actions[1], FlowRuleAction::Redirect { rt } if rt.starts_with('[') && rt == "[::]:0")
        );
        // A NaN rate cannot be decoded: never installed.
        let nan = f32::NAN.to_be_bytes();
        let r = route(
            AddressFamily::Ipv4Flowspec,
            vec![],
            vec![comm(RATE_BYTES, [0, 0, nan[0], nan[1], nan[2], nan[3]])],
        );
        assert!(matches!(
            &flow_rule(&r).actions[..],
            [FlowRuleAction::Unsupported(_)]
        ));
    }

    type Held = BTreeMap<Option<String>, Vec<FlowRule>>;

    /// `nos-acld`'s handling of the two requests (`engine_flowspec`): a
    /// change it cannot apply panics here.
    fn receive(held: &mut Held, req: &AclRequest) {
        match req {
            AclRequest::PushFlowspec(s) if s.rules.is_empty() => {
                held.remove(&s.table);
            }
            AclRequest::PushFlowspec(s) => {
                held.insert(s.table.clone(), s.rules.clone());
            }
            AclRequest::ChangeFlowspec(c) => {
                let set = held.get_mut(&c.table).expect("a change for an unknown set");
                for ch in &c.changes {
                    let pos = |set: &[FlowRule], k: &nos_proto::FlowKey| {
                        set.iter().position(|r| r.key() == *k)
                    };
                    match ch {
                        FlowChange::Remove(k) => {
                            let i = pos(set, k).expect("an unknown removed rule");
                            set.remove(i);
                        }
                        FlowChange::Put { rule, before } => {
                            set.retain(|r| r.key() != rule.key());
                            let at = before
                                .as_ref()
                                .map_or(set.len(), |b| pos(set, b).expect("an unknown before"));
                            set.insert(at, rule.clone());
                        }
                    }
                }
                if set.is_empty() {
                    held.remove(&c.table);
                }
            }
            other => panic!("{other:?}"),
        }
    }

    fn dest(p: &str, dscp: u8) -> (FlowspecKey, FlowRule) {
        let mark = comm(MARKING, [0, 0, 0, 0, 0, dscp]);
        let r = route(
            AddressFamily::Ipv4Flowspec,
            vec![Component::Dest(Prefix::v4(p.parse().unwrap()))],
            vec![mark],
        );
        ((r.family, r.nlri.clone()), flow_rule(&r))
    }

    /// One drain through `absorb` and the fake receiver; the request kinds.
    fn step(
        mirror: &mut Mirror,
        held: &mut Held,
        gone: &mut HashSet<String>,
        d: FlowDrain,
        fresh: bool,
    ) -> Vec<&'static str> {
        let pushes = absorb(mirror, gone, d, fresh, "b1");
        gone.clear();
        for p in &pushes {
            receive(held, p);
        }
        for (t, entries) in mirror.iter() {
            let rules: Vec<FlowRule> = entries.iter().map(|(_, r)| r.clone()).collect();
            assert_eq!(held.get(t).cloned().unwrap_or_default(), rules, "{t:?}");
        }
        pushes
            .iter()
            .map(|p| match p {
                AclRequest::PushFlowspec(_) => "full",
                _ => "changes",
            })
            .collect()
    }

    fn drain(
        tables: &[&str],
        all: bool,
        entries: Vec<(Option<&str>, (FlowspecKey, FlowRule), bool)>,
    ) -> FlowDrain {
        FlowDrain {
            tables: tables.iter().map(ToString::to_string).collect(),
            all,
            entries: entries
                .into_iter()
                .map(|(t, (k, r), present)| (t.map(str::to_string), k, present.then_some(r)))
                .collect(),
        }
    }

    /// #1892: change lists keep `nos-acld`'s order (an insert names the rule
    /// it goes before); a full set goes on a new connection and after an
    /// empty set; a change list longer than the set stays a change list.
    #[test]
    fn change_lists_keep_the_receivers_order() {
        let (mut m, mut held, mut gone) = (Mirror::new(), Held::new(), HashSet::new());
        let (net, host, other) = (
            dest("10.1.0.0/16", 10),
            dest("10.1.0.5/32", 10),
            dest("192.0.2.0/24", 10),
        );
        let kinds = step(&mut m, &mut held, &mut gone, drain(&[], true, vec![]), true);
        assert_eq!(kinds, ["full"], "a new connection: the own set, empty");
        let d = drain(&[], false, vec![(None, net.clone(), true)]);
        assert_eq!(
            step(&mut m, &mut held, &mut gone, d, false),
            ["full"],
            "after an empty set"
        );
        let d = drain(&[], false, vec![(None, host.clone(), true)]);
        assert_eq!(step(&mut m, &mut held, &mut gone, d, false), ["changes"]);
        assert_eq!(m[&None][0].1, host.1, "the /32 sorts ahead");
        let d = drain(&[], false, vec![(None, dest("10.1.0.5/32", 46), true)]);
        assert_eq!(
            step(&mut m, &mut held, &mut gone, d, false),
            ["changes"],
            "an action change"
        );
        let d = drain(
            &[],
            false,
            vec![
                (None, host.clone(), false),
                (None, net.clone(), false),
                (None, other.clone(), true),
            ],
        );
        assert_eq!(
            step(&mut m, &mut held, &mut gone, d, false),
            ["changes"],
            "longer than the set"
        );
        let d = drain(&[], false, vec![(None, other.clone(), false)]);
        assert_eq!(step(&mut m, &mut held, &mut gone, d, false), ["changes"]);
        assert!(held.is_empty(), "nos-acld dropped the emptied set");
        let d = drain(&[], false, vec![(None, net.clone(), true)]);
        assert_eq!(
            step(&mut m, &mut held, &mut gone, d, false),
            ["full"],
            "a set emptied by changes"
        );
        // A new VRF table gets its set whole; one that leaves is emptied.
        let d = drain(
            &["red"],
            true,
            vec![(None, net.clone(), true), (Some("red"), host.clone(), true)],
        );
        assert_eq!(step(&mut m, &mut held, &mut gone, d, false), ["full"]);
        let d = drain(&[], true, vec![(None, net.clone(), true)]);
        assert_eq!(step(&mut m, &mut held, &mut gone, d, false), ["full"]);
        assert!(!held.contains_key(&Some("red".to_string())));
        // A new connection: every table whole.
        assert_eq!(
            step(
                &mut m,
                &mut held,
                &mut gone,
                drain(&[], false, vec![]),
                true
            ),
            ["full"]
        );
    }

    #[test]
    fn dataplane_joins_on_instance_and_flow() {
        let row = |instance: &str, flow: &str, unsupported: Option<&str>| FlowspecRuleStatus {
            instance: instance.into(),
            table: None,
            flow: flow.into(),
            actions: vec![],
            unsupported: unsupported.map(Into::into),
            packets: 0,
            bytes: 0,
        };
        let rows = [
            row("b1", "dest 192.0.2.1/32", None),
            row("b2", "dest 192.0.2.2/32", None),
            row("b1", "dest 192.0.2.2/32", Some("not attached")),
            row("b1", "len =64", Some("packet length: no flower key")),
        ];
        let d = |flow| dataplane("b1", None, flow, Some(&rows));
        assert_eq!(d("dest 192.0.2.1/32"), "installed");
        assert_eq!(d("dest 192.0.2.2/32"), "not-attached");
        assert_eq!(d("len =64"), "unsupported (packet length: no flower key)");
        assert_eq!(d("dest 192.0.2.9/32"), "not-attached");
        assert_eq!(dataplane("b1", None, "x", None), "unknown");
        // A VRF's row is never another table's (or the instance's) status.
        let mut red = row("b1", "dest 192.0.2.9/32", None);
        red.table = Some("red".into());
        let rows = [red, row("b1", "dest 192.0.2.7/32", None)];
        let d = |t, f| dataplane("b1", t, f, Some(&rows));
        assert_eq!(d(Some("red"), "dest 192.0.2.9/32"), "installed");
        assert_eq!(d(None, "dest 192.0.2.9/32"), "not-attached");
        assert_eq!(d(Some("blue"), "dest 192.0.2.9/32"), "not-attached");
        assert_eq!(d(Some("red"), "dest 192.0.2.7/32"), "not-attached");
    }

    /// The requests `acld` received, once there are some.
    async fn pushes(acld: &nos_test_support::Server<AclRequest>, n: usize) -> Vec<AclRequest> {
        for _ in 0..100 {
            let seen = acld.take_seen();
            if !seen.is_empty() {
                return seen;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("no push #{n}");
    }

    /// Against a fake `nos-acld` behind a fake broker: the snapshot is
    /// pushed on connect, again after `nos-acld` drops the connection, and
    /// an empty one on shutdown; `show` reads the rows back.
    #[tokio::test]
    async fn pushes_on_connect_after_a_drop_and_clears_on_shutdown() {
        let tmp = tempfile::tempdir().unwrap();
        let acld_path = tmp.path().join("acl.sock");
        let rows = vec![FlowspecRuleStatus {
            instance: "b1".into(),
            table: None,
            flow: "f".into(),
            actions: vec![],
            unsupported: None,
            packets: 1,
            bytes: 2,
        }];
        let shown = rows.clone();
        let acld = serve(&acld_path, "acld", "", move |req: &AclRequest| match req {
            AclRequest::PushFlowspec(_) | AclRequest::ChangeFlowspec(_) => {
                Reply::One(AclEvent::Ack)
            }
            AclRequest::ShowFlowspec => Reply::One(AclEvent::Flowspec(shown.clone())),
            AclRequest::Show { .. }
            | AclRequest::ClearCounters { .. }
            | AclRequest::ShowStorm
            | AclRequest::ShowMirror => Reply::Close,
        });
        let watchdog = FakeWatchdog::new(&tmp.path().join("wd.sock"));
        assert_eq!(show(watchdog.path()).await, None);
        watchdog.set(ServiceRef::Acl, acld_path.clone());
        assert_eq!(show(watchdog.path()).await, Some(rows));
        acld.take_seen();

        let sessions = SessionManager::new("b1".into());
        let (tx, rx) = watch::channel(false);
        let task = spawn(watchdog.path().to_path_buf(), sessions, rx);
        let first = pushes(&acld, 1).await;
        assert!(
            matches!(&first[..], [AclRequest::PushFlowspec(s)] if s.instance == "b1" && s.rules.is_empty()),
            "{first:?}"
        );
        acld.close_connections();
        assert_eq!(pushes(&acld, 2).await.len(), 1);
        tx.send(true).unwrap();
        task.await.unwrap();
        assert!(matches!(
            &acld.take_seen()[..],
            [AclRequest::PushFlowspec(s)] if s.rules.is_empty() && s.devices.is_empty()
        ));
    }

    /// A VRF whose `vpn` is removed is pushed empty once; an unchanged set
    /// is not pushed again (#1086).
    #[tokio::test]
    async fn a_table_that_left_the_vrf_set_is_cleared_once() {
        use crate::vpn::{Vrf, VrfSet};
        let tmp = tempfile::tempdir().unwrap();
        let acld_path = tmp.path().join("acl.sock");
        let acld = serve(&acld_path, "acld", "", |req: &AclRequest| match req {
            AclRequest::PushFlowspec(_) => Reply::One(AclEvent::Ack),
            _ => Reply::Close,
        });
        let watchdog = FakeWatchdog::new(&tmp.path().join("wd.sock"));
        watchdog.set(ServiceRef::Acl, acld_path);
        let sessions = SessionManager::new("b1".into());
        let red = Vrf {
            table: "red".into(),
            rd: [0; 8],
            import: vec![],
            export: vec![],
            soo: None,
            redistribute: false,
        };
        sessions.set_vpn_vrfs(VrfSet(vec![red])).await;
        let (tx, rx) = watch::channel(false);
        let task = spawn(watchdog.path().to_path_buf(), sessions.clone(), rx);
        let tables = |seen: &[AclRequest]| -> Vec<Option<String>> {
            seen.iter()
                .filter_map(|r| match r {
                    AclRequest::PushFlowspec(s) => Some(s.table.clone()),
                    _ => None,
                })
                .collect()
        };
        let mut seen = Vec::new();
        for _ in 0..100 {
            seen.extend(acld.take_seen());
            if seen.len() >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(tables(&seen), [None, Some("red".to_string())]);
        sessions.set_vpn_vrfs(VrfSet::default()).await;
        let mut seen = Vec::new();
        for _ in 0..100 {
            seen.extend(acld.take_seen());
            if !seen.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            matches!(&seen[..], [AclRequest::PushFlowspec(s)] if s.table.as_deref() == Some("red") && s.rules.is_empty()),
            "{seen:?}"
        );
        // Nothing more: red is forgotten, unicast is unchanged.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(acld.take_seen().is_empty());
        tx.send(true).unwrap();
        task.await.unwrap();
    }
}
