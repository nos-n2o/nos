//! Policy-based routing (#1790): an ACL permit rule with `next-hop` and/or
//! `routing-table` gets a tc `skbedit mark` (one byte, `MARK_MASK`, one slot
//! per distinct target across every ACL), and this module keeps, per slot,
//! one `ip rule fwmark <slot << 16>/0x00ff0000 lookup <table>` at pref
//! `RULE_PREF + slot` (before the l3mdev rule at 1000) and, for a next hop,
//! `default via <nh> dev <egress> onlink` in a private table
//! `TABLE_BASE + slot`. A target that does not resolve (next hop on no
//! connected subnet, table without a kernel id) installs nothing: its packets
//! are only counted and follow normal routing. Everything but the kernel I/O
//! (`driver::linux::PbrKernel`) is pure and unit-tested.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use nos_proto::schema::{Acl, Config};
use nos_proto::{RibEvent, RibRequest, ServiceRef};
use tokio::sync::watch;
use tracing::{info, warn};

use nos_proto::evpn_id::{parse_rt_any, RtAny};

use crate::flowspec::{Redirect, Redirects};
use crate::plan::Plan;

/// The mark byte PBR owns (`nos-fdbd` owns the top byte, #1790).
pub const MARK_MASK: u32 = 0x00FF_0000;
/// `ip rule` pref of slot `s` is `RULE_PREF + s` (501..=755).
pub const RULE_PREF: u32 = 500;
/// The private table of next-hop slot `s` is `TABLE_BASE + s`, clear of
/// `nos-ribd`'s ids (100-252).
pub const TABLE_BASE: u32 = 20_000;
/// How often unresolved targets are tried again (and the kernel re-converged).
const TICK: Duration = Duration::from_secs(5);

/// One PBR target: a next hop, a routing table, or a next hop named with a
/// table (resolved like a plain next hop).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Target {
    pub next_hop: Option<IpAddr>,
    pub table: Option<String>,
}

/// First slot of the flowspec redirect range (192..=255, #1984); the ACLs
/// own 1..=191.
pub const FLOWSPEC_FIRST_SLOT: u8 = 192;

/// Every target of `cfg`'s ACLs with its slot (1..=191), sorted, so a slot
/// is stable while the set is; the commit refuses more than 191. Then one
/// slot (192..=255) per routing table with `vpn` import route-targets, by
/// name, the target of a flowspec redirect (always listed, so a pushed rule
/// never moves a slot); an ACL that already targets that table keeps its
/// slot (same mark, same `ip rule`).
pub fn slots(cfg: &Config) -> BTreeMap<Target, u8> {
    let mut targets: Vec<Target> = cfg
        .acls
        .iter()
        .flat_map(|a| &a.rules)
        .filter(|r| r.is_pbr())
        .map(|r| Target {
            next_hop: r.next_hop,
            table: r.routing_table.clone(),
        })
        .collect();
    targets.sort();
    targets.dedup();
    let mut out: BTreeMap<Target, u8> = targets.into_iter().zip(1..FLOWSPEC_FIRST_SLOT).collect();
    let mut vrfs: Vec<&str> = cfg
        .routing_tables
        .iter()
        .filter(|t| !t.vpn.route_targets_import.is_empty())
        .map(|t| t.name.as_str())
        .collect();
    vrfs.sort_unstable();
    for (name, slot) in vrfs.into_iter().zip(FLOWSPEC_FIRST_SLOT..=u8::MAX) {
        out.entry(Target {
            next_hop: None,
            table: Some(name.into()),
        })
        .or_insert(slot);
    }
    out
}

/// Per imported Route Target, the VRF a flowspec redirect to it goes to.
/// Several VRFs import it: the lowest RD, then the lowest name (RFC 8955
/// section 7.4 leaves it a local matter). A VRF without a slot is skipped.
pub fn flow_redirects(cfg: &Config, slots: &BTreeMap<Target, u8>) -> Redirects {
    let mut best: BTreeMap<RtAny, ([u8; 8], &str)> = BTreeMap::new();
    for t in &cfg.routing_tables {
        let rd = t
            .vpn
            .rd
            .as_deref()
            .and_then(nos_proto::evpn_id::parse_rd)
            .unwrap_or([0xff; 8]);
        for rt in t
            .vpn
            .route_targets_import
            .iter()
            .filter_map(|r| parse_rt_any(r))
        {
            let cand = (rd, t.name.as_str());
            let e = best.entry(rt).or_insert(cand);
            if cand < *e {
                *e = cand;
            }
        }
    }
    best.into_iter()
        .filter_map(|(rt, (_, name))| {
            let target = Target {
                next_hop: None,
                table: Some(name.into()),
            };
            let slot = *slots.get(&target)?;
            Some((
                rt,
                Redirect {
                    table: name.into(),
                    mark: mark(slot),
                },
            ))
        })
        .collect()
}

/// The mark of `slot`.
pub fn mark(slot: u8) -> u32 {
    u32::from(slot) << 16
}

/// Rule index -> mark for `acl`'s PBR rules.
pub fn rule_marks(acl: &Acl, slots: &BTreeMap<Target, u8>) -> BTreeMap<u32, u32> {
    (0u32..)
        .zip(&acl.rules)
        .filter_map(|(i, r)| {
            let t = Target {
                next_hop: r.next_hop,
                table: r.routing_table.clone(),
            };
            Some((i, mark(*slots.get(&t)?)))
        })
        .collect()
}

/// One `ip rule` PBR owns.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KernelRule {
    pub v6: bool,
    pub pref: u32,
    pub mark: u32,
    pub table: u32,
}

/// One private-table default route PBR owns.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KernelRoute {
    pub table: u32,
    pub gateway: IpAddr,
    pub oif: u32,
}

/// What the kernel must hold.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Desired {
    pub rules: Vec<KernelRule>,
    pub routes: Vec<KernelRoute>,
}

/// Why a target installs nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pending {
    /// The next hop is on no connected subnet.
    Unreachable,
    /// The routing table has no kernel table (yet).
    NoTable,
}

/// The rules and routes `slots` need, given how next hops (`egress`: the
/// ifindex of the connected subnet holding it) and tables (`table_id`)
/// resolve; plus the targets that install nothing.
pub fn desired(
    slots: &BTreeMap<Target, u8>,
    egress: impl Fn(IpAddr) -> Option<u32>,
    table_id: impl Fn(&str) -> Option<u32>,
) -> (Desired, Vec<(Target, Pending)>) {
    let mut d = Desired::default();
    let mut pending = Vec::new();
    for (t, &slot) in slots {
        let (pref, mark) = (RULE_PREF + u32::from(slot), mark(slot));
        match (t.next_hop, &t.table) {
            (Some(nh), _) => {
                let Some(oif) = egress(nh) else {
                    pending.push((t.clone(), Pending::Unreachable));
                    continue;
                };
                let table = TABLE_BASE + u32::from(slot);
                d.routes.push(KernelRoute {
                    table,
                    gateway: nh,
                    oif,
                });
                d.rules.push(KernelRule {
                    v6: nh.is_ipv6(),
                    pref,
                    mark,
                    table,
                });
            }
            (None, Some(name)) => {
                let Some(table) = table_id(name) else {
                    pending.push((t.clone(), Pending::NoTable));
                    continue;
                };
                for v6 in [false, true] {
                    d.rules.push(KernelRule {
                        v6,
                        pref,
                        mark,
                        table,
                    });
                }
            }
            (None, None) => {}
        }
    }
    (d, pending)
}

/// The log line of a newly pending target.
fn log_pending(acl_rules: &[(String, String)], t: &Target, why: &Pending) {
    let reason = match why {
        Pending::Unreachable => "unreachable",
        Pending::NoTable => "no table",
    };
    for (acl, rule) in acl_rules {
        warn!(acl = %acl, rule = %rule, next_hop = ?t.next_hop, routing_table = ?t.table, reason, evt = "pbr-pending", "pbr pending");
    }
}

/// `(acl, rule)` names per target, for the log lines.
fn names(cfg_acls: &[Acl]) -> HashMap<Target, Vec<(String, String)>> {
    let mut out: HashMap<Target, Vec<(String, String)>> = HashMap::new();
    for a in cfg_acls {
        for r in a.rules.iter().filter(|r| r.is_pbr()) {
            out.entry(Target {
                next_hop: r.next_hop,
                table: r.routing_table.clone(),
            })
            .or_default()
            .push((a.name.clone(), r.name.clone()));
        }
    }
    out
}

/// Keeps the kernel in line with the plan's PBR targets: on every plan and
/// every `TICK` (a next hop that becomes reachable, a table created later).
/// Linux driver only.
pub async fn run(
    watchdog_socket: PathBuf,
    mut plan_rx: watch::Receiver<Option<Plan>>,
    mut shutdown: watch::Receiver<bool>,
) {
    let kernel = match crate::driver::PbrKernel::new() {
        Ok(k) => k,
        Err(e) => {
            warn!(error = %e, "no rtnetlink, policy-based routing off");
            return;
        }
    };
    let mut last_pending: Vec<(Target, Pending)> = Vec::new();
    let mut last: Option<Desired> = None;
    loop {
        let plan = plan_rx.borrow_and_update().clone();
        if let Some(plan) = plan {
            let mut ids: HashMap<String, Option<u32>> = HashMap::new();
            for name in plan.pbr.keys().filter_map(|t| t.table.as_ref()) {
                ids.insert(name.clone(), table_id(&watchdog_socket, name).await);
            }
            let addrs = kernel.addresses().await.unwrap_or_default();
            let (d, pending) = desired(
                &plan.pbr,
                |nh| egress(&addrs, nh),
                |t| ids.get(t).copied().flatten(),
            );
            let names = names(&plan.pbr_acls);
            for (t, why) in pending.iter().filter(|p| !last_pending.contains(p)) {
                log_pending(names.get(t).map_or(&[][..], Vec::as_slice), t, why);
            }
            last_pending = pending;
            match kernel.sync(&d).await {
                Ok(()) => {
                    if last.as_ref() != Some(&d) {
                        info!(
                            rules = d.rules.len(),
                            routes = d.routes.len(),
                            pending = last_pending.len(),
                            evt = "pbr-installed",
                            "pbr installed"
                        );
                        last = Some(d);
                    }
                }
                Err(e) => warn!(error = %e, "pbr sync failed, retrying"),
            }
        }
        tokio::select! {
            r = plan_rx.changed() => if r.is_err() { return },
            () = tokio::time::sleep(TICK) => {}
            _ = shutdown.changed() => return,
        }
    }
}

/// The ifindex of the connected subnet holding `nh` (the longest), among
/// `addrs` (ifindex, address/prefix); never `nh` itself (a local address).
pub fn egress(addrs: &[(u32, ipnet::IpNet)], nh: IpAddr) -> Option<u32> {
    addrs
        .iter()
        .filter(|(_, net)| net.contains(&nh) && net.addr() != nh)
        .max_by_key(|(_, net)| net.prefix_len())
        .map(|(i, _)| *i)
}

/// `GetTableId` of `table`'s `nos-ribd` (the `nos-interfaced` pattern).
async fn table_id(watchdog_socket: &std::path::Path, table: &str) -> Option<u32> {
    let socket =
        nos_daemon::watchdog::resolve_once(watchdog_socket, &ServiceRef::RibTable(table.into()))
            .await?;
    match nos_daemon::ipc::one_shot::<RibRequest, RibEvent>(
        &socket,
        nos_proto::Role::Ribd,
        RibRequest::GetTableId,
    )
    .await
    {
        Some(RibEvent::TableId(id)) => id,
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use nos_proto::schema::{AclAction, AclRule};

    use super::*;

    fn rule(name: &str, nh: Option<&str>, table: Option<&str>) -> AclRule {
        AclRule {
            name: name.into(),
            action: AclAction::Permit,
            next_hop: nh.map(|s| s.parse().unwrap()),
            routing_table: table.map(String::from),
            ..Default::default()
        }
    }

    fn cfg() -> Config {
        Config {
            acls: vec![
                Acl {
                    name: "b".into(),
                    rules: vec![
                        rule("x", Some("10.0.0.9"), None),
                        rule("plain", None, None),
                        rule("y", None, Some("red")),
                    ],
                    ..Default::default()
                },
                Acl {
                    name: "a".into(),
                    rules: vec![
                        rule("z", Some("10.0.0.9"), None),
                        rule("v6", Some("2001:db8::9"), None),
                    ],
                    ..Default::default()
                },
            ],
            ..Default::default()
        }
    }

    /// The task against the real (unprivileged) rtnetlink: nothing
    /// resolves here (no such next hop subnet, no watchdog), so both targets
    /// are pending and the kernel is only read; it stops on shutdown.
    #[tokio::test]
    async fn the_task_reports_unresolved_targets_and_stops() {
        let mut c = cfg();
        c.acls[0].rules[0].next_hop = Some("198.51.100.77".parse().unwrap());
        let plan = Plan {
            pbr: slots(&c),
            pbr_acls: c.acls.clone(),
            ..Default::default()
        };
        let (_plan_tx, plan_rx) = watch::channel(Some(plan));
        let (stop_tx, stop) = watch::channel(false);
        let task = tokio::spawn(run(
            PathBuf::from("/nonexistent/watchdog.sock"),
            plan_rx,
            stop,
        ));
        tokio::time::sleep(Duration::from_millis(300)).await;
        stop_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .unwrap()
            .unwrap();
    }

    #[test]
    fn slots_are_sorted_shared_and_marked() {
        let s = slots(&cfg());
        assert_eq!(s.len(), 3);
        assert_eq!(s.values().copied().collect::<Vec<_>>(), [1, 2, 3]);
        let c = cfg();
        let marks = rule_marks(&c.acls[0], &s);
        let nh = s[&Target {
            next_hop: Some("10.0.0.9".parse().unwrap()),
            table: None,
        }];
        assert_eq!(marks[&0], mark(nh));
        assert!(!marks.contains_key(&1));
        assert_eq!(rule_marks(&c.acls[1], &s)[&0], mark(nh));
        assert_eq!(mark(3), 0x0003_0000);
        assert_eq!(mark(255) & !MARK_MASK, 0);
    }

    fn vrf(name: &str, rd: &str, rts: &[&str]) -> nos_proto::schema::RoutingTable {
        nos_proto::schema::RoutingTable {
            name: name.into(),
            vpn: nos_proto::schema::RoutingTableVpn {
                rd: Some(rd.into()),
                route_targets_import: rts.iter().map(|s| (*s).to_string()).collect(),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    fn vrf_cfg() -> Config {
        let mut c = cfg();
        c.routing_tables = vec![
            vrf("vrf-b", "65000:2", &["65000:7"]),
            vrf("vrf-a", "65000:3", &["65000:7", "65000:8"]),
            vrf("vrf-c", "65000:1", &["[2001:db8::1]:7"]),
            vrf("plain", "65000:9", &[]),
        ];
        c
    }

    #[test]
    fn flowspec_slots_follow_the_config_by_name_above_the_acl_range() {
        let c = vrf_cfg();
        let s = slots(&c);
        let at = |n: &str| {
            s[&Target {
                next_hop: None,
                table: Some(n.into()),
            }]
        };
        // ACL targets keep 1..=3; the VRFs with imports take 192.. by name.
        assert_eq!(s.len(), 6);
        assert_eq!(
            (at("vrf-a"), at("vrf-b"), at("vrf-c")),
            (
                FLOWSPEC_FIRST_SLOT,
                FLOWSPEC_FIRST_SLOT + 1,
                FLOWSPEC_FIRST_SLOT + 2
            )
        );
        // An ACL targeting a VRF keeps its own slot (same mark, same rule).
        let mut c = vrf_cfg();
        c.acls[0].rules[2].routing_table = Some("vrf-b".into());
        let s = slots(&c);
        assert_eq!(s.len(), 5);
        assert!(
            s[&Target {
                next_hop: None,
                table: Some("vrf-b".into())
            }] < FLOWSPEC_FIRST_SLOT
        );
    }

    #[test]
    fn a_redirect_goes_to_the_lowest_rd_then_name() {
        let mut c = vrf_cfg();
        let r = flow_redirects(&c, &slots(&c));
        let key = |t: &str| parse_rt_any(t).unwrap();
        // vrf-b (RD 65000:2) beats vrf-a (65000:3) for 65000:7.
        assert_eq!(r[&key("65000:7")].table, "vrf-b");
        assert_eq!(r[&key("65000:7")].mark, mark(FLOWSPEC_FIRST_SLOT + 1));
        assert_eq!(r[&key("65000:8")].table, "vrf-a");
        assert_eq!(r[&key("[2001:db8::1]:7")].table, "vrf-c");
        assert!(!r.contains_key(&key("65000:9")));
        // Same RD: the lowest name.
        c.routing_tables[0].vpn.rd = Some("65000:3".into());
        let r = flow_redirects(&c, &slots(&c));
        assert_eq!(r[&key("65000:7")].table, "vrf-a");
    }

    #[test]
    fn desired_installs_what_resolves_and_reports_the_rest() {
        let s = slots(&cfg());
        let addrs: Vec<(u32, ipnet::IpNet)> = vec![
            (7, "10.0.0.1/24".parse().unwrap()),
            (8, "10.0.0.1/28".parse().unwrap()),
        ];
        let (d, pending) = desired(&s, |nh| egress(&addrs, nh), |t| (t == "red").then_some(101));
        // 10.0.0.9: the /28 is the longest; the v6 one is unreachable.
        assert_eq!(d.routes.len(), 1);
        assert_eq!(d.routes[0].oif, 8);
        assert!(d.routes[0].table > TABLE_BASE);
        // One v4 rule for the next hop, a v4 and a v6 rule for the table.
        assert_eq!(d.rules.len(), 3);
        assert_eq!(d.rules.iter().filter(|r| r.table == 101).count(), 2);
        assert!(d
            .rules
            .iter()
            .all(|r| r.pref > RULE_PREF && r.pref <= RULE_PREF + 255));
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].1, Pending::Unreachable);
        // No table id: pending, nothing installed for it.
        let (d, pending) = desired(&s, |_| None, |_| None);
        assert_eq!(d, Desired::default());
        assert_eq!(pending.len(), 3);
        assert!(pending.iter().any(|p| p.1 == Pending::NoTable));
        // A local address is not a next hop's subnet.
        assert_eq!(egress(&addrs, "10.0.0.1".parse().unwrap()), None);
        let n = names(&cfg().acls);
        assert_eq!(n.values().map(Vec::len).sum::<usize>(), 4);
    }
}
