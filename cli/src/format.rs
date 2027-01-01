use std::fmt::Write as _;
use std::net::Ipv4Addr;

use jiff::{tz::TimeZone, Timestamp};
use nos_proto::{
    Config, ConfigDiff, DiffStatus, EvpnRouteSummary, FieldDiff, FlowspecRouteSummary,
    InterfaceAddress, InterfaceStatus, LacpMuxState, LacpRate, LacpReceiveState, LinkOper,
    LogEntry, LogLevel, LsaSummary, Ospfv3LsaSummary, PortAggregateLacpSummary,
    PortAggregateStatus, PrefixRoutes, RouteSourceKind, SectionDiff, SubinterfaceStatus,
    TransactionSnapshot,
};

use nos_proto::cli::render;

use crate::session::Path;

use std::borrow::Cow;

use crate::table::{human_duration, table, Col};

/// One STP port row (the three port types share these fields) plus its flags.
macro_rules! stp_row {
    ($p:expr, $flags:expr) => {{
        let p = $p;
        (
            vec![
                p.name.clone(),
                p.role.as_str().to_string(),
                p.state.as_str().to_string(),
                p.cost.to_string(),
                p.priority.to_string(),
                if p.designated_bridge.is_empty() {
                    "-".to_string()
                } else {
                    format!("{} {}", p.designated_bridge, p.designated_port)
                },
            ],
            $flags,
        )
    }};
}

fn aggregate_mode_word(m: nos_proto::PortAggregateMode) -> &'static str {
    match m {
        nos_proto::PortAggregateMode::Xor => "xor",
        nos_proto::PortAggregateMode::Lacp => "lacp",
    }
}

fn bmp_state_word(s: nos_proto::BmpStationState) -> &'static str {
    match s {
        nos_proto::BmpStationState::Connecting => "connecting",
        nos_proto::BmpStationState::Connected => "connected",
        nos_proto::BmpStationState::Backoff => "backoff",
    }
}

fn bmp_monitor_word(m: nos_proto::BmpMonitor) -> &'static str {
    match m {
        nos_proto::BmpMonitor::PostPolicy => "post-policy",
        nos_proto::BmpMonitor::PrePolicy => "pre-policy",
        nos_proto::BmpMonitor::Both => "both",
    }
}

/// Escape a daemon-supplied string for the terminal (#1365): every control
/// char (C0 incl. ESC, DEL, C1) except `\n` and `\t`, and the bidi/zero-width
/// format chars that reorder or hide text, becomes a visible `\xNN` /
/// `\u{NNNN}`. Borrows when already clean. A literal `\x1b` sent by a peer is
/// indistinguishable from an escaped ESC (accepted, display-only).
pub fn sanitize(s: &str) -> Cow<'_, str> {
    escape(s, false)
}

/// `sanitize` for a value inside a one-record-per-line renderer: `\n` is
/// escaped too, so a multi-line value cannot forge a row.
pub fn sanitize_line(s: &str) -> Cow<'_, str> {
    escape(s, true)
}

/// `<label> is not running` (stderr), the one text of the convention (#1414).
/// `label` is untrusted (instance/table names come from config).
pub fn not_running(label: &str) -> String {
    format!("{} is not running", sanitize_line(label))
}

/// `<kind> '<name>' not found` (stderr).
pub fn not_found(kind: &str, name: &str) -> String {
    format!("{kind} '{}' not found", sanitize_line(name))
}

/// The empty-state text (stdout): `no <what>`, or `<scope>: no <what>`.
pub fn none(scope: Option<&str>, what: &str) -> String {
    match scope {
        Some(s) => format!("{}: no {what}", sanitize_line(s)),
        None => format!("no {what}"),
    }
}

fn needs_escape(c: char, line: bool) -> bool {
    match c {
        '\t' => false,
        '\n' => line,
        _ => {
            c.is_control()
                || matches!(c, '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
        }
    }
}

fn escape(s: &str, line: bool) -> Cow<'_, str> {
    if !s.chars().any(|c| needs_escape(c, line)) {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        if !needs_escape(c, line) {
            out.push(c);
        } else if c == '\n' {
            out.push_str("\\n");
        } else if (c as u32) <= 0xFF {
            let _ = write!(out, "\\x{:02x}", c as u32);
        } else {
            let _ = write!(out, "\\u{{{:x}}}", c as u32);
        }
    }
    Cow::Owned(out)
}

fn format_address(addr: &InterfaceAddress) -> String {
    match &addr.label {
        Some(label) => format!("{} (label {})", addr.address, sanitize_line(label)),
        None => addr.address.to_string(),
    }
}

/// Render one subinterface's daemon-reported status — the wire twin of
/// `render_subinterface`.
pub fn render_subinterface_status(status: &SubinterfaceStatus) -> String {
    sanitize(&render_subinterface_status_raw(status)).into_owned()
}

fn render_subinterface_status_raw(status: &SubinterfaceStatus) -> String {
    let addresses = if status.addresses.is_empty() {
        "none".to_string()
    } else {
        status
            .addresses
            .iter()
            .map(format_address)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let routing_table = sanitize_line(status.routing_table.as_deref().unwrap_or("unset"));
    format!(
        "subinterface {}: address [{addresses}], routing-table {routing_table}, mtu {}",
        status.tag, status.mtu
    )
}

/// `show interface <name>`: a hand-written link-state header, then the view
/// engine's detail block of the status.
pub fn render_interface_detail(status: &InterfaceStatus) -> String {
    sanitize(&render_interface_detail_raw(status)).into_owned()
}

/// Bare `show interface`: the detail of every interface, blank-line separated.
pub fn render_interface_details(statuses: &[InterfaceStatus]) -> String {
    if statuses.is_empty() {
        return none(None, "interfaces");
    }
    let all = statuses
        .iter()
        .map(render_interface_detail)
        .collect::<Vec<_>>()
        .join("\n\n");
    sanitize(&all).into_owned()
}

/// `eth0 is up, oper up (last change 2d03h ago)`; `-` when unobserved.
fn interface_header(name: &str, link: Option<&LinkOper>) -> String {
    let name = sanitize_line(name);
    let Some(l) = link else {
        return format!("{name} is -, oper -");
    };
    let admin = if l.down_reason.as_deref() == Some("absent") {
        "absent"
    } else if l.admin_up {
        "up"
    } else {
        "administratively down"
    };
    let oper = if l.oper_up { "up" } else { "down" };
    let mut notes = Vec::new();
    if let Some(r) = &l.down_reason {
        notes.push(sanitize_line(r).into_owned());
    }
    if let Some(secs) = l.last_change_secs {
        notes.push(format!("last change {} ago", human_duration(secs)));
    }
    if notes.is_empty() {
        format!("{name} is {admin}, oper {oper}")
    } else {
        format!("{name} is {admin}, oper {oper} ({})", notes.join(", "))
    }
}

fn address_strings(v: &serde_json::Value) -> serde_json::Value {
    let list: Vec<InterfaceAddress> = serde_json::from_value(v.clone()).unwrap_or_default();
    if list.is_empty() {
        return serde_json::Value::Null;
    }
    list.iter().map(format_address).collect()
}

fn render_interface_detail_raw(status: &InterfaceStatus) -> String {
    let mut value = crate::view::to_value(status);
    // The engine prints an array of objects as JSON: hand it display strings.
    let mut link_local = value["link_local_address"].clone();
    value["addresses"] = address_strings(&value["addresses"]);
    if let Some(subs) = value["subinterfaces"].as_array_mut() {
        for sub in subs {
            if link_local.is_null() {
                link_local = sub["link_local_address"].clone();
            }
            sub["addresses"] = address_strings(&sub["addresses"]);
        }
    }
    value["link_local_address"] = link_local;
    let head = interface_header(&status.name, status.link.as_ref());
    match nos_proto::view::view_of::<InterfaceStatus>() {
        Some(node) => format!("{head}\n{}", crate::view::render_detail(node, &value)),
        None => head,
    }
}

fn brief_row(
    name: String,
    link: Option<&LinkOper>,
    speed_mbps: Option<u32>,
    mtu: u32,
    vrf: Option<&str>,
    member: Option<&str>,
    addresses: &[InterfaceAddress],
) -> Vec<String> {
    let (admin, oper) = match link {
        None => ("-".to_string(), "-".to_string()),
        Some(l) => {
            let oper = if l.oper_up { "up" } else { "down" };
            (
                (if l.admin_up { "up" } else { "down" }).to_string(),
                match &l.down_reason {
                    Some(r) => format!("{oper} ({r})"),
                    None => oper.to_string(),
                },
            )
        }
    };
    let dash = |s: Option<&str>| s.map_or("-".to_string(), str::to_string);
    vec![
        name,
        admin,
        oper,
        speed_mbps.map_or("-".to_string(), |n| format!("{n} Mb/s")),
        mtu.to_string(),
        dash(vrf),
        dash(member),
        if addresses.is_empty() {
            "-".to_string()
        } else {
            addresses
                .iter()
                .map(format_address)
                .collect::<Vec<_>>()
                .join(", ")
        },
    ]
}

/// Rows of one device: the device itself (merged with its untagged tag-0
/// sub-link, which carries the L3 config of the same kernel device), then one
/// row per tagged subinterface as `<name>.<tag>`.
fn brief_rows(
    name: &str,
    link: Option<&LinkOper>,
    speed_mbps: Option<u32>,
    mtu: u32,
    flat: (Option<&str>, &[InterfaceAddress]),
    member: Option<&str>,
    subs: &[SubinterfaceStatus],
) -> Vec<Vec<String>> {
    let tag0 = subs.iter().find(|s| s.tag == 0);
    let mut addresses = flat.1.to_vec();
    if let Some(t) = tag0 {
        addresses.extend(t.addresses.iter().cloned());
    }
    let vrf = flat
        .0
        .or_else(|| tag0.and_then(|t| t.routing_table.as_deref()));
    let mut rows = vec![brief_row(
        name.to_string(),
        link,
        speed_mbps,
        mtu,
        vrf,
        member,
        &addresses,
    )];
    for s in subs.iter().filter(|s| s.tag != 0) {
        rows.push(brief_row(
            format!("{name}.{}", s.tag),
            s.link.as_ref(),
            None,
            s.mtu,
            s.routing_table.as_deref(),
            None,
            &s.addresses,
        ));
    }
    rows
}

/// `show multicast-snooping` (#1577): per domain a header (bridge, router
/// ports) and one row per group and port. Every kernel name is untrusted.
pub fn render_mdb(views: &[nos_proto::MdbView]) -> String {
    let mut blocks = Vec::new();
    for v in views {
        let name = sanitize(&v.domain);
        if !v.snooping {
            blocks.push(format!("domain {name}: multicast snooping is off"));
            continue;
        }
        let mut head = format!("domain {name}");
        if let Some(b) = &v.bridge {
            let _ = write!(head, " (bridge {})", sanitize(b));
        }
        if !v.router_ports.is_empty() {
            let ports: Vec<_> = v.router_ports.iter().map(|p| sanitize(p)).collect();
            let _ = write!(head, "\nrouter ports: {}", ports.join(", "));
        }
        let mut rows = Vec::new();
        for g in &v.groups {
            for p in &g.ports {
                let mode = p.mode.map_or("-", |m| match m {
                    nos_proto::MdbMode::Include => "include",
                    nos_proto::MdbMode::Exclude => "exclude",
                });
                let sources = if p.sources.is_empty() {
                    "-".to_string()
                } else {
                    p.sources
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                };
                rows.push(vec![
                    g.group.to_string(),
                    g.vid.map_or("-".to_string(), |v| v.to_string()),
                    p.port.clone(),
                    mode.to_string(),
                    sources,
                    if p.permanent {
                        "permanent".to_string()
                    } else {
                        p.expires_secs
                            .map_or("-".to_string(), |s| human_duration(u64::from(s)))
                    },
                ]);
            }
        }
        if rows.is_empty() {
            blocks.push(format!("{head}\nno multicast groups"));
        } else {
            let cols = [
                Col::left("Group"),
                Col::right("Vlan"),
                Col::left("Port"),
                Col::left("Mode"),
                Col::left("Sources"),
                Col::left("Expires"),
            ];
            let mut t = format!("{head}\n{}", table(&cols, &rows));
            if v.truncated {
                t.push_str("\n(truncated)");
            }
            blocks.push(t);
        }
    }
    blocks.join("\n\n")
}

/// `show interface brief`: one table of every interface, tagged
/// subinterface and port aggregate.
pub fn render_interface_brief(
    interfaces: &[InterfaceStatus],
    aggregates: &[PortAggregateStatus],
) -> String {
    let mut rows = Vec::new();
    for i in interfaces {
        rows.extend(brief_rows(
            &i.name,
            i.link.as_ref(),
            i.speed_mbps,
            i.mtu,
            (i.routing_table.as_deref(), &i.addresses),
            i.port_aggregate.as_deref(),
            &i.subinterfaces,
        ));
    }
    for a in aggregates {
        rows.extend(brief_rows(
            &a.name,
            a.link.as_ref(),
            a.speed_mbps,
            a.mtu,
            (None, &[]),
            None,
            &a.subinterfaces,
        ));
    }
    if rows.is_empty() {
        return none(None, "interfaces");
    }
    let cols = [
        Col::left("Interface"),
        Col::left("Admin"),
        Col::left("Oper"),
        Col::right("Speed"),
        Col::right("MTU"),
        Col::left("VRF"),
        Col::left("Member"),
        Col::left("Addresses"),
    ];
    sanitize(&table(&cols, &rows)).into_owned()
}

/// Render one port aggregate's daemon-reported status — the `PortAggregate`
/// counterpart of `render_interface_detail`.
pub fn render_port_aggregate_status(status: &PortAggregateStatus) -> String {
    sanitize(&render_port_aggregate_status_raw(status)).into_owned()
}

fn render_port_aggregate_status_raw(status: &PortAggregateStatus) -> String {
    let switching_profile = status.switching_profile.as_deref().unwrap_or("unset");
    let mut lines = vec![format!(
        "port-aggregate {}: mode {}, switching-profile {}, mtu {}",
        sanitize_line(&status.name),
        aggregate_mode_word(status.mode),
        sanitize_line(switching_profile),
        status.mtu
    )];
    if let Some(b) = &status.bond_name {
        lines.push(format!("  Device: {}", sanitize_line(b)));
    }
    if let Some(n) = status.speed_mbps {
        lines.push(format!("  Speed: {}", human_speed(n)));
    }
    if let Some(a) = status.link_local_address {
        lines.push(format!("  Link-local: {a}"));
    }
    if status.err_disabled {
        lines.push("  Err-disabled: yes".to_string());
    }
    if let Some(esi) = &status.derived_esi {
        lines.push(format!("  Derived-ESI: {}", sanitize_line(esi)));
    }
    for sub in &status.subinterfaces {
        lines.push(format!("  {}", render_subinterface_status(sub)));
    }
    if !status.steering.is_empty() {
        let rows: Vec<Vec<String>> = status
            .steering
            .iter()
            .map(|s| {
                vec![
                    s.member.clone(),
                    crate::table::human_count(s.conversations.into()),
                    crate::table::human_count(s.redirected_packets),
                    crate::table::human_count(s.dropped_packets),
                ]
            })
            .collect();
        let cols = [
            Col::left("Member"),
            Col::right("Conversations"),
            Col::right("Redirected"),
            Col::right("Dropped"),
        ];
        lines.push("  Steering:".to_string());
        lines.extend(table(&cols, &rows).lines().map(|l| format!("    {l}")));
    }
    lines.join("\n")
}

/// `show aaa users`: one row per external user (#1413).
pub fn render_aaa_users(users: &[(String, u32)]) -> String {
    let rows: Vec<Vec<String>> = users
        .iter()
        .map(|(n, uid)| vec![n.clone(), uid.to_string()])
        .collect();
    sanitize(&table(&[Col::left("User"), Col::right("Uid")], &rows)).into_owned()
}

/// Render every port aggregate's daemon-reported status, one per line — used
/// for both `show port-aggregate` (many entries) and `show port-aggregate
/// <name>` (one).
pub fn render_port_aggregate_statuses(statuses: &[PortAggregateStatus]) -> String {
    sanitize(&render_port_aggregate_statuses_raw(statuses)).into_owned()
}

fn render_port_aggregate_statuses_raw(statuses: &[PortAggregateStatus]) -> String {
    if statuses.is_empty() {
        return none(None, "port aggregates");
    }
    statuses
        .iter()
        .map(render_port_aggregate_status)
        .collect::<Vec<_>>()
        .join("\n")
}

/// `10 Gb/s` for whole gigabits, else `Mb/s`.
fn human_speed(mbps: u32) -> String {
    if mbps >= 1000 && mbps.is_multiple_of(1000) {
        format!("{} Gb/s", mbps / 1000)
    } else {
        format!("{mbps} Mb/s")
    }
}

fn format_mac(mac: [u8; 6]) -> String {
    mac.map(|b| format!("{b:02x}")).join(":")
}

/// Render `nos-lldpd`'s neighbor table, for `show lldp neighbors`.
pub fn render_lldp_neighbors(neighbors: &[nos_proto::LldpNeighbor]) -> String {
    sanitize(&render_lldp_neighbors_raw(neighbors)).into_owned()
}

fn render_lldp_neighbors_raw(neighbors: &[nos_proto::LldpNeighbor]) -> String {
    if neighbors.is_empty() {
        return none(None, "lldp neighbors");
    }
    neighbors
        .iter()
        .map(|n| {
            let capabilities = if n.capabilities.is_empty() {
                "none".to_string()
            } else {
                sanitize_line(&n.capabilities.join(",")).into_owned()
            };
            let description = n
                .port_description
                .as_deref()
                .filter(|d| *d != n.port_id)
                .map_or_else(String::new, |d| format!(" ({})", sanitize_line(d)));
            let management = if n.management_addresses.is_empty() {
                String::new()
            } else {
                format!(
                    ", management {}",
                    sanitize_line(&n.management_addresses.join(","))
                )
            };
            format!(
                "{}: neighbor {}, chassis {}, port {}{description}, capabilities {capabilities}{management}, ttl {}s",
                sanitize_line(&n.local_interface),
                sanitize_line(n.system_name.as_deref().unwrap_or("unnamed")),
                sanitize_line(&n.chassis_id),
                sanitize_line(&n.port_id),
                n.ttl_remaining_secs,
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Render `nos-radvd`'s advertisements, one row per link, for `show ipv6
/// router-advertisements`.
pub fn render_radv_advertisements(links: &[nos_proto::RadvLinkAdvertisement]) -> String {
    sanitize(&render_radv_advertisements_raw(links)).into_owned()
}

fn render_radv_advertisements_raw(links: &[nos_proto::RadvLinkAdvertisement]) -> String {
    if links.is_empty() {
        return none(None, "router advertisements");
    }
    let rows: Vec<Vec<String>> = links
        .iter()
        .map(|l| {
            vec![
                l.interface.clone(),
                l.profile.clone(),
                format!("{}-{}s", l.min_interval, l.max_interval),
                format!("{}s", l.router_lifetime),
                format!(
                    "{}{}",
                    if l.managed { "M" } else { "-" },
                    if l.other_config { "O" } else { "-" }
                ),
                radv_pref(l.preference).to_string(),
                l.prefixes.len().to_string(),
                radv_age(l.last_ra_age_secs),
            ]
        })
        .collect();
    table(
        &[
            Col::left("INTERFACE"),
            Col::left("PROFILE"),
            Col::left("INTERVAL"),
            Col::right("LIFETIME"),
            Col::left("FLAGS"),
            Col::left("PREF"),
            Col::right("PREFIXES"),
            Col::left("LAST RA"),
        ],
        &rows,
    )
}

fn radv_pref(p: nos_proto::schema::RaPreference) -> &'static str {
    match p {
        nos_proto::schema::RaPreference::Low => "low",
        nos_proto::schema::RaPreference::Medium => "medium",
        nos_proto::schema::RaPreference::High => "high",
    }
}

fn radv_age(secs: Option<u64>) -> String {
    secs.map_or_else(
        || "never".to_string(),
        |s| format!("{} ago", human_duration(s)),
    )
}

/// One block per link, for `show ipv6 router-advertisements detail`: what is
/// advertised and the other routers heard on the link.
pub fn render_radv_advertisements_detail(links: &[nos_proto::RadvLinkAdvertisement]) -> String {
    sanitize(&render_radv_advertisements_detail_raw(links)).into_owned()
}

fn render_radv_advertisements_detail_raw(links: &[nos_proto::RadvLinkAdvertisement]) -> String {
    if links.is_empty() {
        return none(None, "router advertisements");
    }
    let flag = |b: bool| if b { "on" } else { "off" };
    let millis = |ms: u32| {
        if ms == 0 {
            "unspecified".to_string()
        } else {
            format!("{ms}ms")
        }
    };
    let lifetime = |t: Option<u32>| t.map_or_else(String::new, |t| format!(" lifetime {t}s"));
    links
        .iter()
        .map(|l| {
            let mut v = vec![
                format!(
                    "{}: profile {}",
                    sanitize_line(&l.interface),
                    sanitize_line(&l.profile)
                ),
                format!(
                    "  interval {}-{}s, router lifetime {}s",
                    l.min_interval, l.max_interval, l.router_lifetime
                ),
                format!(
                    "  hop limit {}, managed {}, other-config {}, preference {}",
                    if l.hop_limit == 0 {
                        "unspecified".to_string()
                    } else {
                        l.hop_limit.to_string()
                    },
                    flag(l.managed),
                    flag(l.other_config),
                    radv_pref(l.preference)
                ),
                format!(
                    "  reachable time {}, retransmit timer {}",
                    millis(l.reachable_time),
                    millis(l.retrans_timer)
                ),
                format!("  last RA {}", radv_age(l.last_ra_age_secs)),
            ];
            for p in &l.prefixes {
                v.push(format!(
                    "  prefix {} {}{}, valid {}s, preferred {}s",
                    p.prefix,
                    if p.off_link { "off-link" } else { "on-link" },
                    if p.no_autonomous { "" } else { ", autonomous" },
                    p.valid_lifetime,
                    p.preferred_lifetime
                ));
            }
            for r in &l.rdnss {
                v.push(format!("  rdnss {}{}", r.address, lifetime(r.lifetime)));
            }
            for d in &l.dnssl {
                v.push(format!(
                    "  dnssl {}{}",
                    sanitize_line(&d.domain),
                    lifetime(d.lifetime)
                ));
            }
            for f in &l.foreign_routers {
                v.push(format!(
                    "  router {} lifetime {}s, managed {}, other-config {}, preference {}{}, {} ago",
                    f.source,
                    f.router_lifetime,
                    flag(f.managed),
                    flag(f.other_config),
                    radv_pref(f.preference),
                    if f.inconsistent { ", INCONSISTENT" } else { "" },
                    human_duration(f.age_secs)
                ));
            }
            v.join("\n")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Render `nos-lldpd`'s neighbor table one block per neighbor, for `show lldp
/// neighbors detail`: every field, the optional ones only when sent.
pub fn render_lldp_neighbors_detail(neighbors: &[nos_proto::LldpNeighbor]) -> String {
    sanitize(&render_lldp_neighbors_detail_raw(neighbors)).into_owned()
}

fn render_lldp_neighbors_detail_raw(neighbors: &[nos_proto::LldpNeighbor]) -> String {
    if neighbors.is_empty() {
        return none(None, "lldp neighbors");
    }
    let yes_no = |b: bool| if b { "yes" } else { "no" };
    neighbors
        .iter()
        .map(|n| {
            let mut lines = vec![
                format!(
                    "{}: neighbor {}",
                    sanitize_line(&n.local_interface),
                    sanitize_line(n.system_name.as_deref().unwrap_or("unnamed"))
                ),
                format!("  chassis {}", sanitize_line(&n.chassis_id)),
                format!("  port {}", sanitize_line(&n.port_id)),
            ];
            let mut opt = |label: &str, value: Option<String>| {
                if let Some(v) = value {
                    lines.push(format!("  {label} {}", sanitize_line(&v)));
                }
            };
            opt("port-description", n.port_description.clone());
            opt("system-description", n.system_description.clone());
            opt(
                "capabilities",
                (!n.capabilities.is_empty()).then(|| n.capabilities.join(",")),
            );
            opt(
                "management",
                (!n.management_addresses.is_empty()).then(|| n.management_addresses.join(",")),
            );
            opt(
                "vlans",
                (!n.vlan_names.is_empty()).then(|| {
                    n.vlan_names
                        .iter()
                        .map(|v| format!("{} ({})", v.id, v.name))
                        .collect::<Vec<_>>()
                        .join(", ")
                }),
            );
            opt("port-vlan-id", n.port_vlan_id.map(|v| v.to_string()));
            opt(
                "aggregation",
                n.link_aggregation.map(|a| match (a.enabled, a.capable) {
                    (true, _) => format!("aggregated, port id {}", a.port_id),
                    (false, true) => "capable, not aggregated".to_string(),
                    (false, false) => "not capable".to_string(),
                }),
            );
            opt("max-frame-size", n.max_frame_size.map(|s| s.to_string()));
            opt(
                "mac/phy",
                n.mac_phy.map(|m| {
                    format!(
                        "autoneg supported {}, enabled {}, advertised 0x{:04x}, mau-type {}",
                        yes_no(m.autoneg_supported),
                        yes_no(m.autoneg_enabled),
                        m.advertised,
                        m.mau_type
                    )
                }),
            );
            if let Some(m) = &n.med {
                lines.extend(med_lines(m));
            }
            lines.push(format!("  ttl {}s", n.ttl_remaining_secs));
            lines.join("\n")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The LLDP-MED block of one neighbor's detail: `med` at 2 spaces, its lines
/// at 4. Every peer-supplied string goes through `sanitize_line`.
fn med_lines(m: &nos_proto::lldp::LldpMed) -> Vec<String> {
    let mut lines = vec![format!(
        "  med device-type {}, capabilities {}",
        sanitize_line(&m.device_type),
        if m.capabilities.is_empty() {
            "none".to_string()
        } else {
            sanitize_line(&m.capabilities.join(",")).into_owned()
        }
    )];
    for p in &m.policies {
        lines.push(format!(
            "    network-policy {}: vlan {}, {}, priority {}, dscp {}{}",
            sanitize_line(&p.app_type),
            p.vlan
                .map_or_else(|| "unset".to_string(), |v| v.to_string()),
            if p.tagged { "tagged" } else { "untagged" },
            p.priority,
            p.dscp,
            if p.unknown { ", unknown" } else { "" }
        ));
    }
    for l in &m.locations {
        lines.push(format!(
            "    location {}: {}",
            sanitize_line(&l.format),
            sanitize_line(&l.text)
        ));
    }
    if let Some(p) = &m.power {
        lines.push(format!(
            "    extended-power {}, source {}, priority {}, {}.{} W",
            sanitize_line(&p.kind),
            sanitize_line(&p.source),
            sanitize_line(&p.priority),
            p.watts_deci / 10,
            p.watts_deci % 10
        ));
    }
    for i in &m.inventory {
        lines.push(format!(
            "    {} {}",
            sanitize_line(&i.field),
            sanitize_line(&i.value)
        ));
    }
    lines
}

/// Render the S-BFD reflector, for `show bfd reflector`: its discriminators
/// (as the IPv4 addresses they are configured as) and the counters.
pub fn render_bfd_reflector(v: &nos_proto::ReflectorView) -> String {
    sanitize(&render_bfd_reflector_raw(v)).into_owned()
}

fn render_bfd_reflector_raw(v: &nos_proto::ReflectorView) -> String {
    if v.discriminators.is_empty() {
        return "sbfd reflector: off (no discriminator configured)".to_string();
    }
    let d = &v.discarded;
    let reasons: Vec<String> = [
        ("malformed", d.malformed),
        ("source-port-7784", d.source_port),
        ("martian-source", d.martian),
        ("not-in-allow-from", d.filtered),
        ("rate-limited", d.rate_limited),
        ("authenticated", d.authenticated),
        ("auth-failed", d.auth_failed),
        ("demand-bit-clear", d.demand_clear),
        ("unknown-discriminator", d.unknown_discriminator),
    ]
    .iter()
    .filter(|(_, n)| *n > 0)
    .map(|(r, n)| format!("{r} {n}"))
    .collect();
    let discriminators: Vec<String> = v
        .discriminators
        .iter()
        .map(|d| std::net::Ipv4Addr::from(*d).to_string())
        .collect();
    let dropped = if reasons.is_empty() {
        "none".to_string()
    } else {
        reasons.join(", ")
    };
    format!(
        "sbfd reflector: discriminators {}\nreceived {}, replied {}, dropped: {dropped}",
        discriminators.join(" "),
        v.received,
        v.replied
    )
}

/// Render `nos-stpd`'s summary, for `show spanning-tree`: the bridge/root
/// block, then one row per port.
pub fn render_spanning_tree(s: &nos_proto::StpSummary) -> String {
    sanitize(&render_spanning_tree_raw(s)).into_owned()
}

fn render_spanning_tree_raw(s: &nos_proto::StpSummary) -> String {
    if !s.enabled {
        return "spanning-tree is disabled".to_string();
    }
    if s.mode == nos_proto::StpMode::RapidPvst {
        let rows: Vec<Vec<String>> = s
            .pvst
            .iter()
            .map(|t| {
                vec![
                    t.domains.join(","),
                    t.id.to_string(),
                    t.root_id.clone(),
                    t.root_port
                        .as_deref()
                        .unwrap_or("(this bridge is the root)")
                        .to_string(),
                ]
            })
            .collect();
        let mut lines = vec![
            format!("mode {}", mode_word(s.mode)),
            format!(
                "bridge id {} (priority; each VLAN adds its id)",
                s.bridge_id
            ),
        ];
        if !rows.is_empty() {
            lines.push(String::new());
            lines.push(table(
                &[
                    Col::left("Domain"),
                    Col::right("VLAN"),
                    Col::left("Root id"),
                    Col::left("Root port"),
                ],
                &rows,
            ));
        }
        return lines.join("\n");
    }
    let root = match &s.root_port {
        Some(p) => format!("root port {p}, cost {}", s.root_path_cost),
        None => "this bridge is the root".to_string(),
    };
    let mut lines = vec![
        format!("mode {}", mode_word(s.mode)),
        format!("bridge id {}", s.bridge_id),
        format!("root id   {} ({root})", s.root_id),
        format!(
            "hello {}s, max age {}s, forward delay {}s",
            s.hello_time_secs, s.max_age_secs, s.forward_delay_secs
        ),
    ];
    if s.ports.is_empty() {
        lines.push(none(Some("spanning-tree"), "ports"));
        return lines.join("\n");
    }
    lines.push(String::new());
    lines.push(stp_port_table(
        s.ports.iter().map(|p| stp_row!(p, stp_flags(p))).collect(),
    ));
    lines.join("\n")
}

/// The shared STP port table; a `Flags` column only when some port has one.
fn stp_port_table(rows: Vec<(Vec<String>, String)>) -> String {
    let flagged = rows.iter().any(|(_, f)| !f.is_empty());
    let mut cols = vec![
        Col::left("Name"),
        Col::left("Role"),
        Col::left("State"),
        Col::right("Cost"),
        Col::right("Prio"),
        Col::left("Designated"),
    ];
    if flagged {
        cols.push(Col::left("Flags"));
    }
    let rows: Vec<Vec<String>> = rows
        .into_iter()
        .map(|(mut r, f)| {
            if flagged {
                r.push(f);
            }
            r
        })
        .collect();
    table(&cols, &rows)
}

fn mode_word(m: nos_proto::StpMode) -> &'static str {
    match m {
        nos_proto::StpMode::Mstp => "mstp",
        nos_proto::StpMode::RapidPvst => "rapid-pvst",
        _ => "rstp",
    }
}

const NOT_MSTP: &str = "spanning-tree is not in mode mstp";

/// `show spanning-tree domain <bd>`: one Rapid-PVST+ tree.
pub fn render_stp_domain(s: &nos_proto::StpSummary, domain: &str) -> String {
    sanitize(&render_stp_domain_raw(s, domain)).into_owned()
}

fn render_stp_domain_raw(s: &nos_proto::StpSummary, domain: &str) -> String {
    if s.mode != nos_proto::StpMode::RapidPvst {
        return "spanning-tree is not in mode rapid-pvst".to_string();
    }
    let Some(i) = s
        .pvst
        .iter()
        .find(|i| i.domains.iter().any(|d| d == domain))
    else {
        return none(Some("spanning-tree"), &format!("tree for domain {domain}"));
    };
    let root = match &i.root_port {
        Some(p) => format!("root port {p}, cost {}", i.root_path_cost),
        None => "this bridge is the root".to_string(),
    };
    let lines = [
        format!("domain    {domain}"),
        format!("vlan      {}", i.vlans),
        format!("bridge id {}", i.bridge_id),
        format!("root id   {} ({root})", i.root_id),
        String::new(),
        stp_port_table(
            i.ports
                .iter()
                .map(|p| {
                    let mut f = Vec::new();
                    if p.compat {
                        f.push("Compat");
                    }
                    if p.inconsistent {
                        f.push("PVID-inconsistent");
                    }
                    if p.root_inconsistent {
                        f.push("Root-inconsistent");
                    }
                    if p.loop_inconsistent {
                        f.push("Loop-inconsistent");
                    }
                    stp_row!(p, f.join(" "))
                })
                .collect(),
        ),
    ];
    lines.join("\n")
}

/// `show spanning-tree mst-config`: the region identity, then the VLAN map.
pub fn render_mst_config(s: &nos_proto::StpSummary) -> String {
    sanitize(&render_mst_config_raw(s)).into_owned()
}

fn render_mst_config_raw(s: &nos_proto::StpSummary) -> String {
    let Some(m) = &s.mst else {
        return NOT_MSTP.to_string();
    };
    let lines = [
        format!("name     {}", m.region_name),
        format!("revision {}", m.revision),
        format!("digest   {}", m.digest),
        format!("max hops {}", m.max_hops),
        String::new(),
        table(
            &[
                Col::right("Instance"),
                Col::left("VLANs"),
                Col::left("Domains"),
            ],
            &m.instances
                .iter()
                .map(|i| {
                    vec![
                        i.id.to_string(),
                        if i.vlans.is_empty() { "-" } else { &i.vlans }.to_string(),
                        if i.domains.is_empty() {
                            "-".to_string()
                        } else {
                            i.domains.join(",")
                        },
                    ]
                })
                .collect::<Vec<_>>(),
        ),
    ];
    lines.join("\n")
}

/// `show spanning-tree instance <id>`: one tree's root and ports.
pub fn render_stp_instance(s: &nos_proto::StpSummary, id: u16) -> String {
    sanitize(&render_stp_instance_raw(s, id)).into_owned()
}

fn render_stp_instance_raw(s: &nos_proto::StpSummary, id: u16) -> String {
    let Some(m) = &s.mst else {
        return NOT_MSTP.to_string();
    };
    let Some(i) = m.instances.iter().find(|i| i.id == id) else {
        return none(Some("spanning-tree"), &format!("instance {id}"));
    };
    let root = match &i.root_port {
        Some(p) => format!("root port {p}, cost {}", i.root_path_cost),
        None => "this bridge is the root".to_string(),
    };
    let mut lines = vec![
        format!(
            "instance {} ({})",
            i.id,
            if i.id == 0 { "CIST" } else { "MSTI" }
        ),
        format!(
            "vlans     {}",
            if i.vlans.is_empty() { "-" } else { &i.vlans }
        ),
        format!("bridge id {}", i.bridge_id),
        format!("root id   {} ({root})", i.root_id),
        String::new(),
        stp_port_table(
            i.ports
                .iter()
                .map(|p| stp_row!(p, if p.boundary { "Boundary" } else { "" }.to_string()))
                .collect(),
        ),
    ];
    if i.id == 0 && !i.regional_root_id.is_empty() {
        lines.insert(
            4,
            format!(
                "regional  {} (external cost {}, internal cost {})",
                i.regional_root_id, i.external_root_path_cost, i.internal_root_path_cost
            ),
        );
    }
    lines.join("\n")
}

/// `last change 12s ago via eth1 (received)`, or `no change yet`.
fn stp_topology_line(t: &nos_proto::StpTopology) -> String {
    let last = match (t.last_secs_ago, &t.last_port, t.last_cause) {
        (Some(ago), Some(port), Some(cause)) => format!(
            "last change {ago}s ago via {port} ({})",
            match cause {
                nos_proto::StpTcCause::Local => "local",
                nos_proto::StpTcCause::Received => "received",
            }
        ),
        _ => "no change yet".to_string(),
    };
    format!("topology changes {}, {last}", t.count)
}

/// One port's detail block: operational status, then the RFC 4318 counters.
fn stp_port_detail(
    name: &str,
    edge: bool,
    p2p: bool,
    extra: &str,
    c: &nos_proto::StpPortCounters,
) -> Vec<String> {
    let extra = if extra.is_empty() {
        String::new()
    } else {
        format!(", {extra}")
    };
    vec![
        format!(
            "{name}: edge {}, point-to-point {}{extra}",
            yes_no(edge),
            yes_no(p2p)
        ),
        format!(
            "  in:  config {}, tcn {}, rstp {}, mst {}",
            c.in_config_bpdu, c.in_tcn_bpdu, c.in_rstp_bpdu, c.in_mst_bpdu
        ),
        format!(
            "  out: config {}, tcn {}, rstp {}, mst {}",
            c.out_config_bpdu, c.out_tcn_bpdu, c.out_rstp_bpdu, c.out_mst_bpdu
        ),
        format!(
            "  topology-change sent {}, received {}; protocol-migration {}; invalid-bpdu {}; forward-transitions {}",
            c.tc_sent, c.tc_received, c.protocol_migration, c.invalid_bpdu, c.forward_transitions
        ),
    ]
}

/// The detail block of one tree, behind a blank line (and a title when
/// several trees follow each other).
fn stp_instance_detail(i: &nos_proto::StpInstance, title: bool) -> Vec<String> {
    let mut lines = vec![String::new()];
    if title {
        lines.push(format!("domain {}", i.domains.join(",")));
    }
    lines.push(stp_topology_line(&i.topology));
    for p in &i.ports {
        let extra: Vec<&str> = [
            (p.boundary, "boundary"),
            (p.compat, "compat"),
            (p.inconsistent, "pvid-inconsistent"),
            (p.root_inconsistent, "root-inconsistent"),
            (p.loop_inconsistent, "loop-inconsistent"),
        ]
        .into_iter()
        .filter_map(|(on, name)| on.then_some(name))
        .collect();
        lines.extend(stp_port_detail(
            &p.name,
            p.edge,
            p.point_to_point,
            &extra.join(", "),
            &p.counters,
        ));
    }
    lines
}

/// `show spanning-tree [instance <id> | domain <bd>] detail`: the same tables
/// as without `detail`, then the topology changes and the counters.
pub fn render_stp_detail(
    s: &nos_proto::StpSummary,
    instance: Option<u16>,
    domain: Option<&str>,
) -> String {
    sanitize(&render_stp_detail_raw(s, instance, domain)).into_owned()
}

fn render_stp_detail_raw(
    s: &nos_proto::StpSummary,
    instance: Option<u16>,
    domain: Option<&str>,
) -> String {
    let mut out = if let Some(d) = domain {
        render_stp_domain(s, d)
    } else if let Some(id) = instance {
        render_stp_instance(s, id)
    } else {
        render_spanning_tree(s)
    };
    let mut tail = Vec::new();
    if let Some(id) = instance {
        for i in s
            .mst
            .iter()
            .flat_map(|m| &m.instances)
            .filter(|i| i.id == id)
        {
            tail.extend(stp_instance_detail(i, false));
        }
    } else if let Some(d) = domain {
        for i in s.pvst.iter().filter(|i| i.domains.iter().any(|n| n == d)) {
            tail.extend(stp_instance_detail(i, false));
        }
    } else if s.mode == nos_proto::StpMode::RapidPvst {
        for i in &s.pvst {
            tail.extend(stp_instance_detail(i, true));
        }
    } else if s.enabled {
        tail.push(String::new());
        tail.push(stp_topology_line(&s.topology));
        for p in &s.ports {
            tail.extend(stp_port_detail(
                &p.name,
                p.edge,
                p.point_to_point,
                &stp_flags(p),
                &p.counters,
            ));
        }
    }
    for line in tail {
        out.push('\n');
        out.push_str(&line);
    }
    out
}

/// The port-protection column of `show spanning-tree` (#320): what is
/// configured, then what is holding the port right now.
fn stp_flags(p: &nos_proto::StpPortInfo) -> String {
    let mut f = Vec::new();
    for (on, name) in [
        (p.edge, "Edge"),
        (p.bpdu_guard, "BpduGuard"),
        (p.bpdu_filter, "BpduFilter"),
        (p.root_guard, "RootGuard"),
        (p.loop_guard, "LoopGuard"),
        (p.restricted_tcn, "RestrictedTcn"),
        (p.root_inconsistent, "Root-inconsistent"),
        (p.loop_inconsistent, "Loop-inconsistent"),
    ] {
        if on {
            f.push(name.to_string());
        }
    }
    if p.err_disabled {
        f.push(match p.err_recovery_secs {
            Some(n) => format!("Err-disabled (recovers in {n}s)"),
            None => "Err-disabled (manual clear)".to_string(),
        });
    }
    f.join(",")
}

#[cfg(test)]
mod stp_tests {
    use super::render_spanning_tree;
    use nos_proto::{StpPortInfo, StpRole, StpState, StpSummary};

    #[test]
    fn spanning_tree_disabled_root_and_non_root() {
        assert_eq!(
            render_spanning_tree(&StpSummary::default()),
            "spanning-tree is disabled"
        );
        let mut s = StpSummary {
            enabled: true,
            bridge_id: "8000.02:00:00:00:00:02".into(),
            root_id: "8000.02:00:00:00:00:01".into(),
            root_path_cost: 20000,
            root_port: Some("eth1".into()),
            hello_time_secs: 2,
            max_age_secs: 20,
            forward_delay_secs: 15,
            ..StpSummary::default()
        };
        s.ports = vec![
            StpPortInfo {
                name: "eth1".into(),
                role: StpRole::Root,
                state: StpState::Forwarding,
                cost: 20000,
                priority: 128,
                designated_bridge: "8000.02:00:00:00:00:01".into(),
                designated_port: "128.1".into(),
                ..StpPortInfo::default()
            },
            StpPortInfo {
                name: "eth2".into(),
                ..StpPortInfo::default()
            },
        ];
        s.ports[1].root_guard = true;
        s.ports[1].err_disabled = true;
        s.ports[1].err_recovery_secs = Some(12);
        let flagged = render_spanning_tree(&s);
        assert!(flagged.contains("Designated"), "{flagged}");
        assert!(flagged.lines().any(|l| l.ends_with("  Flags")), "{flagged}");
        assert!(flagged.contains("RootGuard,Err-disabled (recovers in 12s)"));
        s.ports[1] = StpPortInfo::default();
        let out = render_spanning_tree(&s);
        assert!(out.contains("root id   8000.02:00:00:00:00:01 (root port eth1, cost 20000)"));
        assert!(
            out.contains("eth1  root      forwarding  20000   128"),
            "{out}"
        );
        assert!(out.contains("8000.02:00:00:00:00:01 128.1"));
        assert!(out.lines().last().unwrap().ends_with("  -"));
        s.root_port = None;
        assert!(render_spanning_tree(&s).contains("(this bridge is the root)"));
    }
}

fn yes_no(value: bool) -> &'static str {
    if value {
        "yes"
    } else {
        "no"
    }
}

fn receive_word(s: LacpReceiveState) -> &'static str {
    match s {
        LacpReceiveState::Initialize => "initialize",
        LacpReceiveState::PortDisabled => "port-disabled",
        LacpReceiveState::LacpDisabled => "lacp-disabled",
        LacpReceiveState::Expired => "expired",
        LacpReceiveState::Defaulted => "defaulted",
        LacpReceiveState::Current => "current",
    }
}

fn mux_word(s: LacpMuxState) -> &'static str {
    match s {
        LacpMuxState::Detached => "detached",
        LacpMuxState::Waiting => "waiting",
        LacpMuxState::Attached => "attached",
        LacpMuxState::Collecting => "collecting",
        LacpMuxState::Distributing => "distributing",
    }
}

fn churn_word(actor: bool, partner: bool) -> &'static str {
    match (actor, partner) {
        (false, false) => "none",
        (true, false) => "actor",
        (false, true) => "partner",
        (true, true) => "actor+partner",
    }
}

fn lacp_mode_word(m: nos_proto::LacpMode) -> &'static str {
    match m {
        nos_proto::LacpMode::Active => "active",
        nos_proto::LacpMode::Passive => "passive",
    }
}

fn fallback_word(f: nos_proto::LacpFallback) -> &'static str {
    match f {
        nos_proto::LacpFallback::Disabled => "-",
        nos_proto::LacpFallback::Armed => "armed",
        nos_proto::LacpFallback::Active => "active",
    }
}

fn rate_word(r: LacpRate) -> &'static str {
    match r {
        LacpRate::Slow => "slow",
        LacpRate::Fast => "fast",
    }
}

fn lacp_algorithm_word(a: nos_proto::LacpPortAlgorithm) -> &'static str {
    match a {
        nos_proto::LacpPortAlgorithm::Unspecified => "unspecified",
        nos_proto::LacpPortAlgorithm::CVlan => "c-vlan",
        nos_proto::LacpPortAlgorithm::SVlan => "s-vlan",
    }
}

/// Defaulted, or never heard (Expired with the all-zero system): the daemon
/// reports the administrative default, shown as no partner.
fn lacp_partner_defaulted(port: &nos_proto::LacpPortStatus) -> bool {
    port.receive_state == LacpReceiveState::Defaulted
        || port.partner_system_id.is_none_or(|s| s == [0; 6])
}

/// A titled sub-table: the title, then the table indented by two.
fn titled_table(title: &str, cols: &[Col], rows: &[Vec<String>]) -> String {
    let body: Vec<String> = table(cols, rows)
        .lines()
        .map(|l| format!("  {l}"))
        .collect();
    format!("{title}\n{}", body.join("\n"))
}

/// Render `nos-lacpd`'s state as an aggregate table and a member-port table,
/// for `show lacp`.
pub fn render_lacp_tables(summaries: &[PortAggregateLacpSummary]) -> String {
    sanitize(&render_lacp_tables_raw(summaries)).into_owned()
}

fn render_lacp_tables_raw(summaries: &[PortAggregateLacpSummary]) -> String {
    if summaries.is_empty() {
        return none(None, "lacp port aggregates");
    }
    let aggs: Vec<Vec<String>> = summaries
        .iter()
        .map(|s| {
            vec![
                s.aggregate.clone(),
                format_mac(s.actor_system_id),
                s.actor_key.to_string(),
                rate_word(s.rate).to_string(),
                s.actor_system_priority.to_string(),
                s.min_links.to_string(),
                yes_no(s.min_links_met).to_string(),
                match s.version {
                    nos_proto::LacpVersion::V1 => "1",
                    nos_proto::LacpVersion::V2 => "2",
                }
                .to_string(),
            ]
        })
        .collect();
    let ports: Vec<Vec<String>> = summaries
        .iter()
        .flat_map(|s| s.ports.iter().map(move |p| (s, p)))
        .map(|(s, p)| {
            let d = lacp_partner_defaulted(p);
            let partner = |v: Option<String>| if d { None } else { v }.unwrap_or("-".into());
            vec![
                s.aggregate.clone(),
                p.interface.clone(),
                p.actor_port_number.to_string(),
                receive_word(p.receive_state).to_string(),
                mux_word(p.mux_state).to_string(),
                partner(p.partner_system_id.map(format_mac)),
                partner(p.partner_key.map(|k| k.to_string())),
                partner(p.partner_port_number.map(|k| k.to_string())),
                selection_label(p).to_string(),
                yes_no(p.synchronized).to_string(),
                churn_word(p.actor_churn, p.partner_churn).to_string(),
                lacp_mode_word(p.mode).to_string(),
                fallback_word(p.fallback).to_string(),
            ]
        })
        .collect();
    let agg_table = titled_table(
        "Aggregates",
        &[
            Col::left("Aggregate"),
            Col::left("System-id"),
            Col::right("Key"),
            Col::left("Rate"),
            Col::right("Sys-prio"),
            Col::right("Min-links"),
            Col::left("Met"),
            Col::left("Version"),
        ],
        &aggs,
    );
    let port_table = if ports.is_empty() {
        "no member ports".to_string()
    } else {
        titled_table(
            "Member ports",
            &[
                Col::left("Aggregate"),
                Col::left("Port"),
                Col::right("Port-no"),
                Col::left("Receive"),
                Col::left("Mux"),
                Col::left("Partner-system"),
                Col::right("Partner-key"),
                Col::right("Partner-port"),
                Col::left("Selected"),
                Col::left("Sync"),
                Col::left("Churn"),
                Col::left("Mode"),
                Col::left("Fallback"),
            ],
            &ports,
        )
    };
    format!("{agg_table}\n\n{port_table}")
}

/// `show lacp [<name>] counters`: one row per member port.
pub fn render_lacp_counters(summaries: &[PortAggregateLacpSummary]) -> String {
    let rows: Vec<Vec<String>> = summaries
        .iter()
        .flat_map(|s| s.ports.iter().map(move |p| (s, p)))
        .map(|(s, p)| {
            vec![
                s.aggregate.clone(),
                p.interface.clone(),
                p.lacpdus_rx.to_string(),
                p.lacpdus_tx.to_string(),
                p.illegal_pdus.to_string(),
                p.unsupported_version_pdus.to_string(),
                p.marker_pdus_rx.to_string(),
                p.marker_responses_tx.to_string(),
                p.marker_responses_rx.to_string(),
            ]
        })
        .collect();
    if rows.is_empty() {
        return none(None, "lacp member ports");
    }
    let r = Col::right;
    sanitize(&titled_table(
        "Counters",
        &[
            Col::left("Aggregate"),
            Col::left("Interface"),
            r("LACPDUs-Rx"),
            r("LACPDUs-Tx"),
            r("Illegal"),
            r("Unsupported-Version"),
            r("Marker-Rx"),
            r("Marker-Resp-Tx"),
            r("Marker-Resp-Rx"),
        ],
        &rows,
    ))
    .into_owned()
}

/// `selected`, `standby` (held back by `max-links`) or `no`.
fn selection_label(p: &nos_proto::LacpPortStatus) -> &'static str {
    if p.standby {
        "standby"
    } else {
        yes_no(p.selected)
    }
}

/// `key  value` lines at `indent`, values aligned.
fn kv_lines(indent: &str, pairs: &[(&str, String)]) -> Vec<String> {
    let w = pairs.iter().map(|(k, _)| k.len()).max().unwrap_or(0);
    pairs
        .iter()
        .map(|(k, v)| format!("{indent}{k:<w$}  {}", sanitize_line(v)))
        .collect()
}

/// Render every aggregate and port field, one `key value` line each, for
/// `show lacp detail`.
pub fn render_lacp_detail(summaries: &[PortAggregateLacpSummary]) -> String {
    sanitize(&render_lacp_detail_raw(summaries)).into_owned()
}

fn render_lacp_detail_raw(summaries: &[PortAggregateLacpSummary]) -> String {
    use nos_proto::LacpAgreement;
    if summaries.is_empty() {
        return none(None, "lacp port aggregates");
    }
    summaries
        .iter()
        .map(|s| {
            let mut lines = vec![format!("lacp {}", sanitize_line(&s.aggregate))];
            let mut pairs = vec![
                ("system", format_mac(s.actor_system_id)),
                ("key", s.actor_key.to_string()),
                ("rate", rate_word(s.rate).to_string()),
                ("system-priority", s.actor_system_priority.to_string()),
                (
                    "min-links",
                    format!(
                        "{}: {}",
                        s.min_links,
                        if s.min_links_met {
                            "met"
                        } else {
                            "not met, bond emptied"
                        }
                    ),
                ),
            ];
            pairs.push((
                "max-links",
                s.max_links
                    .map_or("unlimited".to_string(), |m| m.to_string()),
            ));
            if s.version == nos_proto::LacpVersion::V2 {
                pairs.push(("version", "2".to_string()));
                pairs.push((
                    "algorithm",
                    lacp_algorithm_word(s.port_algorithm).to_string(),
                ));
                pairs.push((
                    "agreement",
                    match s.agreement {
                        LacpAgreement::NotApplicable => "not-applicable",
                        LacpAgreement::Agreed => "agreed",
                        LacpAgreement::Mismatch => "mismatch",
                        LacpAgreement::V1Partner => "v1-partner",
                    }
                    .to_string(),
                ));
                if !s.conversations_per_link.is_empty() {
                    pairs.push((
                        "conversations",
                        s.conversations_per_link
                            .iter()
                            .map(|(m, n)| format!("{m} {n}"))
                            .collect::<Vec<_>>()
                            .join(", "),
                    ));
                }
            }
            lines.extend(kv_lines("  ", &pairs));
            if s.ports.is_empty() {
                lines.push("  no member ports".to_string());
            }
            for p in &s.ports {
                lines.push(format!("  port {}", sanitize_line(&p.interface)));
                let partner = if lacp_partner_defaulted(p) {
                    "none (defaulted)".to_string()
                } else if let (Some(sys), Some(key)) = (p.partner_system_id, p.partner_key) {
                    format!(
                        "{} key {key} port {}",
                        format_mac(sys),
                        p.partner_port_number.unwrap_or(0)
                    )
                } else {
                    "none".to_string()
                };
                let mut pp = vec![
                    ("port-number", p.actor_port_number.to_string()),
                    ("port-priority", p.actor_port_priority.to_string()),
                    ("mode", lacp_mode_word(p.mode).to_string()),
                    ("fallback", fallback_word(p.fallback).to_string()),
                    ("receive", receive_word(p.receive_state).to_string()),
                    ("mux", mux_word(p.mux_state).to_string()),
                    ("selected", selection_label(p).to_string()),
                    ("synchronized", yes_no(p.synchronized).to_string()),
                    (
                        "churn",
                        churn_word(p.actor_churn, p.partner_churn).to_string(),
                    ),
                    ("individual", yes_no(p.individual).to_string()),
                    ("lacpdus-rx", p.lacpdus_rx.to_string()),
                    ("lacpdus-tx", p.lacpdus_tx.to_string()),
                    ("illegal-pdus", p.illegal_pdus.to_string()),
                    (
                        "unsupported-version-pdus",
                        p.unsupported_version_pdus.to_string(),
                    ),
                    ("marker-pdus-rx", p.marker_pdus_rx.to_string()),
                    ("marker-responses-tx", p.marker_responses_tx.to_string()),
                    ("marker-responses-rx", p.marker_responses_rx.to_string()),
                    ("partner", partner),
                ];
                if let (Some(sys), Some(port)) =
                    (p.partner_system_priority, p.partner_port_priority)
                {
                    pp.push(("partner-priority", format!("{sys}/{port}")));
                }
                if let Some(v) = p.partner_version {
                    pp.push(("partner-version", v.to_string()));
                }
                if let Some(a) = p.partner_port_algorithm {
                    pp.push(("partner-port-algorithm", lacp_algorithm_word(a).to_string()));
                }
                lines.extend(kv_lines("    ", &pp));
            }
            lines.join("\n")
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn render_log_level(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Trace => "TRACE",
        LogLevel::Debug => "DEBUG",
        LogLevel::Info => "INFO",
        LogLevel::Warn => "WARN",
        LogLevel::Error => "ERROR",
    }
}

/// The zone `nos` shows times in (#1774): `Config.timezone`, or UTC when the
/// name is unknown to the zone database (a display never fails).
pub fn zone(name: &str) -> TimeZone {
    TimeZone::get(name).unwrap_or(TimeZone::UTC)
}

/// `YYYY-MM-DD HH:MM:SS` in `tz` of Unix `secs`, or the number when out of range.
pub fn wall(secs: u64, tz: &TimeZone) -> String {
    i64::try_from(secs)
        .ok()
        .and_then(|s| Timestamp::from_second(s).ok())
        .map_or_else(
            || secs.to_string(),
            |t| {
                let dt = t.to_zoned(tz.clone());
                format!(
                    "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
                    dt.year(),
                    dt.month(),
                    dt.day(),
                    dt.hour(),
                    dt.minute(),
                    dt.second()
                )
            },
        )
}

/// `YYYY-MM-DD HH:MM:SS` (UTC) of Unix `secs`, or the number when out of range.
pub fn utc(secs: u64) -> String {
    wall(secs, &TimeZone::UTC)
}

/// RFC 3339 with milliseconds and the zone's real offset (`Z` for +00:00).
fn rfc3339_ms(ms: u64, tz: &TimeZone) -> String {
    i64::try_from(ms)
        .ok()
        .and_then(|ms| Timestamp::from_millisecond(ms).ok())
        .map_or_else(
            || ms.to_string(),
            |t| {
                let dt = t.to_zoned(tz.clone());
                let off = dt.offset().seconds();
                let zone = if off == 0 {
                    "Z".to_string()
                } else {
                    let a = off.abs();
                    format!(
                        "{}{:02}:{:02}",
                        if off < 0 { '-' } else { '+' },
                        a / 3600,
                        a % 3600 / 60
                    )
                };
                format!(
                    "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}{zone}",
                    dt.year(),
                    dt.month(),
                    dt.day(),
                    dt.hour(),
                    dt.minute(),
                    dt.second(),
                    dt.millisecond()
                )
            },
        )
}

/// Render one log entry as one line: `<timestamp> <LEVEL> <source> <target>: <message> {fields}`.
pub fn render_log_entry(entry: &LogEntry) -> String {
    sanitize(&render_log_entry_raw(entry, &TimeZone::UTC)).into_owned()
}

/// `render_log_entry` with the timestamp shown in `tz`.
pub fn render_log_entry_in(entry: &LogEntry, tz: &TimeZone) -> String {
    sanitize(&render_log_entry_raw(entry, tz)).into_owned()
}

fn render_log_entry_raw(entry: &LogEntry, tz: &TimeZone) -> String {
    let timestamp = rfc3339_ms(entry.timestamp_ms, tz);
    let base = format!(
        "{timestamp} {:>5} {} {}: {}",
        render_log_level(entry.level),
        sanitize_line(&entry.source),
        sanitize_line(&entry.target),
        sanitize_line(&entry.message)
    );
    if entry.fields.is_empty() {
        return base;
    }
    let fields = entry
        .fields
        .iter()
        .map(|(k, v)| format!("{}={}", sanitize_line(k), sanitize_line(v)))
        .collect::<Vec<_>>()
        .join(" ");
    format!("{base} ({fields})")
}

/// Render a buffer of log entries, one per line, in the order given (already
/// oldest-first from `nos-logd`) — used for both `show log` (a snapshot) and
/// each streamed line of `show log --follow`.
pub fn render_log_entries(entries: &[LogEntry]) -> String {
    sanitize(&render_log_entries_raw(entries, &TimeZone::UTC)).into_owned()
}

/// `render_log_entries` with the timestamps shown in `tz`.
pub fn render_log_entries_in(entries: &[LogEntry], tz: &TimeZone) -> String {
    sanitize(&render_log_entries_raw(entries, tz)).into_owned()
}

fn render_log_entries_raw(entries: &[LogEntry], tz: &TimeZone) -> String {
    if entries.is_empty() {
        return none(None, "log entries");
    }
    entries
        .iter()
        .map(|e| render_log_entry_in(e, tz))
        .collect::<Vec<_>>()
        .join("\n")
}

fn mac_source_word(s: nos_proto::MacSource) -> &'static str {
    match s {
        nos_proto::MacSource::Local => "Local",
        nos_proto::MacSource::Remote => "Remote",
    }
}

/// `show fdb` without a domain, or with `mac <mac>`: one flat table of MACs
/// tagged with their domain and, when `mac` is given, the IP bindings that
/// resolve to it as a second table (#1464). `mac` is only a label for the
/// miss line: the caller already filtered the rows.
pub fn render_fdb_flat(
    macs: &[(String, nos_proto::MacEntry)],
    neighbours: &[(String, nos_proto::NeighEntry)],
    mac: Option<&str>,
) -> String {
    if macs.is_empty() && neighbours.is_empty() {
        return match mac {
            Some(m) => format!("no fdb entry for {}", sanitize(m)),
            None => "no fdb entries".to_string(),
        };
    }
    let dash = |o: Option<String>| o.unwrap_or_else(|| "-".to_string());
    let mac_rows: Vec<Vec<String>> = macs
        .iter()
        .map(|(d, e)| {
            vec![
                d.clone(),
                e.mac.clone(),
                mac_source_word(e.source).to_string(),
                dash(e.interface.clone()),
                dash(e.age_secs.map(|s| human_duration(u64::from(s)))),
                dash(e.vtep.map(|v| v.to_string())),
                dash(e.esi.clone()),
            ]
        })
        .collect();
    let mut parts = vec![table(
        &[
            Col::left("Domain"),
            Col::left("Mac"),
            Col::left("Source"),
            Col::left("Interface"),
            Col::right("Age"),
            Col::left("Vtep"),
            Col::left("Esi"),
        ],
        &mac_rows,
    )];
    let neigh_rows: Vec<Vec<String>> = neighbours
        .iter()
        .map(|(d, n)| {
            vec![
                d.clone(),
                n.ip.to_string(),
                n.mac.clone(),
                mac_source_word(n.source).to_string(),
                dash(n.vtep.map(|v| v.to_string())),
            ]
        })
        .collect();
    parts.push(table(
        &[
            Col::left("Domain"),
            Col::left("Ip"),
            Col::left("Mac"),
            Col::left("Source"),
            Col::left("Vtep"),
        ],
        &neigh_rows,
    ));
    parts.retain(|p| !p.is_empty());
    parts.join("\n\n")
}

fn render_route_source(source: RouteSourceKind) -> &'static str {
    match source {
        RouteSourceKind::Static => "static",
        RouteSourceKind::Bgp => "bgp",
        RouteSourceKind::Ospf => "ospf",
        RouteSourceKind::Connected => "connected",
        RouteSourceKind::Evpn => "evpn",
        RouteSourceKind::Vpn => "vpn",
        RouteSourceKind::Isis => "isis",
        RouteSourceKind::Leak => "leak",
        RouteSourceKind::Dhcp => "dhcp",
    }
}

/// The once-per-walk header of `show route <table>`: the table, its VRF and
/// kernel table when known, and the line codes.
pub fn render_route_header(s: &nos_proto::RibSummary) -> String {
    let mut parts = Vec::new();
    if let Some(vrf) = &s.vrf {
        parts.push(format!("vrf {}", sanitize_line(vrf)));
    }
    if let Some(t) = s.kernel_table {
        parts.push(format!("kernel table {t}"));
    }
    let detail = if parts.is_empty() {
        String::new()
    } else {
        format!(" ({})", parts.join(", "))
    };
    sanitize(&format!(
        "routing-table {}{detail}   Codes: * selected, > in FIB",
        sanitize_line(&s.table)
    ))
    .into_owned()
}

/// Render each prefix, then one line per candidate, best (winner, `*`) to
/// worst: `  *> via G dev IF [source/pref] metric N, hh:mm:ss`, `>` marking
/// the one in the FIB. Used for `show route <table>` (many entries) and
/// `show route <table> <address>` (one entry, wrapped in a slice).
pub fn render_prefix_routes(entries: &[PrefixRoutes]) -> String {
    sanitize(&render_prefix_routes_raw(entries)).into_owned()
}

/// `via ...` of one candidate: discard wording, or its hops (each with
/// `dev <interface>` when known) plus the EVPN router MAC.
fn render_route_via(candidate: &nos_proto::RouteEntry) -> String {
    if candidate.blackhole {
        return "discard (blackhole)".to_string();
    }
    if candidate.discard {
        return "discard".to_string();
    }
    // #1762: a leaked route goes through the source table's VRF.
    if let Some(from) = &candidate.leaked_from {
        return format!("via routing-table {}", sanitize_line(from));
    }
    // A `Vpn` hop shows its own PE, RD and labels.
    let gateways = candidate
        .gateways
        .iter()
        .enumerate()
        .map(|(i, gw)| {
            let mut hop = match candidate.vpn.get(i) {
                Some(v) => {
                    let labels = candidate
                        .mpls_labels
                        .get(i)
                        .into_iter()
                        .flatten()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join("/");
                    format!("{gw} pe {} rd {} label {labels}", v.pe_next_hop, v.rd)
                }
                None => gw.to_string(),
            };
            if let Some(Some(dev)) = candidate.interfaces.get(i) {
                hop = format!("{hop} dev {}", sanitize_line(dev));
            }
            // #1783: an unequal-cost hop shows its weight.
            if let Some(w) = candidate.weights.get(i) {
                hop = format!("{hop} weight {w}");
            }
            hop
        })
        .collect::<Vec<_>>()
        .join(", ");
    let evpn = candidate.evpn.as_ref().map_or_else(String::new, |e| {
        format!(" rmac {} vni {}", e.router_mac, e.vni)
    });
    format!("via {gateways}{evpn}")
}

fn render_prefix_routes_raw(entries: &[PrefixRoutes]) -> String {
    if entries.is_empty() {
        return none(None, "routes");
    }
    let mut lines = Vec::new();
    for entry in entries {
        lines.push(format!("{}", entry.prefix));
        for (i, candidate) in entry.candidates.iter().enumerate() {
            let selected = if i == 0 { '*' } else { ' ' };
            let fib = if candidate.installed { '>' } else { ' ' };
            let metric = candidate
                .metric
                .map_or_else(String::new, |m| format!(" metric {m}"));
            let backup = candidate.backup.map_or_else(String::new, |b| {
                let tunnel = if candidate.backup_tunnel {
                    "tunnel "
                } else {
                    ""
                };
                let labels = if candidate.backup_labels.is_empty() {
                    String::new()
                } else {
                    format!(
                        " labels [{}]",
                        candidate
                            .backup_labels
                            .iter()
                            .map(u32::to_string)
                            .collect::<Vec<_>>()
                            .join(" ")
                    )
                };
                format!(" backup {tunnel}{b}{labels}")
            });
            // #2059: the policies its next hops are steered onto.
            let policy = if candidate.sr_policy.is_empty() {
                String::new()
            } else {
                format!(" sr-policy {}", candidate.sr_policy.join(","))
            };
            lines.push(format!(
                "  {selected}{fib} {} [{}/{}]{metric}, {}{backup}{policy}",
                render_route_via(candidate),
                render_route_source(candidate.source),
                candidate.preference,
                crate::table::human_clock(candidate.age_secs),
            ));
        }
    }
    lines.join("\n")
}

/// Render one BGP instance's received EVPN routes, one line per route — used
/// for `show bgp evpn`.
pub fn render_bgp_evpn(instance: &str, routes: &[EvpnRouteSummary]) -> String {
    sanitize(&render_bgp_evpn_raw(instance, routes)).into_owned()
}

fn render_bgp_evpn_raw(instance: &str, routes: &[EvpnRouteSummary]) -> String {
    if routes.is_empty() {
        return none(Some(&format!("bgp instance {instance}")), "evpn routes");
    }
    format!(
        "{}\n{}",
        render_bgp_routes_header(instance),
        render_bgp_evpn_lines(routes)
    )
}

/// One line per EVPN route (no header), so a page renders on its own.
pub fn render_bgp_evpn_lines(routes: &[EvpnRouteSummary]) -> String {
    sanitize(&render_bgp_evpn_lines_raw(routes)).into_owned()
}

fn render_bgp_evpn_lines_raw(routes: &[EvpnRouteSummary]) -> String {
    routes
        .iter()
        .map(|r| {
            let tunnel = r
                .tunnel_endpoint
                .map_or_else(String::new, |t| format!(" tunnel {t}"));
            let mut line = format!(
                "{}from {} next-hop {}{tunnel} {} [{}] local-pref {} communities [{}]",
                if r.best { "> " } else { "  " },
                r.peer,
                r.next_hop,
                r.route,
                r.extended_communities.join(" "),
                r.local_pref,
                nos_proto::bgp::fmt_communities(&r.communities)
            );
            if !r.as_path.is_empty() {
                let _ =
                    std::fmt::Write::write_fmt(&mut line, format_args!(" as-path [{}]", r.as_path));
            }
            if let Some(o) = r.originator_id {
                let _ = std::fmt::Write::write_fmt(&mut line, format_args!(" originator-id {o}"));
            }
            if !r.cluster_list.is_empty() {
                let l: Vec<String> = r.cluster_list.iter().map(ToString::to_string).collect();
                let _ = std::fmt::Write::write_fmt(
                    &mut line,
                    format_args!(" cluster-list [{}]", l.join(" ")),
                );
            }
            line
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Render one BGP instance's received VPN paths of `family`, one line per
/// path, `>` marking the best per (RD, prefix) — used for `show bgp
/// vpnv4|vpnv6`.
pub fn render_bgp_vpn(
    instance: &str,
    family: nos_proto::AddressFamily,
    routes: &[nos_proto::VpnRouteSummary],
) -> String {
    sanitize(&render_bgp_vpn_raw(instance, family, routes)).into_owned()
}

fn render_bgp_vpn_raw(
    instance: &str,
    family: nos_proto::AddressFamily,
    routes: &[nos_proto::VpnRouteSummary],
) -> String {
    if routes.is_empty() {
        return none(
            Some(&format!("bgp instance {instance}")),
            &format!("{family} routes"),
        );
    }
    format!(
        "{}\n{}",
        render_bgp_routes_header(instance),
        render_bgp_vpn_lines(routes)
    )
}

/// One line per VPN path (no header), so a page renders on its own.
pub fn render_bgp_vpn_lines(routes: &[nos_proto::VpnRouteSummary]) -> String {
    sanitize(&render_bgp_vpn_lines_raw(routes)).into_owned()
}

fn render_bgp_vpn_lines_raw(routes: &[nos_proto::VpnRouteSummary]) -> String {
    routes
        .iter()
        .map(|r| {
            let labels: Vec<String> = r.labels.iter().map(u32::to_string).collect();
            let mut line = format!(
                "  {} rd {} {}{} label {} next-hop {} from {} [{}]",
                if r.best { ">" } else { " " },
                r.rd,
                r.path_id
                    .map_or(String::new(), |id| format!("path-id {id} ")),
                r.prefix,
                labels.join("/"),
                r.next_hop,
                r.peer,
                r.route_targets.join(" ")
            );
            if let Some(l) = r.local_label {
                line.push_str(" local-label ");
                line.push_str(&l.to_string());
            }
            if let Some(soo) = &r.site_of_origin {
                line.push_str(" soo ");
                line.push_str(soo);
            }
            if let Some(sid) = &r.srv6_sid {
                let _ = std::fmt::Write::write_fmt(&mut line, format_args!(" srv6-sid {sid}"));
            }
            line
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// One line per labeled-unicast path (no header), `>` marking the best per
/// prefix — used for `show bgp ipv4|ipv6 labeled-unicast` (#1819).
pub fn render_bgp_labeled_lines(routes: &[nos_proto::LabeledRouteSummary]) -> String {
    let lines: Vec<String> = routes
        .iter()
        .map(|r| {
            format!(
                "  {} {} label {} next-hop {} from {} as-path [{}] local-pref {}",
                if r.best { ">" } else { " " },
                r.prefix,
                r.label,
                r.next_hop,
                r.peer,
                r.as_path,
                r.local_pref
            )
        })
        .collect();
    sanitize(&lines.join("\n")).into_owned()
}

/// One line per `link-state-source`, before the objects of `show bgp
/// link-state`; empty when there is none.
pub fn render_link_state_sources(sources: &[nos_proto::LinkStateSourceStatus]) -> String {
    let lines = sources.iter().map(|s| {
        let state = if s.connected {
            "connected"
        } else {
            "not connected"
        };
        format!(
            "link-state-source {}: {} instance {} identifier {}, {state}, {} objects, {} stale\n",
            s.name, s.protocol, s.igp_instance, s.instance_id, s.objects, s.stale
        )
    });
    sanitize(&lines.collect::<String>()).into_owned()
}

fn link_state_node(n: &nos_proto::LinkStateNode) -> String {
    let mut out = n.router_id.clone();
    if let Some(a) = n.asn {
        let _ = write!(out, " as {a}");
    }
    if let Some(a) = &n.area {
        let _ = write!(out, " area {a}");
    }
    out
}

/// One line per BGP-LS path (no header), `>` marking the best per object, `S`
/// a stale one — used for `show bgp link-state` (#2061).
pub fn render_bgp_link_state_lines(routes: &[nos_proto::LinkStateRouteSummary]) -> String {
    let lines = routes.iter().map(|r| {
        let mark = format!(
            "{}{}",
            if r.best { '>' } else { ' ' },
            if r.stale { 'S' } else { ' ' }
        );
        let mut line = match r.kind {
            nos_proto::LinkStateKind::Unknown => format!("  {mark} unknown {}", r.nlri),
            kind => {
                let kind = match kind {
                    nos_proto::LinkStateKind::Link => "link",
                    nos_proto::LinkStateKind::Prefix => "prefix",
                    _ => "node",
                };
                format!(
                    "  {mark} {kind} {} id {} {}",
                    r.protocol,
                    r.instance_id,
                    link_state_node(&r.node)
                )
            }
        };
        if let Some(n) = &r.remote_node {
            let _ = write!(line, " -> {}", link_state_node(n));
        }
        for p in [&r.route_type, &r.prefix].into_iter().flatten() {
            let _ = write!(line, " {p}");
        }
        for d in &r.descriptors {
            let _ = write!(line, " {d}");
        }
        if !r.attributes.is_empty() {
            let _ = write!(line, " [{}]", r.attributes.join(", "));
        }
        match (r.peer, r.next_hop) {
            (Some(p), Some(nh)) => line + &format!(" next-hop {nh} from {p}"),
            _ => line + " local",
        }
    });
    sanitize(&lines.collect::<Vec<_>>().join("\n")).into_owned()
}

/// Render one BGP instance's received Flowspec rules, one line per rule —
/// used for `show bgp flowspec`.
pub fn render_bgp_flowspec(instance: &str, routes: &[FlowspecRouteSummary]) -> String {
    sanitize(&render_bgp_flowspec_raw(instance, routes)).into_owned()
}

fn render_bgp_flowspec_raw(instance: &str, routes: &[FlowspecRouteSummary]) -> String {
    if routes.is_empty() {
        return none(Some(&format!("bgp instance {instance}")), "flowspec routes");
    }
    format!(
        "{}\n{}",
        render_bgp_routes_header(instance),
        render_bgp_flowspec_lines(routes)
    )
}

/// One line per Flowspec rule (no header), so a page renders on its own.
pub fn render_bgp_flowspec_lines(routes: &[FlowspecRouteSummary]) -> String {
    sanitize(&render_bgp_flowspec_lines_raw(routes)).into_owned()
}

fn render_bgp_flowspec_lines_raw(routes: &[FlowspecRouteSummary]) -> String {
    routes
        .iter()
        .map(|r| {
            let mut line = format!(
                "  from {} {}{} [{}] {} actions: {}",
                r.peer,
                r.rd.as_ref()
                    .map_or(String::new(), |rd| format!("rd {rd} ")),
                r.path_id
                    .map_or(String::new(), |id| format!("path-id {id} "))
                    + &r.nlri,
                r.extended_communities.join(" "),
                r.validity,
                if r.actions.is_empty() {
                    "none".to_string()
                } else {
                    r.actions.join(", ")
                }
            );
            if let Some(d) = &r.dataplane {
                // The selected copy: what nos-acld made of it (#562).
                line.push_str(" dataplane: ");
                line.push_str(d);
            }
            line
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// One BGP instance's unicast routes, one line per path — `show bgp routes`.
pub fn render_bgp_routes(instance: &str, routes: &[nos_proto::BgpRouteSummary]) -> String {
    sanitize(&render_bgp_routes_raw(instance, routes)).into_owned()
}

fn render_bgp_routes_raw(instance: &str, routes: &[nos_proto::BgpRouteSummary]) -> String {
    if routes.is_empty() {
        return none(Some(&format!("bgp instance {instance}")), "routes");
    }
    format!(
        "{}\n{}",
        render_bgp_routes_header(instance),
        render_bgp_route_lines(routes)
    )
}

/// The `show bgp routes` header, printed once ahead of the pages.
pub fn render_bgp_routes_header(instance: &str) -> String {
    sanitize(&render_bgp_routes_header_raw(instance)).into_owned()
}

fn render_bgp_routes_header_raw(instance: &str) -> String {
    format!("bgp instance {instance}:")
}

/// One line per route (no header), so a page renders on its own: the lines
/// have no column widths that depend on the whole table.
pub fn render_bgp_route_lines(routes: &[nos_proto::BgpRouteSummary]) -> String {
    sanitize(&render_bgp_route_lines_raw(routes)).into_owned()
}

fn render_bgp_route_lines_raw(routes: &[nos_proto::BgpRouteSummary]) -> String {
    use nos_proto::RpkiValidationState as S;
    let opt = |v: Option<String>| v.unwrap_or_else(|| "-".to_string());
    routes
        .iter()
        .flat_map(|r| {
            let state = match r.validation_state {
                S::Valid => "valid",
                S::Invalid => "invalid",
                S::NotFound => "not-found",
            };
            let row = format!(
                "  {} {} from {} next-hop {} as-path [{}] origin-as {} local-pref {} {}",
                if r.best { ">" } else { " " },
                r.prefix,
                r.peer.map_or("local".to_string(), |p| p.to_string()),
                opt(r.next_hop.map(|p| p.to_string())),
                r.as_path,
                opt(r.origin_as.map(|a| a.to_string())),
                r.local_pref,
                state
            ) + match r.aspa_state {
                None => "",
                Some(nos_proto::AspaState::Valid) => " aspa valid",
                Some(nos_proto::AspaState::Invalid) => " aspa invalid",
                Some(nos_proto::AspaState::Unknown) => " aspa unknown",
            } + &r.tag.map_or_else(String::new, |t| format!(" tag {t}"));
            let attrs = r.unknown_attributes.iter().map(|a| {
                format!(
                    "      attr {} flags=0x{:02x} len={} {}",
                    a.attr_type,
                    a.flags,
                    a.value.len() / 2,
                    a.value
                )
            });
            std::iter::once(row).chain(attrs)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// One BGP instance's BMP stations, two lines each — `show bgp bmp`.
pub fn render_bgp_bmp(instance: &str, stations: &[nos_proto::BmpStationStatus]) -> String {
    sanitize(&render_bgp_bmp_raw(instance, stations)).into_owned()
}

fn render_bgp_bmp_raw(instance: &str, stations: &[nos_proto::BmpStationStatus]) -> String {
    if stations.is_empty() {
        return none(Some(&format!("bgp instance {instance}")), "bmp stations");
    }
    let mut lines = vec![format!("bgp instance {instance}:")];
    for s in stations {
        let f = &s.frames_sent;
        lines.push(format!(
            "  {} {}:{} {} monitor {} statistics {} peers {} overflows {} reconnects {}{}",
            s.name,
            s.address,
            s.port,
            bmp_state_word(s.state),
            bmp_monitor_word(s.monitor),
            s.statistics_interval
                .map_or_else(|| "-".to_string(), |i| format!("{i}s")),
            s.peers_monitored,
            s.overflows,
            s.reconnects,
            s.last_error.as_ref().map_or_else(String::new, |e| format!(
                " last-error \"{}\"",
                sanitize_line(e)
            )),
        ));
        lines.push(format!(
            "    sent: initiation {} peer-up {} peer-down {} route-monitoring pre {} post {} loc-rib {} end-of-rib {} stats {} termination {}",
            f.initiation,
            f.peer_up,
            f.peer_down,
            f.route_monitoring_pre,
            f.route_monitoring_post,
            f.route_monitoring_loc_rib,
            f.end_of_rib,
            f.stats,
            f.termination,
        ));
    }
    lines.join("\n")
}

fn render_ip_or_dash(addr: Option<Ipv4Addr>) -> String {
    addr.map_or_else(|| "-".to_string(), |a| a.to_string())
}

/// `OSPFv2` LS type name (RFC 2328 A.4.1, RFC 5250 opaque); unknown = the number.
pub fn ospf_lsa_type_name(t: u8) -> Cow<'static, str> {
    match t {
        1 => "router".into(),
        2 => "network".into(),
        3 => "summary".into(),
        4 => "asbr-summary".into(),
        5 => "external".into(),
        7 => "nssa".into(),
        9 => "opaque-link".into(),
        10 => "opaque-area".into(),
        11 => "opaque-as".into(),
        n => n.to_string().into(),
    }
}

const OSPF_TYPE_NAMES: &str =
    "router, network, summary, asbr-summary, external, nssa, opaque-link, opaque-area, opaque-as";

/// A `show ospf database <type>` argument: a type name or a decimal number.
pub fn parse_ospf_lsa_type(s: &str) -> Result<u8, String> {
    let l = s.to_ascii_lowercase();
    (0..=u8::MAX)
        .find(|&t| ospf_lsa_type_name(t) == l)
        .or_else(|| l.parse().ok())
        .ok_or_else(|| {
            format!(
                "unknown LSA type '{}' (use {OSPF_TYPE_NAMES} or a number)",
                sanitize_line(s)
            )
        })
}

/// Router-LSA flags as `B`/`E`/`V` letters (Nt/H are not shown).
fn router_flag_letters(flags: Option<u8>) -> String {
    let f = flags.unwrap_or(0);
    [(0x01, "B"), (0x02, "E"), (0x04, "V")]
        .iter()
        .filter(|(bit, _)| f & bit != 0)
        .map(|(_, l)| *l)
        .collect::<Vec<_>>()
        .join(",")
}

fn lsa_info(parts: &[String]) -> String {
    if parts.is_empty() {
        "-".into()
    } else {
        parts.join(" ")
    }
}

fn router_info(flags: Option<u8>, vlinks: &[Ipv4Addr]) -> Vec<String> {
    let mut parts = Vec::new();
    let letters = router_flag_letters(flags);
    if !letters.is_empty() {
        parts.push(letters);
    }
    parts.extend(vlinks.iter().map(|v| format!("vlink {v}")));
    parts
}

fn ospf_info(lsa: &LsaSummary) -> String {
    let mut parts = Vec::new();
    if let Some(m) = lsa.external_metric {
        let e = if lsa.external_type2 { "E2" } else { "E1" };
        parts.push(format!("metric {m} {e}"));
    }
    parts.extend(router_info(lsa.router_flags, &lsa.virtual_links));
    lsa_info(&parts)
}

/// Keep the LSAs of one type and/or one advertising router.
pub fn filter_ospf_database(
    entries: &[LsaSummary],
    ty: Option<u8>,
    router: Option<Ipv4Addr>,
) -> Vec<LsaSummary> {
    entries
        .iter()
        .filter(|l| ty.is_none_or(|t| l.lsa_type == t))
        .filter(|l| router.is_none_or(|r| l.advertising_router == r))
        .cloned()
        .collect()
}

const DB_COLS_HEAD: [Col; 7] = [
    Col::left("Area"),
    Col::left("Type"),
    Col::left("Link-State-ID"),
    Col::left("Adv-Router"),
    Col::right("Seq"),
    Col::right("Age"),
    Col::right("Checksum"),
];

/// Render one OSPF instance's installed-LSA headers as a table, for
/// `show ospf database`. Empty means nothing installed.
pub fn render_ospf_database(instance: &str, entries: &[LsaSummary]) -> String {
    sanitize(&render_ospf_database_raw(instance, entries, false)).into_owned()
}

/// `render_ospf_database` over a list already narrowed by
/// `filter_ospf_database`: empty means "no LSAs match".
pub fn render_ospf_database_filtered(instance: &str, entries: &[LsaSummary]) -> String {
    sanitize(&render_ospf_database_raw(instance, entries, true)).into_owned()
}

fn db_wrap(
    proto: &str,
    instance: &str,
    filtered: bool,
    rows: &[Vec<String>],
    cols: &[Col],
) -> String {
    let instance = sanitize_line(instance);
    if rows.is_empty() {
        let what = if filtered { "matching LSAs" } else { "LSAs" };
        return none(Some(&format!("{proto} instance {instance}")), what);
    }
    format!("{proto} instance {instance}:\n{}", table(cols, rows))
}

fn render_ospf_database_raw(instance: &str, entries: &[LsaSummary], filtered: bool) -> String {
    let mut cols = DB_COLS_HEAD.to_vec();
    cols.push(Col::left("Info"));
    let rows: Vec<Vec<String>> = entries
        .iter()
        .map(|l| {
            vec![
                l.area_id.to_string(),
                ospf_lsa_type_name(l.lsa_type).into_owned(),
                l.link_state_id.to_string(),
                l.advertising_router.to_string(),
                format!("0x{:08x}", l.sequence_number),
                l.age.to_string(),
                format!("0x{:04x}", l.checksum),
                ospf_info(l),
            ]
        })
        .collect();
    db_wrap("ospf", instance, filtered, &rows, &cols)
}

/// The `SRv6` lines of a `segment-routing` query (IS-IS or `OSPFv3`).
fn srv6_lines(sr: &nos_proto::Srv6Summary) -> Vec<String> {
    use nos_proto::srv6;
    let who = |router: &str, level: Option<nos_proto::IsisLevel>| match level {
        Some(l) => format!("{l} system {router}"),
        None => format!("router {router}"),
    };
    let mut lines = Vec::new();
    for r in &sr.routers {
        lines.push(format!("  srv6 {}", who(&r.router, r.level)));
    }
    for l in &sr.locators {
        lines.push(format!(
            "  srv6-locator {} prefix {} algorithm {} metric {}",
            who(&l.router, l.level),
            l.prefix,
            l.algorithm,
            l.metric
        ));
    }
    for s in &sr.sids {
        let behavior = match s.sid.behavior {
            srv6::BEHAVIOR_END => "end".to_string(),
            srv6::BEHAVIOR_END_X => "end-x".into(),
            srv6::BEHAVIOR_UN => "un".into(),
            srv6::BEHAVIOR_UA => "ua".into(),
            other => other.to_string(),
        };
        lines.push(format!(
            "  srv6-sid {} sid {} behavior {behavior} algorithm {} neighbor {} structure {}/{}/{}/{}",
            who(&s.router, s.level),
            s.sid.sid,
            s.algorithm,
            s.neighbor.as_deref().unwrap_or("-"),
            s.sid.block_len,
            s.sid.node_len,
            s.sid.function_len,
            s.sid.argument_len,
        ));
    }
    lines
}

/// The admin groups, TE metric and delay of one link's `link_attributes` entry.
fn link_attributes_text(
    groups: &[u32],
    te_metric: Option<u32>,
    min: Option<u32>,
    max: Option<u32>,
) -> String {
    let dash = |v: Option<u32>| v.map_or_else(|| "-".to_string(), |v| v.to_string());
    let groups: Vec<String> = groups.iter().map(u32::to_string).collect();
    format!(
        "admin-groups [{}] te-metric {} delay-us {}/{}",
        groups.join(","),
        dash(te_metric),
        dash(min),
        dash(max)
    )
}

/// The `link` lines of an OSPF summary's `link_attributes`.
fn ospf_link_attribute_lines(links: &[nos_proto::SrLinkAttributes]) -> Vec<String> {
    links
        .iter()
        .map(|l| {
            format!(
                "  link router {} to {} local {} {}",
                l.router,
                l.link_id,
                l.local,
                link_attributes_text(&l.admin_groups, l.te_metric, l.min_delay_us, l.max_delay_us)
            )
        })
        .collect()
}

/// `show ospfv3 segment-routing` (#1815): `render_ospf_segment_routing`'s
/// `OSPFv3` twin, with the IPv6 prefixes.
pub fn render_ospfv3_segment_routing(instance: &str, sr: &nos_proto::Ospfv3SrSummary) -> String {
    let dash = |l: Option<u32>| l.map_or_else(|| "-".to_string(), |l| l.to_string());
    let kind = |absolute: bool| if absolute { "label" } else { "index" };
    let groups = |g: &[u32]| g.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
    let mut lines = vec![format!("ospfv3 instance {instance}:")];
    for s in &sr.srgb {
        lines.push(format!(
            "  srgb router {} range {}-{}",
            s.router,
            s.base,
            s.base + s.size.saturating_sub(1)
        ));
    }
    for p in &sr.prefix_sids {
        lines.push(format!(
            "  prefix-sid router {} prefix {}/{} {} {} label {}",
            p.router,
            p.prefix,
            p.prefix_len,
            kind(p.absolute),
            p.value,
            dash(p.label),
        ));
    }
    for a in &sr.algorithms {
        lines.push(format!(
            "  algorithms router {}: {}",
            a.router,
            a.algorithms
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(" ")
        ));
    }
    for f in &sr.flex_definitions {
        let metric = match f.metric_type {
            0 => "igp",
            1 => "delay",
            2 => "te",
            _ => "unknown",
        };
        lines.push(format!(
            "  flex-algo {} router {} metric {metric} priority {} exclude [{}] include-any [{}] include-all [{}]{}",
            f.algorithm,
            f.router,
            f.priority,
            groups(&f.exclude_admin_groups),
            groups(&f.include_any_admin_groups),
            groups(&f.include_all_admin_groups),
            if f.winning { " winning" } else { "" },
        ));
    }
    for p in &sr.flex_sids {
        lines.push(format!(
            "  flex-sid algorithm {} router {} prefix {}/{} {} {} label {}",
            p.algorithm,
            p.router,
            p.prefix,
            p.prefix_len,
            kind(p.absolute),
            p.value,
            dash(p.label),
        ));
    }
    for a in &sr.adj_sids {
        lines.push(format!(
            "  adj-sid router {} neighbor-router {} lan-neighbor {} label {}",
            a.router,
            a.link_id,
            render_ip_or_dash(a.neighbor),
            a.label
        ));
    }
    lines.extend(ospf_link_attribute_lines(&sr.link_attributes));
    lines.extend(srv6_lines(&sr.srv6));
    if lines.len() == 1 {
        lines[0] = none(
            Some(&format!("ospfv3 instance {instance}")),
            "segment routing state",
        );
    }
    sanitize(&lines.join("\n")).into_owned()
}

/// `show isis segment-routing` (#2060): the lines of
/// `render_ospf_segment_routing`, by system ID and level.
pub fn render_isis_segment_routing(instance: &str, sr: &nos_proto::IsisSrSummary) -> String {
    let dash = |l: Option<u32>| l.map_or_else(|| "-".to_string(), |l| l.to_string());
    let kind = |absolute: bool| if absolute { "label" } else { "index" };
    let list = |g: &[u32]| g.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
    let mut lines = vec![format!("isis instance {instance}:")];
    for s in &sr.srgb {
        lines.push(format!(
            "  srgb {} system {} range {}-{}",
            s.level,
            s.system_id,
            s.base,
            s.base + s.size.saturating_sub(1)
        ));
    }
    for p in &sr.prefix_sids {
        lines.push(format!(
            "  prefix-sid {} system {} prefix {} {} {} label {}",
            p.level,
            p.system_id,
            p.prefix,
            kind(p.absolute),
            p.value,
            dash(p.label),
        ));
    }
    for a in &sr.algorithms {
        let algorithms: Vec<u32> = a.algorithms.iter().map(|a| u32::from(*a)).collect();
        lines.push(format!(
            "  algorithms {} system {}: {}",
            a.level,
            a.system_id,
            list(&algorithms)
        ));
    }
    for f in &sr.flex_definitions {
        let metric = match f.metric_type {
            0 => "igp",
            1 => "delay",
            2 => "te",
            _ => "unknown",
        };
        lines.push(format!(
            "  flex-algo {} {} system {} metric {metric} priority {} exclude [{}] include-any [{}] include-all [{}]{}",
            f.algorithm,
            f.level,
            f.system_id,
            f.priority,
            list(&f.exclude_admin_groups),
            list(&f.include_any_admin_groups),
            list(&f.include_all_admin_groups),
            if f.winning { " winning" } else { "" },
        ));
    }
    for p in &sr.flex_sids {
        lines.push(format!(
            "  flex-sid algorithm {} {} system {} prefix {} {} {} label {}",
            p.algorithm,
            p.level,
            p.system_id,
            p.prefix,
            kind(p.absolute),
            p.value,
            dash(p.label),
        ));
    }
    for a in &sr.adj_sids {
        lines.push(format!(
            "  adj-sid {} system {} neighbor {} lan-neighbor {} label {}",
            a.level,
            a.system_id,
            a.neighbor,
            a.lan_neighbor.as_deref().unwrap_or("-"),
            a.label
        ));
    }
    for l in &sr.link_attributes {
        lines.push(format!(
            "  link {} system {} to {} {}",
            l.level,
            l.system_id,
            l.neighbor,
            link_attributes_text(&l.admin_groups, l.te_metric, l.min_delay_us, l.max_delay_us)
        ));
    }
    lines.extend(srv6_lines(&sr.srv6));
    if lines.len() == 1 {
        lines[0] = none(
            Some(&format!("isis instance {instance}")),
            "segment routing state",
        );
    }
    sanitize(&lines.join("\n")).into_owned()
}

/// `show segment-routing policy` (#2059): one line per policy, then one per
/// candidate path with its next hops or its reason, and per segment list.
pub fn render_sr_policies(table: &str, p: &nos_proto::SrPolicies) -> String {
    let because = |r: &Option<String>| r.as_ref().map_or_default(|r| format!(": {r}"));
    let mut lines = vec![format!("routing-table {table}:")];
    for s in &p.policies {
        let state = match (s.up, s.drop_upon_invalid) {
            (true, _) => "up",
            (false, true) => "down, drops",
            (false, false) => "down",
        };
        let sid = s.binding_sid.map_or_default(|b| {
            let clash = if s.binding_sid_conflict {
                " (conflict, not installed)"
            } else {
                ""
            };
            format!(" binding-sid {b}{clash}")
        });
        lines.push(format!(
            "  policy {} color {} endpoint {}{sid}: {state}",
            s.name, s.color, s.endpoint
        ));
        for c in &s.candidate_paths {
            let mut kind = c.algorithm.map_or_default(|a| format!(" algorithm {a}"));
            if let Some(o) = &c.originator {
                let _ = write!(kind, " from bgp {o}");
            }
            if let Some(n) = &c.name {
                let _ = write!(kind, " name {n}");
            }
            let state = match (c.active, c.valid) {
                (true, _) => "active",
                (false, true) => "valid",
                (false, false) => "invalid",
            };
            lines.push(format!(
                "    candidate-path {}{kind}: {state}{}",
                c.preference,
                because(&c.reason)
            ));
            lines.extend(c.next_hops.iter().map(|h| format!("      via {h}")));
            for l in &c.segment_lists {
                let state = if l.valid { "valid" } else { "invalid" };
                lines.push(format!(
                    "      segment-list {} weight {}: {state}{}",
                    l.name,
                    l.weight,
                    because(&l.reason)
                ));
            }
        }
    }
    for o in &p.on_demand {
        let hops: Vec<String> = o.next_hops.iter().map(ToString::to_string).collect();
        let hops = if hops.is_empty() {
            "none".to_string()
        } else {
            hops.join(" ")
        };
        lines.push(format!(
            "  on-demand color {} algorithm {}: next hops {hops}",
            o.color, o.algorithm
        ));
    }
    if lines.len() == 1 {
        lines[0] = none(
            Some(&format!("routing-table {table}")),
            "segment routing policies",
        );
    }
    sanitize(&lines.join("\n")).into_owned()
}

/// `show ospf segment-routing` (#1382): one line per SRGB, Prefix-SID and
/// Adj-SID.
pub fn render_ospf_segment_routing(instance: &str, sr: &nos_proto::SrSummary) -> String {
    let dash = |l: Option<u32>| l.map_or_else(|| "-".to_string(), |l| l.to_string());
    let mut lines = vec![format!("ospf instance {instance}:")];
    for s in &sr.srgb {
        lines.push(format!(
            "  srgb router {} range {}-{}",
            s.router,
            s.base,
            s.base + s.size.saturating_sub(1)
        ));
    }
    for p in &sr.prefix_sids {
        lines.push(format!(
            "  prefix-sid router {} prefix {}/{} {} {} label {}",
            p.router,
            p.prefix,
            p.prefix_len,
            if p.absolute { "label" } else { "index" },
            p.value,
            dash(p.label),
        ));
    }
    for a in &sr.algorithms {
        lines.push(format!(
            "  algorithms router {}: {}",
            a.router,
            a.algorithms
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join(" ")
        ));
    }
    for f in &sr.flex_definitions {
        let metric = match f.metric_type {
            0 => "igp",
            1 => "delay",
            2 => "te",
            _ => "unknown",
        };
        let groups = |g: &[u32]| g.iter().map(u32::to_string).collect::<Vec<_>>().join(",");
        lines.push(format!(
            "  flex-algo {} router {} metric {metric} priority {} exclude [{}] include-any [{}] include-all [{}]{}",
            f.algorithm,
            f.router,
            f.priority,
            groups(&f.exclude_admin_groups),
            groups(&f.include_any_admin_groups),
            groups(&f.include_all_admin_groups),
            if f.winning { " winning" } else { "" },
        ));
    }
    for p in &sr.flex_sids {
        lines.push(format!(
            "  flex-sid algorithm {} router {} prefix {}/{} {} {} label {}",
            p.algorithm,
            p.router,
            p.prefix,
            p.prefix_len,
            if p.absolute { "label" } else { "index" },
            p.value,
            dash(p.label),
        ));
    }
    for a in &sr.adj_sids {
        lines.push(format!(
            "  adj-sid router {} link {} neighbor {} label {}",
            a.router,
            a.link_id,
            render_ip_or_dash(a.neighbor),
            a.label
        ));
    }
    lines.extend(ospf_link_attribute_lines(&sr.link_attributes));
    if lines.len() == 1 {
        lines[0] = none(
            Some(&format!("ospf instance {instance}")),
            "segment routing state",
        );
    }
    sanitize(&lines.join("\n")).into_owned()
}

const OSPFV3_TYPES: &[(u16, &str)] = &[
    (0x2001, "router"),
    (0x2002, "network"),
    (0x2003, "inter-area-prefix"),
    (0x2004, "inter-area-router"),
    (0x4005, "as-external"),
    (0x2007, "nssa"),
    (0x0008, "link"),
    (0x2009, "intra-area-prefix"),
    (0x000b, "grace"),
    (0xa021, "e-router"),
    (0xa022, "e-network"),
    (0xa023, "e-inter-area-prefix"),
    (0xa024, "e-inter-area-router"),
    (0xc025, "e-as-external"),
    (0xa027, "e-nssa"),
    (0x8028, "e-link"),
    (0xa029, "e-intra-area-prefix"),
    (0xa02a, "srv6-locator"),
];

/// `OSPFv3` LS type name from its function code (RFC 5340 A.4.2.1, RFC 8362
/// E-LSAs, RFC 5187 grace); unknown = `0x%04x`.
pub fn ospfv3_lsa_type_name(t: u16) -> Cow<'static, str> {
    match OSPFV3_TYPES.iter().find(|(c, _)| *c == t) {
        Some((_, n)) => (*n).into(),
        None => format!("0x{t:04x}").into(),
    }
}

/// A `show ospfv3 database <type>` argument: a type name, a decimal number or
/// `0x` hex.
pub fn parse_ospfv3_lsa_type(s: &str) -> Result<u16, String> {
    let l = s.to_ascii_lowercase();
    OSPFV3_TYPES
        .iter()
        .find(|(_, n)| *n == l)
        .map(|(c, _)| *c)
        .or_else(|| match l.strip_prefix("0x") {
            Some(h) => u16::from_str_radix(h, 16).ok(),
            None => l.parse().ok(),
        })
        .ok_or_else(|| {
            let names: Vec<&str> = OSPFV3_TYPES.iter().map(|(_, n)| *n).collect();
            format!(
                "unknown LSA type '{}' (use {}, a number or 0x hex)",
                sanitize_line(s),
                names.join(", ")
            )
        })
}

/// Keep the LSAs of one type and/or one advertising router.
pub fn filter_ospfv3_database(
    entries: &[Ospfv3LsaSummary],
    ty: Option<u16>,
    router: Option<Ipv4Addr>,
) -> Vec<Ospfv3LsaSummary> {
    entries
        .iter()
        .filter(|l| ty.is_none_or(|t| l.lsa_type == t))
        .filter(|l| router.is_none_or(|r| l.advertising_router == r))
        .cloned()
        .collect()
}

/// Render one `Ospfv3Instance`'s installed-LSA headers as a table, for
/// `show ospfv3 database`: `render_ospf_database` plus a `Link` column.
pub fn render_ospfv3_database(instance: &str, entries: &[Ospfv3LsaSummary]) -> String {
    sanitize(&render_ospfv3_database_raw(instance, entries, false)).into_owned()
}

/// `render_ospfv3_database` over a list already narrowed by
/// `filter_ospfv3_database`: empty means "no LSAs match".
pub fn render_ospfv3_database_filtered(instance: &str, entries: &[Ospfv3LsaSummary]) -> String {
    sanitize(&render_ospfv3_database_raw(instance, entries, true)).into_owned()
}

fn render_ospfv3_database_raw(
    instance: &str,
    entries: &[Ospfv3LsaSummary],
    filtered: bool,
) -> String {
    let mut cols = DB_COLS_HEAD.to_vec();
    cols.push(Col::left("Link"));
    cols.push(Col::left("Info"));
    let rows: Vec<Vec<String>> = entries
        .iter()
        .map(|l| {
            vec![
                l.area_id.to_string(),
                ospfv3_lsa_type_name(l.lsa_type).into_owned(),
                l.link_state_id.to_string(),
                l.advertising_router.to_string(),
                format!("0x{:08x}", l.sequence_number),
                l.age.to_string(),
                format!("0x{:04x}", l.checksum),
                l.link.clone().unwrap_or_else(|| "-".into()),
                lsa_info(&router_info(l.router_flags, &l.virtual_links)),
            ]
        })
        .collect();
    db_wrap("ospfv3", instance, filtered, &rows, &cols)
}

/// Render a full running-config snapshot as human-readable text: the
/// generated `nos_proto::cli::render` hierarchy, only what is configured.
pub fn render_config(config: &Config) -> String {
    sanitize(&render_config_raw(config)).into_owned()
}

fn render_config_raw(config: &Config) -> String {
    let mut doc = serde_json::to_value(config).unwrap_or_default();
    // The keystore is a section of its own: `show config admin` (#507).
    doc["admin"] = serde_json::to_value(nos_proto::Admin::default()).unwrap_or_default();
    let text = render::indent(&render::render_root(&doc));
    if text.is_empty() {
        "nothing configured".to_string()
    } else {
        text
    }
}

/// `show config <path>` (#1459): the running config scoped to the object the
/// `edit` words name. `Err`: the words name no object.
pub fn render_config_path(config: &Config, words: &[&str]) -> Result<String, String> {
    let doc = serde_json::to_value(config).unwrap_or_default();
    let segs = crate::config_grammar::resolve_path(words, &doc)
        .ok_or_else(|| format!("no such object: {}", sanitize(&words.join(" "))))?;
    let text = render::render_at(&doc, &segs).map_or_else(
        || "nothing configured here".to_string(),
        |lines| render::indent(&lines),
    );
    Ok(sanitize(&text).into_owned())
}

/// `show config [<path>] | display set` / `show this | display set` (#1462):
/// flat absolute `set` lines (`words` empty: the whole config). Each line is
/// sanitized on its own, so a forged value cannot add a `set` line. `Err`: the
/// words name no object, or the `admin` keystore.
pub fn render_display_set(config: &Config, words: &[&str]) -> Result<String, String> {
    let doc = serde_json::to_value(config).unwrap_or_default();
    let segs = crate::config_grammar::resolve_path(words, &doc)
        .filter(|s| s.first().map(String::as_str) != Some("admin"))
        .ok_or_else(|| format!("no such object: {}", sanitize(&words.join(" "))))?;
    Ok(set_lines(&doc, &segs))
}

/// `render_display_set` at an already-resolved path (`show this`).
pub fn set_lines(doc: &serde_json::Value, segs: &[String]) -> String {
    let mut doc = doc.clone();
    if let Some(o) = doc.as_object_mut() {
        o.remove("admin");
    }
    let lines = render::render_set(&doc, segs);
    if lines.is_empty() {
        return "nothing configured".into();
    }
    lines
        .iter()
        .map(|l| sanitize_line(l).into_owned())
        .collect::<Vec<_>>()
        .join("\n")
}

/// `show config admin`: the keystore, secrets as `<hidden>`.
pub fn render_admin_config(config: &Config) -> String {
    sanitize(&render_admin_config_raw(config)).into_owned()
}

fn render_admin_config_raw(config: &Config) -> String {
    let doc = serde_json::to_value(config).unwrap_or_default();
    if config.admin.keys.is_empty() {
        return none(None, "admin keys");
    }
    render::render_at(&doc, &["admin".to_string()])
        .map_or_else(String::new, |lines| render::indent(&lines))
}

/// Render a transaction's in-progress config, scoped to the current
/// navigation position: the whole config at the root, else the object the
/// position names (headed by its own words).
pub fn render_transaction(snapshot: &TransactionSnapshot, path: &Path) -> String {
    sanitize(&render_transaction_raw(snapshot, path)).into_owned()
}

fn render_transaction_raw(snapshot: &TransactionSnapshot, path: &Path) -> String {
    if path.segments().is_empty() {
        let header = if snapshot.dirty {
            format!("transaction '{}' (uncommitted changes):", snapshot.name)
        } else {
            format!("transaction '{}':", snapshot.name)
        };
        return format!("{header}\n{}", render_config(&snapshot.config));
    }
    serde_json::to_value(&snapshot.config)
        .ok()
        .and_then(|doc| render::render_at(&doc, path.segments()))
        .map_or_else(
            || "nothing configured here".to_string(),
            |lines| render::indent(&lines),
        )
}

/// Render policy source with `cat -n`-style line numbers, so `set source
/// line <n> ...`/`delete source line <n>` can be given without re-reading
/// the source in an editor first.
pub fn render_policy_source(source: &str) -> String {
    sanitize(&render_policy_source_raw(source)).into_owned()
}

fn render_policy_source_raw(source: &str) -> String {
    if source.is_empty() {
        return "(empty)".to_string();
    }
    source
        .lines()
        .enumerate()
        .map(|(i, line)| format!("{:4}  {line}", i + 1))
        .collect::<Vec<_>>()
        .join("\n")
}

// ANSI SGR codes for `render_diff`. Hand-rolled rather than pulling in a
// color crate — this is the only place in `nos-cli` that needs color, and
// keeping the base color active while toggling bold/underline (via `22;24`,
// which turns those off without a full reset) lets a diff line's word-level
// highlight nest inside its red/green without ever losing that color.
const RED: &str = "\x1b[31m";
const GREEN: &str = "\x1b[32m";
const EMPH_ON: &str = "\x1b[1;4m";
const EMPH_OFF: &str = "\x1b[22;24m";
const RESET: &str = "\x1b[0m";

/// Renders the structural difference between the running config and a
/// transaction's in-progress config, computed server-side by `nos-config`
/// (see `nos_proto::diff_configs`). `nos-cli`'s only job here is turning
/// that structured diff into colored, highlighted terminal text — with just
/// enough unmodified context (an unstyled section header) that a changed
/// field can always be traced back to the section it lives in.
pub fn render_diff(diff: &ConfigDiff, color: bool) -> String {
    // No `..`: a new `ConfigDiff` section is a compile error here, not a
    // silently missing part of `diff`.
    let ConfigDiff {
        hostname,
        bgp_instances,
        routing_tables,
        ospf_instances,
        ospfv3_instances,
        static_routing_instances,
        interfaces,
        policy_definitions,
        community_aliases,
        community_groups,
        as_path_lists,
        prefix_lists,
        broadcast_domains,
        switching_profiles,
        port_aggregates,
        lldp,
        users,
        logging,
        login_policy,
        aaa,
        bfd_profiles,
        sbfd_reflector,
        spanning_tree,
        stp_port_profiles,
        acls,
        admin,
        ra_profiles,
        lldp_med_profiles,
        ztp,
        dns,
        ntp,
        probe_policy,
        dhcp_relay_profiles,
        mirror_sessions,
        qos_profiles,
        macsec_profiles,
        stamp_profiles,
        stamp_sessions,
        stamp_reflectors,
        isis_instances,
        isis_profiles,
        anycast_gateway_mac,
        timezone,
        sflow,
        dhcp_client_profiles,
    } = diff;
    let mut lines = Vec::new();

    for field in hostname.iter().chain(anycast_gateway_mac).chain(timezone) {
        render_field_diff(&mut lines, field, "", color);
    }
    for field in lldp
        .iter()
        .chain(logging)
        .chain(login_policy)
        .chain(aaa)
        .chain(sbfd_reflector)
        .chain(spanning_tree)
        .chain(ztp)
        .chain(dns)
        .chain(ntp)
        .chain(probe_policy)
        .chain(sflow)
        .chain(admin)
    {
        render_field_diff(&mut lines, field, "", color);
    }

    for sections in [
        users,
        bgp_instances,
        routing_tables,
        ospf_instances,
        ospfv3_instances,
        static_routing_instances,
        interfaces,
        port_aggregates,
        broadcast_domains,
        switching_profiles,
        policy_definitions,
        community_aliases,
        community_groups,
        as_path_lists,
        prefix_lists,
        bfd_profiles,
        stp_port_profiles,
        acls,
        ra_profiles,
        lldp_med_profiles,
        dhcp_relay_profiles,
        mirror_sessions,
        qos_profiles,
        macsec_profiles,
        stamp_profiles,
        stamp_sessions,
        stamp_reflectors,
        isis_instances,
        isis_profiles,
        dhcp_client_profiles,
    ] {
        for section in sections {
            render_section(&mut lines, section, 0, color);
        }
    }

    lines.join("\n")
}

/// Renders one `SectionDiff` at `depth` levels of nesting (2 spaces per
/// level, matching the existing single-level indent), then recurses into
/// its `subsections` one level deeper.
fn render_section(lines: &mut Vec<String>, section: &SectionDiff, depth: usize, color: bool) {
    let indent = "  ".repeat(depth);
    let header = format!("{indent}{}:", sanitize(&section.header));
    match section.status {
        // The section itself didn't change — only shown so a reader can
        // tell which section its changed fields (below) belong to.
        DiffStatus::Modified => lines.push(context_line(&header)),
        DiffStatus::Added => lines.push(added_line(&header, color)),
        DiffStatus::Removed => lines.push(removed_line(&header, color)),
    }
    let field_indent = "  ".repeat(depth + 1);
    for field in &section.fields {
        render_field_diff(lines, field, &field_indent, color);
    }
    for subsection in &section.subsections {
        render_section(lines, subsection, depth + 1, color);
    }
}

fn render_field_diff(lines: &mut Vec<String>, field: &FieldDiff, indent: &str, color: bool) {
    // Values are escaped before the SGR codes go on: this renderer's output
    // legitimately contains ESC, so it has no final `sanitize` pass (#1365).
    let label = sanitize(&field.label);
    let old = field.old.as_deref().map(sanitize);
    let new = field.new.as_deref().map(sanitize);
    match (&old, &new) {
        (Some(old), Some(new)) => {
            let (old_h, new_h) = highlight(old, new, color);
            lines.push(removed_line(&format!("{indent}{label}: {old_h}"), color));
            lines.push(added_line(&format!("{indent}{label}: {new_h}"), color));
        }
        (None, Some(new)) => {
            lines.push(added_line(&format!("{indent}{label}: {new}"), color));
        }
        (Some(old), None) => {
            lines.push(removed_line(&format!("{indent}{label}: {old}"), color));
        }
        (None, None) => {}
    }
}

fn context_line(text: &str) -> String {
    format!("  {text}")
}

fn added_line(text: &str, color: bool) -> String {
    styled_line('+', GREEN, text, color)
}

fn removed_line(text: &str, color: bool) -> String {
    styled_line('-', RED, text, color)
}

/// Marks every line of `text`, so a multi-line value (a policy's source)
/// stays readable as part of the diff.
fn styled_line(marker: char, code: &str, text: &str, color: bool) -> String {
    // Callers always pass at least a label, so `lines()` is never empty.
    text.lines()
        .map(|line| {
            if color {
                format!("{marker} {code}{line}{RESET}")
            } else {
                format!("{marker} {line}")
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Highlights only the substring that actually differs between `old` and
/// `new` (a simple common-prefix/common-suffix split, not a full LCS/Myers
/// diff — config field values are short atomic strings like hostnames,
/// ASNs, and IPs, not prose). Returns plain, unmarked strings when `color`
/// is off.
fn highlight(old: &str, new: &str, color: bool) -> (String, String) {
    if !color {
        return (old.to_string(), new.to_string());
    }
    let old_chars: Vec<char> = old.chars().collect();
    let new_chars: Vec<char> = new.chars().collect();
    let (prefix, suffix) = common_affixes(&old_chars, &new_chars);
    (
        emphasize_middle(&old_chars, prefix, suffix),
        emphasize_middle(&new_chars, prefix, suffix),
    )
}

/// Common prefix/suffix character counts between `a` and `b`, capped so
/// they never overlap.
fn common_affixes(a: &[char], b: &[char]) -> (usize, usize) {
    let limit = a.len().min(b.len());
    let prefix = a.iter().zip(b.iter()).take_while(|(x, y)| x == y).count();
    let max_suffix = a
        .iter()
        .rev()
        .zip(b.iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let suffix = max_suffix.min(limit - prefix);
    (prefix, suffix)
}

fn emphasize_middle(chars: &[char], prefix: usize, suffix: usize) -> String {
    let end = chars.len() - suffix;
    let head: String = chars[..prefix].iter().collect();
    let mid: String = chars[prefix..end].iter().collect();
    let tail: String = chars[end..].iter().collect();
    if mid.is_empty() {
        return format!("{head}{tail}");
    }
    format!("{head}{EMPH_ON}{mid}{EMPH_OFF}{tail}")
}

#[cfg(test)]
mod tests {
    #[test]
    fn times_render_in_the_configured_zone() {
        // 2023-11-14 22:13:20 UTC (winter) and 2023-07-14 22:13:20 UTC (summer).
        let (w, su) = (1_700_000_000_u64, 1_689_372_800_u64);
        let paris = zone("Europe/Paris");
        assert_eq!(wall(w, &paris), "2023-11-14 23:13:20");
        assert_eq!(wall(su, &paris), "2023-07-15 00:13:20");
        assert_eq!(wall(w, &zone("Asia/Kolkata")), "2023-11-15 03:43:20");
        assert_eq!(wall(w, &zone("America/St_Johns")), "2023-11-14 18:43:20");
        assert_eq!(wall(w, &zone("UTC")), utc(w));
        // Unknown name: UTC, never an error.
        assert_eq!(wall(w, &zone("Mars/Olympus")), utc(w));
        assert_eq!(
            rfc3339_ms(w * 1000 + 7, &paris),
            "2023-11-14T23:13:20.007+01:00"
        );
        assert_eq!(
            rfc3339_ms(su * 1000, &paris),
            "2023-07-15T00:13:20.000+02:00"
        );
        assert_eq!(
            rfc3339_ms(w * 1000, &zone("Asia/Kolkata")),
            "2023-11-15T03:43:20.000+05:30"
        );
        assert_eq!(
            rfc3339_ms(w * 1000, &zone("America/St_Johns")),
            "2023-11-14T18:43:20.000-03:30"
        );
        assert_eq!(
            rfc3339_ms(w * 1000, &zone("UTC")),
            "2023-11-14T22:13:20.000Z"
        );
        assert_eq!(rfc3339_ms(u64::MAX, &paris), u64::MAX.to_string());
    }

    #[test]
    fn utc_formats_a_unix_time() {
        assert_eq!(utc(1_700_000_000), "2023-11-14 22:13:20");
        assert_eq!(utc(u64::MAX), u64::MAX.to_string());
    }

    use std::net::Ipv4Addr;

    use nos_proto::SectionDiff;

    use super::*;

    #[test]
    fn route_lines_show_dev_metric_fib_and_age_and_a_header_once() {
        let mut e = nos_proto::RouteEntry {
            leaked_from: None,
            sr_policy: Vec::new(),
            weights: Vec::new(),
            gateways: vec!["10.0.0.3".parse().unwrap(), "10.0.1.3".parse().unwrap()],
            source: RouteSourceKind::Ospf,
            backup: None,
            discard: false,
            evpn: None,
            backup_tunnel: false,
            mpls_labels: vec![],
            vpn: vec![],
            blackhole: false,
            metric: Some(30),
            preference: 110,
            age_secs: 3723,
            interfaces: vec![Some("eth0".to_string()), None],
            installed: true,
            tag: None,
            backup_labels: Vec::new(),
        };
        let mut loser = e.clone();
        loser.installed = false;
        loser.metric = None;
        loser.interfaces = vec![Some("eth0\n  *> via 6.6.6.6\x1b[31m".to_string())];
        e.age_secs = 3723;
        let routes = [PrefixRoutes {
            prefix: "10.9.0.0/24".parse().unwrap(),
            candidates: vec![e, loser],
        }];
        assert_eq!(
            render_prefix_routes(&routes),
            "10.9.0.0/24\n  *> via 10.0.0.3 dev eth0, 10.0.1.3 [ospf/110] metric 30, 01:02:03\n   \
             \x20 via 10.0.0.3 dev eth0\\n  *> via 6.6.6.6\\x1b[31m, 10.0.1.3 [ospf/110], 01:02:03"
        );
        let mut s = nos_proto::RibSummary {
            table: "rt1".to_string(),
            vrf: Some("vrf-rt1".to_string()),
            kernel_table: Some(100),
            ipv4_prefixes: 0,
            ipv6_prefixes: 0,
            sources: vec![],
        };
        assert_eq!(
            render_route_header(&s),
            "routing-table rt1 (vrf vrf-rt1, kernel table 100)   Codes: * selected, > in FIB"
        );
        s.vrf = None;
        s.kernel_table = None;
        assert_eq!(
            render_route_header(&s),
            "routing-table rt1   Codes: * selected, > in FIB"
        );
    }

    #[test]
    fn discard_route_renders_as_discard() {
        let routes = [PrefixRoutes {
            prefix: "203.0.113.120/29".parse().unwrap(),
            candidates: vec![nos_proto::RouteEntry {
                leaked_from: None,
                sr_policy: Vec::new(),
                weights: Vec::new(),
                gateways: vec![],
                source: nos_proto::RouteSourceKind::Ospf,
                backup: None,
                discard: true,
                evpn: None,
                backup_tunnel: false,
                mpls_labels: vec![],
                vpn: vec![],
                blackhole: false,
                metric: None,
                preference: 0,
                age_secs: 0,
                interfaces: vec![],
                installed: false,
                tag: None,
                backup_labels: Vec::new(),
            }],
        }];
        assert_eq!(
            render_prefix_routes(&routes),
            "203.0.113.120/29\n  *  discard [ospf/0], 00:00:00"
        );
    }

    #[test]
    fn bgp_blackhole_renders_as_blackhole() {
        let routes = [PrefixRoutes {
            prefix: "198.51.100.7/32".parse().unwrap(),
            candidates: vec![nos_proto::RouteEntry {
                leaked_from: None,
                sr_policy: Vec::new(),
                weights: Vec::new(),
                gateways: vec![],
                source: nos_proto::RouteSourceKind::Bgp,
                backup: None,
                discard: true,
                evpn: None,
                backup_tunnel: false,
                mpls_labels: vec![],
                vpn: vec![],
                blackhole: true,
                metric: None,
                preference: 0,
                age_secs: 0,
                interfaces: vec![],
                installed: false,
                tag: None,
                backup_labels: Vec::new(),
            }],
        }];
        assert_eq!(
            render_prefix_routes(&routes),
            "198.51.100.7/32\n  *  discard (blackhole) [bgp/0], 00:00:00"
        );
    }

    #[test]
    fn evpn_route_renders_its_router_mac_and_vni() {
        let routes = [PrefixRoutes {
            prefix: "10.2.0.0/24".parse().unwrap(),
            candidates: vec![nos_proto::RouteEntry {
                leaked_from: None,
                sr_policy: Vec::new(),
                weights: Vec::new(),
                gateways: vec!["10.50.0.3".parse().unwrap()],
                source: nos_proto::RouteSourceKind::Evpn,
                backup: None,
                discard: false,
                evpn: Some(nos_proto::EvpnRouteInfo {
                    vtep: "10.50.0.3".parse().unwrap(),
                    router_mac: "02:00:00:00:00:03".to_string(),
                    vni: 5000,
                }),
                backup_tunnel: false,
                mpls_labels: vec![],
                vpn: vec![],
                blackhole: false,
                metric: None,
                preference: 0,
                age_secs: 0,
                interfaces: vec![],
                installed: false,
                tag: None,
                backup_labels: Vec::new(),
            }],
        }];
        assert_eq!(
            render_prefix_routes(&routes),
            "10.2.0.0/24\n  *  via 10.50.0.3 rmac 02:00:00:00:00:03 vni 5000 [evpn/0], 00:00:00"
        );
    }

    #[test]
    fn vpn_route_renders_its_pe_rd_and_labels() {
        let routes = [PrefixRoutes {
            prefix: "10.10.0.0/24".parse().unwrap(),
            candidates: vec![nos_proto::RouteEntry {
                leaked_from: None,
                sr_policy: Vec::new(),
                weights: Vec::new(),
                gateways: vec!["10.0.0.3".parse().unwrap()],
                source: nos_proto::RouteSourceKind::Vpn,
                backup: None,
                discard: false,
                evpn: None,
                backup_tunnel: false,
                mpls_labels: vec![vec![100, 7]],
                vpn: vec![nos_proto::VpnRouteInfo {
                    srv6_sid: None,
                    pe_next_hop: "192.0.2.3".parse().unwrap(),
                    rd: "65001:1".to_string(),
                }],
                blackhole: false,
                metric: None,
                preference: 0,
                age_secs: 0,
                interfaces: vec![],
                installed: false,
                tag: None,
                backup_labels: Vec::new(),
            }],
        }];
        assert_eq!(
            render_prefix_routes(&routes),
            "10.10.0.0/24\n  *  via 10.0.0.3 pe 192.0.2.3 rd 65001:1 label 100/7 [vpn/0], 00:00:00"
        );
    }

    /// #594: each next hop of a multipath `Vpn` candidate shows its own PE,
    /// RD and labels, the same gateway twice included.
    #[test]
    fn a_multipath_vpn_route_renders_each_hop_with_its_labels() {
        let info = |rd: &str| nos_proto::VpnRouteInfo {
            srv6_sid: None,
            pe_next_hop: "192.0.2.3".parse().unwrap(),
            rd: rd.to_string(),
        };
        let routes = [PrefixRoutes {
            prefix: "10.10.0.0/24".parse().unwrap(),
            candidates: vec![nos_proto::RouteEntry {
                leaked_from: None,
                sr_policy: Vec::new(),
                weights: Vec::new(),
                gateways: vec!["10.0.0.3".parse().unwrap(), "10.0.0.3".parse().unwrap()],
                source: nos_proto::RouteSourceKind::Vpn,
                backup: None,
                discard: false,
                evpn: None,
                backup_tunnel: false,
                mpls_labels: vec![vec![100], vec![200]],
                vpn: vec![info("65001:1"), info("65001:2")],
                blackhole: false,
                metric: None,
                preference: 0,
                age_secs: 0,
                interfaces: vec![],
                installed: false,
                tag: None,
                backup_labels: Vec::new(),
            }],
        }];
        assert_eq!(
            render_prefix_routes(&routes),
            "10.10.0.0/24\n  *  via 10.0.0.3 pe 192.0.2.3 rd 65001:1 label 100, \
             10.0.0.3 pe 192.0.2.3 rd 65001:2 label 200 [vpn/0], 00:00:00"
        );
    }

    #[test]
    fn ecmp_route_renders_every_gateway_on_one_line() {
        let routes = [PrefixRoutes {
            prefix: "203.0.113.80/32".parse().unwrap(),
            candidates: vec![nos_proto::RouteEntry {
                leaked_from: None,
                sr_policy: Vec::new(),
                weights: Vec::new(),
                gateways: vec!["10.0.0.2".parse().unwrap(), "10.0.1.2".parse().unwrap()],
                source: nos_proto::RouteSourceKind::Ospf,
                backup: Some("10.0.1.3".parse().unwrap()),
                discard: false,
                evpn: None,
                backup_tunnel: false,
                mpls_labels: vec![],
                vpn: vec![],
                blackhole: false,
                metric: None,
                preference: 0,
                age_secs: 0,
                interfaces: vec![],
                installed: false,
                tag: None,
                backup_labels: Vec::new(),
            }],
        }];
        assert_eq!(
            render_prefix_routes(&routes),
            "203.0.113.80/32\n  *  via 10.0.0.2, 10.0.1.2 [ospf/0], 00:00:00 backup 10.0.1.3"
        );
    }

    #[test]
    fn remote_lfa_backup_renders_as_a_tunnel() {
        let routes = [PrefixRoutes {
            prefix: "203.0.113.80/32".parse().unwrap(),
            candidates: vec![nos_proto::RouteEntry {
                leaked_from: None,
                sr_policy: Vec::new(),
                weights: Vec::new(),
                gateways: vec!["10.0.0.2".parse().unwrap()],
                source: nos_proto::RouteSourceKind::Ospf,
                backup: Some("203.0.113.84".parse().unwrap()),
                discard: false,
                evpn: None,
                backup_tunnel: true,
                mpls_labels: vec![],
                vpn: vec![],
                blackhole: false,
                metric: None,
                preference: 0,
                age_secs: 0,
                interfaces: vec![],
                installed: false,
                tag: None,
                backup_labels: Vec::new(),
            }],
        }];
        assert_eq!(
            render_prefix_routes(&routes),
            "203.0.113.80/32\n  *  via 10.0.0.2 [ospf/0], 00:00:00 backup tunnel 203.0.113.84"
        );
    }

    #[test]
    fn sr_policies_render_state_reason_and_on_demand() {
        use nos_proto::{SrListState, SrOnDemandState, SrPathState, SrPolicies, SrPolicyState};
        let path = |preference, algorithm, active, valid, reason: Option<&str>| SrPathState {
            preference,
            protocol_origin: 30,
            originator: None,
            name: None,
            algorithm,
            active,
            valid,
            reason: reason.map(str::to_string),
            next_hops: vec![],
            segment_lists: vec![],
        };
        let mut best = path(200, None, true, true, None);
        best.next_hops = vec!["10.0.2.3 labels 16003/16004".into()];
        best.segment_lists = vec![SrListState {
            name: "VIA-C".into(),
            weight: 3,
            valid: true,
            reason: None,
        }];
        let policy = SrPolicyState {
            name: "GOLD".into(),
            color: 100,
            endpoint: "10.255.0.4".parse().unwrap(),
            up: true,
            active_preference: Some(200),
            binding_sid: Some(15100),
            binding_sid_conflict: true,
            drop_upon_invalid: false,
            candidate_paths: vec![
                best,
                path(100, Some(128), false, true, Some("lower preference")),
            ],
        };
        let mut down = policy.clone();
        down.up = false;
        down.drop_upon_invalid = true;
        down.binding_sid = None;
        let mut received = path(50, None, false, true, None);
        received.originator = Some("65000/10.255.0.9/1".into());
        received.name = Some("from-pce".into());
        let policy = SrPolicyState {
            candidate_paths: [policy.candidate_paths, vec![received]].concat(),
            ..policy
        };
        down.candidate_paths = vec![path(1, None, false, false, Some("no valid segment list"))];
        let mut all = SrPolicies {
            policies: vec![policy, down.clone()],
            on_demand: vec![
                SrOnDemandState {
                    color: 200,
                    algorithm: 128,
                    next_hops: vec!["10.255.0.4".parse().unwrap()],
                },
                SrOnDemandState {
                    color: 300,
                    algorithm: 129,
                    next_hops: vec![],
                },
            ],
        };
        assert_eq!(
            render_sr_policies("rt1", &all),
            "routing-table rt1:\n  \
             policy GOLD color 100 endpoint 10.255.0.4 binding-sid 15100 (conflict, not installed): up\n    \
             candidate-path 200: active\n      \
             via 10.0.2.3 labels 16003/16004\n      \
             segment-list VIA-C weight 3: valid\n    \
             candidate-path 100 algorithm 128: valid: lower preference\n    \
             candidate-path 50 from bgp 65000/10.255.0.9/1 name from-pce: valid\n  \
             policy GOLD color 100 endpoint 10.255.0.4: down, drops\n    \
             candidate-path 1: invalid: no valid segment list\n  \
             on-demand color 200 algorithm 128: next hops 10.255.0.4\n  \
             on-demand color 300 algorithm 129: next hops none"
        );
        down.drop_upon_invalid = false;
        all.policies = vec![down];
        assert!(render_sr_policies("rt1", &all).contains("10.255.0.4: down\n"));
        assert_eq!(
            render_sr_policies("rt1", &SrPolicies::default()),
            "routing-table rt1: no segment routing policies"
        );
    }

    #[test]
    fn ti_lfa_backup_renders_its_label_stack() {
        let routes = [PrefixRoutes {
            prefix: "203.0.113.80/32".parse().unwrap(),
            candidates: vec![nos_proto::RouteEntry {
                leaked_from: None,
                sr_policy: vec!["GOLD".to_string()],
                weights: Vec::new(),
                gateways: vec!["10.0.0.2".parse().unwrap()],
                source: nos_proto::RouteSourceKind::Ospf,
                backup: Some("10.0.0.9".parse().unwrap()),
                discard: false,
                evpn: None,
                backup_tunnel: false,
                mpls_labels: vec![],
                vpn: vec![],
                blackhole: false,
                metric: None,
                preference: 0,
                age_secs: 0,
                interfaces: vec![],
                installed: false,
                tag: None,
                backup_labels: vec![16004, 24043],
            }],
        }];
        assert_eq!(
            render_prefix_routes(&routes),
            "203.0.113.80/32\n  *  via 10.0.0.2 [ospf/0], 00:00:00 backup 10.0.0.9 labels [16004 24043] sr-policy GOLD"
        );
    }

    fn field(label: &str, old: Option<&str>, new: Option<&str>) -> FieldDiff {
        FieldDiff {
            label: label.to_string(),
            old: old.map(str::to_string),
            new: new.map(str::to_string),
        }
    }

    #[test]
    fn render_diff_hostname_change_no_color() {
        let diff = ConfigDiff {
            hostname: Some(field("hostname", Some("router-a"), Some("router-b"))),
            bgp_instances: vec![],
            ..Default::default()
        };
        assert_eq!(
            render_diff(&diff, false),
            "- hostname: router-a\n+ hostname: router-b"
        );
    }

    #[test]
    fn render_diff_shows_l2_and_policy_sections() {
        let base = nos_proto::Config::default();
        let mut candidate = base.clone();
        candidate
            .broadcast_domains
            .push(nos_proto::BroadcastDomain {
                name: "blue".into(),
                ..Default::default()
            });
        candidate
            .switching_profiles
            .push(nos_proto::SwitchingProfile {
                name: "trunk".into(),
                ..Default::default()
            });
        candidate
            .policy_definitions
            .push(nos_proto::PolicyDefinition {
                name: "p1".into(),
                source: "if this.prefix in 10.0.0.0/8:\n    reject\naccept\n".into(),
            });
        let out = render_diff(&nos_proto::diff_configs(&base, &candidate), false);
        for want in [
            "+ broadcast domain blue:",
            "+ switching-profile trunk:",
            "+ policy-definition p1:",
            "+   source: if this.prefix in 10.0.0.0/8:\n+     reject\n+ accept",
        ] {
            assert!(out.contains(want), "{want:?} missing from:\n{out}");
        }
    }

    #[test]
    fn render_diff_modified_section_shows_unstyled_header_as_context() {
        let diff = ConfigDiff {
            hostname: None,
            bgp_instances: vec![SectionDiff {
                header: "bgp instance r1".to_string(),
                name: "r1".to_string(),
                status: DiffStatus::Modified,
                fields: vec![field("asn", Some("65000"), Some("65001"))],
                subsections: vec![],
            }],
            ..Default::default()
        };
        assert_eq!(
            render_diff(&diff, false),
            "  bgp instance r1:\n-   asn: 65000\n+   asn: 65001"
        );
    }

    #[test]
    fn render_diff_added_section_marks_every_line() {
        let diff = ConfigDiff {
            hostname: None,
            bgp_instances: vec![SectionDiff {
                header: "bgp instance r1".to_string(),
                name: "r1".to_string(),
                status: DiffStatus::Added,
                fields: vec![
                    field("router-id", None, Some("1.1.1.1")),
                    field("asn", None, Some("65000")),
                ],
                subsections: vec![],
            }],
            ..Default::default()
        };
        assert_eq!(
            render_diff(&diff, false),
            "+ bgp instance r1:\n+   router-id: 1.1.1.1\n+   asn: 65000"
        );
    }

    #[test]
    fn render_diff_removed_section_marks_every_line() {
        let diff = ConfigDiff {
            hostname: None,
            bgp_instances: vec![SectionDiff {
                header: "bgp instance r1".to_string(),
                name: "r1".to_string(),
                status: DiffStatus::Removed,
                fields: vec![field("asn", Some("65000"), None)],
                subsections: vec![],
            }],
            ..Default::default()
        };
        assert_eq!(
            render_diff(&diff, false),
            "- bgp instance r1:\n-   asn: 65000"
        );
    }

    #[test]
    fn highlight_marks_only_differing_middle() {
        let (old, new) = highlight("65000", "65001", true);
        assert_eq!(old, format!("6500{EMPH_ON}0{EMPH_OFF}"));
        assert_eq!(new, format!("6500{EMPH_ON}1{EMPH_OFF}"));
    }

    #[test]
    fn highlight_handles_pure_suffix_addition() {
        let (old, new) = highlight("ab", "abc", true);
        assert_eq!(old, "ab");
        assert_eq!(new, format!("ab{EMPH_ON}c{EMPH_OFF}"));
    }

    #[test]
    fn highlight_without_color_is_plain() {
        let (old, new) = highlight("65000", "65001", false);
        assert_eq!(old, "65000");
        assert_eq!(new, "65001");
    }

    fn log_entry(source: &str, message: &str) -> LogEntry {
        LogEntry {
            timestamp_ms: 0,
            level: LogLevel::Info,
            source: source.to_string(),
            target: "nos_rib::reconcile".to_string(),
            message: message.to_string(),
            fields: vec![("table".to_string(), "rt1".to_string())],
        }
    }

    #[test]
    fn render_log_entries_empty_buffer() {
        assert_eq!(render_log_entries(&[]), "no log entries");
    }

    #[test]
    fn render_log_entry_includes_timestamp_level_source_and_fields() {
        let rendered = render_log_entry(&log_entry("nos-ribd[rt1]", "resynced"));
        assert_eq!(
            rendered,
            "1970-01-01T00:00:00.000Z  INFO nos-ribd[rt1] nos_rib::reconcile: resynced (table=rt1)"
        );
    }

    #[test]
    fn render_log_entries_joins_multiple_lines() {
        let entries = vec![log_entry("a", "one"), log_entry("b", "two")];
        let rendered = render_log_entries(&entries);
        assert_eq!(rendered.lines().count(), 2);
    }

    #[test]
    fn render_diff_nested_subsection_indents_one_level_deeper() {
        let diff = ConfigDiff {
            hostname: None,
            bgp_instances: vec![SectionDiff {
                header: "bgp instance r1".to_string(),
                name: "r1".to_string(),
                status: DiffStatus::Modified,
                fields: vec![],
                subsections: vec![SectionDiff {
                    header: "peer-group pg1".to_string(),
                    name: "pg1".to_string(),
                    status: DiffStatus::Modified,
                    fields: vec![field("remote-as", Some("65001"), Some("65002"))],
                    subsections: vec![],
                }],
            }],
            ..Default::default()
        };
        assert_eq!(
            render_diff(&diff, false),
            "  bgp instance r1:\n    peer-group pg1:\n-     remote-as: 65001\n+     remote-as: 65002"
        );
    }

    #[test]
    fn render_bgp_bmp_lists_two_lines_per_station() {
        use nos_proto::{BmpFrameCounts, BmpMonitor, BmpStationState, BmpStationStatus};
        assert_eq!(
            render_bgp_bmp("r1", &[]),
            "bgp instance r1: no bmp stations"
        );
        let s = BmpStationStatus {
            name: "c1".into(),
            address: "192.0.2.9".parse().unwrap(),
            port: 11019,
            state: BmpStationState::Backoff,
            connected_since: None,
            monitor: BmpMonitor::Both,
            statistics_interval: Some(60),
            peers_monitored: 2,
            frames_sent: BmpFrameCounts {
                route_monitoring_pre: 4,
                ..Default::default()
            },
            overflows: 1,
            reconnects: 3,
            last_error: Some("refused".into()),
        };
        let out = render_bgp_bmp("r1", &[s]);
        assert!(out.contains("c1 192.0.2.9:11019 backoff monitor both statistics 60s peers 2 overflows 1 reconnects 3 last-error \"refused\""));
        assert!(out.contains("route-monitoring pre 4 post 0 loc-rib 0 end-of-rib 0"));
    }

    #[test]
    fn render_bgp_routes_marks_best_and_state() {
        use nos_proto::{BgpRouteSummary, RpkiValidationState as S};
        assert_eq!(render_bgp_routes("r1", &[]), "bgp instance r1: no routes");
        let r = |peer: Option<&str>, best, state| BgpRouteSummary {
            prefix: "192.0.2.0/24".to_string(),
            peer: peer.map(|p| p.parse().unwrap()),
            next_hop: peer.map(|p| p.parse().unwrap()),
            as_path: "65001 65002".to_string(),
            origin_as: Some(65002),
            local_pref: 100,
            best,
            validation_state: state,
            unknown_attributes: vec![],
            tag: None,
            aspa_state: None,
        };
        let local = BgpRouteSummary {
            as_path: String::new(),
            origin_as: None,
            ..r(None, false, S::NotFound)
        };
        assert_eq!(
            render_bgp_routes(
                "r1",
                &[
                    r(Some("10.0.0.2"), true, S::Valid),
                    r(Some("10.0.0.3"), false, S::Invalid),
                    local
                ]
            ),
            "bgp instance r1:\n  > 192.0.2.0/24 from 10.0.0.2 next-hop 10.0.0.2 as-path [65001 65002] origin-as 65002 local-pref 100 valid\n    192.0.2.0/24 from 10.0.0.3 next-hop 10.0.0.3 as-path [65001 65002] origin-as 65002 local-pref 100 invalid\n    192.0.2.0/24 from local next-hop - as-path [] origin-as - local-pref 100 not-found"
        );
    }

    #[test]
    fn render_bgp_routes_shows_a_tag_only_when_set() {
        let mut r = nos_proto::BgpRouteSummary {
            prefix: "192.0.2.0/24".to_string(),
            peer: None,
            next_hop: None,
            as_path: String::new(),
            origin_as: None,
            local_pref: 100,
            best: true,
            validation_state: nos_proto::RpkiValidationState::Valid,
            unknown_attributes: vec![],
            tag: None,
            aspa_state: None,
        };
        assert!(!render_bgp_route_lines(&[r.clone()]).contains("tag"));
        r.tag = Some(7);
        assert!(render_bgp_route_lines(&[r.clone()]).ends_with("valid tag 7"));
        for (state, end) in [
            (nos_proto::AspaState::Valid, "valid aspa valid tag 7"),
            (nos_proto::AspaState::Invalid, "valid aspa invalid tag 7"),
            (nos_proto::AspaState::Unknown, "valid aspa unknown tag 7"),
        ] {
            r.aspa_state = Some(state);
            assert!(render_bgp_route_lines(&[r.clone()]).ends_with(end));
        }
    }

    #[test]
    fn render_bgp_routes_lists_unknown_attributes_under_their_row() {
        use nos_proto::{BgpRouteSummary, RpkiValidationState as S, UnknownAttributeSummary as U};
        let r = |unknown_attributes| BgpRouteSummary {
            prefix: "192.0.2.0/24".to_string(),
            peer: None,
            next_hop: None,
            as_path: String::new(),
            origin_as: None,
            local_pref: 100,
            best: true,
            validation_state: S::Valid,
            unknown_attributes,
            tag: None,
            aspa_state: None,
        };
        let u = |attr_type, flags, value: &str| U {
            attr_type,
            flags,
            value: value.into(),
        };
        let row =
            "  > 192.0.2.0/24 from local next-hop - as-path [] origin-as - local-pref 100 valid";
        assert_eq!(render_bgp_route_lines(&[r(vec![])]), row);
        assert_eq!(
            render_bgp_route_lines(&[r(vec![u(0xfe, 0xe0, "deadbeef"), u(7, 0xc0, "")]), r(vec![])]),
            format!("{row}\n      attr 254 flags=0xe0 len=4 deadbeef\n      attr 7 flags=0xc0 len=0 \n{row}")
        );
    }

    #[test]
    fn render_bgp_vpn_marks_the_best_path() {
        let family = nos_proto::AddressFamily::Vpnv4Unicast;
        assert_eq!(
            render_bgp_vpn("r1", family, &[]),
            "bgp instance r1: no vpnv4 routes"
        );
        let r = |best, labels: Vec<u32>| nos_proto::VpnRouteSummary {
            local_label: None,
            srv6_sid: None,
            peer: "10.0.0.3".parse().unwrap(),
            rd: "65001:1".into(),
            prefix: "10.10.0.0/24".into(),
            labels,
            next_hop: "10.0.0.3".parse().unwrap(),
            route_targets: vec!["RT:65000:1".into()],
            as_path: "65001".into(),
            local_pref: 100,
            best,
            site_of_origin: None,
            path_id: None,
        };
        assert_eq!(
            render_bgp_vpn("r1", family, &[r(true, vec![100]), r(false, vec![16, 17])]),
            "bgp instance r1:\n  > rd 65001:1 10.10.0.0/24 label 100 next-hop 10.0.0.3 from 10.0.0.3 [RT:65000:1]\n    rd 65001:1 10.10.0.0/24 label 16/17 next-hop 10.0.0.3 from 10.0.0.3 [RT:65000:1]"
        );
    }

    #[test]
    fn render_bgp_vpn_shows_the_local_label_and_the_site_of_origin() {
        let r = nos_proto::VpnRouteSummary {
            local_label: Some(100_002),
            srv6_sid: None,
            peer: "10.0.0.3".parse().unwrap(),
            rd: "65001:1".into(),
            prefix: "10.10.0.0/24".into(),
            labels: vec![100],
            next_hop: "10.0.0.3".parse().unwrap(),
            route_targets: vec!["RT:65000:1".into()],
            as_path: String::new(),
            local_pref: 100,
            best: true,
            site_of_origin: Some("65001:77".into()),
            path_id: None,
        };
        assert!(
            render_bgp_vpn("r1", nos_proto::AddressFamily::Vpnv4Unicast, &[r])
                .ends_with("[RT:65000:1] local-label 100002 soo 65001:77")
        );
    }

    #[test]
    fn render_bgp_evpn_lists_one_route_per_line() {
        assert_eq!(
            render_bgp_evpn("r1", &[]),
            "bgp instance r1: no evpn routes"
        );
        let route = EvpnRouteSummary {
            peer: "10.0.0.2".parse().unwrap(),
            route_type: 3,
            route: "[3]:[65000:1]:[0]:[192.0.2.1]".to_string(),
            next_hop: "192.0.2.1".parse().unwrap(),
            extended_communities: vec!["RT:65000:10000".to_string(), "encap:8".to_string()],
            local_pref: 0,
            communities: vec![0xFFFF_0000, 0xFDE9_0064],
            tunnel_endpoint: Some("192.0.2.9".parse().unwrap()),
            best: false,
            as_path: String::new(),
            originator_id: None,
            cluster_list: Vec::new(),
        };
        assert_eq!(
            render_bgp_evpn("r1", std::slice::from_ref(&route)),
            "bgp instance r1:\n  from 10.0.0.2 next-hop 192.0.2.1 tunnel 192.0.2.9 [3]:[65000:1]:[0]:[192.0.2.1] [RT:65000:10000 encap:8] local-pref 0 communities [graceful-shutdown 65001:100]"
        );
        let reflected = EvpnRouteSummary {
            best: true,
            as_path: "65001".to_string(),
            originator_id: Some("1.1.1.1".parse().unwrap()),
            cluster_list: vec!["2.2.2.2".parse().unwrap()],
            ..route
        };
        let out = render_bgp_evpn_lines(&[reflected]);
        assert!(out.starts_with("> from 10.0.0.2"), "{out}");
        assert!(
            out.ends_with(" as-path [65001] originator-id 1.1.1.1 cluster-list [2.2.2.2]"),
            "{out}"
        );
    }

    #[test]
    fn render_bgp_flowspec_lists_one_rule_per_line() {
        assert_eq!(
            render_bgp_flowspec("r1", &[]),
            "bgp instance r1: no flowspec routes"
        );
        let route = FlowspecRouteSummary {
            peer: "10.0.0.2".parse().unwrap(),
            nlri: "dest 192.0.2.0/24 proto =6 dst-port =25".to_string(),
            extended_communities: vec!["traffic-rate:0:0".to_string()],
            validity: "invalid:no-covering-unicast-route".to_string(),
            actions: vec!["discard".to_string()],
            dataplane: None,
            family: "ipv4-flowspec".into(),
            rd: None,
            path_id: None,
        };
        assert_eq!(
            render_bgp_flowspec("r1", std::slice::from_ref(&route)),
            "bgp instance r1:\n  from 10.0.0.2 dest 192.0.2.0/24 proto =6 dst-port =25 [traffic-rate:0:0] invalid:no-covering-unicast-route actions: discard"
        );
        let bare = FlowspecRouteSummary {
            validity: "valid".to_string(),
            actions: vec![],
            ..route.clone()
        };
        assert!(render_bgp_flowspec("r1", &[bare]).ends_with("valid actions: none"));
        let copy = FlowspecRouteSummary {
            path_id: Some(7),
            ..route.clone()
        };
        assert!(render_bgp_flowspec("r1", &[copy]).contains("from 10.0.0.2 path-id 7 dest "));
        let best = FlowspecRouteSummary {
            dataplane: Some("installed".to_string()),
            ..route
        };
        assert!(
            render_bgp_flowspec("r1", &[best]).ends_with("actions: discard dataplane: installed")
        );
    }

    #[test]
    fn render_ospf_segment_routing_lines() {
        let ip = |n: u8| std::net::Ipv4Addr::new(n, n, n, n);
        let sr = nos_proto::SrSummary {
            srgb: vec![nos_proto::SrSrgb {
                router: ip(1),
                base: 16000,
                size: 8000,
            }],
            prefix_sids: vec![nos_proto::SrPrefixSid {
                router: ip(1),
                prefix: ip(1),
                prefix_len: 32,
                value: 1,
                absolute: false,
                label: Some(16001),
            }],
            adj_sids: vec![nos_proto::SrAdjSid {
                router: ip(1),
                neighbor: None,
                link_id: ip(2),
                label: 24000,
            }],
            algorithms: vec![nos_proto::SrAlgorithms {
                router: ip(1),
                algorithms: vec![0, 128],
            }],
            flex_definitions: vec![nos_proto::SrFlexDefinition {
                router: ip(1),
                algorithm: 128,
                metric_type: 2,
                priority: 200,
                exclude_admin_groups: vec![1],
                include_any_admin_groups: vec![],
                include_all_admin_groups: vec![],
                winning: true,
            }],
            flex_sids: vec![nos_proto::SrFlexSid {
                router: ip(1),
                algorithm: 128,
                prefix: ip(1),
                prefix_len: 32,
                value: 101,
                absolute: false,
                label: Some(16101),
            }],
            link_attributes: vec![nos_proto::SrLinkAttributes {
                router: "1.1.1.1".parse().unwrap(),
                link_id: "2.2.2.2".parse().unwrap(),
                local: "10.0.0.1".into(),
                admin_groups: vec![],
                te_metric: Some(5),
                min_delay_us: Some(900),
                max_delay_us: Some(1000),
            }],
        };
        let out = render_ospf_segment_routing("o1", &sr);
        assert!(
            out.contains("srgb router 1.1.1.1 range 16000-23999"),
            "{out}"
        );
        assert!(
            out.contains("prefix 1.1.1.1/32 index 1 label 16001"),
            "{out}"
        );
        assert!(out.contains("algorithms router 1.1.1.1: 0 128"), "{out}");
        assert!(
            out.contains("flex-algo 128 router 1.1.1.1 metric te priority 200 exclude [1] include-any [] include-all [] winning"),
            "{out}"
        );
        assert!(
            out.contains(
                "flex-sid algorithm 128 router 1.1.1.1 prefix 1.1.1.1/32 index 101 label 16101"
            ),
            "{out}"
        );
        assert!(
            out.contains("adj-sid router 1.1.1.1 link 2.2.2.2 neighbor - label 24000"),
            "{out}"
        );
        assert!(
            out.contains("link router 1.1.1.1 to 2.2.2.2 local 10.0.0.1 admin-groups [] te-metric 5 delay-us 900/1000"),
            "{out}"
        );
        assert!(
            render_ospf_segment_routing("o1", &nos_proto::SrSummary::default())
                .contains("no segment routing")
        );
    }

    fn srv6_summary(router: &str, level: Option<nos_proto::IsisLevel>) -> nos_proto::Srv6Summary {
        let sid = |n: u16, behavior, neighbor: Option<&str>| nos_proto::Srv6SidSummary {
            router: router.into(),
            level,
            algorithm: 128,
            neighbor: neighbor.map(str::to_string),
            sid: nos_proto::Srv6Sid {
                sid: format!("fc00:0:a:{n}::").parse().unwrap(),
                block_len: 32,
                node_len: 16,
                function_len: 16,
                argument_len: 64,
                behavior,
            },
        };
        nos_proto::Srv6Summary {
            routers: vec![nos_proto::Srv6RouterSummary {
                router: router.into(),
                level,
            }],
            locators: vec![nos_proto::Srv6LocatorSummary {
                router: router.into(),
                level,
                prefix: "fc00:0:a::/48".into(),
                algorithm: 128,
                metric: 10,
            }],
            sids: vec![
                sid(1, 43, None),
                sid(2, 52, Some("n")),
                sid(3, 1, None),
                sid(4, 5, None),
                sid(5, 77, None),
            ],
        }
    }

    #[test]
    fn render_ospfv3_segment_routing_lines() {
        let ip = |n: u8| std::net::Ipv4Addr::new(n, n, n, n);
        let v6: std::net::Ipv6Addr = "2001:db8::1".parse().unwrap();
        let sr = nos_proto::Ospfv3SrSummary {
            srgb: vec![nos_proto::SrSrgb {
                router: ip(1),
                base: 16000,
                size: 8000,
            }],
            prefix_sids: vec![nos_proto::Ospfv3SrPrefixSid {
                router: ip(1),
                prefix: v6,
                prefix_len: 128,
                value: 1,
                absolute: false,
                label: Some(16001),
            }],
            adj_sids: vec![nos_proto::SrAdjSid {
                router: ip(1),
                neighbor: Some(ip(2)),
                link_id: ip(2),
                label: 24000,
            }],
            algorithms: vec![nos_proto::SrAlgorithms {
                router: ip(1),
                algorithms: vec![0, 128],
            }],
            flex_definitions: vec![nos_proto::SrFlexDefinition {
                router: ip(1),
                algorithm: 128,
                metric_type: 1,
                priority: 7,
                exclude_admin_groups: vec![1],
                include_any_admin_groups: vec![],
                include_all_admin_groups: vec![],
                winning: true,
            }],
            flex_sids: vec![nos_proto::Ospfv3SrFlexSid {
                router: ip(1),
                algorithm: 128,
                prefix: v6,
                prefix_len: 128,
                value: 101,
                absolute: true,
                label: None,
            }],
            srv6: srv6_summary("1.1.1.1", None),
            link_attributes: vec![nos_proto::SrLinkAttributes {
                router: ip(1),
                link_id: ip(2),
                local: "7".into(),
                admin_groups: vec![1, 2],
                te_metric: None,
                min_delay_us: Some(900),
                max_delay_us: Some(1000),
            }],
        };
        let out = render_ospfv3_segment_routing("o1", &sr);
        for want in [
            "ospfv3 instance o1:",
            "srgb router 1.1.1.1 range 16000-23999",
            "prefix-sid router 1.1.1.1 prefix 2001:db8::1/128 index 1 label 16001",
            "algorithms router 1.1.1.1: 0 128",
            "flex-algo 128 router 1.1.1.1 metric delay priority 7 exclude [1] include-any [] include-all [] winning",
            "flex-sid algorithm 128 router 1.1.1.1 prefix 2001:db8::1/128 label 101 label -",
            "adj-sid router 1.1.1.1 neighbor-router 2.2.2.2 lan-neighbor 2.2.2.2 label 24000",
            "link router 1.1.1.1 to 2.2.2.2 local 7 admin-groups [1,2] te-metric - delay-us 900/1000",
            "srv6 router 1.1.1.1",
            "srv6-locator router 1.1.1.1 prefix fc00:0:a::/48 algorithm 128 metric 10",
            "srv6-sid router 1.1.1.1 sid fc00:0:a:1:: behavior un algorithm 128 neighbor - structure 32/16/16/64",
            "srv6-sid router 1.1.1.1 sid fc00:0:a:2:: behavior ua algorithm 128 neighbor n structure 32/16/16/64",
            "sid fc00:0:a:3:: behavior end algorithm",
            "sid fc00:0:a:4:: behavior end-x algorithm",
            "sid fc00:0:a:5:: behavior 77 algorithm",
        ] {
            assert!(out.contains(want), "{want}: {out}");
        }
        assert!(
            render_ospfv3_segment_routing("o1", &nos_proto::Ospfv3SrSummary::default())
                .contains("no segment routing")
        );
    }

    #[test]
    fn isis_segment_routing_lines() {
        let system_id = || "0000.0000.0001".to_string();
        let level = nos_proto::IsisLevel::L2;
        let sr = nos_proto::IsisSrSummary {
            srgb: vec![nos_proto::IsisSrgb {
                system_id: system_id(),
                level,
                base: 16000,
                size: 8000,
            }],
            prefix_sids: vec![nos_proto::IsisPrefixSidSummary {
                system_id: system_id(),
                level,
                prefix: "10.0.0.1/32".into(),
                value: 1,
                absolute: false,
                flags: "N".into(),
                label: Some(16001),
            }],
            adj_sids: vec![nos_proto::IsisAdjSidSummary {
                system_id: system_id(),
                level,
                neighbor: "0000.0000.0002.00".into(),
                lan_neighbor: None,
                label: 24000,
                flags: "VL".into(),
            }],
            algorithms: vec![nos_proto::IsisSrAlgorithms {
                system_id: system_id(),
                level,
                algorithms: vec![0, 128],
            }],
            flex_definitions: vec![nos_proto::IsisFlexDefinition {
                system_id: system_id(),
                level,
                algorithm: 128,
                metric_type: 2,
                priority: 7,
                exclude_admin_groups: vec![1, 3],
                include_any_admin_groups: vec![],
                include_all_admin_groups: vec![],
                winning: true,
            }],
            flex_sids: vec![nos_proto::IsisFlexSid {
                system_id: system_id(),
                level,
                algorithm: 128,
                prefix: "2001:db8::1/128".into(),
                value: 101,
                absolute: true,
                label: None,
            }],
            srv6: srv6_summary("0000.0000.0001", Some(level)),
            link_attributes: vec![nos_proto::IsisLinkAttributes {
                system_id: system_id(),
                level,
                neighbor: "0000.0000.0002.00".into(),
                admin_groups: vec![],
                te_metric: Some(9),
                min_delay_us: None,
                max_delay_us: None,
            }],
        };
        let l = level.to_string();
        let out = render_isis_segment_routing("i1", &sr);
        for want in [
            "isis instance i1:".to_string(),
            format!("srgb {l} system 0000.0000.0001 range 16000-23999"),
            format!("prefix-sid {l} system 0000.0000.0001 prefix 10.0.0.1/32 index 1 label 16001"),
            format!("algorithms {l} system 0000.0000.0001: 0,128"),
            format!("flex-algo 128 {l} system 0000.0000.0001 metric te priority 7 exclude [1,3] include-any [] include-all [] winning"),
            format!("flex-sid algorithm 128 {l} system 0000.0000.0001 prefix 2001:db8::1/128 label 101 label -"),
            format!("adj-sid {l} system 0000.0000.0001 neighbor 0000.0000.0002.00 lan-neighbor - label 24000"),
            format!("link {l} system 0000.0000.0001 to 0000.0000.0002.00 admin-groups [] te-metric 9 delay-us -/-"),
            format!("srv6-locator {l} system 0000.0000.0001 prefix fc00:0:a::/48 algorithm 128 metric 10"),
        ] {
            assert!(out.contains(&want), "{want}: {out}");
        }
        assert!(
            render_isis_segment_routing("i1", &nos_proto::IsisSrSummary::default())
                .contains("no segment routing")
        );
    }

    #[test]
    fn render_ospf_database_empty_list() {
        assert_eq!(render_ospf_database("o1", &[]), "ospf instance o1: no LSAs");
    }

    #[test]
    fn render_ospf_database_one_lsa() {
        let lsa = LsaSummary {
            area_id: "0.0.0.0".parse().unwrap(),
            lsa_type: 1,
            link_state_id: "1.1.1.1".parse().unwrap(),
            advertising_router: "1.1.1.1".parse().unwrap(),
            sequence_number: 0x8000_0001u32.cast_signed(),
            age: 42,
            external_metric: None,
            external_type2: false,
            checksum: 0xabcd,
            router_flags: Some(0),
            virtual_links: Vec::new(),
        };
        let out = render_ospf_database("o1", &[lsa]);
        assert!(out.starts_with("ospf instance o1:\nArea "), "{out}");
        assert!(out.contains("router  1.1.1.1"), "{out}");
        assert!(out.contains("0x80000001"), "{out}");
    }

    fn v2(t: u8, rid: &str) -> LsaSummary {
        LsaSummary {
            area_id: Ipv4Addr::UNSPECIFIED,
            lsa_type: t,
            link_state_id: Ipv4Addr::UNSPECIFIED,
            advertising_router: rid.parse().unwrap(),
            sequence_number: 1,
            age: 1,
            checksum: 1,
            external_metric: None,
            external_type2: false,
            router_flags: None,
            virtual_links: Vec::new(),
        }
    }

    #[test]
    fn ospf_lsa_type_names_and_parse() {
        assert_eq!(ospf_lsa_type_name(5), "external");
        assert_eq!(ospf_lsa_type_name(99), "99");
        assert_eq!(parse_ospf_lsa_type("Router"), Ok(1));
        assert_eq!(parse_ospf_lsa_type("opaque-as"), Ok(11));
        assert_eq!(parse_ospf_lsa_type("42"), Ok(42));
        let e = parse_ospf_lsa_type("bogus\n").unwrap_err();
        assert!(e.contains("asbr-summary") && !e.contains('\n'), "{e}");
    }

    #[test]
    fn ospfv3_lsa_type_names_and_parse() {
        assert_eq!(ospfv3_lsa_type_name(0x2001), "router");
        assert_eq!(ospfv3_lsa_type_name(0xa029), "e-intra-area-prefix");
        assert_eq!(ospfv3_lsa_type_name(0xa02a), "srv6-locator");
        assert_eq!(ospfv3_lsa_type_name(0x1234), "0x1234");
        assert_eq!(parse_ospfv3_lsa_type("LINK"), Ok(8));
        assert_eq!(parse_ospfv3_lsa_type("0x2001"), Ok(0x2001));
        assert_eq!(parse_ospfv3_lsa_type("8193"), Ok(0x2001));
        assert!(parse_ospfv3_lsa_type("nope").is_err());
        assert!(parse_ospfv3_lsa_type("0xzz").is_err());
    }

    #[test]
    fn ospf_database_info_cell() {
        let mut ext = v2(5, "1.1.1.1");
        ext.external_metric = Some(20);
        ext.external_type2 = true;
        let mut rtr = v2(1, "1.1.1.1");
        rtr.router_flags = Some(0x07 | 0x10);
        rtr.virtual_links = vec!["3.3.3.3".parse().unwrap()];
        assert_eq!(ospf_info(&ext), "metric 20 E2");
        assert_eq!(ospf_info(&rtr), "B,E,V vlink 3.3.3.3");
        assert_eq!(ospf_info(&v2(2, "1.1.1.1")), "-");
    }

    #[test]
    fn ospf_database_filter() {
        let all = [v2(1, "1.1.1.1"), v2(2, "1.1.1.1"), v2(1, "2.2.2.2")];
        let r1: Ipv4Addr = "1.1.1.1".parse().unwrap();
        assert_eq!(filter_ospf_database(&all, None, None).len(), 3);
        assert_eq!(filter_ospf_database(&all, Some(1), None).len(), 2);
        assert_eq!(filter_ospf_database(&all, None, Some(r1)).len(), 2);
        assert_eq!(filter_ospf_database(&all, Some(1), Some(r1)).len(), 1);
        assert_eq!(
            render_ospf_database_filtered("o", &filter_ospf_database(&all, Some(9), None)),
            "ospf instance o: no matching LSAs"
        );
    }

    #[test]
    fn ospf_database_cannot_forge_rows() {
        let mut l = Ospfv3LsaSummary {
            area_id: Ipv4Addr::UNSPECIFIED,
            lsa_type: 8,
            link_state_id: Ipv4Addr::UNSPECIFIED,
            advertising_router: Ipv4Addr::UNSPECIFIED,
            sequence_number: 1,
            age: 1,
            checksum: 1,
            link: Some("eth0\n0.0.0.0 forged\x1b[31m".into()),
            router_flags: None,
            virtual_links: Vec::new(),
        };
        l.link_state_id = Ipv4Addr::UNSPECIFIED;
        let out = render_ospfv3_database("v3\nforged", &[l]);
        assert_eq!(out.lines().count(), 4, "{out}");
        assert!(!out.contains('\x1b'), "{out}");
    }

    #[test]
    fn render_lldp_neighbors_empty_and_populated() {
        assert_eq!(render_lldp_neighbors(&[]), "no lldp neighbors");
        let neighbor = nos_proto::LldpNeighbor {
            local_interface: "eth1".to_string(),
            chassis_id: "02:00:00:00:00:02".to_string(),
            port_id: "eth1".to_string(),
            port_description: Some("uplink".to_string()),
            system_name: Some("router-b".to_string()),
            system_description: None,
            capabilities: vec!["router".to_string()],
            management_addresses: Vec::new(),
            ttl_remaining_secs: 117,
            ..Default::default()
        };
        assert_eq!(
            render_lldp_neighbors(std::slice::from_ref(&neighbor)),
            "eth1: neighbor router-b, chassis 02:00:00:00:00:02, port eth1 (uplink), capabilities router, ttl 117s"
        );
        let with_mgmt = nos_proto::LldpNeighbor {
            management_addresses: vec!["10.0.0.2".to_string(), "2001:db8::2".to_string()],
            ..neighbor
        };
        assert!(render_lldp_neighbors(&[with_mgmt])
            .contains("capabilities router, management 10.0.0.2,2001:db8::2, ttl 117s"));
    }

    #[test]
    fn render_lldp_neighbors_detail_prints_only_what_was_sent() {
        assert_eq!(render_lldp_neighbors_detail(&[]), "no lldp neighbors");
        let bare = nos_proto::LldpNeighbor {
            local_interface: "eth1".to_string(),
            chassis_id: "02:00:00:00:00:02".to_string(),
            port_id: "eth1".to_string(),
            ttl_remaining_secs: 117,
            ..Default::default()
        };
        assert_eq!(
            render_lldp_neighbors_detail(std::slice::from_ref(&bare)),
            "eth1: neighbor unnamed\n  chassis 02:00:00:00:00:02\n  port eth1\n  ttl 117s"
        );
        let full = nos_proto::LldpNeighbor {
            system_name: Some("router-b".to_string()),
            capabilities: vec!["bridge".to_string(), "router".to_string()],
            vlan_names: vec![nos_proto::lldp::LldpVlanName {
                id: 100,
                name: "bd-x".to_string(),
            }],
            port_vlan_id: Some(1),
            link_aggregation: Some(nos_proto::lldp::LldpLinkAggregation {
                capable: true,
                enabled: true,
                port_id: 7,
            }),
            max_frame_size: Some(9018),
            mac_phy: Some(nos_proto::lldp::LldpMacPhy {
                autoneg_supported: true,
                autoneg_enabled: false,
                advertised: 0x6c01,
                mau_type: 30,
            }),
            ..bare
        };
        let out = render_lldp_neighbors_detail(&[full]);
        for line in [
            "eth1: neighbor router-b",
            "  capabilities bridge,router",
            "  vlans 100 (bd-x)",
            "  port-vlan-id 1",
            "  aggregation aggregated, port id 7",
            "  max-frame-size 9018",
            "  mac/phy autoneg supported yes, enabled no, advertised 0x6c01, mau-type 30",
        ] {
            assert!(
                out.lines().any(|l| l == line),
                "{line:?} missing from:\n{out}"
            );
        }
    }

    #[test]
    fn render_bfd_reflector_off_and_counting() {
        use nos_proto::{ReflectorDiscards, ReflectorView};
        let mut v = ReflectorView {
            discriminators: vec![],
            received: 0,
            replied: 0,
            discarded: ReflectorDiscards::default(),
        };
        assert_eq!(
            render_bfd_reflector(&v),
            "sbfd reflector: off (no discriminator configured)"
        );
        v.discriminators = vec![0x0a00_0002];
        v.received = 5;
        v.replied = 3;
        assert!(render_bfd_reflector(&v).ends_with("received 5, replied 3, dropped: none"));
        v.discarded.unknown_discriminator = 2;
        v.discarded.martian = 1;
        let out = render_bfd_reflector(&v);
        assert!(
            out.starts_with("sbfd reflector: discriminators 10.0.0.2\n"),
            "{out}"
        );
        assert!(
            out.ends_with("dropped: martian-source 1, unknown-discriminator 2"),
            "{out}"
        );
    }

    fn addr(a: &str, label: Option<&str>) -> InterfaceAddress {
        InterfaceAddress {
            address: a.parse().unwrap(),
            label: label.map(str::to_string),
        }
    }

    fn sub_status(tag: u16, addresses: Vec<InterfaceAddress>) -> SubinterfaceStatus {
        SubinterfaceStatus {
            dhcp_leases: Vec::new(),
            description: None,
            shutdown: false,
            mtu: 1500,
            tag,
            addresses,
            routing_table: (tag == 0).then(|| "rt1".to_string()),
            link_local_address: None,
            link: None,
        }
    }

    fn oper(admin_up: bool, oper_up: bool, reason: Option<&str>, age: Option<u64>) -> LinkOper {
        LinkOper {
            admin_up,
            oper_up,
            down_reason: reason.map(str::to_string),
            last_change_secs: age,
            counters: None,
        }
    }

    fn iface(name: &str) -> InterfaceStatus {
        InterfaceStatus {
            err_disable_sources: Vec::new(),
            description: None,
            shutdown: false,
            name: name.to_string(),
            addresses: vec![addr("10.9.0.1/32", None)],
            routing_table: None,
            switching_profile: Some("trunk".to_string()),
            port_aggregate: None,
            mtu: 1500,
            subinterfaces: vec![
                sub_status(0, vec![addr("10.0.0.1/24", None)]),
                sub_status(5, Vec::new()),
            ],
            link_local_address: None,
            err_disabled: false,
            speed_mbps: Some(1000),
            link: Some(oper(true, true, None, Some(2 * 86400 + 3 * 3600))),
        }
    }

    fn agg() -> PortAggregateStatus {
        PortAggregateStatus {
            err_disable_sources: Vec::new(),
            description: None,
            shutdown: false,
            name: "bond1".to_string(),
            mode: nos_proto::PortAggregateMode::Xor,
            switching_profile: None,
            mtu: 9000,
            subinterfaces: vec![sub_status(0, Vec::new())],
            link_local_address: None,
            bond_name: None,
            err_disabled: false,
            steering: Vec::new(),
            speed_mbps: None,
            link: None,
            derived_esi: None,
        }
    }

    #[test]
    fn render_port_aggregate_statuses_golden() {
        assert_eq!(render_port_aggregate_statuses(&[]), "no port aggregates");
        assert_eq!(
            render_port_aggregate_statuses(std::slice::from_ref(&agg())),
            "port-aggregate bond1: mode xor, switching-profile unset, mtu 9000\n  \
             subinterface 0: address [none], routing-table rt1, mtu 1500"
        );
        let held = PortAggregateStatus {
            err_disabled: true,
            ..agg()
        };
        assert!(render_port_aggregate_status(&held).contains("\n  Err-disabled: yes"));
        let esi = PortAggregateStatus {
            derived_esi: Some("01:02:00:00:00:00:01:00:07:00".into()),
            ..agg()
        };
        assert!(render_port_aggregate_status(&esi)
            .contains("\n  Derived-ESI: 01:02:00:00:00:00:01:00:07:00"));
    }

    #[test]
    fn port_aggregate_shows_device_speed_linklocal_steering() {
        let a = PortAggregateStatus {
            bond_name: Some("bond1\nFORGED".into()),
            speed_mbps: Some(10_000),
            link_local_address: Some("fe80::1".parse().unwrap()),
            steering: vec![nos_proto::LacpLinkSteering {
                member: "eth0".into(),
                conversations: 3,
                redirected_packets: 1500,
                dropped_packets: 0,
            }],
            ..agg()
        };
        let out = render_port_aggregate_status(&a);
        assert!(out.contains("\n  Device: bond1\\nFORGED"), "{out}");
        assert!(out.contains("\n  Speed: 10 Gb/s"), "{out}");
        assert!(out.contains("\n  Link-local: fe80::1"), "{out}");
        assert!(
            out.contains("    Member  Conversations  Redirected  Dropped"),
            "{out}"
        );
        assert!(out.contains("eth0"), "{out}");
        assert_eq!(human_speed(2500), "2500 Mb/s");
    }

    #[test]
    fn aaa_users_table_sanitizes() {
        let t = render_aaa_users(&[("bob\nFORGED 9".into(), 1001)]);
        assert_eq!(t.lines().count(), 3, "{t}");
        assert!(t.contains("User") && t.contains("Uid"), "{t}");
    }

    #[test]
    fn interface_detail_header_variants() {
        let hdr = |link| {
            let st = InterfaceStatus {
                link,
                ..iface("eth0")
            };
            render_interface_detail(&st)
                .lines()
                .next()
                .unwrap()
                .to_string()
        };
        assert_eq!(
            hdr(Some(oper(true, true, None, Some(2 * 86400 + 3 * 3600)))),
            "eth0 is up, oper up (last change 2d03h00m ago)"
        );
        assert_eq!(
            hdr(Some(oper(false, false, Some("admin-down"), None))),
            "eth0 is administratively down, oper down (admin-down)"
        );
        assert_eq!(
            hdr(Some(oper(true, false, Some("no-carrier"), None))),
            "eth0 is up, oper down (no-carrier)"
        );
        assert_eq!(hdr(None), "eth0 is -, oper -");
    }

    #[test]
    fn interface_detail_body_golden() {
        let mut st = iface("eth0");
        st.subinterfaces[1].link_local_address = Some("fe80::1".parse().unwrap());
        let out = render_interface_detail(&st);
        assert!(
            out.starts_with("eth0 is up, oper up (last change 2d03h00m ago)\n"),
            "{out}"
        );
        assert!(out.contains("10.9.0.1/32"), "{out}");
        assert!(!out.contains("\"address\""), "no JSON leaks: {out}");
        assert!(out.contains("1000 Mb/s"), "{out}");
        // link-local comes from the first subinterface that has one
        assert!(out.matches("fe80::1").count() >= 1, "{out}");
        assert!(out.contains("10.0.0.1/24"), "{out}");
    }

    #[test]
    fn interface_detail_counters() {
        let mut st = iface("eth0");
        let mut l = oper(true, true, None, Some(5));
        l.counters = Some(nos_proto::LinkCounters {
            rx_packets: 1_234_567,
            rx_bytes: 840_300_000,
            rx_errors: 0,
            rx_dropped: 3,
            tx_packets: 12,
            tx_bytes: 2_500_000_000,
            tx_errors: 0,
            tx_dropped: 0,
        });
        st.link = Some(l);
        let out = render_interface_detail(&st);
        assert!(out.contains("MB") && out.contains("GB"), "{out}");
        st.link.as_mut().unwrap().counters = None;
        let out = render_interface_detail(&st);
        assert!(!out.contains("MB"), "{out}");
        st.link = None;
        assert!(render_interface_detail(&st).contains("oper -"));
    }

    #[test]
    fn bare_show_interface_is_every_detail() {
        assert_eq!(render_interface_details(&[]), "no interfaces");
        let out = render_interface_details(&[iface("eth0"), iface("eth1")]);
        assert_eq!(out.matches("\n\neth1 is up").count(), 1, "{out}");
    }

    #[test]
    fn interface_brief_golden() {
        assert_eq!(render_interface_brief(&[], &[]), "no interfaces");
        let mut down = iface("eth1");
        down.link = Some(oper(true, false, Some("no-carrier"), None));
        down.speed_mbps = None;
        down.subinterfaces = Vec::new();
        down.port_aggregate = Some("bond1".to_string());
        down.addresses = Vec::new();
        let mut unobserved = iface("lo");
        unobserved.link = None;
        unobserved.subinterfaces = Vec::new();
        let mut bond = agg();
        bond.link = Some(oper(true, true, None, Some(1)));
        bond.subinterfaces
            .push(sub_status(7, vec![addr("10.7.0.1/24", None)]));
        let out = render_interface_brief(&[iface("eth0"), down, unobserved], &[bond]);
        // Column widths are the table module's business: compare cells.
        let rows: Vec<Vec<&str>> = out
            .lines()
            .skip(2)
            .map(|l| l.split_whitespace().collect())
            .collect();
        assert_eq!(rows.len(), 6, "{out}");
        assert_eq!(rows[0][..3], ["eth0", "up", "up"]);
        assert!(out.contains("eth0.5"), "{out}");
        assert!(rows[2].contains(&"(no-carrier)"), "{out}");
        assert_eq!(rows[2][1], "up");
        assert!(rows[2].contains(&"bond1"), "{out}");
        assert_eq!(rows[3][..3], ["lo", "-", "-"]);
        assert_eq!(rows[4][..3], ["bond1", "up", "up"]);
        assert!(
            out.contains("bond1.7") && out.contains("10.7.0.1/24"),
            "{out}"
        );
    }

    #[test]
    fn interface_renderers_neutralize_forged_values() {
        let mut st = iface(EVIL);
        st.routing_table = Some(EVIL.to_string());
        st.port_aggregate = Some(EVIL.to_string());
        st.link = Some(oper(true, false, Some(EVIL), None));
        st.subinterfaces[0].routing_table = Some(EVIL.to_string());
        let detail = render_interface_detail(&st);
        assert!(!has_raw_control(&detail.replace('\n', "")), "{detail:?}");
        let mut bond = agg();
        bond.name = EVIL.to_string();
        let brief = render_interface_brief(&[st.clone()], &[bond]);
        assert!(!has_raw_control(&brief.replace('\n', "")), "{brief:?}");
        assert_eq!(brief.lines().count(), 2 + 3);
    }

    fn lacp_port(
        name: &str,
        receive: LacpReceiveState,
        mux: LacpMuxState,
    ) -> nos_proto::LacpPortStatus {
        nos_proto::LacpPortStatus {
            interface: name.to_string(),
            actor_port_number: 4,
            receive_state: receive,
            mux_state: mux,
            partner_system_id: Some([2, 0, 0, 0, 0, 1]),
            partner_key: Some(3),
            partner_port_number: Some(9),
            actor_port_priority: 50,
            mode: nos_proto::LacpMode::Passive,
            partner_system_priority: Some(200),
            partner_port_priority: Some(60),
            selected: true,
            synchronized: true,
            actor_churn: false,
            partner_churn: false,
            individual: false,
            unsupported_version_pdus: 0,
            partner_version: None,
            partner_port_algorithm: None,
            lacpdus_rx: 11,
            lacpdus_tx: 22,
            illegal_pdus: 3,
            marker_pdus_rx: 4,
            marker_responses_tx: 5,
            marker_responses_rx: u64::MAX,
            fallback: nos_proto::LacpFallback::Active,
            standby: false,
        }
    }

    fn lacp_agg(name: &str, ports: Vec<nos_proto::LacpPortStatus>) -> PortAggregateLacpSummary {
        PortAggregateLacpSummary {
            aggregate: name.to_string(),
            actor_system_id: [2, 0, 0, 0, 0, 0xab],
            actor_key: 7,
            actor_system_priority: 100,
            rate: LacpRate::Fast,
            min_links: 2,
            min_links_met: false,
            ports,
            version: nos_proto::LacpVersion::V1,
            port_algorithm: nos_proto::LacpPortAlgorithm::Unspecified,
            agreement: nos_proto::LacpAgreement::NotApplicable,
            conversations_per_link: Vec::new(),
            max_links: None,
        }
    }

    #[test]
    fn render_lacp_counters_table_and_detail() {
        let a = lacp_agg(
            "bond1",
            vec![lacp_port(
                "eth1",
                LacpReceiveState::Current,
                LacpMuxState::Distributing,
            )],
        );
        let out = render_lacp_counters(std::slice::from_ref(&a));
        assert!(
            out.contains("Counters") && out.contains("Marker-Resp-Rx"),
            "{out}"
        );
        assert!(out.contains("18446744073709551615"), "{out}");
        let d = render_lacp_detail(&[a]);
        assert!(
            d.contains("illegal-pdus") && d.contains("marker-responses-rx"),
            "{d}"
        );
        assert_eq!(render_lacp_counters(&[]), "no lacp member ports");
    }

    #[test]
    fn render_lacp_empty() {
        assert_eq!(render_lacp_tables(&[]), "no lacp port aggregates");
        assert_eq!(render_lacp_detail(&[]), "no lacp port aggregates");
    }

    #[test]
    fn render_lacp_tables_shows_aggregates_and_ports() {
        let mut p2 = lacp_port("eth2", LacpReceiveState::Defaulted, LacpMuxState::Detached);
        p2.partner_churn = true;
        p2.actor_churn = true;
        let out = render_lacp_tables(&[
            lacp_agg(
                "bond1",
                vec![
                    lacp_port(
                        "eth1",
                        LacpReceiveState::Current,
                        LacpMuxState::Distributing,
                    ),
                    p2,
                ],
            ),
            lacp_agg("bond2", vec![]),
        ]);
        assert!(out.starts_with("Aggregates\n"), "{out}");
        assert!(
            out.contains("bond1") && out.contains("02:00:00:00:00:ab"),
            "{out}"
        );
        assert!(out.contains("Member ports\n"), "{out}");
        assert!(
            out.contains("current") && out.contains("distributing"),
            "{out}"
        );
        assert!(out.contains("02:00:00:00:00:01"), "{out}");
        assert!(out.contains("actor+partner"), "{out}");
        let defaulted = out.lines().find(|l| l.contains("eth2")).unwrap();
        assert!(
            defaulted.contains("defaulted") && defaulted.contains("-  "),
            "{defaulted}"
        );
        assert!(!defaulted.contains("02:00:00:00:00:01"), "{defaulted}");
        let none = render_lacp_tables(&[lacp_agg("bond2", vec![])]);
        assert!(none.ends_with("\n\nno member ports"), "{none}");
    }

    #[test]
    fn render_lacp_words_cover_every_state() {
        for (r, w) in [
            (LacpReceiveState::Initialize, "initialize"),
            (LacpReceiveState::PortDisabled, "port-disabled"),
            (LacpReceiveState::LacpDisabled, "lacp-disabled"),
            (LacpReceiveState::Expired, "expired"),
            (LacpReceiveState::Defaulted, "defaulted"),
            (LacpReceiveState::Current, "current"),
        ] {
            assert_eq!(receive_word(r), w);
        }
        for (m, w) in [
            (LacpMuxState::Detached, "detached"),
            (LacpMuxState::Waiting, "waiting"),
            (LacpMuxState::Attached, "attached"),
            (LacpMuxState::Collecting, "collecting"),
            (LacpMuxState::Distributing, "distributing"),
        ] {
            assert_eq!(mux_word(m), w);
        }
        assert_eq!(churn_word(false, false), "none");
        assert_eq!(churn_word(true, false), "actor");
        assert_eq!(churn_word(false, true), "partner");
        assert_eq!(churn_word(true, true), "actor+partner");
        assert_eq!(lacp_mode_word(nos_proto::LacpMode::Active), "active");
        assert_eq!(fallback_word(nos_proto::LacpFallback::Disabled), "-");
        assert_eq!(fallback_word(nos_proto::LacpFallback::Armed), "armed");
        assert_eq!(fallback_word(nos_proto::LacpFallback::Active), "active");
        assert_eq!(rate_word(LacpRate::Slow), "slow");
    }

    #[test]
    fn render_lacp_standby_and_max_links() {
        let mut p = lacp_port("eth1", LacpReceiveState::Current, LacpMuxState::Detached);
        p.selected = false;
        p.standby = true;
        assert_eq!(selection_label(&p), "standby");
        p.standby = false;
        assert_eq!(selection_label(&p), "no");
        p.selected = true;
        assert_eq!(selection_label(&p), "yes");
        p.selected = false;
        p.standby = true;
        let mut a = lacp_agg("bond0", vec![p]);
        assert!(render_lacp_detail(&[a.clone()]).contains("unlimited"));
        a.max_links = Some(2);
        let out = render_lacp_detail(&[a]);
        assert!(out.contains("max-links") && out.contains(" 2"), "{out}");
        assert!(out.contains("standby"), "{out}");
    }

    #[test]
    fn render_lacp_detail_partner_variants_and_v2() {
        let known = lacp_port(
            "eth1",
            LacpReceiveState::Current,
            LacpMuxState::Distributing,
        );
        let mut defaulted = lacp_port("eth2", LacpReceiveState::Defaulted, LacpMuxState::Detached);
        defaulted.individual = true;
        let mut none = lacp_port("eth3", LacpReceiveState::Expired, LacpMuxState::Waiting);
        none.partner_key = None;
        none.partner_version = Some(2);
        none.partner_port_algorithm = Some(nos_proto::LacpPortAlgorithm::SVlan);
        none.partner_system_priority = None;
        let out = render_lacp_detail(&[lacp_agg("bond1", vec![known, defaulted, none])]);
        assert!(out.starts_with("lacp bond1\n"), "{out}");
        assert!(out.contains("not met, bond emptied"), "{out}");
        assert!(out.contains("02:00:00:00:00:01 key 3 port 9"), "{out}");
        assert!(out.contains("none (defaulted)"), "{out}");
        assert!(out.contains("partner-priority"), "{out}");
        assert!(out.contains("partner-version"), "{out}");
        assert!(out.contains("s-vlan"), "{out}");
        assert!(
            out.contains("individual") && !out.contains("version  2"),
            "{out}"
        );
        assert!(!out.contains("algorithm  c-vlan"), "{out}");

        let mut v2 = lacp_agg("bond1", vec![]);
        v2.version = nos_proto::LacpVersion::V2;
        v2.port_algorithm = nos_proto::LacpPortAlgorithm::CVlan;
        v2.agreement = nos_proto::LacpAgreement::Agreed;
        v2.conversations_per_link = vec![("eth1".to_string(), 2048), ("eth2".to_string(), 2048)];
        let out = render_lacp_detail(&[v2]);
        assert!(out.contains("c-vlan") && out.contains("agreed"), "{out}");
        assert!(out.contains("eth1 2048, eth2 2048"), "{out}");
        assert!(out.ends_with("no member ports"), "{out}");
        let met = {
            let mut m = lacp_agg("b", vec![]);
            m.min_links_met = true;
            render_lacp_detail(&[m])
        };
        assert!(met.contains("2: met"), "{met}");
    }

    #[test]
    fn render_ospfv3_neighbors_and_database() {
        assert_eq!(
            render_ospfv3_database("v3", &[]),
            "ospfv3 instance v3: no LSAs"
        );
        let lsa = |link: Option<&str>| Ospfv3LsaSummary {
            area_id: Ipv4Addr::UNSPECIFIED,
            lsa_type: 0x2001,
            link_state_id: Ipv4Addr::UNSPECIFIED,
            advertising_router: Ipv4Addr::new(2, 2, 2, 2),
            sequence_number: 1,
            age: 3,
            checksum: 0x1234,
            link: link.map(str::to_string),
            router_flags: None,
            virtual_links: Vec::new(),
        };
        let out = render_ospfv3_database("v3", &[lsa(Some("eth0.0")), lsa(None)]);
        assert!(out.contains("router  0.0.0.0        2.2.2.2"), "{out}");
        assert!(out.contains("eth0.0"), "{out}");
    }

    #[test]
    fn render_small_enums_and_edge_cases() {
        for (s, want) in [
            (RouteSourceKind::Static, "static"),
            (RouteSourceKind::Bgp, "bgp"),
            (RouteSourceKind::Connected, "connected"),
            (RouteSourceKind::Evpn, "evpn"),
            (RouteSourceKind::Vpn, "vpn"),
            (RouteSourceKind::Dhcp, "dhcp"),
        ] {
            assert_eq!(render_route_source(s), want);
        }
        for (l, want) in [
            (LogLevel::Trace, "TRACE"),
            (LogLevel::Debug, "DEBUG"),
            (LogLevel::Warn, "WARN"),
            (LogLevel::Error, "ERROR"),
        ] {
            assert_eq!(render_log_level(l), want);
        }
        assert_eq!(render_prefix_routes(&[]), "no routes");
        assert_eq!(render_policy_source(""), "(empty)");
        // An out-of-range timestamp falls back to the raw milliseconds.
        let mut entry = log_entry("configd", "m");
        entry.timestamp_ms = u64::MAX;
        entry.fields.clear();
        assert!(render_log_entry(&entry).starts_with(&u64::MAX.to_string()));
    }

    /// A config from the fields given, the rest default.
    fn config_from(json: &serde_json::Value) -> Config {
        let mut base = serde_json::to_value(Config::default()).unwrap();
        base.as_object_mut()
            .unwrap()
            .extend(json.as_object().unwrap().clone());
        serde_json::from_value(base).unwrap()
    }

    /// The fields #116 found missing from the hand-written renderer.
    fn ospf_config() -> Config {
        config_from(&serde_json::json!({
            "hostname": "r1",
            "ospf_instances": [{
                "name": "o1", "router_id": "1.1.1.1", "areas": [{
                    "area_id": "0.0.0.0", "profiles": [{
                        "name": "p1", "hello_interval": 5, "dead_interval": 20,
                        "cost": 10, "priority": 3, "mtu": 1400,
                        "network_type": "PointToPoint",
                        "auth": {"Crypto": {"keys": [
                            {"key_id": 1, "algorithm": "HmacSha256", "key": "k", "is_current": true}
                        ]}}
                    }]
                }]
            }],
            "routing_tables": [{
                "name": "rt1", "ospfv3_instances": ["o3"],
                "evpn": {"l3_vni": 5000, "rd": "1:1"}
            }],
            "users": [{"name": "admin", "password": "$argon2id$secret"}]
        }))
    }

    #[test]
    fn show_config_lists_every_configured_field() {
        let out = render_config(&ospf_config());
        for want in [
            "hostname r1",
            "ospf instance o1",
            "  area 0.0.0.0",
            "      hello-interval 5",
            "      dead-interval 20",
            "      cost 10",
            "      priority 3",
            "      mtu 1400",
            "      network-type point-to-point",
            "      crypto-key 1 hmac-sha256 k",
            "      crypto-key 1 current",
            "routing-table rt1",
            "  ospfv3-instance o3",
            "  evpn",
            "    l3-vni 5000",
            "    rd 1:1",
        ] {
            assert!(out.lines().any(|l| l == want), "missing `{want}` in\n{out}");
        }
    }

    #[test]
    fn show_config_never_prints_a_password() {
        let out = render_config(&ospf_config());
        assert!(out.contains("user admin\n  password <hidden>"), "{out}");
        assert!(!out.contains("argon2id"), "{out}");
    }

    fn admin_config() -> Config {
        config_from(&serde_json::json!({
            "hostname": "r1",
            "admin": {"keys": [{"label": "bgp-1", "secret": "needle-secret"}]}
        }))
    }

    #[test]
    fn show_config_leaves_the_keystore_out() {
        let out = render_config(&admin_config());
        assert_eq!(out, "hostname r1");
        assert!(!out.contains("needle-secret"), "{out}");
    }

    #[test]
    fn show_config_admin_lists_labels_with_hidden_secrets() {
        let out = render_admin_config(&admin_config());
        assert_eq!(out, "admin\n  key bgp-1\n    secret <hidden>");
        assert!(!out.contains("needle-secret"), "{out}");
        assert_eq!(
            render_admin_config(&config_from(&serde_json::json!({"hostname": "r1"}))),
            "no admin keys"
        );
    }

    #[test]
    fn a_transaction_shows_the_keystore_only_inside_admin() {
        let snap = TransactionSnapshot {
            name: "t".to_string(),
            config: admin_config(),
            dirty: true,
            resumed: false,
            generation: 1,
        };
        let root = render_transaction(&snap, &Path::root());
        assert!(!root.contains("bgp-1"), "{root}");
        let path = Path::from(vec!["admin".to_string()]);
        let inside = render_transaction(&snap, &path);
        assert!(
            inside.contains("key bgp-1") && inside.contains("<hidden>"),
            "{inside}"
        );
        assert!(!inside.contains("needle-secret"), "{inside}");
    }

    #[test]
    fn show_config_of_nothing_says_so() {
        assert_eq!(
            render_config(&config_from(&serde_json::json!({"hostname": "nos"}))),
            "nothing configured"
        );
    }

    #[test]
    fn show_config_path_scopes_and_reports_misses() {
        let cfg = config_from(&serde_json::json!({"hostname": "nos"}));
        assert_eq!(
            render_config_path(&cfg, &["bgp", "bogus"]).unwrap_err(),
            "no such object: bgp bogus"
        );
        let err = render_config_path(&cfg, &["x\u{1b}[31m"]).unwrap_err();
        assert!(!err.contains('\u{1b}'), "{err:?}");
    }

    #[test]
    fn show_config_path_goldens() {
        let cfg = ospf_config();
        assert_eq!(
            render_config_path(&cfg, &["routing-table", "rt1", "evpn"]).unwrap(),
            "evpn\n  l3-vni 5000\n  rd 1:1"
        );
        let out = render_config_path(&cfg, &["ospf", "instance", "o1"]).unwrap();
        assert!(
            out.starts_with("ospf instance o1\n  router-id 1.1.1.1"),
            "{out}"
        );
        // Secrets stay hidden in a scoped print.
        let out = render_config_path(&cfg, &["user", "admin"]).unwrap();
        assert_eq!(out, "user admin\n  password <hidden>");
        assert!(!out.contains("argon2id"), "{out}");
        // An existing but empty object prints just its header, never a miss.
        let empty = config_from(&serde_json::json!({
            "routing_tables": [{"name": "rt1"}]
        }));
        let out = render_config_path(&empty, &["routing-table", "rt1"]).unwrap();
        assert_eq!(out, "routing-table rt1");
    }

    #[test]
    fn display_set_lines() {
        let cfg = ospf_config();
        let all = render_display_set(&cfg, &[]).unwrap();
        assert!(
            all.lines()
                .all(|l| l.starts_with("set ") || l.starts_with('#')),
            "{all}"
        );
        assert!(
            all.contains("set ospf instance o1 router-id 1.1.1.1"),
            "{all}"
        );
        assert!(!all.contains("argon2id"), "{all}");
        let scoped = render_display_set(&cfg, &["ospf", "instance", "o1"]).unwrap();
        assert!(scoped.contains("router-id 1.1.1.1"), "{scoped}");
        assert!(render_display_set(&cfg, &["nope"])
            .unwrap_err()
            .contains("no such object"));
        assert!(render_display_set(&cfg, &["admin"]).is_err());
        let empty = config_from(&serde_json::json!({}));
        assert_eq!(
            render_display_set(&empty, &[]).unwrap(),
            "nothing configured"
        );
        // A forged value cannot add a line or an escape.
        let forged = config_from(&serde_json::json!({
            "hostname": "a\nset x\u{1b}[31m\u{9b}"
        }));
        let out = render_display_set(&forged, &[]).unwrap();
        assert!(
            out.lines()
                .all(|l| l.starts_with("set ") || l.starts_with("edit") || l == "top"),
            "{out:?}"
        );
        assert!(
            !out.contains('\u{1b}') && !out.contains('\u{9b}'),
            "{out:?}"
        );
    }

    #[test]
    fn show_this_scopes_to_the_position() {
        let snap = TransactionSnapshot {
            name: "t".to_string(),
            config: ospf_config(),
            dirty: false,
            resumed: false,
            generation: 0,
        };
        let at = |segs: &[&str]| {
            let path = Path::from(segs.iter().map(ToString::to_string).collect::<Vec<_>>());
            render_transaction(&snap, &path)
        };
        let out = at(&["ospf-instance", "o1", "area", "0.0.0.0", "profile", "p1"]);
        assert!(out.starts_with("profile p1\n  hello-interval 5"), "{out}");
        assert_eq!(at(&["routing-table", "nope"]), "nothing configured here");
        assert!(at(&["routing-table", "rt1", "evpn"]).starts_with("evpn\n  l3-vni 5000"));
    }

    #[test]
    fn show_config_of_a_switching_profile() {
        let cfg = config_from(&serde_json::json!({
            "broadcast_domains": [{"name": "bd1", "addresses": []}],
            "switching_profiles": [{"name": "sp1", "members": [
                {"broadcast_domain": "bd1", "tag": {"Dot1q": 100}}
            ]}]
        }));
        assert_eq!(render_config(&cfg), "broadcast domain bd1\nswitching-profile sp1\n  broadcast-domain bd1\n    tag dot1q 100");
    }

    #[test]
    fn sanitize_escapes_control_and_format_chars_visibly() {
        for (raw, want) in [
            ("\x1b[31mred", "\\x1b[31mred"),
            ("\x1b]0;title\x07", "\\x1b]0;title\\x07"),
            ("\x1b]52;c;AAAA\x07", "\\x1b]52;c;AAAA\\x07"),
            ("a\u{9b}b\u{9d}", "a\\x9bb\\x9d"),
            ("\x7f\0\r", "\\x7f\\x00\\x0d"),
            (
                "a\u{202e}b\u{200b}\u{2066}\u{feff}",
                "a\\u{202e}b\\u{200b}\\u{2066}\\u{feff}",
            ),
        ] {
            assert_eq!(sanitize(raw), want);
        }
    }

    #[test]
    fn sanitize_keeps_clean_text_borrowed_and_layout_whitespace() {
        for clean in ["plain", "tab\there\nline two", "héllo 日本 🦀"] {
            assert!(matches!(sanitize(clean), Cow::Borrowed(_)));
        }
        assert_eq!(sanitize_line("a\nb\tc"), "a\\nb\tc");
    }

    fn has_raw_control(s: &str) -> bool {
        s.chars()
            .any(|c| (c.is_control() && c != '\n' && c != '\t') || needs_escape(c, false))
    }

    const EVIL: &str = "x\x1b]0;pwn\x07\u{9b}31m\u{202e}\r";

    #[test]
    fn a_multi_line_lldp_name_cannot_forge_a_row() {
        let n = nos_proto::LldpNeighbor {
            local_interface: "eth1".to_string(),
            system_name: Some("evil\neth9: neighbor fake".to_string()),
            chassis_id: EVIL.to_string(),
            port_id: "p\nq".to_string(),
            port_description: Some("d\ne".to_string()),
            system_description: Some("s\n  chassis forged".to_string()),
            ..nos_proto::LldpNeighbor::default()
        };
        let summary = render_lldp_neighbors(std::slice::from_ref(&n));
        assert_eq!(summary.lines().count(), 1, "{summary}");
        assert!(!has_raw_control(&summary), "{summary}");
        let detail = render_lldp_neighbors_detail(std::slice::from_ref(&n));
        // header, chassis, port, port-description, system-description, ttl
        assert_eq!(detail.lines().count(), 6, "{detail}");
        assert!(!has_raw_control(&detail));
        assert!(!detail.contains("\n  chassis forged"));
    }

    fn med_neighbor() -> nos_proto::LldpNeighbor {
        use nos_proto::lldp::{
            LldpMed, LldpMedInventory, LldpMedLocation, LldpMedPolicy, LldpMedPower,
        };
        nos_proto::LldpNeighbor {
            local_interface: "eth1".to_string(),
            ttl_remaining_secs: 90,
            med: Some(LldpMed {
                device_type: "endpoint-class-3".to_string(),
                capabilities: vec!["capabilities".to_string(), "network-policy".to_string()],
                policies: vec![
                    LldpMedPolicy {
                        app_type: "voice".to_string(),
                        vlan: Some(100),
                        tagged: true,
                        unknown: false,
                        priority: 5,
                        dscp: 46,
                    },
                    LldpMedPolicy {
                        app_type: "guest-voice".to_string(),
                        vlan: None,
                        tagged: false,
                        unknown: true,
                        priority: 0,
                        dscp: 0,
                    },
                ],
                locations: vec![LldpMedLocation {
                    format: "elin".to_string(),
                    text: "911\nforged".to_string(),
                }],
                power: Some(LldpMedPower {
                    kind: "pd".to_string(),
                    source: "local".to_string(),
                    priority: "high".to_string(),
                    watts_deci: 154,
                }),
                inventory: vec![LldpMedInventory {
                    field: "serial-number".to_string(),
                    value: "SN\x1b[31m1\n  ttl 1s".to_string(),
                }],
            }),
            ..Default::default()
        }
    }

    #[test]
    fn lldp_detail_renders_the_med_block_and_escapes_hostile_values() {
        let n = med_neighbor();
        let out = render_lldp_neighbors_detail(std::slice::from_ref(&n));
        assert!(
            out.contains(
                "\n  med device-type endpoint-class-3, capabilities capabilities,network-policy\n"
            ),
            "{out}"
        );
        assert!(out.contains("    network-policy voice: vlan 100, tagged, priority 5, dscp 46\n"));
        assert!(out.contains(
            "    network-policy guest-voice: vlan unset, untagged, priority 0, dscp 0, unknown\n"
        ));
        assert!(out.contains("    extended-power pd, source local, priority high, 15.4 W\n"));
        assert!(!has_raw_control(&out), "{out}");
        // header, chassis, port, med, 2 policies, location, power, inventory, ttl
        assert_eq!(out.lines().count(), 10, "{out}");
        assert!(out.ends_with("  ttl 90s"));
        // Without MED the block is absent; an empty MED prints `none`.
        let mut bare = n.clone();
        bare.med = None;
        assert!(!render_lldp_neighbors_detail(&[bare]).contains("med device-type"));
        let mut caps = n;
        caps.med = Some(nos_proto::lldp::LldpMed::default());
        assert!(
            render_lldp_neighbors_detail(&[caps]).contains("  med device-type , capabilities none")
        );
    }

    #[test]
    fn log_entries_stay_one_line_each() {
        let e = LogEntry {
            timestamp_ms: 1,
            level: LogLevel::Info,
            source: EVIL.to_string(),
            target: "t\nu".to_string(),
            message: "m\n2026-01-01 INFO forged: hi".to_string(),
            fields: vec![("k\n".to_string(), EVIL.to_string())],
        };
        let out = render_log_entry(&e);
        assert_eq!(out.lines().count(), 1, "{out}");
        assert!(!has_raw_control(&out));
    }

    #[test]
    fn names_in_bgp_and_interface_output_are_escaped() {
        let status = InterfaceStatus {
            err_disable_sources: Vec::new(),
            description: None,
            shutdown: false,
            link_local_address: None,
            name: EVIL.to_string(),
            addresses: Vec::new(),
            routing_table: Some(EVIL.to_string()),
            switching_profile: None,
            port_aggregate: None,
            mtu: 1500,
            speed_mbps: None,
            subinterfaces: Vec::new(),
            err_disabled: false,
            link: None,
        };
        let out = render_interface_detail(&status);
        assert!(!has_raw_control(&out.replace('\n', "")), "{out:?}");
    }

    #[test]
    fn diff_escapes_values_but_keeps_its_own_sgr_codes() {
        let diff = ConfigDiff {
            hostname: Some(FieldDiff {
                label: EVIL.to_string(),
                old: Some(EVIL.to_string()),
                new: Some("new\x1b[2J".to_string()),
            }),
            ..ConfigDiff::default()
        };
        let out = render_diff(&diff, true);
        assert!(out.contains(RED) && out.contains(GREEN) && out.contains(RESET));
        let stripped = [RED, GREEN, EMPH_ON, EMPH_OFF, RESET]
            .iter()
            .fold(out, |acc, c| acc.replace(c, ""));
        assert!(!has_raw_control(&stripped), "{stripped:?}");
    }

    #[test]
    fn operator_text_keeps_its_newlines() {
        let out = render_policy_source("a\n\tb\x1b");
        assert!(out.contains("a\n") && out.contains("\tb\\x1b"), "{out}");
    }

    /// A new `render_*` cannot skip the terminal escaping (#1365).
    #[test]
    fn every_public_renderer_sanitizes() {
        let src = include_str!("format.rs");
        let body = src.split("#[cfg(test)]\nmod tests").next().unwrap();
        let mut checked = 0;
        for chunk in body.split("\npub fn render_").skip(1) {
            let name = chunk.split('(').next().unwrap();
            let end = chunk.find("\n}\n").unwrap();
            // `render_diff` emits SGR itself, so it escapes values instead.
            if name == "diff" {
                continue;
            }
            assert!(
                chunk[..end].contains("sanitize("),
                "render_{name} lacks a sanitize pass"
            );
            checked += 1;
        }
        assert!(checked > 30);
    }

    /// The error/empty-state convention texts (#1414); names are untrusted.
    #[test]
    fn convention_helpers_text_and_sanitizing() {
        assert_eq!(not_running("nos-lacpd"), "nos-lacpd is not running");
        assert_eq!(not_found("acl", "A"), "acl 'A' not found");
        assert_eq!(none(None, "routes"), "no routes");
        assert_eq!(
            none(Some("bgp instance r1"), "peers"),
            "bgp instance r1: no peers"
        );
        for out in [
            not_running("a\nb\x1b"),
            not_found("acl", "a\nb\x1b"),
            none(Some("a\nb\x1b"), "x"),
        ] {
            assert!(!out.contains('\n') && !out.contains('\x1b'), "{out}");
        }
    }

    /// No Debug formatting in production code: output words are explicit.
    #[test]
    fn no_debug_formatting_outside_tests() {
        let src = include_str!("format.rs");
        let body = src.split("#[cfg(test)]\nmod tests").next().unwrap();
        assert!(!body.contains("{:?}"), "format.rs uses {{:?}}");
    }

    /// A daemon string with a newline must not add a line to a one-record
    /// renderer (the whole-output `sanitize` keeps `\n`).
    #[test]
    fn newline_in_daemon_strings_cannot_forge_a_row() {
        const BAD: &str = "x\nFORGED";
        let lines = |s: String| s.lines().count();
        let bmp = |err: &str| {
            let s = nos_proto::BmpStationStatus {
                name: "c1".into(),
                address: "192.0.2.9".parse().unwrap(),
                port: 1,
                state: nos_proto::BmpStationState::Backoff,
                connected_since: None,
                monitor: nos_proto::BmpMonitor::Both,
                statistics_interval: None,
                peers_monitored: 0,
                frames_sent: nos_proto::BmpFrameCounts::default(),
                overflows: 0,
                reconnects: 0,
                last_error: Some(err.into()),
            };
            render_bgp_bmp("r1", &[s])
        };
        assert_eq!(lines(bmp(BAD)), lines(bmp("x")));
        let stp = |n: &str| {
            let mut s = nos_proto::StpSummary {
                enabled: true,
                ..Default::default()
            };
            s.ports = vec![nos_proto::StpPortInfo {
                name: n.into(),
                ..nos_proto::StpPortInfo::default()
            }];
            render_spanning_tree(&s)
        };
        assert_eq!(lines(stp(BAD)), lines(stp("x")));
    }
}

#[cfg(test)]
mod mst_tests {
    use super::{render_mst_config, render_spanning_tree, render_stp_domain, render_stp_instance};
    use nos_proto::{StpInstance, StpInstancePort, StpMst, StpState, StpSummary};

    fn summary() -> StpSummary {
        let port = |name: &str, boundary| StpInstancePort {
            name: name.into(),
            state: StpState::Forwarding,
            boundary,
            cost: 2000,
            priority: 128,
            ..StpInstancePort::default()
        };
        StpSummary {
            enabled: true,
            mst: Some(StpMst {
                region_name: "lab".into(),
                revision: 7,
                digest: "9357ebb7a8d74dd5fef4f2bab50531aa".into(),
                max_hops: 20,
                instances: vec![
                    StpInstance::default(),
                    StpInstance {
                        id: 1,
                        vlans: "10,20-30".into(),
                        domains: vec!["bd1".into(), "bd2".into()],
                        bridge_id: "1000.02:00:00:00:00:01".into(),
                        root_id: "1000.02:00:00:00:00:01".into(),
                        ports: vec![port("eth1", false), port("eth2", true)],
                        ..StpInstance::default()
                    },
                ],
            }),
            ..StpSummary::default()
        }
    }

    #[test]
    fn mst_config_lists_region_and_vlan_map() {
        let out = render_mst_config(&summary());
        assert!(out.contains("name     lab"));
        assert!(out.contains("digest   9357ebb7a8d74dd5fef4f2bab50531aa"));
        assert!(out.contains("       1  10,20-30  bd1,bd2"), "{out}");
        assert!(out.contains("       0  -         -"), "{out}");
        assert_eq!(
            render_mst_config(&StpSummary::default()),
            "spanning-tree is not in mode mstp"
        );
    }

    #[test]
    fn instance_shows_ports_and_boundary() {
        let out = render_stp_instance(&summary(), 1);
        assert!(out.starts_with("instance 1 (MSTI)"));
        assert!(out.contains("this bridge is the root"));
        assert!(out.contains("eth2"));
        assert!(out.lines().last().unwrap().ends_with("  Boundary"));
        assert!(render_stp_instance(&summary(), 0).starts_with("instance 0 (CIST)"));
        assert_eq!(
            render_stp_instance(&summary(), 9),
            "spanning-tree: no instance 9"
        );
    }

    #[test]
    fn domain_view_flags_compat_and_pvid_inconsistent_ports() {
        let port = |name: &str, compat, inconsistent| StpInstancePort {
            name: name.into(),
            state: StpState::Discarding,
            compat,
            inconsistent,
            ..StpInstancePort::default()
        };
        let s = StpSummary {
            enabled: true,
            mode: nos_proto::StpMode::RapidPvst,
            bridge_id: "8000.02:00:00:00:00:01".into(),
            pvst: vec![StpInstance {
                id: 10,
                vlans: "10".into(),
                domains: vec!["bd1".into()],
                bridge_id: "800a.02:00:00:00:00:01".into(),
                root_id: "100a.02:00:00:00:00:02".into(),
                root_port: Some("eth1".into()),
                ports: vec![port("eth1", true, false), port("eth2", false, true)],
                ..StpInstance::default()
            }],
            ..StpSummary::default()
        };
        let out = render_stp_domain(&s, "bd1");
        assert!(out.contains("vlan      10"));
        assert!(out.contains("root port eth1"));
        let rows: Vec<_> = out.lines().skip(7).collect();
        assert!(rows[0].ends_with("  Compat"), "{out}");
        assert!(rows[1].ends_with("  PVID-inconsistent"), "{out}");
        assert_eq!(
            render_stp_domain(&s, "bd9"),
            "spanning-tree: no tree for domain bd9"
        );
        assert_eq!(
            render_stp_domain(&StpSummary::default(), "bd1"),
            "spanning-tree is not in mode rapid-pvst"
        );
        let mut g = s.clone();
        g.pvst[0].ports[0].root_inconsistent = true;
        g.pvst[0].ports[1].loop_inconsistent = true;
        let out = render_stp_domain(&g, "bd1");
        let rows: Vec<_> = out.lines().skip(7).collect();
        assert!(rows[0].ends_with("Root-inconsistent"), "{out}");
        assert!(rows[1].ends_with("Loop-inconsistent"), "{out}");
        let all = render_spanning_tree(&s);
        assert!(all.starts_with("mode rapid-pvst"));
        assert!(all.contains("bd1") && all.contains("100a.02:00:00:00:00:02"));
    }
}

#[cfg(test)]
mod stp_detail_tests {
    use super::render_stp_detail;
    use nos_proto::{
        StpInstance, StpInstancePort, StpMode, StpMst, StpPortCounters, StpPortInfo, StpSummary,
        StpTcCause, StpTopology,
    };

    fn counters() -> StpPortCounters {
        StpPortCounters {
            in_rstp_bpdu: 7,
            out_rstp_bpdu: 9,
            tc_received: 2,
            forward_transitions: 1,
            ..StpPortCounters::default()
        }
    }

    fn topology() -> StpTopology {
        StpTopology {
            count: 3,
            last_secs_ago: Some(12),
            last_port: Some("eth1".into()),
            last_cause: Some(StpTcCause::Received),
        }
    }

    fn tree(id: u16) -> StpInstance {
        StpInstance {
            id,
            domains: vec![format!("bd{id}")],
            topology: topology(),
            ports: vec![StpInstancePort {
                name: "eth1".into(),
                boundary: true,
                point_to_point: true,
                counters: counters(),
                ..StpInstancePort::default()
            }],
            ..StpInstance::default()
        }
    }

    #[test]
    fn cist_detail_follows_the_table() {
        let s = StpSummary {
            enabled: true,
            topology: topology(),
            ports: vec![StpPortInfo {
                name: "eth1".into(),
                edge: true,
                root_guard: true,
                counters: counters(),
                ..StpPortInfo::default()
            }],
            ..StpSummary::default()
        };
        let out = render_stp_detail(&s, None, None);
        assert!(out.contains("topology changes 3, last change 12s ago via eth1 (received)"));
        assert!(out.contains("eth1: edge yes, point-to-point no, Edge,RootGuard"));
        assert!(out.contains("  in:  config 0, tcn 0, rstp 7, mst 0"));
        assert!(out.contains("  out: config 0, tcn 0, rstp 9, mst 0"));
        assert!(out.contains("topology-change sent 0, received 2; protocol-migration 0; invalid-bpdu 0; forward-transitions 1"));
        let mut quiet = s;
        quiet.topology = StpTopology::default();
        assert!(render_stp_detail(&quiet, None, None).contains("topology changes 0, no change yet"));
        assert_eq!(
            render_stp_detail(&StpSummary::default(), None, None),
            "spanning-tree is disabled"
        );
    }

    #[test]
    fn instance_and_domain_detail_pick_their_tree() {
        let s = StpSummary {
            enabled: true,
            mode: StpMode::Mstp,
            mst: Some(StpMst {
                instances: vec![tree(0), tree(5)],
                ..StpMst::default()
            }),
            ..StpSummary::default()
        };
        let out = render_stp_detail(&s, Some(5), None);
        assert!(out.starts_with("instance 5 (MSTI)"));
        assert!(out.contains("eth1: edge no, point-to-point yes, boundary"));
        assert!(render_stp_detail(&s, Some(9), None).ends_with("spanning-tree: no instance 9"));

        let p = StpSummary {
            enabled: true,
            mode: StpMode::RapidPvst,
            pvst: vec![tree(10), tree(20)],
            ..StpSummary::default()
        };
        let one = render_stp_detail(&p, None, Some("bd20"));
        assert!(one.starts_with("domain    bd20"));
        assert!(!one.contains("bd10") && one.contains("point-to-point yes"));
        let all = render_stp_detail(&p, None, None);
        assert!(all.contains("\ndomain bd10\n") && all.contains("\ndomain bd20\n"));
    }
}

#[cfg(test)]
mod mdb_tests {
    use super::*;
    use nos_proto::{MdbGroup, MdbMode, MdbPort, MdbView};

    fn view(snooping: bool, groups: Vec<MdbGroup>) -> MdbView {
        MdbView {
            domain: "bd1".into(),
            bridge: Some("br1".into()),
            snooping,
            router_ports: vec!["eth2".into()],
            groups,
            truncated: false,
        }
    }

    #[test]
    fn render_mdb_forms() {
        assert_eq!(
            render_mdb(&[view(false, vec![])]),
            "domain bd1: multicast snooping is off"
        );
        assert_eq!(
            render_mdb(&[view(true, vec![])]),
            "domain bd1 (bridge br1)\nrouter ports: eth2\nno multicast groups"
        );
        let g = |p: &str, permanent| MdbGroup {
            group: "239.1.2.3".parse().unwrap(),
            vid: Some(10),
            ports: vec![MdbPort {
                port: p.into(),
                permanent,
                mode: Some(MdbMode::Include),
                sources: vec!["10.0.0.1".parse().unwrap()],
                expires_secs: Some(250),
            }],
        };
        let out = render_mdb(&[view(true, vec![g("eth1\x1b", false), g("eth3", true)])]);
        assert!(out.contains("239.1.2.3"));
        assert!(out.contains("include  10.0.0.1  4m10s"), "{out}");
        assert!(out.contains("permanent"));
        assert!(out.contains("eth1\\x1b"), "{out}");
        assert!(!out.contains('\x1b'));
    }

    #[test]
    fn link_state_lines_name_the_object_and_its_attributes() {
        use nos_proto::{LinkStateKind, LinkStateNode, LinkStateRouteSummary};
        let node = |id: &str| LinkStateNode {
            asn: Some(65000),
            area: Some("0.0.0.0".into()),
            router_id: id.into(),
        };
        let link = LinkStateRouteSummary {
            peer: None,
            kind: LinkStateKind::Link,
            protocol: "ospf".into(),
            instance_id: 7,
            node: node("1.1.1.1"),
            remote_node: Some(node("2.2.2.2")),
            descriptors: vec!["local 10.0.0.1".into()],
            prefix: None,
            route_type: None,
            attributes: vec!["igp-metric 10".into(), "te-metric 5".into()],
            next_hop: None,
            as_path: String::new(),
            local_pref: 100,
            best: true,
            stale: true,
            nlri: "ab".into(),
        };
        let prefix = LinkStateRouteSummary {
            peer: Some("10.0.0.9".parse().unwrap()),
            next_hop: Some("10.0.0.9".parse().unwrap()),
            kind: LinkStateKind::Prefix,
            remote_node: None,
            descriptors: vec![],
            prefix: Some("192.0.2.0/24".into()),
            route_type: Some("intra-area".into()),
            attributes: vec![],
            best: false,
            stale: false,
            ..link.clone()
        };
        let mut unknown = prefix.clone();
        unknown.kind = LinkStateKind::Unknown;
        unknown.prefix = None;
        unknown.route_type = None;
        let mut router = link.clone();
        router.kind = LinkStateKind::Node;
        router.remote_node = None;
        router.node.asn = None;
        router.node.area = None;
        assert_eq!(
            render_bgp_link_state_lines(&[link, prefix, unknown, router])
                .lines()
                .collect::<Vec<_>>(),
            [
                "  >S link ospf id 7 1.1.1.1 as 65000 area 0.0.0.0 -> 2.2.2.2 as 65000 area 0.0.0.0 local 10.0.0.1 [igp-metric 10, te-metric 5] local",
                "     prefix ospf id 7 1.1.1.1 as 65000 area 0.0.0.0 intra-area 192.0.2.0/24 next-hop 10.0.0.9 from 10.0.0.9",
                "     unknown ab next-hop 10.0.0.9 from 10.0.0.9",
                "  >S node ospf id 7 1.1.1.1 local 10.0.0.1 [igp-metric 10, te-metric 5] local",
            ]
        );
        let source = |connected| nos_proto::LinkStateSourceStatus {
            name: "s".into(),
            protocol: "isis".into(),
            igp_instance: "i1".into(),
            instance_id: 7,
            connected,
            stale: 1,
            objects: 4,
        };
        assert_eq!(
            render_link_state_sources(&[source(true), source(false)]),
            "link-state-source s: isis instance i1 identifier 7, connected, 4 objects, 1 stale\n\
             link-state-source s: isis instance i1 identifier 7, not connected, 4 objects, 1 stale\n"
        );
    }

    #[test]
    fn labeled_lines_mark_the_best_path() {
        let r = |best| nos_proto::LabeledRouteSummary {
            peer: "10.0.0.1".parse().unwrap(),
            prefix: "198.51.100.0/24".into(),
            label: 3001,
            next_hop: "10.0.0.1".parse().unwrap(),
            as_path: "65001".into(),
            local_pref: 100,
            best,
        };
        assert_eq!(
            render_bgp_labeled_lines(&[r(true), r(false)]),
            "  > 198.51.100.0/24 label 3001 next-hop 10.0.0.1 from 10.0.0.1 as-path [65001] local-pref 100\n    198.51.100.0/24 label 3001 next-hop 10.0.0.1 from 10.0.0.1 as-path [65001] local-pref 100"
        );
    }
}
