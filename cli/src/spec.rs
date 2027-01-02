//! The show/shell half of the CLI's grammar: every command that isn't a
//! config edit, with its tokens, where it's valid, where its documentation
//! comes from, and the `Command` it builds — `help`, Tab-completion and the
//! live `?` key read these rows, and `parse` walks them. Config edits
//! (`edit`/`set`/`delete`) have no rows: they come from the schema's tree,
//! see `config_grammar` (#109).
//! The *semantic* explanation of what a command does comes from
//! `nos-config` (see `Doc::FromConfig`) — `spec.rs` stays pure and knows
//! nothing about caching or IPC; resolving a `Doc::FromConfig(topic)` into
//! actual text is the caller's job (see `main.rs`'s `doc_for`/`doc_for_blocking`).

use nos_proto::{Topic, TransactionBase};

use crate::command::{Command, MulticastView, RouteQuery};
use crate::session::Mode;

/// One piece of a command's token sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Token {
    Literal(&'static str),
    Arg(ArgKind),
    /// One optional trailing clause (`[--follow]`, `[last <n>]`, `[<source>]`):
    /// its first token is a `Literal` keyword, or the clause is the lone
    /// source `Arg`. Only ever after every non-`Opt` token of a row (#1450).
    Opt(&'static [Token]),
}

/// What kind of value an argument slot accepts — `BgpInstanceName` and
/// `BgpPeerGroupName` are the slots Tab-completion can fill from live
/// daemon state.
/// What kind of value an argument slot accepts. The `*Name` kinds complete
/// from the keys of that top-level config list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgKind {
    Plain,
    BgpInstanceName,
    RoutingTableName,
    InterfaceName,
    BroadcastDomainName,
    PortAggregateName,
    AclName,
    StampSessionName,
    /// An IPv4 or IPv6 address.
    IpAddr,
    /// A unicast MAC address, `aa:bb:cc:dd:ee:ff` in either case.
    Mac,
    /// A non-negative integer.
    Number,
    /// The rest of the line, verbatim (leading whitespace kept) — only ever
    /// a row's last token.
    Rest,
    /// A log level (`ArgKind::fixed_values`).
    LogLevel,
    /// A traceroute method (`ArgKind::fixed_values`).
    ProbeMethod,
    /// A log source name; completion comes with the lazy fetch (#1452).
    LogSource,
    /// A route source (`ArgKind::fixed_values`, parsed by `RouteSourceKind`).
    RouteSource,
    /// An IP prefix, `192.0.2.0/24`.
    Cidr,
}

impl ArgKind {
    /// The config list (serde field of `Config`) a `*Name` slot names a key of.
    pub fn config_list(self) -> Option<&'static str> {
        Some(match self {
            ArgKind::BgpInstanceName => "bgp_instances",
            ArgKind::RoutingTableName => "routing_tables",
            ArgKind::InterfaceName => "interfaces",
            ArgKind::BroadcastDomainName => "broadcast_domains",
            ArgKind::PortAggregateName => "port_aggregates",
            ArgKind::AclName => "acls",
            ArgKind::StampSessionName => "stamp_sessions",
            _ => return None,
        })
    }

    /// The closed set of words a slot accepts, for Tab.
    pub fn fixed_values(self) -> Option<&'static [&'static str]> {
        match self {
            ArgKind::LogLevel => Some(&["trace", "debug", "info", "warn", "error"]),
            ArgKind::ProbeMethod => Some(&["udp", "icmp"]),
            ArgKind::RouteSource => Some(&["static", "bgp", "ospf", "connected", "evpn", "vpn"]),
            _ => None,
        }
    }
}

/// A `level` clause's word (`ArgKind::LogLevel::fixed_values`).
/// A `show fdb ... mac` argument: a unicast `aa:bb:cc:dd:ee:ff`, normalised to
/// lower case (the daemons spell MACs that way).
fn fdb_mac(s: &str) -> Option<String> {
    let s = s.to_ascii_lowercase();
    nos_proto::evpn_id::parse_mac(&s)?;
    Some(s)
}

/// `show ip|ipv6 pim rp-hash <table> <group>`: `None` if `group` is not an
/// address. The family word is spelling only: the group's family decides.
fn rp_hash(table: &str, group: &str) -> Option<Command> {
    Some(Command::ShowPimRpHash {
        table: table.to_string(),
        group: group.parse().ok()?,
    })
}

/// The optional clause words of `ping`/`traceroute`/`mtr` (empty: absent).
#[derive(Default)]
struct ProbeOpts<'a> {
    count: &'a str,
    size: &'a str,
    interval: &'a str,
    timeout: &'a str,
    ttl: &'a str,
    df: &'a str,
    max_hops: &'a str,
    queries: &'a str,
    method: &'a str,
}

/// `""` is `Some(None)`, a number `Some(Some(n))`, anything else `None`.
#[allow(
    clippy::option_option,
    reason = "absent is Some(None), malformed is None"
)]
fn opt_num<T: std::str::FromStr>(word: &str) -> Option<Option<T>> {
    if word.is_empty() {
        return Some(None);
    }
    word.parse().ok().map(Some)
}

/// `monitor traffic interface <if> ...`: `None` for a malformed number; the
/// filter text is parsed when the command runs, so its error can say what is wrong.
fn capture_spec(
    interface: &str,
    (count, duration, size): (&str, &str, &str),
    filter: &str,
) -> Option<Command> {
    Some(Command::Capture {
        spec: nos_proto::CaptureSpec {
            interface: interface.to_string(),
            filter: vec![],
            count: opt_num(count)?,
            duration_s: opt_num(duration)?,
            size: opt_num(size)?,
        },
        filter: filter.to_string(),
    })
}

fn probe_spec(
    kind: nos_proto::ProbeKind,
    host: &str,
    table: &str,
    source: &str,
    o: &ProbeOpts<'_>,
) -> Option<Command> {
    let word = |w: &str| (!w.is_empty()).then(|| w.to_string());
    Some(Command::Probe(nos_proto::ProbeSpec {
        kind,
        host: host.parse().ok()?,
        routing_table: word(table),
        source: word(source),
        count: opt_num(o.count)?,
        size: opt_num(o.size)?,
        interval_ms: opt_num(o.interval)?,
        timeout_ms: opt_num(o.timeout)?,
        ttl: opt_num(o.ttl)?,
        max_hops: opt_num(o.max_hops)?,
        queries: opt_num(o.queries)?,
        method: match o.method {
            "" => None,
            "udp" => Some(nos_proto::TraceMethod::Udp),
            "icmp" => Some(nos_proto::TraceMethod::Icmp),
            _ => return None,
        },
        df_bit: !o.df.is_empty(),
    }))
}

pub fn parse_log_level(word: &str) -> Option<nos_proto::LogLevel> {
    use nos_proto::LogLevel::{Debug, Error, Info, Trace, Warn};
    Some(match word {
        "trace" => Trace,
        "debug" => Debug,
        "info" => Info,
        "warn" => Warn,
        "error" => Error,
        _ => return None,
    })
}

/// Where a command's summary/detail text comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Doc {
    /// Resolve via `nos-config`'s `Request::Describe { topic }` (cached).
    FromConfig(Topic),
    /// Purely local shell mechanics with no server-side meaning.
    Local {
        summary: &'static str,
        detail: &'static str,
    },
}

/// Which `Mode`/position a command is valid in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Availability {
    Always,
    Operational,
    Configuration,
    /// Navigated into any object (not at the transaction root).
    ConfigurationNested,
    ConfigurationPolicyDefinition,
}

pub fn availability_matches(availability: Availability, mode: &Mode) -> bool {
    let path = match mode {
        Mode::Operational => {
            return matches!(
                availability,
                Availability::Always | Availability::Operational
            )
        }
        Mode::Configuration { path, .. } => path,
    };
    match availability {
        Availability::Always | Availability::Configuration => true,
        Availability::Operational => false,
        Availability::ConfigurationNested => !path.is_root(),
        Availability::ConfigurationPolicyDefinition => path.policy_definition().is_some(),
    }
}

#[derive(Debug, Clone, Copy)]
pub struct CommandSpec {
    pub tokens: &'static [Token],
    /// Generated from the tokens, e.g. `"show route <table> <address>"`.
    pub usage: &'static str,
    pub doc: Doc,
    pub availability: Availability,
    /// Builds the `Command` from the row's argument words, in token order —
    /// so a command can't be accepted without the `doc` it is declared with.
    pub build: Build,
}

/// A row's constructor: its argument words in, the `Command` out.
pub type Build = fn(&[&str]) -> Option<Command>;

/// The config verbs: their words come from the schema's tree, not from rows.
pub const CONFIG_VERBS: &[(&str, Doc)] = &[
    (
        "edit",
        Doc::Local {
            summary: "Navigate into a config object, creating it if missing.",
            detail: "`edit <path>` walks the config tree (relative to where you are, else from \
                     the top) to an object such as `bgp instance r1` or `interface eth0`, \
                     creating it with default values if it doesn't exist, and makes it the \
                     current position: `set`/`delete` then take paths relative to it.",
        },
    ),
    (
        "set",
        Doc::Local {
            summary: "Set a config field, or add a list entry.",
            detail: "`set <path> <field> <value>`: the path is relative to the current \
                     position, else from the top; any missing object on the way is created \
                     with default values. A switch (e.g. `route-reflector-client`) takes no \
                     value. Inside a list entry, `set <entry> first|last|before <key>|after \
                     <key>` places it in the list (without one, a new entry is appended and \
                     an existing one keeps its place). Press ? after a word to see what fits \
                     next.",
        },
    ),
    (
        "move",
        Doc::Local {
            summary: "Move a list entry to another place in its list.",
            detail: "`move <path> first|last|before <key>|after <key>`: re-orders an existing \
                     entry of an ordered list (e.g. an ACL's rules) without changing it. The \
                     path is relative to the current position, else from the top.",
        },
    ),
    (
        "delete",
        Doc::Local {
            summary: "Clear a config field, remove a list entry, or delete an object.",
            detail: "`delete <path> <field>` clears the field back to its default; `delete \
                     <path> <list> <key>` removes that entry or object; bare `delete` removes \
                     the object you are in and moves up one level.",
        },
    ),
];

const EXIT_DOC: Doc = Doc::Local {
    summary: "Exit the shell (or leave configuration mode).",
    detail: "In operational mode, exits the shell entirely. In configuration mode, returns \
             to operational mode instead — prompting to commit, discard, or leave the \
             transaction open first if there are uncommitted changes. `quit` and `end` are \
             synonyms.",
};

/// One token of a command's syntax: a bare string literal is a keyword, a
/// parenthesised identifier is an argument slot naming its `ArgKind` —
/// optionally named, `(table: RoutingTableName)`, which `cmd!` needs for the
/// usage string.
macro_rules! tok {
    ($l:literal) => {
        Token::Literal($l)
    };
    (($k:ident)) => {
        Token::Arg(ArgKind::$k)
    };
    (($n:ident : $k:ident)) => {
        Token::Arg(ArgKind::$k)
    };
    ([$f:tt $($r:tt)*]) => {
        Token::Opt(&[tok!($f) $(, tok!($r))*])
    };
}

/// A token's text in a generated usage string: the keyword, or `<name>`.
macro_rules! usage_tok {
    ($l:literal) => {
        $l
    };
    (($n:ident : $k:ident)) => {
        concat!("<", stringify!($n), ">")
    };
    ([$f:tt $($r:tt)*]) => {
        concat!("[", usage_tok!($f) $(, " ", usage_tok!($r))*, "]")
    };
}

/// One row of the command grammar: its token syntax (every argument named),
/// where its prose comes from, where it's valid, and the `Command` it
/// parses to — built from the argument words, bound in token order. The
/// usage string is generated from the tokens. A body that fails (`?`) makes
/// the whole line `Command::Unknown`; it never falls through to a later row.
///
/// ```ignore
/// cmd!(["show" "route" (table: RoutingTableName) (address: IpAddr)],
///     Doc::Local { summary: "…", detail: "…" },
///     Always,
///     |table, address| Command::ShowRoute {
///         table: table.to_string(),
///         address: Some(address.parse().ok()?),
///     }),
/// ```
macro_rules! cmd {
    ([$first:tt $($rest:tt)*], $doc:expr, $avail:ident, |$($arg:ident),+| $body:expr) => {
        cmd!(@row [$first $($rest)*], $doc, $avail, |args: &[&str]| {
            let &[$($arg),+] = args else { return None };
            Some($body)
        })
    };
    ([$first:tt $($rest:tt)*], $doc:expr, $avail:ident, $body:expr) => {
        cmd!(@row [$first $($rest)*], $doc, $avail, |_: &[&str]| Some($body))
    };
    (@row [$first:tt $($rest:tt)*], $doc:expr, $avail:ident, $build:expr) => {
        CommandSpec {
            tokens: &[tok!($first) $(, tok!($rest))*],
            usage: concat!(usage_tok!($first) $(, " ", usage_tok!($rest))*),
            doc: $doc,
            availability: Availability::$avail,
            build: $build,
        }
    };
}

const OSPF_NEIGH_DOC: Doc = Doc::Local {
    summary: "Show a one-line-per-neighbor OSPF adjacency summary across every instance.",
    detail: "Queries every configured OSPF instance's nos-ospfd (each resolved via \
             nos-watchdogd) for its links' current neighbor state, interface state, \
             last-hello age, and elected DR/BDR. An instance whose nos-ospfd isn't \
             running is reported individually rather than aborting the whole command.",
};

const OSPF_INSTANCE_DOC: Doc = Doc::Local {
    summary: "Show each OSPF instance: router id, ABR/ASBR role, SPF runs and the areas.",
    detail: "Queries every configured OSPF instance's nos-ospfd for its router id, whether \
             it is an area border router (RFC 3509) or an ASBR, how many SPF runs it made \
             (and when, how long the last took), and per area: type, LSA, interface and \
             Full-neighbor counts.",
};

const OSPFV3_INSTANCE_DOC: Doc = Doc::Local {
    summary: "Show each OSPFv3 instance: router id, ABR/ASBR role, SPF runs and the areas.",
    detail: "Mirrors 'show ospf' for OSPFv3 (RFC 5340): queries every configured \
             Ospfv3Instance's nos-ospfv3d.",
};

const ISIS_NEIGH_DOC: Doc = Doc::Local {
    summary: "Show the IS-IS adjacencies across every instance.",
    detail: "Queries every configured IsisInstance's nos-isisd (each resolved via \
             nos-watchdogd): one row per neighbor and level with system id, hostname, \
             interface, state, hold time and the RFC 5303 three-way state.",
};

const ISIS_IF_DOC: Doc = Doc::Local {
    summary: "Show the IS-IS circuits across every instance.",
    detail: "Queries every configured IsisInstance's nos-isisd: one row per circuit with \
             its levels, link type, state, Designated IS per level, metrics and the number \
             of adjacencies that are Up.",
};

const ISIS_SR_DOC: Doc = Doc::Local {
    summary: "Show IS-IS segment routing: SRGBs, SIDs and flexible algorithms.",
    detail: "Queries every configured IsisInstance's nos-isisd for the segment routing state in \
             its two LSDBs, ours and every other router's: SRGB ranges, Prefix-SIDs, the \
             algorithms each router takes part in, the flexible algorithm definitions (the \
             winning one of each level is marked) with their Prefix-SIDs, and Adj-SIDs.",
};

const OSPFV3_NEIGH_DOC: Doc = Doc::Local {
    summary: "Show a one-line-per-neighbor OSPFv3 adjacency summary across every instance.",
    detail: "Mirrors 'show ospf neigh' for OSPFv3 (RFC 5340): queries every configured \
             Ospfv3Instance's nos-ospfv3d (each resolved via nos-watchdogd) for its \
             links' current neighbor state, interface state, last-hello age, and \
             elected DR/BDR.",
};

const OSPF_IF_DOC: Doc = Doc::Local {
    summary: "Show every running OSPF interface across every instance.",
    detail: "Queries every configured OSPF instance's nos-ospfd for its running links: \
             area, address, network type, state, cost, timers, elected DR/BDR and the \
             neighbor counts (known and Full). A passive interface or one without an \
             address does not run and is not listed.",
};

const OSPFV3_IF_DOC: Doc = Doc::Local {
    summary: "Show every running OSPFv3 interface across every instance.",
    detail: "Mirrors 'show ospf interface' for OSPFv3: link-local address and Interface ID \
             instead of the IPv4 address.",
};

const OSPF_ROUTE_DOC: Doc = Doc::Local {
    summary: "Show the OSPF routes across every instance.",
    detail: "Queries every configured OSPF instance's nos-ospfd for its computed routes: \
             prefix, class (intra-area, inter-area, external-1, external-2), cost, the \
             external-2 metric, area, next hops with their interface and the advertising \
             router.",
};

const OSPFV3_SR_DOC: Doc = Doc::Local {
    summary: "Show the OSPFv3 segment routing state across every instance.",
    detail: "Mirrors 'show ospf segment-routing' for OSPFv3 (RFC 8666): SRGB ranges, IPv6 \
             Prefix-SIDs (index and label), Adj-SIDs, the SR algorithms every router \
             advertises and the flexible algorithm definitions and SIDs.",
};

const OSPFV3_ROUTE_DOC: Doc = Doc::Local {
    summary: "Show the OSPFv3 routes across every instance.",
    detail: "Mirrors 'show ospf route' for OSPFv3: IPv6 prefixes and link-local next hops.",
};

const OSPF_DB_DOC: Doc = Doc::Local {
    summary: "Show every installed LSA's header across every OSPF instance, optionally of one type and advertising router.",
    detail: "Queries every configured OSPF instance's daemon (each resolved via nos-watchdogd) for \
             its per-area LSDB's installed LSA headers, as a table (type, link-state-id, advertising router, sequence number, age, checksum, metric and flags). The Info column shows an \
             external LSA's metric and E1/E2, a router LSA's B/E/V flags and virtual links. \
             <type> is one of router, network, summary, asbr-summary, external, nssa, opaque-link, opaque-area, opaque-as, or a decimal number; <adv-router> is a router id. An instance whose daemon \
             isn't running is reported individually rather than aborting the whole command.",
};

const OSPFV3_DB_DOC: Doc = Doc::Local {
    summary: "Show every installed LSA's header across every OSPFv3 instance, optionally of one type and advertising router.",
    detail: "Queries every configured OSPFv3 instance's daemon (each resolved via nos-watchdogd) for \
             its per-area LSDB's installed LSA headers, as a table (type, link-state-id, advertising router, sequence number, age, checksum, owning link, flags). The Info column shows an \
             external LSA's metric and E1/E2, a router LSA's B/E/V flags and virtual links. \
             <type> is one of router, network, inter-area-prefix, inter-area-router, as-external, nssa, link, intra-area-prefix, grace and the e-* E-LSA types, or a decimal or 0x hex number; <adv-router> is a router id. An instance whose daemon \
             isn't running is reported individually rather than aborting the whole command.",
};

#[rustfmt::skip]
pub const COMMAND_SPECS: &[CommandSpec] = &[
    cmd!(["show" "config"],
        Doc::FromConfig(Topic::ShowRunningConfig),
        Always,
        Command::ShowConfig),
    cmd!(["show" "config" "admin"],
        Doc::FromConfig(Topic::Admin),
        Always,
        Command::ShowConfigAdmin),
    cmd!(["show" "config" (path: Rest)],
        Doc::FromConfig(Topic::ShowRunningConfig),
        Always,
        |path| Command::ShowConfigPath(path.trim().to_string())),
    cmd!(["show" "this"],
        Doc::FromConfig(Topic::GetTransaction),
        Configuration,
        Command::Show),
    cmd!(["show" "route" (table: RoutingTableName)],
        Doc::Local {
            summary: "Show every route in a routing table, best to worst per prefix.",
            detail: "Queries the table's nos-ribd instance (resolved via nos-watchdogd) for \
                     every prefix it currently knows, each with its full list of candidate \
                     routes ordered from the winning route to the losing ones — since more \
                     than one source (e.g. static and BGP) can target the same prefix. \
                     Prefixes are listed in ascending CIDR order.",
        },
        Always,
        |table| Command::ShowRoute {
            table: table.to_string(),
            query: RouteQuery::Table,
        }),
    cmd!(["show" "route"],
        Doc::Local {
            summary: "List every routing table with its prefix counts.",
            detail: "Reads the configured routing tables and asks each table's nos-ribd \
                     (resolved via nos-watchdogd) for its VRF, kernel table id and the number \
                     of IPv4 and IPv6 prefixes. A table whose nos-ribd is not running is \
                     listed as not running.",
        },
        Always,
        Command::ShowRouteTables),
    cmd!(["show" "route" (table: RoutingTableName) "summary"],
        Doc::Local {
            summary: "Show a routing table's prefix and per-source route counts.",
            detail: "Asks the table's nos-ribd for its VRF, kernel table id, the number of \
                     IPv4 and IPv6 prefixes and the candidate routes per source.",
        },
        Always,
        |table| Command::ShowRouteSummary { table: table.to_string() }),
    cmd!(["show" "route" (table: RoutingTableName) "protocol" (source: RouteSource)],
        Doc::Local {
            summary: "Show the routes of one source in a routing table.",
            detail: "Like `show route <table>`, keeping only the prefixes with a candidate \
                     of the given source (static, bgp, ospf, connected, evpn, vpn) and only \
                     those candidates.",
        },
        Always,
        |table, source| Command::ShowRoute {
            table: table.to_string(),
            query: RouteQuery::Filter(nos_proto::RouteFilter {
                source: Some(source.parse().ok()?),
                ..Default::default()
            }),
        }),
    cmd!(["show" "route" (table: RoutingTableName) "prefix" (prefix: Cidr)],
        Doc::Local {
            summary: "Show the routes of exactly one prefix in a routing table.",
            detail: "Like `show route <table>`, keeping only the prefix given as a CIDR \
                     (e.g. 10.0.0.0/24), not the longest-prefix match of an address.",
        },
        Always,
        |table, prefix| Command::ShowRoute {
            table: table.to_string(),
            query: RouteQuery::Filter(nos_proto::RouteFilter {
                prefix: Some(prefix.parse().ok()?),
                ..Default::default()
            }),
        }),
    cmd!(["show" "route" (table: RoutingTableName) "prefix" (prefix: Cidr) "longer"],
        Doc::Local {
            summary: "Show the routes of a prefix and every longer prefix it covers.",
            detail: "Like `show route <table> prefix <cidr>`, also including every more \
                     specific prefix inside the CIDR.",
        },
        Always,
        |table, prefix| Command::ShowRoute {
            table: table.to_string(),
            query: RouteQuery::Filter(nos_proto::RouteFilter {
                prefix: Some(prefix.parse().ok()?),
                longer: true,
                ..Default::default()
            }),
        }),
    cmd!(["show" "route" (table: RoutingTableName) (address: IpAddr)],
        Doc::Local {
            summary: "Look up the best route(s) for one destination address.",
            detail: "Performs a longest-prefix-match lookup against the table's nos-ribd \
                     instance for the given address, and shows every candidate route for the \
                     matched prefix, ordered from the winning route to the losing ones.",
        },
        Always,
        |table, address| Command::ShowRoute {
            table: table.to_string(),
            query: RouteQuery::Lookup(address.parse().ok()?),
        }),
    cmd!(["show" "fdb"],
        Doc::Local {
            summary: "Show every EVPN broadcast domain's MACs in one table.",
            detail: "Queries each broadcast domain with a vni (config order) and prints one \
                     table: Domain, Mac, Source, Interface, Age, Vtep, Esi. A domain whose \
                     nos-fdbd is not running is reported on stderr and skipped.",
        },
        Always,
        Command::ShowFdb { domain: None, mac: None }),
    cmd!(["show" "fdb" "mac" (mac: Mac)],
        Doc::Local {
            summary: "Find a MAC in every broadcast domain's forwarding database.",
            detail: "Like `show fdb`, keeping only the entries for the MAC, plus the IP \
                     bindings that resolve to it. A broadcast domain named `mac` is shown \
                     with `show fdb mac mac <mac>`.",
        },
        Always,
        |mac| Command::ShowFdb { domain: None, mac: Some(fdb_mac(mac)?) }),
    cmd!(["show" "fdb" (domain: BroadcastDomainName)],
        Doc::Local {
            summary: "Show a broadcast domain's forwarding database.",
            detail: "Queries the domain's nos-fdbd instance (resolved via nos-watchdogd) for \
                     the MACs behind its VXLAN device — learned locally on the bridge, or \
                     from EVPN Type-2 routes with the VTEP they sit behind — and the remote \
                     VTEPs its flood list replicates broadcast/unknown/multicast traffic to.",
        },
        Always,
        |domain| Command::ShowFdb {
            domain: Some(domain.to_string()),
            mac: None,
        }),
    cmd!(["show" "fdb" (domain: BroadcastDomainName) "mac" (mac: Mac)],
        Doc::Local {
            summary: "Find a MAC in one broadcast domain's forwarding database.",
            detail: "Keeps only the entries for the MAC, plus the IP bindings that resolve \
                     to it.",
        },
        Always,
        |domain, mac| Command::ShowFdb {
            domain: Some(domain.to_string()),
            mac: Some(fdb_mac(mac)?),
        }),
    cmd!(
        ["save"],
        Doc::FromConfig(Topic::Save),
        Operational,
        Command::Save
    ),
    cmd!(["show" "aaa" "users"],
        Doc::FromConfig(Topic::ShowAaaUsers),
        Always,
        Command::ShowAaaUsers),
    cmd!(["allocate" "aaa" "user" (name: Plain)],
        Doc::Local {
            summary: "Give an external user a persistent uid and ssh account entry.",
            detail: "Allocates the name an account entry ahead of its first login, so an \
                     ssh-only user need not log in through the shell first. The name must be a \
                     valid unix user name, not a local user, not in /etc/passwd. The uid is never \
                     reused. Admin only.",
        },
        Always,
        |name| Command::AllocateAaaUser {
            name: name.to_string(),
        }),
    cmd!(["clear" "aaa" "user" (name: Plain)],
        Doc::Local {
            summary: "Remove an external user's ssh account entry.",
            detail: "Drops the entry from the passwd file; the uid stays reserved for that \
                     name and is never given to another. Admin only.",
        },
        Always,
        |name| Command::ClearAaaUser {
            name: name.to_string(),
        }),
    cmd!(
        ["show" "configuration" "history"],
        Doc::FromConfig(Topic::ShowHistory),
        Always,
        Command::ShowHistory
    ),
    cmd!(
        ["show" "configuration" "diff" (n: Number)],
        Doc::FromConfig(Topic::ShowConfigurationDiff),
        Always,
        |n| Command::ShowConfigDiff { from: n.parse().ok()?, to: 0 }
    ),
    cmd!(
        ["show" "configuration" "diff" (n: Number) (m: Number)],
        Doc::FromConfig(Topic::ShowConfigurationDiff),
        Always,
        |n, m| Command::ShowConfigDiff { from: n.parse().ok()?, to: m.parse().ok()? }
    ),
    cmd!(
        ["rollback" (n: Number)],
        Doc::FromConfig(Topic::Rollback),
        Configuration,
        |n| Command::Rollback { n: n.parse().ok()? }
    ),
    cmd!(
        ["help"],
        Doc::Local {
            summary: "Show available commands for the current mode.",
            detail: "Lists every command valid right now, given whether the shell is in \
                     operational mode or configuration mode (and, within configuration \
                     mode, the current navigation position). Equivalent to pressing `?` on \
                     an empty line.",
        },
        Always,
        Command::Help
    ),
    cmd!(["exit"], EXIT_DOC, Always, Command::Exit),
    cmd!(["quit"], EXIT_DOC, Always, Command::Exit),
    cmd!(["end"], EXIT_DOC, Always, Command::Exit),
    cmd!(["configure" (name: Plain)],
        Doc::FromConfig(Topic::OpenTransaction),
        Operational,
        |name| Command::Configure {
            name: name.to_string(),
            base: None,
        }),
    cmd!(["configure" (name: Plain) "from" "blank"],
        Doc::FromConfig(Topic::OpenTransaction),
        Operational,
        |name| Command::Configure {
            name: name.to_string(),
            base: Some(TransactionBase::Blank),
        }),
    cmd!(["configure" (name: Plain) "from" "current"],
        Doc::FromConfig(Topic::OpenTransaction),
        Operational,
        |name| Command::Configure {
            name: name.to_string(),
            base: Some(TransactionBase::Current),
        }),
    cmd!(
        ["up"],
        Doc::Local {
            summary: "Navigate up one level.",
            detail: "Moves the current navigation position up one level: from a peer-group, \
                     to its owning BGP instance; from a BGP instance, to the transaction \
                     root (same as `top`).",
        },
        ConfigurationNested,
        Command::Up
    ),
    cmd!(
        ["top"],
        Doc::Local {
            summary: "Navigate back to the transaction root.",
            detail: "Moves the current navigation position directly to the transaction \
                     root, regardless of how deep it is.",
        },
        ConfigurationNested,
        Command::Top
    ),
    cmd!(
        ["commit"],
        Doc::FromConfig(Topic::CommitTransaction),
        Configuration,
        Command::Commit
    ),
    cmd!(
        ["commit" "confirmed"],
        Doc::FromConfig(Topic::CommitConfirmed),
        Configuration,
        Command::CommitConfirmed { minutes: None }
    ),
    cmd!(
        ["commit" "confirmed" (n: Number)],
        Doc::FromConfig(Topic::CommitConfirmed),
        Configuration,
        |n| Command::CommitConfirmed { minutes: Some(n.parse().ok()?) }
    ),
    cmd!(
        ["commit" "confirm"],
        Doc::FromConfig(Topic::ConfirmCommit),
        Configuration,
        Command::ConfirmCommit
    ),
    cmd!(
        ["commit" "cancel"],
        Doc::FromConfig(Topic::CancelCommit),
        Configuration,
        Command::CancelCommit
    ),
    cmd!(
        ["discard"],
        Doc::FromConfig(Topic::DiscardTransaction),
        Configuration,
        Command::Discard
    ),
    cmd!(
        ["abort"],
        Doc::FromConfig(Topic::DiscardTransaction),
        Configuration,
        Command::Discard
    ),
    cmd!(
        ["diff"],
        Doc::FromConfig(Topic::DiffTransaction),
        Configuration,
        Command::Diff
    ),
    cmd!(["edit" "source"],
        Doc::Local {
            summary: "Edit the current policy's RPL source in the built-in editor.",
            detail: "Opens the built-in editor (Ctrl-S saves, Ctrl-Q cancels) on the current \
                     policy-definition's source. On save, the edited source is compiled against \
                     the transaction and applied only if it compiles; otherwise it is \
                     discarded.",
        },
        ConfigurationPolicyDefinition,
        Command::EditSource),
    cmd!(["show" "source"],
        Doc::Local {
            summary: "Show the current policy's RPL source with line numbers.",
            detail: "Prints the current policy-definition's source as held by the \
                     transaction, one numbered line at a time — the numbers `set source line` \
                     and `delete source line` take.",
        },
        ConfigurationPolicyDefinition,
        Command::ShowSource),
    cmd!(["set" "source" "line" (line: Number) (text: Rest)],
        Doc::Local {
            summary: "Replace (or append) one line of the current policy's RPL source.",
            detail: "Sets line <line> of the current policy-definition's source to <text>, \
                     taken verbatim — leading whitespace is kept, since RPL's indentation is \
                     meaningful. A line number one past the end appends. The change is \
                     staged even if the script doesn't compile yet (with a warning), so a \
                     new script can be built line by line; commit checks it.",
        },
        ConfigurationPolicyDefinition,
        |line, text| Command::SetSourceLine {
            line: line.parse().ok()?,
            text: text.to_string(),
        }),
    cmd!(["delete" "source" "line" (line: Number)],
        Doc::Local {
            summary: "Delete one line of the current policy's RPL source.",
            detail: "Removes line <line> from the current policy-definition's source; the \
                     lines after it move up by one. Staged even if the result doesn't \
                     compile (with a warning); commit checks it.",
        },
        ConfigurationPolicyDefinition,
        |line| Command::DeleteSourceLine {
            line: line.parse().ok()?,
        }),
    cmd!(["show" "port-aggregate"],
        Doc::Local {
            summary: "Show every port aggregate's reconciled status.",
            detail: "Queries nos-interfaced (resolved via nos-watchdogd) for every configured \
                     port aggregate's mode, switching-profile, mtu, and subinterfaces.",
        },
        Always,
        Command::ShowPortAggregate { name: None }),
    cmd!(["show" "port-aggregate" (name: PortAggregateName)],
        Doc::Local {
            summary: "Show one port aggregate's reconciled status.",
            detail: "Queries nos-interfaced (resolved via nos-watchdogd) for the named port \
                     aggregate's mode, switching-profile, mtu, and subinterfaces.",
        },
        Always,
        |name| Command::ShowPortAggregate {
            name: Some(name.to_string()),
        }),
    cmd!(["show" "lldp" "neighbors"],
        Doc::Local {
            summary: "Show every LLDP neighbor heard on any interface.",
            detail: "Queries nos-lldpd (resolved via nos-watchdogd) for every neighbor learned \
                     from received LLDPDUs (IEEE 802.1AB): the local interface it was heard on, \
                     its chassis id, port id, system name and enabled capabilities, and how long \
                     until its entry ages out.",
        },
        Always,
        Command::ShowLldpNeighbors { detail: false, interface: None }),
    cmd!(["show" "lldp" "neighbors" "detail"],
        Doc::Local {
            summary: "Show every LLDP neighbor in full, one block each.",
            detail: "Like show lldp neighbors, plus what the neighbor advertised in its IEEE \
                     802.1/802.3 TLVs: its VLANs and port VLAN id, link aggregation state, \
                     maximum frame size and auto-negotiation/MAU type. Only the lines the \
                     neighbor sent are printed.",
        },
        Always,
        Command::ShowLldpNeighbors { detail: true, interface: None }),
    cmd!(["show" "lldp" "neighbors" "interface" (ifname: InterfaceName)],
        Doc::Local {
            summary: "Show the LLDP neighbors heard on one interface.",
            detail: "Like show lldp neighbors, keeping only the neighbors heard on the named \
                     local interface (filtered by the CLI). Prints a message when none was \
                     heard there.",
        },
        Always,
        |ifname| Command::ShowLldpNeighbors {
            detail: false,
            interface: Some(ifname.to_string()),
        }),
    cmd!(["show" "lldp" "neighbors" "interface" (ifname: InterfaceName) "detail"],
        Doc::Local {
            summary: "Show the LLDP neighbors heard on one interface in full.",
            detail: "Like show lldp neighbors detail, keeping only the neighbors heard on the \
                     named local interface (filtered by the CLI).",
        },
        Always,
        |ifname| Command::ShowLldpNeighbors {
            detail: true,
            interface: Some(ifname.to_string()),
        }),
    cmd!(["show" "ipv6" "router-advertisements"],
        Doc::Local {
            summary: "Show what every advertising link sends in its Router Advertisements.",
            detail: "Queries nos-radvd (resolved via nos-watchdogd) for every link that \
                     attaches an ra-profile: the profile, the interval range, router lifetime, \
                     managed and other-config flags, router preference, how many prefixes it \
                     advertises and how long ago the last RA left.",
        },
        Always,
        Command::ShowRouterAdvertisements { detail: false, interface: None }),
    cmd!(["show" "ipv6" "router-advertisements" "detail"],
        Doc::Local {
            summary: "Show every advertising link in full, one block each.",
            detail: "Like show ipv6 router-advertisements, plus the advertised prefixes, DNS \
                     servers and search domains, and the other routers heard on the link \
                     (marked INCONSISTENT when their RA disagrees with ours, RFC 4861 6.2.7).",
        },
        Always,
        Command::ShowRouterAdvertisements { detail: true, interface: None }),
    cmd!(["show" "ipv6" "router-advertisements" "interface" (ifname: InterfaceName)],
        Doc::Local {
            summary: "Show the router advertisements of one link.",
            detail: "Like show ipv6 router-advertisements, keeping only the named device \
                     (filtered by the CLI). Prints a message when it does not advertise.",
        },
        Always,
        |ifname| Command::ShowRouterAdvertisements {
            detail: false,
            interface: Some(ifname.to_string()),
        }),
    cmd!(["show" "ipv6" "router-advertisements" "interface" (ifname: InterfaceName) "detail"],
        Doc::Local {
            summary: "Show the router advertisements of one link in full.",
            detail: "Like show ipv6 router-advertisements detail, keeping only the named \
                     device (filtered by the CLI).",
        },
        Always,
        |ifname| Command::ShowRouterAdvertisements {
            detail: true,
            interface: Some(ifname.to_string()),
        }),
    cmd!(["show" "ipv6" "router-advertisements" "statistics"],
        Doc::Local {
            summary: "Show every advertising link's counters.",
            detail: "Queries nos-radvd (resolved via nos-watchdogd) for the counters of each \
                     advertising link: periodic, solicited and final RAs sent, valid and \
                     invalid Router Solicitations and foreign RAs received, and foreign RAs \
                     that disagreed with ours. Counters reset when nos-radvd restarts or the \
                     link stops advertising.",
        },
        Always,
        Command::ShowRouterAdvertisementsStatistics),
    cmd!(["show" "acl"],
        Doc::Local {
            summary: "Show every access list with its counters.",
            detail: "Queries nos-acld (resolved via nos-watchdogd) for every ACL: where it is \
                     attached, its default action and, per rule, the packets and bytes it \
                     matched (summed over every device it is attached to). Rules the optimiser \
                     dropped (shadowed by an earlier rule, or trailing and equal to the default) \
                     are marked and stay at 0. 'clear acl counters' resets them.",
        },
        Always,
        Command::ShowAcl { name: None }),
    cmd!(["show" "acl" (name: AclName)],
        Doc::Local {
            summary: "Show one access list with its counters.",
            detail: "Same as show acl, for the named ACL only.",
        },
        Always,
        |name| Command::ShowAcl {
            name: Some(name.to_string()),
        }),
    cmd!(["clear" "acl" "counters"],
        Doc::Local {
            summary: "Reset the counters of every access list.",
            detail: "Asks nos-acld to reinstall every attached ACL on its idle chain and switch, \
                     so the kernel counters restart at 0 without a moment unfiltered. Flowspec \
                     rule counters are not touched.",
        },
        Always,
        Command::ClearAclCounters { name: None }),
    cmd!(["clear" "acl" (name: AclName) "counters"],
        Doc::Local {
            summary: "Reset the counters of one access list.",
            detail: "Same as clear acl counters, for the named ACL only. Reported as an error \
                     if no such ACL exists; an ACL attached nowhere has no counters to reset.",
        },
        Always,
        |name| Command::ClearAclCounters {
            name: Some(name.to_string()),
        }),
    cmd!(["show" "version"],
        Doc::Local {
            summary: "Show the nos version and build revision.",
            detail: "Prints the compile-time version and the short git revision this nos \
                     binary was built from (unknown outside the Docker build). Local to the \
                     shell: it does not contact any daemon.",
        },
        Always,
        Command::ShowVersion),
    cmd!(["show" "lldp" "statistics"],
        Doc::Local {
            summary: "Show every LLDP-enabled interface's counters.",
            detail: "Queries nos-lldpd (resolved via nos-watchdogd) for the IEEE 802.1AB \
                     statistics of each LLDP-enabled interface: frames sent and received, \
                     received frames in error or discarded, optional TLVs discarded or \
                     unrecognized, neighbors aged out, and new neighbors refused because the \
                     table was full. Counters reset when nos-lldpd restarts or LLDP is turned \
                     off on the interface.",
        },
        Always,
        Command::ShowLldpStatistics),
    cmd!(["show" "storm-control"],
        Doc::Local {
            summary: "Show every storm-control limit and its counters.",
            detail: "Lists, per device and class (broadcast, multicast), the limit in packets \
                     per second, the burst, the action, the frames of the class seen and the \
                     frames dropped above the limit. Limits come from the `storm-broadcast` \
                     and `storm-multicast` fields of a switching profile; counters restart \
                     when the limit changes.",
        },
        Always,
        Command::ShowStormControl),
    cmd!(["show" "mirror-session"],
        Doc::Local {
            summary: "Show every mirror session source and its counters.",
            detail: "Lists, per session and mirrored interface, the direction, the destination \
                     device, the state (`pending` while the destination device does not exist) \
                     and the packets and bytes copied.",
        },
        Always,
        Command::ShowMirrorSession),
    cmd!(["show" "spanning-tree"],
        Doc::Local {
            summary: "Show the spanning-tree bridge and every port's role and state.",
            detail: "Queries nos-stpd (resolved via nos-watchdogd) for this bridge's id, the \
                     root bridge, the root path cost and root port, the hello/max-age/\
                     forward-delay timers, and a table of every spanning-tree port: its role \
                     (root, designated, alternate, backup, disabled), state (discarding, \
                     learning, forwarding), path cost, priority and the designated \
                     bridge/port on its segment.",
        },
        Always,
        Command::ShowSpanningTree),
    cmd!(["show" "spanning-tree" "instance" (id: Number)],
        Doc::Local {
            summary: "Show one spanning-tree instance of the MST region.",
            detail: "Queries nos-stpd for instance <id> (0 is the CIST): the VLANs and broadcast \
                     domains mapped to it, this bridge's id in the instance, its root and root \
                     port, and every port's role and state in it. A port whose peer is outside \
                     the region is a boundary port and follows the CIST. Only in 'spanning-tree \
                     mode mstp'.",
        },
        Always,
        |id| Command::ShowSpanningTreeInstance {
            id: id.parse().ok()?,
        }),
    cmd!(["show" "spanning-tree" "mst-config"],
        Doc::Local {
            summary: "Show the MST region identity and the instance to VLAN map.",
            detail: "Queries nos-stpd for the MST region name, revision and configuration \
                     digest (the value a peer must match to share MSTIs with this bridge), and \
                     the VLANs and broadcast domains of every instance. The VLAN of a domain is \
                     its dot1q tag (VLAN 1 when it is only untagged). Only in 'spanning-tree \
                     mode mstp'.",
        },
        Always,
        Command::ShowSpanningTreeMstConfig),
    cmd!(["show" "spanning-tree" "domain" (domain: BroadcastDomainName)],
        Doc::Local {
            summary: "Show one broadcast domain's Rapid-PVST+ tree.",
            detail: "Queries nos-stpd for the spanning tree of the domain's VLAN: this bridge's \
                     id in the tree (priority plus VLAN), its root and root port, and every \
                     member port's role and state. A port marked 'PVID-inconsistent' received a \
                     BPDU for another VLAN and is blocked in this tree; 'Compat' means its peer \
                     speaks plain PVST+ (802.1D) in this VLAN. Only in 'spanning-tree mode \
                     rapid-pvst'.",
        },
        Always,
        |domain| Command::ShowSpanningTreeDomain {
            domain: domain.to_string(),
        }),
    cmd!(["show" "spanning-tree" "detail"],
        Doc::Local {
            summary: "Show the spanning tree with topology changes and per-port counters.",
            detail: "Like show spanning-tree, plus when and where the last topology change \
                     came from and, per port, the operational edge and point-to-point status \
                     and the RFC 4318 counters: BPDUs received and sent by kind (config, tcn, \
                     rstp, mst), topology-change flags, protocol migrations, invalid BPDUs and \
                     forward transitions. In 'spanning-tree mode rapid-pvst' every tree is \
                     listed.",
        },
        Always,
        Command::ShowSpanningTreeDetail { instance: None, domain: None }),
    cmd!(["show" "spanning-tree" "instance" (id: Number) "detail"],
        Doc::Local {
            summary: "Show one MST instance with topology changes and per-port counters.",
            detail: "Like show spanning-tree instance, plus the instance's topology changes \
                     and every port's operational status and counters (the counters are the \
                     port's, shared by every instance). Only in 'spanning-tree mode mstp'.",
        },
        Always,
        |id| Command::ShowSpanningTreeDetail {
            instance: Some(id.parse().ok()?),
            domain: None,
        }),
    cmd!(["show" "spanning-tree" "domain" (domain: BroadcastDomainName) "detail"],
        Doc::Local {
            summary: "Show one Rapid-PVST+ tree with topology changes and per-port counters.",
            detail: "Like show spanning-tree domain, plus the tree's topology changes and \
                     every member port's operational status and counters in this VLAN's tree. \
                     Only in 'spanning-tree mode rapid-pvst'.",
        },
        Always,
        |domain| Command::ShowSpanningTreeDetail {
            instance: None,
            domain: Some(domain.to_string()),
        }),
    cmd!(["show" "bfd" "sessions"],
        Doc::Local {
            summary: "Show every BFD session.",
            detail: "Queries nos-bfdd (resolved via nos-watchdogd) for every BFD session (RFC \
                     5880) it holds, one line each: routing table, peer, state and diagnostic, \
                     the negotiated transmit interval and the detection time. A session is \
                     identified by its routing table and peer address.",
        },
        Always,
        Command::ShowBfdSessions { peer: None, detail: false }),
    cmd!(["show" "bfd" "sessions" "detail"],
        Doc::Local {
            summary: "Show every BFD session in full, one block each.",
            detail: "Like show bfd sessions, plus per session: the uptime since the last Up, \
                     the time since the last state change, how often it went down, the \
                     Control packets sent and received (received counts only those accepted \
                     after authentication), the peer's advertised min-rx, min-tx and \
                     detect multiplier, and the clients (protocols) that own the session. \
                     Counters restart with the session.",
        },
        Always,
        Command::ShowBfdSessions { peer: None, detail: true }),
    cmd!(["show" "bfd" "sessions" (peer: IpAddr)],
        Doc::Local {
            summary: "Show the BFD sessions to one peer address.",
            detail: "Like show bfd sessions, restricted by nos-bfdd to the sessions whose remote \
                     address is the given one (one per routing table).",
        },
        Always,
        |peer| Command::ShowBfdSessions {
            peer: Some(peer.parse().ok()?),
            detail: false,
        }),
    cmd!(["show" "bfd" "sessions" (peer: IpAddr) "detail"],
        Doc::Local {
            summary: "Show the BFD sessions to one peer address in full.",
            detail: "Like show bfd sessions detail, restricted by nos-bfdd to the sessions \
                     whose remote address is the given one (one per routing table).",
        },
        Always,
        |peer| Command::ShowBfdSessions {
            peer: Some(peer.parse().ok()?),
            detail: true,
        }),
    cmd!(["show" "bfd" "reflector"],
        Doc::Local {
            summary: "Show the S-BFD reflector.",
            detail: "Queries nos-bfdd (resolved via nos-watchdogd) for the Seamless BFD reflector \
                     (RFC 7880): the discriminators it answers for, how many probes it received \
                     and answered, and how many it dropped per reason.",
        },
        Always,
        Command::ShowBfdReflector),
    cmd!(["show" "lacp"],
        Doc::Local {
            summary: "Show every LACP port aggregate's negotiation state as tables.",
            detail: "Queries nos-lacpd (resolved via nos-watchdogd) for every lacp-mode port \
                     aggregate and prints two tables: the aggregates (actor system id, key, \
                     rate, priority, min-links, version) and every member port (receive/mux \
                     machine state, partner identity, selected, synchronized, churn).",
        },
        Always,
        Command::ShowLacp { name: None, detail: false }),
    cmd!(["show" "lacp" "detail"],
        Doc::Local {
            summary: "Show every LACP port aggregate and member port in full.",
            detail: "Like show lacp, one key/value line per field: the aggregate's identity, \
                     min-links verdict and version-2 state, and each member port's state \
                     machines, priorities, partner identity and counters.",
        },
        Always,
        Command::ShowLacp { name: None, detail: true }),
    cmd!(["show" "lacp" "counters"],
        Doc::Local {
            summary: "Show every LACP member port's frame counters.",
            detail: "Per member port: LACPDUs received (before the receive rate limiter) and \
                     sent, illegal and unsupported-version frames, Marker requests received and \
                     Marker Responses sent and received. In memory only: a counter restarts \
                     at 0 with the port's link task.",
        },
        Always,
        Command::ShowLacpCounters { name: None }),
    cmd!(["show" "lacp" (name: PortAggregateName)],
        Doc::Local {
            summary: "Show one LACP port aggregate's negotiation state as tables.",
            detail: "Queries nos-lacpd (resolved via nos-watchdogd) for the named lacp-mode \
                     port aggregate and prints its identity table and its member ports' \
                     receive/mux machine state and partner identity.",
        },
        Always,
        |name| Command::ShowLacp {
            name: Some(name.to_string()),
            detail: false,
        }),
    cmd!(["show" "lacp" (name: PortAggregateName) "detail"],
        Doc::Local {
            summary: "Show one LACP port aggregate and its member ports in full.",
            detail: "Like show lacp <name>, one key/value line per field.",
        },
        Always,
        |name| Command::ShowLacp {
            name: Some(name.to_string()),
            detail: true,
        }),
    cmd!(["show" "lacp" (name: PortAggregateName) "counters"],
        Doc::Local {
            summary: "Show one LACP port aggregate's member port frame counters.",
            detail: "Like show lacp counters, for the named aggregate.",
        },
        Always,
        |name| Command::ShowLacpCounters { name: Some(name.to_string()) }),
    cmd!(["show" "interface"],
        Doc::Local {
            summary: "Show every interface's link state and reconciled status.",
            detail: "Queries nos-interfaced (resolved via nos-watchdogd) for every configured \
                     interface: admin/oper state, last change, speed, MTU, addresses, \
                     routing table and subinterfaces, one block per interface.",
        },
        Always,
        Command::ShowInterface { name: None }),
    cmd!(["show" "arp"],
        Doc::Local {
            summary: "Show the kernel ARP table.",
            detail: "Asks nos-interfaced for the kernel entries: address, MAC, interface, routing table, state (reachable, stale, ...) and origin (dynamic, static, evpn). At most 20000 entries; filter to see more.",
        },
        Always,
        Command::ShowNeighbours { family: nos_proto::NeighbourFamily::V4, routing_table: None, interface: None }),
    cmd!(["show" "arp" "interface" (name: InterfaceName)],
        Doc::Local {
            summary: "Show the kernel ARP table of one interface.",
            detail: "Like the unfiltered form, keeping only the entries on the interface.",
        },
        Always,
        |name| Command::ShowNeighbours { family: nos_proto::NeighbourFamily::V4, routing_table: None, interface: Some(name.to_string()) }),
    cmd!(["show" "arp" "routing-table" (table: RoutingTableName)],
        Doc::Local {
            summary: "Show the kernel ARP table of one routing table.",
            detail: "Like the unfiltered form, keeping only the entries on interfaces in the routing table.",
        },
        Always,
        |table| Command::ShowNeighbours { family: nos_proto::NeighbourFamily::V4, routing_table: Some(table.to_string()), interface: None }),
    cmd!(["clear" "arp"],
        Doc::Local {
            summary: "Delete the dynamic entries of the kernel ARP table.",
            detail: "Static and EVPN-learned entries are never deleted. Prints how many entries were removed.",
        },
        Always,
        Command::ClearNeighbours { family: nos_proto::NeighbourFamily::V4, interface: None, address: None }),
    cmd!(["clear" "arp" "interface" (name: InterfaceName)],
        Doc::Local {
            summary: "Delete the dynamic entries of one interface.",
            detail: "Static and EVPN-learned entries are never deleted.",
        },
        Always,
        |name| Command::ClearNeighbours { family: nos_proto::NeighbourFamily::V4, interface: Some(name.to_string()), address: None }),
    cmd!(["clear" "arp" "address" (address: IpAddr)],
        Doc::Local {
            summary: "Delete one dynamic entry by address.",
            detail: "Static and EVPN-learned entries are never deleted.",
        },
        Always,
        |address| Command::ClearNeighbours { family: nos_proto::NeighbourFamily::V4, interface: None, address: Some(address.parse().ok()?) }),
    cmd!(["show" "ipv6" "neighbors"],
        Doc::Local {
            summary: "Show the kernel IPv6 neighbour (ND) table.",
            detail: "Asks nos-interfaced for the kernel entries: address, MAC, interface, routing table, state (reachable, stale, ...) and origin (dynamic, static, evpn). At most 20000 entries; filter to see more.",
        },
        Always,
        Command::ShowNeighbours { family: nos_proto::NeighbourFamily::V6, routing_table: None, interface: None }),
    cmd!(["show" "ipv6" "neighbors" "interface" (name: InterfaceName)],
        Doc::Local {
            summary: "Show the kernel IPv6 neighbour (ND) table of one interface.",
            detail: "Like the unfiltered form, keeping only the entries on the interface.",
        },
        Always,
        |name| Command::ShowNeighbours { family: nos_proto::NeighbourFamily::V6, routing_table: None, interface: Some(name.to_string()) }),
    cmd!(["show" "ipv6" "neighbors" "routing-table" (table: RoutingTableName)],
        Doc::Local {
            summary: "Show the kernel IPv6 neighbour (ND) table of one routing table.",
            detail: "Like the unfiltered form, keeping only the entries on interfaces in the routing table.",
        },
        Always,
        |table| Command::ShowNeighbours { family: nos_proto::NeighbourFamily::V6, routing_table: Some(table.to_string()), interface: None }),
    cmd!(["clear" "ipv6" "neighbors"],
        Doc::Local {
            summary: "Delete the dynamic entries of the kernel IPv6 neighbour (ND) table.",
            detail: "Static and EVPN-learned entries are never deleted. Prints how many entries were removed.",
        },
        Always,
        Command::ClearNeighbours { family: nos_proto::NeighbourFamily::V6, interface: None, address: None }),
    cmd!(["clear" "ipv6" "neighbors" "interface" (name: InterfaceName)],
        Doc::Local {
            summary: "Delete the dynamic entries of one interface.",
            detail: "Static and EVPN-learned entries are never deleted.",
        },
        Always,
        |name| Command::ClearNeighbours { family: nos_proto::NeighbourFamily::V6, interface: Some(name.to_string()), address: None }),
    cmd!(["clear" "ipv6" "neighbors" "address" (address: IpAddr)],
        Doc::Local {
            summary: "Delete one dynamic entry by address.",
            detail: "Static and EVPN-learned entries are never deleted.",
        },
        Always,
        |address| Command::ClearNeighbours { family: nos_proto::NeighbourFamily::V6, interface: None, address: Some(address.parse().ok()?) }),
    cmd!(["clear" "fdb" (domain: BroadcastDomainName)],
        Doc::Local {
            summary: "Delete a broadcast domain's dynamic MAC entries.",
            detail: "Deletes the entries the bridge learned (kind dynamic) from the domain's \
                     bridge FDB. Static, permanent and EVPN-learned entries stay. A domain \
                     with a vni is refused. Prints how many entries were removed.",
        },
        Always,
        |domain| Command::ClearFdb { domain: domain.to_string(), mac: None, interface: None }),
    cmd!(["clear" "fdb" (domain: BroadcastDomainName) "mac" (mac: Mac)],
        Doc::Local {
            summary: "Delete one dynamic MAC entry of a broadcast domain.",
            detail: "Like `clear fdb <domain>`, for one MAC address.",
        },
        Always,
        |domain, mac| Command::ClearFdb {
            domain: domain.to_string(),
            mac: Some(fdb_mac(mac)?),
            interface: None,
        }),
    cmd!(["clear" "fdb" (domain: BroadcastDomainName) "interface" (name: InterfaceName)],
        Doc::Local {
            summary: "Delete the dynamic MAC entries behind one port.",
            detail: "Like `clear fdb <domain>`, keeping only entries learned on the port.",
        },
        Always,
        |domain, name| Command::ClearFdb {
            domain: domain.to_string(),
            mac: None,
            interface: Some(name.to_string()),
        }),
    cmd!(["show" "ztp"],
        Doc::Local {
            summary: "Show the zero-touch provisioning status.",
            detail: "Queries nos-ztpd (resolved via nos-watchdogd): the state (waiting, \
                     discovering, fetching, applied, failed or idle), the interface and URL \
                     of the current or last attempt, the last error, the number of attempts \
                     and when the config was applied. The result is only here and in the \
                     log. ZTP runs only while the router is at factory default.",
        },
        Always,
        Command::ShowZtp),
    cmd!(["ping" (host: Plain) ["routing-table" (table: RoutingTableName)] ["source" (source: Plain)] ["count" (count: Number)] ["size" (size: Number)] ["interval" (interval: Number)] ["timeout" (timeout: Number)] ["ttl" (ttl: Number)] ["df-bit"]],
        Doc::Local {
            summary: "Send ICMP echo requests to a host and show the replies.",
            detail: "Operator or admin only. <host> is an IP or a name (resolved with the \
                     configured DNS servers). routing-table sends from that VRF; source is a \
                     local address or an interface; interval and timeout are in ms; df-bit \
                     sets don't-fragment. Limits come from probe-policy. Ctrl-C stops.",
        },
        Operational,
        |host, table, source, count, size, interval, timeout, ttl, df| probe_spec(
            nos_proto::ProbeKind::Ping, host, table, source,
            &ProbeOpts { count, size, interval, timeout, ttl, df, ..ProbeOpts::default() })?),
    cmd!(["traceroute" (host: Plain) ["routing-table" (table: RoutingTableName)] ["source" (source: Plain)] ["max-hops" (max_hops: Number)] ["queries" (queries: Number)] ["timeout" (timeout: Number)] ["method" (method: ProbeMethod)]],
        Doc::Local {
            summary: "Show the path to a host, hop by hop.",
            detail: "Operator or admin only. Sends UDP probes (method udp, the default) or \
                     ICMP echo (method icmp) with a rising TTL and prints each router that \
                     answers. Options as for ping. Ctrl-C stops.",
        },
        Operational,
        |host, table, source, max_hops, queries, timeout, method| probe_spec(
            nos_proto::ProbeKind::Traceroute, host, table, source,
            &ProbeOpts { timeout, max_hops, queries, method, ..ProbeOpts::default() })?),
    cmd!(["mtr" (host: Plain) ["routing-table" (table: RoutingTableName)] ["source" (source: Plain)] ["count" (count: Number)] ["interval" (interval: Number)] ["size" (size: Number)] ["max-hops" (max_hops: Number)]],
        Doc::Local {
            summary: "Show per-hop loss and delay to a host (report mode).",
            detail: "Operator or admin only. Sends one echo per hop and cycle for count \
                     cycles, then prints Loss%, Snt, Last, Avg, Best, Wrst and StDev per \
                     hop. Options as for ping. Ctrl-C stops and prints what was measured.",
        },
        Operational,
        |host, table, source, count, interval, size, max_hops| probe_spec(
            nos_proto::ProbeKind::Mtr, host, table, source,
            &ProbeOpts { count, size, interval, max_hops, ..ProbeOpts::default() })?),
    cmd!(["monitor" "traffic" "interface" (interface: InterfaceName) ["count" (count: Number)] ["duration" (duration: Number)] ["size" (size: Number)] ["filter" (expr: Rest)]],
        Doc::Local {
            summary: "Capture packets on an interface and print one line each.",
            detail: "Admin only. Captures both directions on <interface> (a subinterface \
                     as eth1.100 too), through nos-probed. filter is the last clause: terms \
                     of `[src|dst] host|net|port|ether <value>`, `proto tcp|udp|icmp|icmp6|\
                     ospf|<n>` and `vlan <id>`, joined by `and`. count (default 100, at \
                     most 10000), duration in seconds (default 60, at most 300) and size \
                     (bytes kept per packet) end the capture; GET /v1/capture gives the same \
                     capture as a pcapng file. One capture per interface. Ctrl-C stops.",
        },
        Operational,
        |interface, count, duration, size, expr| capture_spec(
            interface, (count, duration, size), expr)?),
    cmd!(["show" "dhcp-relay"],
        Doc::Local {
            summary: "Show the DHCP relay counters per link.",
            detail: "Queries nos-relayd (resolved via nos-watchdogd): per relayed link and \
                     family (v4, v6), the profile, the requests and replies relayed, and \
                     the drops by reason: malformed, hop limit, giaddr spoof, option 82 \
                     present, no address, rate limited, unmatched and server unreachable.",
        },
        Always,
        Command::ShowDhcpRelay),
    cmd!(["show" "dhcp" "client"],
        Doc::Local {
            summary: "Show the DHCP clients: state, leased address and server.",
            detail: "Queries nos-dhcpcd (resolved via nos-watchdogd): per subinterface and \
                     family (v4, v6), the profile, the state, the leased address, the \
                     server, the time left and the renewals. `detail` adds T1 and T2, the \
                     routes, the DNS and NTP servers and the counters.",
        },
        Always,
        Command::ShowDhcpClient),
    cmd!(["show" "ntp"],
        Doc::Local {
            summary: "Show the NTP/NTS time status.",
            detail: "Queries nos-ntpd (resolved via nos-watchdogd): whether the clock is \
                     synchronized, the last step and slew, a panic refusal, the clock \
                     driver, and per server: reachable, selected, stratum, offset, delay, \
                     jitter, poll interval, last sync, NTS cookies left and the last error.",
        },
        Always,
        Command::ShowNtp),
    cmd!(["show" "sflow"],
        Doc::Local {
            summary: "Show the sFlow agent status.",
            detail: "Queries nos-sflowd (resolved via nos-watchdogd): the sampling rate and \
                     counter polling interval, per collector the datagrams sent and the \
                     errors, and per sampled interface the flow samples, the counter \
                     samples, the estimated packets seen (sample pool) and the samples the \
                     kernel dropped.",
        },
        Always,
        Command::ShowSflow),
    cmd!(["show" "segment-routing" "policy"],
        Doc::Local {
            summary: "Show the segment routing policies of every routing table.",
            detail: "Asks each table's nos-ribd (resolved via nos-watchdogd): per policy its \
                     colour, endpoint and binding SID, whether it is up, and per candidate path \
                     and segment list its state, its next hops and why it is not active; then \
                     the on-demand colours with the BGP next hops steered by them.",
        },
        Always,
        Command::ShowSrPolicies { table: None }),
    cmd!(["show" "segment-routing" "policy" "table" (table: RoutingTableName)],
        Doc::Local {
            summary: "Show the segment routing policies of one routing table.",
            detail: "The same as 'show segment-routing policy', for <table> only.",
        },
        Always,
        |table| Command::ShowSrPolicies { table: Some(table.to_string()) }),
    cmd!(["show" "qos"],
        Doc::Local {
            summary: "Show the egress QoS of every interface with a qos-profile.",
            detail: "Queries nos-qosd (resolved via nos-watchdogd): per interface the profile, \
                     the trust, whether the qdiscs are installed, the port shaper, and per \
                     class (7 first) the scheduler, the shaper rate and the kernel's packets, \
                     bytes, drops, overlimits and backlog.",
        },
        Always,
        Command::ShowQos { interface: None }),
    cmd!(["show" "qos" "interface" (name: InterfaceName)],
        Doc::Local {
            summary: "Show the egress QoS of one interface.",
            detail: "The same as 'show qos', for <name> only; an error if <name> has no \
                     qos-profile.",
        },
        Always,
        |name| Command::ShowQos { interface: Some(name.to_string()) }),
    cmd!(["show" "macsec"],
        Doc::Local {
            summary: "Show every MACsec link.",
            detail: "Queries nos-macsecd (resolved via nos-watchdogd): per link the parent, \
                     profile, SCI, key server, current SAK identifier and age, the live \
                     peers, MKPDU counters and the kernel's packet and packet number counters \
                     of every secure association. Keys are never shown.",
        },
        Always,
        Command::ShowMacsec { interface: None }),
    cmd!(["show" "macsec" "interface" (name: InterfaceName)],
        Doc::Local {
            summary: "Show one MACsec link.",
            detail: "The same as 'show macsec', for <name> only; an error if <name> is not a \
                     macsec interface.",
        },
        Always,
        |name| Command::ShowMacsec { interface: Some(name.to_string()) }),
    cmd!(["show" "stamp" "sessions"],
        Doc::Local {
            summary: "Show every STAMP session.",
            detail: "Queries nos-stampd (resolved via nos-watchdogd): per stamp-session the \
                     measured link or routing table, the state, and the delay, jitter and \
                     round-trip loss of the last measurement interval.",
        },
        Always,
        Command::ShowStampSessions { name: None }),
    cmd!(["show" "stamp" "sessions" (name: StampSessionName)],
        Doc::Local {
            summary: "Show one STAMP session in detail.",
            detail: "The columns of 'show stamp sessions' for <name> only, with the packet \
                     counters, the reasons for dropped answers, the alarms and the delay \
                     that is handed to the IGPs.",
        },
        Always,
        |name| Command::ShowStampSessions { name: Some(name.to_string()) }),
    cmd!(["show" "stamp" "reflector"],
        Doc::Local {
            summary: "Show the STAMP reflectors.",
            detail: "Queries nos-stampd: per routing table and address family whether the \
                     socket is open, the probes answered and the probes dropped, by reason.",
        },
        Always,
        Command::ShowStampReflector),
    cmd!(["show" "vrrp"],
        Doc::Local {
            summary: "Show every VRRP virtual router.",
            detail: "Queries nos-vrrpd (resolved via nos-watchdogd) for each virtual router \
                     (one per group and address family): where it runs, its state (initialize, \
                     backup or active), the configured and effective priority, the address \
                     of the Active router and, in the detail columns, the virtual addresses, \
                     the interval, accept mode with its drop counter and the advertisement \
                     counters.",
        },
        Always,
        Command::ShowVrrp),
    cmd!(["show" "udld"],
        Doc::Local {
            summary: "Show every UDLD-enabled interface.",
            detail: "Queries nos-udldd (resolved via nos-watchdogd) for each interface with \
                     udld on: the mode, the verdict (unknown, bidirectional or \
                     unidirectional), the neighbours heard and whether UDLD holds the link \
                     down. UDLD is the Cisco protocol of RFC 5171; interoperability with \
                     other vendors is not claimed.",
        },
        Always,
        Command::ShowUdld),
    cmd!(["clear" "udld" (name: InterfaceName)],
        Doc::Local {
            summary: "Release an interface UDLD holds down and restart detection.",
            detail: "Lifts the err-disabled state UDLD put on <name> at once, instead of \
                     waiting for 'udld-recovery'. If the cause is still there the link is \
                     err-disabled again. Reported as an error if UDLD does not run on <name>.",
        },
        Always,
        |name| Command::ClearUdld { interface: name.to_string() }),
    cmd!(["clear" "lldp" "unidirectional" (name: InterfaceName)],
        Doc::Local {
            summary: "Alias of `clear udld <interface>`.",
            detail: "The same action under the name some operators expect: release an \
                     interface UDLD holds down and restart detection.",
        },
        Always,
        |name| Command::ClearUdld { interface: name.to_string() }),
    cmd!(["show" "ip" "mroute"],
        Doc::Local {
            summary: "Show the IPv4 multicast routes.",
            detail: "Queries nos-mrouted (resolved via nos-watchdogd) for each IPv4 (S,G) and \
                     (*,G) route of every routing table: source, group, incoming and outgoing \
                     interfaces, RP, RPF neighbor, SPT bit, register state and the kernel \
                     counters.",
        },
        Always,
        Command::ShowMulticast { view: MulticastView::Mroute, ipv6: false }),
    cmd!(["show" "ipv6" "mroute"],
        Doc::Local {
            summary: "Show the IPv6 multicast routes.",
            detail: "Like `show ip mroute`, for IPv6 groups.",
        },
        Always,
        Command::ShowMulticast { view: MulticastView::Mroute, ipv6: true }),
    cmd!(["show" "ip" "igmp" "groups"],
        Doc::Local {
            summary: "Show the IPv4 groups that hosts joined (IGMP).",
            detail: "Queries nos-mrouted (resolved via nos-watchdogd) for each group joined on \
                     each link: filter mode and sources (RFC 3376), compatibility version, \
                     last reporter and time to expiry.",
        },
        Always,
        Command::ShowMulticast { view: MulticastView::Groups, ipv6: false }),
    cmd!(["show" "ipv6" "mld" "groups"],
        Doc::Local {
            summary: "Show the IPv6 groups that hosts joined (MLD).",
            detail: "Like `show ip igmp groups`, for MLD (RFC 3810).",
        },
        Always,
        Command::ShowMulticast { view: MulticastView::Groups, ipv6: true }),
    cmd!(["show" "ip" "igmp" "interface"],
        Doc::Local {
            summary: "Show the links that run IGMP.",
            detail: "Queries nos-mrouted (resolved via nos-watchdogd) for each link with IGMP \
                     on: query version, whether this router is the querier, the querier \
                     address and the groups joined.",
        },
        Always,
        Command::ShowMulticast { view: MulticastView::MembershipInterfaces, ipv6: false }),
    cmd!(["show" "ipv6" "mld" "interface"],
        Doc::Local {
            summary: "Show the links that run MLD.",
            detail: "Like `show ip igmp interface`, for MLD.",
        },
        Always,
        Command::ShowMulticast { view: MulticastView::MembershipInterfaces, ipv6: true }),
    cmd!(["show" "ip" "pim" "interface"],
        Doc::Local {
            summary: "Show the links that run IPv4 PIM.",
            detail: "Queries nos-mrouted (resolved via nos-watchdogd) for each link with PIM \
                     on: the elected DR, whether this router is the DR and the number of PIM \
                     neighbors.",
        },
        Always,
        Command::ShowMulticast { view: MulticastView::PimInterfaces, ipv6: false }),
    cmd!(["show" "ipv6" "pim" "interface"],
        Doc::Local {
            summary: "Show the links that run IPv6 PIM.",
            detail: "Like `show ip pim interface`, for IPv6.",
        },
        Always,
        Command::ShowMulticast { view: MulticastView::PimInterfaces, ipv6: true }),
    cmd!(["show" "ip" "pim" "neighbor"],
        Doc::Local {
            summary: "Show the IPv4 PIM neighbors.",
            detail: "Queries nos-mrouted (resolved via nos-watchdogd) for each PIM neighbor: \
                     link, address, DR priority, generation ID, whether it is the DR, uptime \
                     and time to expiry.",
        },
        Always,
        Command::ShowMulticast { view: MulticastView::PimNeighbors, ipv6: false }),
    cmd!(["show" "ipv6" "pim" "neighbor"],
        Doc::Local {
            summary: "Show the IPv6 PIM neighbors.",
            detail: "Like `show ip pim neighbor`, for IPv6 (link-local addresses).",
        },
        Always,
        Command::ShowMulticast { view: MulticastView::PimNeighbors, ipv6: true }),
    cmd!(["show" "ip" "pim" "rp"],
        Doc::Local {
            summary: "Show the IPv4 PIM RP-Set.",
            detail: "Queries nos-mrouted (resolved via nos-watchdogd) for each group range and \
                     its RP: priority, source (static or bsr, RFC 5059), override and time to \
                     expiry.",
        },
        Always,
        Command::ShowMulticast { view: MulticastView::PimRp, ipv6: false }),
    cmd!(["show" "ipv6" "pim" "rp"],
        Doc::Local {
            summary: "Show the IPv6 PIM RP-Set.",
            detail: "Like `show ip pim rp`, for IPv6.",
        },
        Always,
        Command::ShowMulticast { view: MulticastView::PimRp, ipv6: true }),
    cmd!(["show" "ip" "pim" "rp-hash" (table: RoutingTableName) (group: IpAddr)],
        Doc::Local {
            summary: "Show the RP that PIM picks for one IPv4 group.",
            detail: "Queries nos-mrouted (resolved via nos-watchdogd) for the RP the hash of \
                     RFC 7761 section 4.7.1 picks for <group> in <table>, the source of the \
                     mapping and whether the group is in an SSM range.",
        },
        Always,
        |table, group| rp_hash(table, group)?),
    cmd!(["show" "ipv6" "pim" "rp-hash" (table: RoutingTableName) (group: IpAddr)],
        Doc::Local {
            summary: "Show the RP that PIM picks for one IPv6 group.",
            detail: "Like `show ip pim rp-hash`, for an IPv6 group.",
        },
        Always,
        |table, group| rp_hash(table, group)?),
    cmd!(["show" "ip" "pim" "bsr"],
        Doc::Local {
            summary: "Show the IPv4 PIM Bootstrap Router state.",
            detail: "Queries nos-mrouted (resolved via nos-watchdogd) for each routing table: \
                     the elected BSR (RFC 5059), its priority and hash mask length, whether \
                     this router is the BSR or a candidate, and the Bootstrap Timer.",
        },
        Always,
        Command::ShowMulticast { view: MulticastView::PimBsr, ipv6: false }),
    cmd!(["show" "ipv6" "pim" "bsr"],
        Doc::Local {
            summary: "Show the IPv6 PIM Bootstrap Router state.",
            detail: "Like `show ip pim bsr`, for IPv6.",
        },
        Always,
        Command::ShowMulticast { view: MulticastView::PimBsr, ipv6: true }),
    cmd!(["show" "multicast-snooping"],
        Doc::Local {
            summary: "Show the multicast groups of every broadcast domain with snooping on.",
            detail: "Queries nos-interfaced (resolved via nos-watchdogd) for what each bridge \
                     learned from IGMP/MLD reports: group, VLAN, listening ports, filter mode \
                     and sources, time to expiry, and the multicast-router ports. Config order.",
        },
        Always,
        Command::ShowMulticastSnooping { domain: None }),
    cmd!(["show" "multicast-snooping" (domain: BroadcastDomainName)],
        Doc::Local {
            summary: "Show the multicast groups learned by one broadcast domain's bridge.",
            detail: "A domain with igmp-snooping and mld-snooping off reports that snooping is \
                     off. A group joined by the bridge itself lists the port as `<bridge> (host)`.",
        },
        Always,
        |domain| Command::ShowMulticastSnooping {
            domain: Some(domain.to_string()),
        }),
    cmd!(["show" "interface" "brief"],
        Doc::Local {
            summary: "Show a one-line-per-interface table: state, speed, MTU, VRF, addresses.",
            detail: "Queries nos-interfaced (resolved via nos-watchdogd) for every interface, \
                     tagged subinterface and port aggregate: admin and oper state, speed, MTU, \
                     routing table, port-aggregate membership and addresses. An interface \
                     literally named `brief` is only reachable over REST.",
        },
        Always,
        Command::ShowInterfaceBrief),
    cmd!(["show" "interface" (name: InterfaceName)],
        Doc::Local {
            summary: "Show one interface's link state and reconciled status.",
            detail: "Queries nos-interfaced (resolved via nos-watchdogd) for the named \
                     interface: admin/oper state, last change, speed, MTU, addresses, \
                     routing table and subinterfaces.",
        },
        Always,
        |name| Command::ShowInterface {
            name: Some(name.to_string()),
        }),
    cmd!(["show" "log" [(source: LogSource)] ["last" (n: Number)] ["level" (l: LogLevel)] ["--follow"] ["match" (text: Rest)]],
        Doc::FromConfig(Topic::ShowLog),
        Always,
        |source, last, level, follow, text| Command::ShowLog {
            source: (!source.is_empty()).then(|| source.to_string()),
            follow: !follow.is_empty(),
            last: if last.is_empty() { None } else { Some(last.parse().ok()?) },
            level: if level.is_empty() { None } else { Some(parse_log_level(level)?) },
            needle: if text.is_empty() { None } else { Some(text.to_string()) },
        }),
    cmd!(["show" "bgp" "summary"],
        Doc::Local {
            summary: "Show a one-line-per-peer BGP session summary, per instance.",
            detail: "Queries every configured BGP instance's nos-bgpd (each resolved via \
                     nos-watchdogd) for its peers' current session: Neighbor, AS, Remote-Id, \
                     State, Status (Admin-Shutdown, Max-Prefix, Gr-Stale), Up/Down, Hold, \
                     Keepalive, Peer-group and the accepted prefixes per family (PfxRcd). \
                     An instance whose nos-bgpd isn't running is reported individually \
                     rather than aborting the whole command; TCP-AO counters and graceful \
                     restart state are in `| json`.",
        },
        Always,
        Command::ShowBgpSummary { instance: None }),
    cmd!(["show" "bgp" "summary" "instance" (name: Plain)],
        Doc::Local {
            summary: "Show the BGP session summary of one instance.",
            detail: "Same as show bgp summary, restricted to the instance <name>.",
        },
        Always,
        |name| Command::ShowBgpSummary { instance: Some(name.to_string()) }),
    cmd!(["show" "bgp" "neighbor"],
        Doc::Local {
            summary: "Show every BGP session in full, per instance.",
            detail: "One block per peer of every configured BGP instance: session state, \
                     timers, message and prefix counters, last notification, negotiated \
                     capabilities, local endpoint, BFD state, and the TCP-AO and graceful \
                     restart state when present.",
        },
        Always,
        Command::ShowBgpNeighbor { peer: None, instance: None }),
    cmd!(["show" "bgp" "neighbor" (peer: IpAddr)],
        Doc::Local {
            summary: "Show the BGP session with one peer in full.",
            detail: "Like show bgp neighbor, restricted to the peer with this address.",
        },
        Always,
        |peer| Command::ShowBgpNeighbor { peer: Some(peer.parse().ok()?), instance: None }),
    cmd!(["show" "bgp" "neighbor" "instance" (name: BgpInstanceName)],
        Doc::Local {
            summary: "Show the BGP sessions of one instance in full.",
            detail: "Like show bgp neighbor, restricted to the instance <name>.",
        },
        Always,
        |name| Command::ShowBgpNeighbor { peer: None, instance: Some(name.to_string()) }),
    cmd!(["show" "bgp" "neighbor" (peer: IpAddr) "instance" (name: BgpInstanceName)],
        Doc::Local {
            summary: "Show the BGP session with one peer of one instance in full.",
            detail: "Like show bgp neighbor <peer>, restricted to the instance <name>.",
        },
        Always,
        |peer, name| Command::ShowBgpNeighbor {
            peer: Some(peer.parse().ok()?),
            instance: Some(name.to_string()),
        }),
    cmd!(["show" "bgp" "brief"],
        Doc::Local {
            summary: "The old name of show bgp summary.",
            detail: "Same as show bgp summary.",
        },
        Always,
        Command::ShowBgpSummary { instance: None }),
    cmd!(["show" "bgp" "evpn"],
        Doc::Local {
            summary: "Show every EVPN route received from BGP peers, across every instance.",
            detail: "Queries every configured BGP instance's nos-bgpd (each resolved via \
                     nos-watchdogd) for the EVPN (AFI 25 / SAFI 70) routes its peers sent: \
                     route type, NLRI, next-hop and extended communities (Route Targets, \
                     Encapsulation). Only peers whose peer-group has `address-family \
                     l2vpn-evpn` exchange them. An instance whose nos-bgpd isn't running is \
                     reported individually rather than aborting the whole command.",
        },
        Always,
        Command::ShowBgpEvpn),
    cmd!(["show" "bgp" "flowspec"],
        Doc::Local {
            summary: "Show every Flowspec rule received from BGP peers, across every instance.",
            detail: "Queries every configured BGP instance's nos-bgpd (each resolved via \
                     nos-watchdogd) for the Flowspec (RFC 8955/8956, SAFI 133) rules its peers \
                     sent: peer, the rule's components and extended communities (the actions). \
                     Only peers whose peer-group has `address-family ipv4-flowspec` or \
                     `ipv6-flowspec` exchange them; the VPN Flowspec (SAFI 134) rules are shown \
                     with `family` or `vrf`. An instance whose nos-bgpd isn't running is \
                     reported individually rather than aborting the whole command.",
        },
        Always,
        Command::ShowBgpFlowspec { family: None, vrf: None }),
    cmd!(["show" "bgp" "flowspec" "family" "ipv4-flowspec"],
        Doc::Local {
            summary: "Show the ipv4-flowspec rules received from BGP peers.",
            detail: "Same as show bgp flowspec, restricted to the ipv4-flowspec family. A VPN \
                     Flowspec (SAFI 134) rule shows its Route Distinguisher and its validity in \
                     each VRF that imports it (`-` when it is imported nowhere).",
        },
        Always,
        Command::ShowBgpFlowspec { family: Some(nos_proto::AddressFamily::Ipv4Flowspec), vrf: None }),
    cmd!(["show" "bgp" "flowspec" "family" "ipv6-flowspec"],
        Doc::Local {
            summary: "Show the ipv6-flowspec rules received from BGP peers.",
            detail: "Same as show bgp flowspec, restricted to the ipv6-flowspec family. A VPN \
                     Flowspec (SAFI 134) rule shows its Route Distinguisher and its validity in \
                     each VRF that imports it (`-` when it is imported nowhere).",
        },
        Always,
        Command::ShowBgpFlowspec { family: Some(nos_proto::AddressFamily::Ipv6Flowspec), vrf: None }),
    cmd!(["show" "bgp" "flowspec" "family" "vpnv4-flowspec"],
        Doc::Local {
            summary: "Show the vpnv4-flowspec rules received from BGP peers.",
            detail: "Same as show bgp flowspec, restricted to the vpnv4-flowspec family. A VPN \
                     Flowspec (SAFI 134) rule shows its Route Distinguisher and its validity in \
                     each VRF that imports it (`-` when it is imported nowhere).",
        },
        Always,
        Command::ShowBgpFlowspec { family: Some(nos_proto::AddressFamily::Vpnv4Flowspec), vrf: None }),
    cmd!(["show" "bgp" "flowspec" "family" "vpnv6-flowspec"],
        Doc::Local {
            summary: "Show the vpnv6-flowspec rules received from BGP peers.",
            detail: "Same as show bgp flowspec, restricted to the vpnv6-flowspec family. A VPN \
                     Flowspec (SAFI 134) rule shows its Route Distinguisher and its validity in \
                     each VRF that imports it (`-` when it is imported nowhere).",
        },
        Always,
        Command::ShowBgpFlowspec { family: Some(nos_proto::AddressFamily::Vpnv6Flowspec), vrf: None }),
    cmd!(["show" "bgp" "flowspec" "vrf" (table: Plain)],
        Doc::Local {
            summary: "Show the VPN Flowspec rules imported into one VRF.",
            detail: "The VPN Flowspec (SAFI 134) rules whose Route Targets match <table>'s \
                     import set, with their validity in that VRF (RFC 8955 section 6, against \
                     the VPN routes the VRF imports). A rule with no matching Route Target is \
                     in no VRF view.",
        },
        Always,
        |table| Command::ShowBgpFlowspec { family: None, vrf: Some(table.to_string()) }),
    cmd!(["show" "bgp" "rpki"],
        Doc::Local {
            summary: "Show every BGP instance's RPKI cache sessions (RPKI-to-Router protocol).",
            detail: "Queries every configured BGP instance's nos-bgpd (each resolved via \
                     nos-watchdogd) for its rpki-cache sessions: state, whether the cache's \
                     data is the one in use, transport (tcp, or tls with its key exchange), RTR \
                     version, session id, serial, VRP count, ASPA record count and the time \
                     since its last End of Data. An instance whose nos-bgpd isn't \
                     running is reported individually rather than aborting the whole command.",
        },
        Always,
        Command::ShowBgpRpki),
    cmd!(["show" "bgp" "bmp"],
        Doc::Local {
            summary: "Show every BGP instance's BMP station connections (RFC 7854).",
            detail: "Queries every configured BGP instance's nos-bgpd (each resolved via \
                     nos-watchdogd) for its bmp-stations: connection state (connecting, \
                     connected, backoff), the monitored policy view, statistics interval, \
                     monitored peers, messages sent by type, queue overflows, reconnect \
                     attempts and the last error. An instance whose nos-bgpd isn't running \
                     is reported individually rather than aborting the whole command.",
        },
        Always,
        Command::ShowBgpBmp),
    cmd!(["show" "bgp" "routes"],
        Doc::Local {
            summary: "Show every BGP instance's IPv4/IPv6 unicast routes with their RPKI and ASPA states.",
            detail: "Queries every configured BGP instance's nos-bgpd (each resolved via \
                     nos-watchdogd) for the routes it holds: prefix, advertising peer (or \
                     `local` for a redistributed route), next-hop, AS path, origin AS, \
                     LOCAL_PREF and the RFC 6811 origin validation state (valid, invalid, \
                     not-found), then `aspa` with the path verification state (valid, invalid, \
                     unknown) where it was evaluated. `>` marks the best path; an ASPA \
                     invalid route kept from use by `aspa-reject-invalid` is shown without it. A route an import policy rejected, \
                     including via `rpki-reject-invalid`, is not held and not shown. An \
                     instance whose nos-bgpd isn't running is reported individually rather \
                     than aborting the whole command.",
        },
        Always,
        Command::ShowBgpRoutes),
    cmd!(["show" "bgp" "vpnv4"],
        Doc::Local {
            summary: "Show every vpnv4 route received from BGP peers, across every instance.",
            detail: "Queries every configured BGP instance's nos-bgpd (each resolved via \
                     nos-watchdogd) for the VPN-IPv4 (RFC 4364, AFI 1 / SAFI 128) paths its peers sent, one line \
                     each: `>` for the best path of its (RD, prefix), RD, prefix, label stack, \
                     next hop (the egress PE), peer and Route Targets. Every path is held \
                     whatever its Route Targets. Only peers whose peer-group has \
                     `address-family vpnv4` exchange them. An instance whose nos-bgpd isn't \
                     running is reported individually rather than aborting the whole command.",
        },
        Always,
        Command::ShowBgpVpn {
            family: nos_proto::AddressFamily::Vpnv4Unicast,
            rd: None,
        }),
    cmd!(["show" "bgp" "vpnv4" "rd" (rd: Plain)],
        Doc::Local {
            summary: "Show the vpnv4 routes of one Route Distinguisher.",
            detail: "Same as show bgp vpnv4, for the paths whose Route Distinguisher is <rd> \
                     (`65001:1`, `192.0.2.1:7`, `4200000000:9`).",
        },
        Always,
        |rd| Command::ShowBgpVpn {
            family: nos_proto::AddressFamily::Vpnv4Unicast,
            rd: Some(rd.to_string()),
        }),
    cmd!(["show" "bgp" "ipv4" "labeled-unicast"],
        Doc::Local {
            summary: "Show every IPv4 labeled-unicast route received from BGP peers, across every instance.",
            detail: "Queries every configured BGP instance's nos-bgpd for the RFC 8277 \
                     labeled-unicast (AFI 1 / SAFI 4) paths its peers sent, one line each: `>` \
                     for the best path of its prefix, prefix, label, next hop, peer, AS path \
                     and local preference. Only peers whose peer-group has `address-family \
                     ipv4-labeled-unicast` exchange them.",
        },
        Always,
        Command::ShowBgpVpn {
            family: nos_proto::AddressFamily::Ipv4LabeledUnicast,
            rd: None,
        }),
    cmd!(["show" "bgp" "ipv6" "labeled-unicast"],
        Doc::Local {
            summary: "Show every IPv6 labeled-unicast route received from BGP peers, across every instance.",
            detail: "Same as show bgp ipv4 labeled-unicast, for AFI 2 / SAFI 4.",
        },
        Always,
        Command::ShowBgpVpn {
            family: nos_proto::AddressFamily::Ipv6LabeledUnicast,
            rd: None,
        }),
    cmd!(["show" "bgp" "link-state"],
        Doc::Local {
            summary: "Show every BGP-LS object, across every instance.",
            detail: "Queries every configured BGP instance's nos-bgpd for the IGP topology it \
                     exports (link-state-source) and received (RFC 9552, AFI 16388 / SAFI 71). \
                     First the state of each link-state-source, then one line per path: `>` for \
                     the best path of its object, `S` for a stale one, the kind, the protocol, \
                     the node with its AS and area, the link or prefix, then the attributes. A \
                     TLV that is not decoded is shown in hex. Only peers whose peer-group has \
                     `address-family link-state` exchange them, and what they send is held only \
                     with `link-state-receive`.",
        },
        Always,
        Command::ShowBgpLinkState { kind: None }),
    cmd!(["show" "bgp" "link-state" "node"],
        Doc::Local {
            summary: "Show the BGP-LS nodes.",
            detail: "Same as show bgp link-state, for one kind of object.",
        },
        Always,
        Command::ShowBgpLinkState {
            kind: Some(nos_proto::LinkStateKind::Node),
        }),
    cmd!(["show" "bgp" "link-state" "link"],
        Doc::Local {
            summary: "Show the BGP-LS links.",
            detail: "Same as show bgp link-state, for one kind of object.",
        },
        Always,
        Command::ShowBgpLinkState {
            kind: Some(nos_proto::LinkStateKind::Link),
        }),
    cmd!(["show" "bgp" "link-state" "prefix"],
        Doc::Local {
            summary: "Show the BGP-LS prefixes.",
            detail: "Same as show bgp link-state, for one kind of object.",
        },
        Always,
        Command::ShowBgpLinkState {
            kind: Some(nos_proto::LinkStateKind::Prefix),
        }),
    cmd!(["show" "bgp" "vpnv6"],
        Doc::Local {
            summary: "Show every vpnv6 route received from BGP peers, across every instance.",
            detail: "Queries every configured BGP instance's nos-bgpd (each resolved via \
                     nos-watchdogd) for the VPN-IPv6 (RFC 4659, AFI 2 / SAFI 128) paths its peers sent, one line \
                     each: `>` for the best path of its (RD, prefix), RD, prefix, label stack, \
                     next hop (the egress PE), peer and Route Targets. Every path is held \
                     whatever its Route Targets. Only peers whose peer-group has \
                     `address-family vpnv6` exchange them. An instance whose nos-bgpd isn't \
                     running is reported individually rather than aborting the whole command.",
        },
        Always,
        Command::ShowBgpVpn {
            family: nos_proto::AddressFamily::Vpnv6Unicast,
            rd: None,
        }),
    cmd!(["show" "bgp" "vpnv6" "rd" (rd: Plain)],
        Doc::Local {
            summary: "Show the vpnv6 routes of one Route Distinguisher.",
            detail: "Same as show bgp vpnv6, for the paths whose Route Distinguisher is <rd> \
                     (`65001:1`, `192.0.2.1:7`, `4200000000:9`).",
        },
        Always,
        |rd| Command::ShowBgpVpn {
            family: nos_proto::AddressFamily::Vpnv6Unicast,
            rd: Some(rd.to_string()),
        }),
    cmd!(["show" "ospf" "neigh"],
        OSPF_NEIGH_DOC,
        Always,
        Command::ShowOspfNeigh),
    cmd!(["show" "ospf" "neighbor"], OSPF_NEIGH_DOC, Always, Command::ShowOspfNeigh),
    cmd!(["show" "ospf" "neighbors"], OSPF_NEIGH_DOC, Always, Command::ShowOspfNeigh),
    cmd!(["show" "ospf" "interface"], OSPF_IF_DOC, Always, Command::ShowOspfInterface),
    cmd!(["show" "ospf" "interfaces"], OSPF_IF_DOC, Always, Command::ShowOspfInterface),
    cmd!(["show" "ospf" "route"], OSPF_ROUTE_DOC, Always, Command::ShowOspfRoute),
    cmd!(["show" "ospf" "database"],
        OSPF_DB_DOC,
        Always,
        Command::ShowOspfDatabase { lsa_type: None, adv_router: None }),
    cmd!(["show" "ospf" "database" (type: Plain)],
        OSPF_DB_DOC,
        Always,
        |t| Command::ShowOspfDatabase { lsa_type: Some(t.to_string()), adv_router: None }),
    cmd!(["show" "ospf" "database" (type: Plain) (adv_router: IpAddr)],
        OSPF_DB_DOC,
        Always,
        |t, r| Command::ShowOspfDatabase {
            lsa_type: Some(t.to_string()),
            adv_router: Some(r.to_string()),
        }),
    cmd!(["show" "ospf" "segment-routing"],
        Doc::Local {
            summary: "Show OSPF segment routing: SRGBs, Prefix-SIDs and Adj-SIDs.",
            detail: "Queries every configured OSPF instance's nos-ospfd for the segment routing \
                     state in its LSDB, ours and every other router's: SRGB ranges, Prefix-SIDs \
                     (index and label) and Adj-SIDs (label per adjacency, the neighbour for a \
                     LAN Adj-SID).",
        },
        Always,
        Command::ShowOspfSegmentRouting),
    cmd!(["show" "ospf"], OSPF_INSTANCE_DOC, Always, Command::ShowOspfInstance),
    cmd!(["show" "ospf" "instance"], OSPF_INSTANCE_DOC, Always, Command::ShowOspfInstance),
    cmd!(["show" "ospfv3"], OSPFV3_INSTANCE_DOC, Always, Command::ShowOspfv3Instance),
    cmd!(["show" "ospfv3" "instance"], OSPFV3_INSTANCE_DOC, Always, Command::ShowOspfv3Instance),
    cmd!(["show" "ospfv3" "neigh"],
        OSPFV3_NEIGH_DOC,
        Always,
        Command::ShowOspfv3Neigh),
    cmd!(["show" "ospfv3" "neighbor"], OSPFV3_NEIGH_DOC, Always, Command::ShowOspfv3Neigh),
    cmd!(["show" "ospfv3" "neighbors"], OSPFV3_NEIGH_DOC, Always, Command::ShowOspfv3Neigh),
    cmd!(["show" "ospfv3" "interface"], OSPFV3_IF_DOC, Always, Command::ShowOspfv3Interface),
    cmd!(["show" "ospfv3" "interfaces"], OSPFV3_IF_DOC, Always, Command::ShowOspfv3Interface),
    cmd!(["show" "ospfv3" "route"], OSPFV3_ROUTE_DOC, Always, Command::ShowOspfv3Route),
    cmd!(["show" "ospfv3" "segment-routing"], OSPFV3_SR_DOC, Always, Command::ShowOspfv3SegmentRouting),
    cmd!(["show" "isis" "neighbor"], ISIS_NEIGH_DOC, Always, Command::ShowIsisNeigh),
    cmd!(["show" "isis" "neighbors"], ISIS_NEIGH_DOC, Always, Command::ShowIsisNeigh),
    cmd!(["show" "isis" "interface"], ISIS_IF_DOC, Always, Command::ShowIsisInterface),
    cmd!(["show" "isis" "interfaces"], ISIS_IF_DOC, Always, Command::ShowIsisInterface),
    cmd!(["show" "isis" "segment-routing"], ISIS_SR_DOC, Always, Command::ShowIsisSegmentRouting),
    cmd!(["show" "ospfv3" "database"],
        OSPFV3_DB_DOC,
        Always,
        Command::ShowOspfv3Database { lsa_type: None, adv_router: None }),
    cmd!(["show" "ospfv3" "database" (type: Plain)],
        OSPFV3_DB_DOC,
        Always,
        |t| Command::ShowOspfv3Database { lsa_type: Some(t.to_string()), adv_router: None }),
    cmd!(["show" "ospfv3" "database" (type: Plain) (adv_router: IpAddr)],
        OSPFV3_DB_DOC,
        Always,
        |t, r| Command::ShowOspfv3Database {
            lsa_type: Some(t.to_string()),
            adv_router: Some(r.to_string()),
        }),
    cmd!(["clear" "spanning-tree" "detected-protocols"],
        Doc::Local {
            summary: "Re-probe every spanning-tree port for RSTP (802.1Q mcheck).",
            detail: "A port that heard an 802.1D STP BPDU falls back to STP and stays there. \
                     This sends it back to RSTP on every port; a port whose peer still speaks \
                     STP migrates again after Migrate Time (3 s).",
        },
        Always,
        Command::ClearStpMcheck { interface: None }),
    cmd!(["clear" "spanning-tree" "detected-protocols" "interface" (name: InterfaceName)],
        Doc::Local {
            summary: "Re-probe one spanning-tree port for RSTP (802.1Q mcheck).",
            detail: "Like 'clear spanning-tree detected-protocols', for <name> only. Reported \
                     as an error if <name> is not a spanning-tree port.",
        },
        Always,
        |name| Command::ClearStpMcheck {
            interface: Some(name.to_string()),
        }),
    cmd!(["clear" "spanning-tree" "err-disabled" (name: InterfaceName)],
        Doc::Local {
            summary: "Bring a port that BPDU guard shut down back up.",
            detail: "Lifts the err-disabled state of <name> at once, instead of waiting for its \
                     'bpdu-guard-recovery' timer. If the cause is still there (a BPDU arrives \
                     on the edge port again) the port is err-disabled again. Reported as an \
                     error if <name> is not err-disabled.",
        },
        Always,
        |name| Command::ClearStpErrDisabled {
            interface: name.to_string(),
        }),
    cmd!(["clear" "bgp" (instance: BgpInstanceName) (peer: IpAddr) "soft-in"],
        Doc::Local {
            summary: "Ask a peer to resend its routes (RFC 2918 route refresh).",
            detail: "Sends a BGP ROUTE_REFRESH message to <peer> over its current session on \
                     <instance>'s nos-bgpd, asking it to re-advertise its full Adj-RIB-Out for \
                     every address family this session negotiated. Reported as an error if \
                     <instance> has no established session with <peer> right now.",
        },
        Always,
        |instance, peer| Command::ClearBgpSoftIn {
            instance: instance.to_string(),
            peer: peer.parse().ok()?,
        }),
    cmd!(["clear" "bgp" (instance: BgpInstanceName) "mac-mobility"],
        Doc::Local {
            summary: "Release EVPN MACs frozen as duplicates.",
            detail: "Lifts the duplicate-MAC freeze (RFC 7432 section 15.2) of every MAC on \
                     <instance> and forgets their move history. Needed when \
                     'mac-mobility auto-release' is false; harmless otherwise.",
        },
        Always,
        |instance| Command::ClearBgpMacMobility {
            instance: instance.to_string(),
        }),
    cmd!(["clear" "bgp" (instance: BgpInstanceName) (peer: IpAddr)],
        Doc::FromConfig(Topic::BgpClearPeer),
        Always,
        |instance, peer| Command::ClearBgpPeer {
            instance: instance.to_string(),
            peer: peer.parse().ok()?,
        }),
];

/// One whitespace-delimited token of `line`, with its start byte offset.
pub(crate) fn tokenize_with_offsets(line: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let mut start = None;
    for (i, ch) in line.char_indices() {
        if ch.is_whitespace() {
            if let Some(s) = start.take() {
                out.push((s, &line[s..i]));
            }
        } else if start.is_none() {
            start = Some(i);
        }
    }
    if let Some(s) = start {
        out.push((s, &line[s..]));
    }
    out
}

/// Where a row's walk over the typed words ended (see `walk`).
#[derive(Debug)]
pub struct Walk<'a> {
    /// Argument words in `build` order; an absent optional clause is `""`.
    pub args: Vec<&'a str>,
    /// What may come at the next position (Tab and `?`).
    pub next: Vec<Token>,
    /// Every required token is bound and no clause awaits its argument.
    pub complete: bool,
}

/// The one matcher behind `parse` and Tab: walks `words` (with their offsets
/// in `line`) over a row's fixed tokens, then its trailing `Opt` clauses —
/// the source `Arg` clause first (only as the first tail word), keyword
/// clauses in any order, each once. `None`: the words do not fit the row.
pub fn walk<'a>(spec: &CommandSpec, line: &'a str, words: &[(usize, &'a str)]) -> Option<Walk<'a>> {
    // Everything after the one separator that follows the previous word, so
    // leading whitespace survives.
    let rest_from = |j: usize| {
        let (start, prev) = words[j - 1];
        let mut rest = line[start + prev.len()..].chars();
        rest.next();
        rest.as_str()
    };
    let fixed = spec
        .tokens
        .iter()
        .position(|t| matches!(t, Token::Opt(_)))
        .unwrap_or(spec.tokens.len());
    let mut args = Vec::new();
    for (j, token) in spec.tokens[..fixed].iter().enumerate() {
        let Some(&(_, word)) = words.get(j) else {
            return Some(Walk {
                args,
                next: vec![*token],
                complete: false,
            });
        };
        match token {
            Token::Literal(lit) if *lit == word => {}
            Token::Literal(_) => return None,
            Token::Arg(ArgKind::Rest) => {
                args.push(rest_from(j));
                return Some(Walk {
                    args,
                    next: vec![],
                    complete: true,
                });
            }
            Token::Arg(_) => args.push(word),
            Token::Opt(_) => unreachable!("the fixed prefix has no Opt"),
        }
    }
    let clauses: Vec<&'static [Token]> = spec.tokens[fixed..]
        .iter()
        .map(|t| match t {
            Token::Opt(c) => *c,
            _ => unreachable!("Opt tokens are trailing"),
        })
        .collect();
    // One build slot per arg token, or one for a flag clause; "" if absent.
    let mut offsets = Vec::new();
    for c in &clauses {
        offsets.push(args.len());
        let n = c.iter().filter(|t| matches!(t, Token::Arg(_))).count();
        args.extend(std::iter::repeat_n("", n.max(1)));
    }
    let keyword = |c: &[Token]| match c[0] {
        Token::Literal(l) => Some(l),
        _ => None,
    };
    let mut used = vec![false; clauses.len()];
    let mut i = fixed;
    while let Some(&(_, word)) = words.get(i) {
        let c = match clauses.iter().position(|c| keyword(c) == Some(word)) {
            Some(c) if used[c] => return None,
            Some(c) => c,
            // The source is only ever the first tail word.
            None => match clauses.iter().position(|c| keyword(c).is_none()) {
                Some(c) if i == fixed => c,
                _ => return None,
            },
        };
        used[c] = true;
        let slot = offsets[c];
        i += 1;
        if keyword(clauses[c]).is_none() || clauses[c].len() == 1 {
            args[slot] = word;
            continue;
        }
        for (k, tok) in clauses[c][1..].iter().enumerate() {
            let Some(&(_, w)) = words.get(i) else {
                return Some(Walk {
                    args,
                    next: vec![*tok],
                    complete: false,
                });
            };
            if matches!(tok, Token::Arg(ArgKind::Rest)) {
                args[slot + k] = rest_from(i);
                return Some(Walk {
                    args,
                    next: vec![],
                    complete: true,
                });
            }
            args[slot + k] = w;
            i += 1;
        }
    }
    let typed_tail = i > fixed;
    let next = clauses
        .iter()
        .zip(&used)
        .filter(|(c, u)| !**u && (keyword(c).is_some() || !typed_tail))
        .map(|(c, _)| c[0])
        .collect();
    Some(Walk {
        args,
        next,
        complete: true,
    })
}

/// Parses `line` against the `cmd!` rows: the index of the first row whose
/// token shape fits, and what its `build` made of the argument words
/// (`None` — an argument that doesn't parse — is final, never a reason to
/// try a later row). `None` when no row fits.
pub fn parse(line: &str) -> Option<(usize, Option<Command>)> {
    let words = tokenize_with_offsets(line);
    COMMAND_SPECS.iter().enumerate().find_map(|(i, spec)| {
        let w = walk(spec, line, &words)?;
        w.complete.then(|| (i, (spec.build)(&w.args)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::Path;

    fn config_mode(path: &[&str]) -> Mode {
        Mode::Configuration {
            transaction: "t1".to_string(),
            path: Path::from(path.iter().map(ToString::to_string).collect::<Vec<_>>()),
            dirty: false,
        }
    }

    #[test]
    fn availability_follows_mode_and_position() {
        let root = config_mode(&[]);
        let policy = config_mode(&["policy-definition", "p1"]);
        assert!(availability_matches(
            Availability::Always,
            &Mode::Operational
        ));
        assert!(availability_matches(
            Availability::Operational,
            &Mode::Operational
        ));
        assert!(!availability_matches(
            Availability::Configuration,
            &Mode::Operational
        ));
        assert!(!availability_matches(Availability::Operational, &root));
        assert!(availability_matches(Availability::Configuration, &root));
        assert!(!availability_matches(
            Availability::ConfigurationNested,
            &root
        ));
        assert!(availability_matches(
            Availability::ConfigurationNested,
            &policy
        ));
        assert!(!availability_matches(
            Availability::ConfigurationPolicyDefinition,
            &root
        ));
        assert!(availability_matches(
            Availability::ConfigurationPolicyDefinition,
            &policy
        ));
    }

    fn sample(t: &Token, out: &mut Vec<&'static str>) {
        match t {
            Token::Literal(lit) => out.push(lit),
            Token::Arg(ArgKind::IpAddr) => out.push("192.0.2.1"),
            Token::Arg(ArgKind::Number) => out.push("1"),
            Token::Arg(ArgKind::Mac) => out.push("02:00:00:00:00:01"),
            Token::Arg(ArgKind::Rest) => out.push("  some text"),
            Token::Arg(ArgKind::LogLevel) => out.push("info"),
            Token::Arg(ArgKind::ProbeMethod) => out.push("udp"),
            Token::Arg(ArgKind::RouteSource) => out.push("static"),
            Token::Arg(ArgKind::Cidr) => out.push("192.0.2.0/24"),
            Token::Arg(_) => out.push("sample"),
            Token::Opt(clause) => clause.iter().for_each(|t| sample(t, out)),
        }
    }

    /// Every `cmd!` row, filled with a sample word per argument, parses back
    /// through `parse` to a command built by that same row — so no row is
    /// shadowed by an earlier one, and each `build` binds as many words as
    /// the row has argument slots. Once without, once with every optional
    /// clause.
    #[test]
    fn every_cmd_row_round_trips() {
        for (i, spec) in COMMAND_SPECS.iter().enumerate() {
            for with_opt in [false, true] {
                let mut words = Vec::new();
                for t in spec
                    .tokens
                    .iter()
                    .filter(|t| with_opt || !matches!(t, Token::Opt(_)))
                {
                    sample(t, &mut words);
                }
                let line = words.join(" ");
                match parse(&line) {
                    Some((j, Some(_))) if j == i => {}
                    other => panic!("{:?} ({line:?}) parsed to {other:?}", spec.usage),
                }
            }
        }
    }

    #[test]
    fn opt_tokens_are_trailing() {
        for spec in COMMAND_SPECS {
            if let Some(first) = spec.tokens.iter().position(|t| matches!(t, Token::Opt(_))) {
                assert!(
                    spec.tokens[first..]
                        .iter()
                        .all(|t| matches!(t, Token::Opt(_))),
                    "{}: Opt not trailing",
                    spec.usage
                );
            }
        }
    }

    /// The final `show log` grammar (#1412), proven on a fixture: the real
    /// row only has `[<source>] [--follow]` until #1452.
    const FIXTURE: CommandSpec = CommandSpec {
        tokens: &[
            tok!("show"),
            tok!("log"),
            tok!([(source: LogSource)]),
            tok!(["last" (n: Number)]),
            tok!(["level" (l: LogLevel)]),
            tok!(["--follow"]),
            tok!(["match" (text: Rest)]),
        ],
        usage: concat!(
            "show log ",
            usage_tok!([(source: LogSource)]),
            " ",
            usage_tok!(["last" (n: Number)]),
            " ",
            usage_tok!(["level" (l: LogLevel)]),
            " ",
            usage_tok!(["--follow"]),
            " ",
            usage_tok!(["match" (text: Rest)])
        ),
        doc: Doc::Local {
            summary: "",
            detail: "",
        },
        availability: Availability::Always,
        build: |_| None,
    };

    fn fixture(line: &str) -> Option<Walk<'_>> {
        walk(&FIXTURE, line, &tokenize_with_offsets(line))
    }

    #[test]
    fn fixture_usage_is_generated() {
        assert_eq!(
            FIXTURE.usage,
            "show log [<source>] [last <n>] [level <l>] [--follow] [match <text>]"
        );
    }

    #[test]
    fn fixture_accepts_every_subset_and_order_of_the_simple_clauses() {
        // (words, build slot, bound value)
        let clauses = [
            ("last 5", 1, "5"),
            ("level warn", 2, "warn"),
            ("--follow", 3, "--follow"),
        ];
        let orders = [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ];
        for order in orders {
            for mask in 0..8u8 {
                let chosen: Vec<usize> = order.into_iter().filter(|b| mask >> b & 1 == 1).collect();
                for source in [false, true] {
                    let mut line = "show log".to_string();
                    if source {
                        line.push_str(" nos-ribd");
                    }
                    for &b in &chosen {
                        line.push(' ');
                        line.push_str(clauses[b].0);
                    }
                    let w = fixture(&line).unwrap_or_else(|| panic!("{line:?} did not fit"));
                    assert!(w.complete, "{line:?}");
                    assert_eq!(w.args[0], if source { "nos-ribd" } else { "" }, "{line:?}");
                    for (b, (_, slot, want)) in clauses.iter().enumerate() {
                        let present = chosen.contains(&b);
                        assert_eq!(
                            w.args[*slot],
                            [*want, ""][usize::from(!present)],
                            "{line:?}"
                        );
                    }
                    assert_eq!(w.args[4], "");
                }
            }
        }
    }

    #[test]
    fn fixture_match_is_last_verbatim_and_swallows_clause_words() {
        let w = fixture("show log nos-x last 3 match   a  --follow  b").unwrap();
        assert_eq!(w.args[4], "  a  --follow  b");
        assert_eq!(w.args[3], "");
        assert!(w.next.is_empty() && w.complete);
    }

    #[test]
    fn fixture_rejects_misplaced_and_repeated_clauses() {
        assert!(fixture("show log --follow --follow").is_none());
        assert!(fixture("show log last 1 last 2").is_none());
        assert!(fixture("show log last 1 nos-x").is_none());
        assert!(fixture("show log --follow nos-x").is_none());
        assert!(fixture("show log nos-x nos-y").is_none());
        // a missing clause argument leaves the row incomplete
        assert!(!fixture("show log last").unwrap().complete);
        assert!(!fixture("show log match").unwrap().complete);
        // a malformed one is left to `build`
        assert_eq!(fixture("show log last x").unwrap().args[1], "x");
    }

    #[test]
    fn fixture_next_offers_only_what_is_still_valid() {
        let next = |line| fixture(line).unwrap().next;
        let n = next("show log ");
        assert_eq!(n.len(), 5);
        assert!(n.contains(&Token::Arg(ArgKind::LogSource)));
        assert_eq!(
            next("show log nos-x last 2 "),
            vec![
                Token::Literal("level"),
                Token::Literal("--follow"),
                Token::Literal("match")
            ]
        );
        assert_eq!(next("show log level "), vec![Token::Arg(ArgKind::LogLevel)]);
        assert_eq!(next("show log last "), vec![Token::Arg(ArgKind::Number)]);
        assert_eq!(next("show log match x"), Vec::<Token>::new());
        assert_eq!(
            next("show log nos-x last 1 level info --follow "),
            vec![Token::Literal("match")]
        );
    }

    #[test]
    fn log_level_values_match_the_wire_enum() {
        let want: Vec<String> = [
            nos_proto::LogLevel::Trace,
            nos_proto::LogLevel::Debug,
            nos_proto::LogLevel::Info,
            nos_proto::LogLevel::Warn,
            nos_proto::LogLevel::Error,
        ]
        .iter()
        .map(|l| format!("{l:?}").to_lowercase())
        .collect();
        assert_eq!(ArgKind::LogLevel.fixed_values().unwrap(), want);
    }

    #[test]
    fn cmd_usage_is_generated_from_tokens() {
        let usages: Vec<_> = COMMAND_SPECS.iter().map(|s| s.usage).collect();
        assert!(usages.contains(&"show route <table> <address>"));
        assert!(usages.contains(&"clear bgp <instance> <peer> soft-in"));
        assert!(usages.contains(&"clear bgp <instance> <peer>"));
        assert!(usages.contains(&"set source line <line> <text>"));
        assert!(usages.contains(&"show lacp <name> detail"));
        assert!(usages.contains(&"show lldp neighbors interface <ifname> detail"));
        assert!(usages
            .contains(&"show log [<source>] [last <n>] [level <l>] [--follow] [match <text>]"));
    }

    #[test]
    fn rest_keeps_leading_whitespace() {
        assert_eq!(
            Command::parse("set source line 2     accept"),
            Command::SetSourceLine {
                line: 2,
                text: "    accept".to_string(),
            }
        );
    }
}
