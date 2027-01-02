use nos_proto::{CommandDoc, Topic};

/// The documentation `nos-config` serves in reply to `Request::Describe`.
/// This is the authoritative explanation of what an operation does — every
/// client shows this same text instead of keeping its own copy. Scoped to
/// one topic at a time (see `nos_proto::docs::Topic`), so a client only
/// pays for the docs it actually displays.
#[allow(
    clippy::too_many_lines,
    reason = "flat one-arm-per-topic help table, authored once; splitting it only hides the table"
)]
pub fn command_doc(topic: Topic) -> CommandDoc {
    let (summary, detail): (&str, &str) = match topic {
        Topic::ShowRunningConfig => (
            "Show the daemon's current running configuration.",
            "Returns the config that is actually in effect right now — the last one \
             successfully committed (via a transaction) or loaded from disk at startup. \
             This is unaffected by any in-progress, uncommitted transaction.",
        ),
        Topic::Save => (
            "Persist the running configuration to disk.",
            "Writes the current running config to the daemon's configured config file path \
             so it survives a daemon restart. Has no effect on any in-progress transaction, \
             and does not itself change what's running — only a committed transaction does \
             that.",
        ),
        Topic::OpenTransaction => (
            "Open or resume a named, server-held in-progress configuration.",
            "Creates a new named transaction — starting from either a blank config or a \
             clone of the current running config — or, if a transaction with that name \
             already exists, resumes its current in-progress state unchanged. Transactions \
             live entirely on the daemon, so they survive a client disconnecting and can be \
             resumed later from any connection.",
        ),
        Topic::GetTransaction => (
            "Show a named transaction's current in-progress configuration.",
            "Returns the full in-progress config held by a named transaction, including any \
             uncommitted edits applied so far. This never touches or reflects the running \
             config directly.",
        ),
        Topic::CommitTransaction => (
            "Validate and commit a named transaction.",
            "Validates the transaction's in-progress config; if valid, atomically replaces \
             the running config with it, broadcasts the change to every subscribed client, \
             and deletes the transaction. If validation fails, the transaction is left open, \
             unchanged, so it can be fixed and retried. `commit confirmed [minutes]` is the \
             variant that rolls back on its own.",
        ),
        Topic::CommitConfirmed => (
            "Commit a named transaction, and roll it back unless it is confirmed in time.",
            "Validates and commits the transaction like `commit`, then arms a timer \
             (`commit confirmed [minutes]`: 30 seconds to 24 hours, default 10 minutes). \
             Unless a `commit` or `commit confirm` by an administrator follows in time, \
             the configuration is rolled back automatically, as a new commit. While one is \
             pending, no other change can be committed.",
        ),
        Topic::DiscardTransaction => (
            "Delete a named transaction without touching the running config.",
            "Permanently deletes the transaction's in-progress state from the daemon. The \
             running config is never affected by a discard — only a successful commit \
             changes it.",
        ),
        Topic::DiffTransaction => (
            "Show what a transaction changes relative to the running config.",
            "Compares the transaction's in-progress config against the current running \
             config and returns only what differs: fields added, removed, or changed. \
             Runs no validation — an invalid in-progress config can still be diffed.",
        ),
        Topic::Hostname => (
            "Set the configuration's hostname.",
            "Sets the top-level hostname field in the transaction's in-progress config. \
             Unlike BGP instance fields, hostname has no navigation context — it's a single \
             top-level scalar.",
        ),
        Topic::User => (
            "Create or delete a local user.",
            "A local user may log in to the shell and to the REST API; what it may do is its role (`set user <name> role`). `delete` removes the user, and any certificate already issued to them is refused on its next use. A commit that would leave no user at all is refused.",
        ),
        Topic::UserPassword => (
            "Set a local user's password.",
            "Given in clear text; nos-configd stores only its argon2id hash, and setting the same password again keeps the existing hash, so it is not a change.",
        ),
        Topic::UserRole => (
            "Set what a local user may do: admin, operator or read-only.",
            "`admin` (the default, and what users stored before roles existed are) may do everything. `operator` and `read-only` may not edit, commit or save the configuration; both see secrets masked as <hidden>. Both may change their own password. The role is looked up on every request; changing a user also revokes that user's certificates, so they log in again. A commit that would leave no admin is refused.",
        ),
        Topic::Admin => (
            "The admin keystore: secrets other sections reference by label.",
            "Holds labelled secrets (keys) once; any section that needs a key stores only the label. Not shown by `show config` unless asked (`show config admin`), and a secret's value is never printed, logged or returned by the REST API: it shows as <hidden>.",
        ),
        Topic::AdminKey => (
            "Create or delete a labelled key.",
            "A key is a label (1-64 characters: letters, digits, `_`, `-`) and a secret. `delete` removes it; a commit that leaves a section referencing a missing label is refused.",
        ),
        Topic::AdminKeySecret => (
            "Set a key's secret.",
            "1 to 80 bytes, stored in clear text in the daemon's config file (mode 0600) because the daemons that use it need the real value. Write-only: it can be replaced but never read back. `<hidden>` is the mask text and is refused as a new secret.",
        ),
        Topic::Ztp => (
            "Zero-touch provisioning settings.",
            "While the router is at factory default (it started with no saved config), `nos-ztpd` asks DHCP for a config file and applies it. Use this only on a trusted segment: DHCP is not authenticated.",
        ),
        Topic::ZtpDisable => (
            "Turn zero-touch provisioning off.",
            "Default false (ZTP runs while the router is at factory default). Set it to true in a seeded config file that has no user to keep the router from fetching a config.",
        ),
        Topic::ZtpInterfaces => (
            "Limit zero-touch provisioning to some interfaces.",
            "Adds a physical interface that ZTP may use. With none listed, every physical interface is used. `delete` removes one.",
        ),
        Topic::Dns => (
            "DNS resolver settings.",
            "The resolver every daemon uses for a server given by name (syslog, RADIUS, TACACS+, BMP, NTP, ping). A name needs at least one `dns server`. There is no DNSSEC and no resolv.conf.",
        ),
        Topic::DnsServers => (
            "Add a DNS server.",
            "Servers are tried in order, at most 3. The key is the address. `delete` removes one.",
        ),
        Topic::DnsServerRoutingTable => (
            "Query a DNS server inside a VRF.",
            "Names a routing table; the query leaves through its VRF. Default: the default namespace.",
        ),
        Topic::DnsSearch => (
            "Add a DNS search domain.",
            "A name with no dot is tried with each search domain first. At most 6, each a valid DNS name. `delete` removes one.",
        ),
        Topic::Timezone => (
            "Set the system time zone.",
            "An IANA zone name such as `Europe/Paris` or `Asia/Kolkata`; default `UTC`. `nos` shows `show logs` and `show history` times in it. REST, stored data and forwarded logs stay UTC. The commit fails for a name the zone database does not know.",
        ),
        Topic::Sflow => (
            "sFlow v5 agent settings.",
            "`nos-sflowd` samples ingress packets of the listed interfaces and polls their counters, then sends sFlow v5 datagrams to each collector. With no collector or no interface it does nothing. `show sflow` gives the state.",
        ),
        Topic::SflowCollector => (
            "Add an sFlow collector.",
            "At most 4. Each has a name (the key) and an address. `delete` removes one.",
        ),
        Topic::SflowCollectorAddress => (
            "Set the collector's address.",
            "A unicast IPv4 or IPv6 address.",
        ),
        Topic::SflowCollectorPort => (
            "Set the collector's UDP port.",
            "Default 6343.",
        ),
        Topic::SflowCollectorRoutingTable => (
            "Send to a collector from inside a VRF.",
            "Names a routing table; datagrams leave through its VRF. Default: the default namespace.",
        ),
        Topic::SflowAgentAddress => (
            "Set the agent address.",
            "The unicast address written in every datagram header. Required once a collector or an interface is set.",
        ),
        Topic::SflowSamplingRate => (
            "Set the sampling rate.",
            "One packet in N is sampled, N from 1 to 16777215 (1 samples every packet: lab use). Default 4096.",
        ),
        Topic::SflowPollingInterval => (
            "Set the counter polling interval.",
            "Seconds between counter samples of each interface, 1 to 3600. Default 30.",
        ),
        Topic::SflowInterface => (
            "Add a sampled interface.",
            "A physical interface or a port aggregate that exists; not a bond member. Ingress packets only. `delete` removes one.",
        ),
        Topic::Ntp => (
            "NTP and NTS time client settings.",
            "With no server, `nos-ntpd` does nothing. `show ntp` gives the state.",
        ),
        Topic::NtpServers => (
            "Add a time server.",
            "At most 8. Each has a name (the key) and an address. `delete` removes one.",
        ),
        Topic::NtpSourceAddress => (
            "Set the source address of NTP queries.",
            "The address must be local: the daemon binds to it. Default: chosen by the kernel.",
        ),
        Topic::NtpAddress => (
            "Set the address of a time server.",
            "An IP address or a DNS name. A name needs a `dns server`.",
        ),
        Topic::NtpRoutingTable => (
            "Query a time server inside a VRF.",
            "Names a routing table. Default: the default namespace.",
        ),
        Topic::NtpNts => (
            "Use NTS for this server.",
            "Network Time Security (RFC 8915): NTS-KE over TLS 1.3 gets keys and cookies, then NTP packets are authenticated.",
        ),
        Topic::NtpPrefer => (
            "Prefer this server.",
            "Breaks a tie in favour of this server when selecting the source.",
        ),
        Topic::NtpPort => (
            "Set the NTP port of a server.",
            "Default 123. With NTS the port comes from NTS-KE.",
        ),
        Topic::NtpTls => (
            "Set how the NTS-KE server is authenticated.",
            "Only with `nts`. Default: the public web root certificates. Set `ca` or `fingerprint` to replace them for this server.",
        ),
        Topic::NtpTlsCa => (
            "Set the CA certificate for NTS-KE.",
            "PEM text. The server certificate must chain to it. Exactly one of `ca` and `fingerprint`.",
        ),
        Topic::NtpTlsFingerprint => (
            "Set the certificate fingerprint for NTS-KE.",
            "`SHA-256:` plus 32 hex octets separated by colons: the hash of the server certificate. Exactly one of `ca` and `fingerprint`.",
        ),
        Topic::DhcpRelayProfile => (
            "Named DHCP relay settings.",
            "A profile is attached to an interface, subinterface or broadcast domain with `dhcp-relay <profile>`. `nos-relayd` relays DHCPv4 (RFC 2131) and DHCPv6 (RFC 8415).",
        ),
        Topic::DhcpRelayServers => (
            "Add a DHCP server to a profile.",
            "1 to 8. A v4 address enables the DHCPv4 relay, a v6 address the DHCPv6 relay. Not unspecified, loopback or multicast.",
        ),
        Topic::DhcpRelayServerRoutingTable => (
            "Reach a DHCP server inside a VRF.",
            "Names a routing table. Default: the table of the client link.",
        ),
        Topic::DhcpRelaySourceInterface => (
            "Set the source interface of relayed packets.",
            "An interface (usually a loopback). Its address is the source of relayed packets and the DHCPv4 giaddr. With v4 servers it needs option 82 or link selection.",
        ),
        Topic::DhcpRelayOption82 => (
            "Relay agent information option (RFC 3046).",
            "Off by default.",
        ),
        Topic::DhcpRelayOption82Enable => (
            "Add option 82 to relayed requests.",
            "Default false. The option is removed from replies before the client sees them.",
        ),
        Topic::DhcpRelayCircuitId => (
            "Set the circuit ID.",
            "Sub-option 1 and the DHCPv6 Interface-Id. Default: the interface name.",
        ),
        Topic::DhcpRelayRemoteId => (
            "Set the remote ID.",
            "Sub-option 2. Sent only when set. It must be unique in the network.",
        ),
        Topic::DhcpRelayLinkSelection => (
            "Add link selection (RFC 3527).",
            "DHCPv4 only. Sub-option 5 holds the client subnet. Needs a v4 server.",
        ),
        Topic::DhcpRelayServerIdOverride => (
            "Add server identifier override (RFC 5107).",
            "DHCPv4 only. Sub-option 11; renewals then go to the relay. Needs a v4 server.",
        ),
        Topic::DhcpRelayMaxHops => (
            "Set the relay hop limit.",
            "1 to 16, default 8. A packet at the limit is dropped.",
        ),
        Topic::DhcpRelayRateLimit => (
            "Set the relay rate limit.",
            "Packets per second per link, 1 to 100000, default 100. More are dropped and counted.",
        ),
        Topic::InterfaceDhcpRelay => (
            "Attach a DHCP relay profile.",
            "Names a `dhcp-relay-profile`. The link then relays DHCP to the profile servers.",
        ),
        Topic::DhcpClientProfile => (
            "Named DHCP client settings.",
            "A profile is attached to a subinterface with `dhcp-client <profile>`. `nos-dhcpcd` then takes an address from DHCPv4 (RFC 2131) and DHCPv6 (RFC 8415). At least one of `ipv4` and `ipv6`.",
        ),
        Topic::DhcpClientIpv4 => (
            "Run the DHCPv4 client.",
            "Default false. The lease gives the address and, in a routing table, the routes of option 121 or the default route of option 3.",
        ),
        Topic::DhcpClientIpv6 => (
            "Run the DHCPv6 client.",
            "Default false. Addresses only (IA_NA), no prefix delegation. The link needs `l3 accept-ra`: the default route comes from Router Advertisements, in the kernel, and is not in `show route`.",
        ),
        Topic::DhcpClientDistance => (
            "Set the administrative distance of the DHCP routes.",
            "1 to 255. Default: `distance dhcp` of the routing table (254), so a static route wins.",
        ),
        Topic::DhcpClientHostname => (
            "Set the host name sent to the DHCPv4 server.",
            "Option 12, 1 to 63 letters, digits, `-` and `.`. Default: not sent.",
        ),
        Topic::DhcpClientClientId => (
            "Set the client identifier sent to the DHCPv4 server.",
            "Option 61 with type 0, 1 to 64 printable ASCII characters. Default: the MAC address of the link (type 1). DHCPv6 always uses a DUID made from the MAC address.",
        ),
        Topic::DhcpClientReleaseOnShutdown => (
            "Release the lease when the client process stops.",
            "Default false: a restart keeps the address and asks the server to confirm it.",
        ),
        Topic::DhcpClientRequestDns => (
            "Ask the server for DNS servers.",
            "Default false. `show dhcp client detail` shows them; the router does not use them.",
        ),
        Topic::DhcpClientRequestNtp => (
            "Ask the server for NTP servers.",
            "Default false. `show dhcp client detail` shows them; the router does not use them.",
        ),
        Topic::InterfaceDhcpClient => (
            "Take an address from DHCP.",
            "Names a `dhcp-client-profile`. Static addresses may stay on the same subinterface. Not together with `dhcp-relay` on the same link.",
        ),
        Topic::ProbePolicy => (
            "Limits of ping, traceroute and mtr.",
            "Every value has a default and a fixed ceiling that no config can pass. `nos-probed` enforces them.",
        ),
        Topic::ProbePolicyMaxSessions => (
            "Set the probe sessions allowed at once.",
            "1 to 32, default 8. One session per user at a time.",
        ),
        Topic::ProbePolicyMaxCount => (
            "Set the probes allowed per session.",
            "1 to 1000, default 100.",
        ),
        Topic::ProbePolicyMaxSize => (
            "Set the largest probe payload.",
            "0 to 9000 bytes, default 1400.",
        ),
        Topic::ProbePolicyMinInterval => (
            "Set the shortest interval between probes.",
            "20 to 10000 ms, default 100.",
        ),
        Topic::ProbePolicyMaxDuration => (
            "Set the longest probe session.",
            "1 to 600 seconds, default 120. A longer session is refused up front.",
        ),
        Topic::ProbePolicyRate => (
            "Set the probe packet rate.",
            "1 to 200 packets per second per session, default 20.",
        ),
        Topic::Lldp => (
            "System-wide LLDP settings.",
            "The LLDP timers and management address every LLDP-enabled interface advertises with; per-interface transmit/receive and destination are set on the interface itself.",
        ),
        Topic::LldpTxInterval => (
            "Set the system-wide LLDP transmit interval.",
            "Sets msgTxInterval — seconds between periodic LLDPDUs (1-3600, default 30). \
             The TTL advertised to neighbors is tx-hold × tx-interval and must fit in 16 bits \
             (65535 seconds). Applies to every LLDP-enabled interface; changing it restarts \
             each link (a shutdown LLDPDU, then a fresh advertisement). `delete` restores the \
             default.",
        ),
        Topic::LldpTxHold => (
            "Set the system-wide LLDP transmit hold multiplier.",
            "Sets msgTxHold (1-100, default 4): the TTL advertised to neighbors is this × \
             tx-interval, so a neighbor tolerates that many missed advertisements. Applies to \
             every LLDP-enabled interface. `delete` restores the default.",
        ),
        Topic::LldpManagementAddress => (
            "Add an LLDP management address.",
            "Adds an IPv4 or IPv6 unicast address to advertise, each in its own Management \
             Address TLV of every LLDPDU this system sends (at most 4), so neighbors can show \
             how to reach it. An address on an interface is sent with that interface's \
             ifIndex; any other is still advertised as configured. `delete` stops advertising \
             one.",
        ),
        Topic::LldpSystemDescription => (
            "Set the LLDP System Description.",
            "Free text (1-255 bytes, no control characters) advertised in the System \
             Description TLV of every LLDPDU. Default `nos`, which reveals no version. \
             Applies to every LLDP-enabled interface; changing it restarts each link. \
             `delete` restores the default.",
        ),
        Topic::Logging => (
            "Log export settings.",
            "Where nos-logd sends every log entry besides keeping it for `show log`.",
        ),
        Topic::LoggingSyslog => (
            "Create or delete a remote syslog collector.",
            "Every log entry at or above the collector's level is sent to it as an RFC 5424 \
             message, in addition to being kept for `show log`. Entries are dropped, never \
             queued, while a collector is unreachable. `delete` stops exporting to it.",
        ),
        Topic::SyslogAddress => (
            "Set a syslog collector's address.",
            "The collector: an IPv4 or IPv6 unicast address, or a DNS name (a name needs a `dns server`). \
             A TLS collector given by name is verified against that name unless `server-name` is set.",
        ),
        Topic::SyslogPort => (
            "Set a syslog collector's port.",
            "Destination port, 1-65535. `delete` restores the default: 514 for udp, 601 for tcp.",
        ),
        Topic::SyslogTransport => (
            "Set a syslog collector's transport.",
            "`udp` (RFC 5426, one message per datagram, truncated to 1180 octets), `tcp` \
             (RFC 6587 octet-counted frames on one connection, reconnected every second while \
             it is down) or `tls` (RFC 5425: the same frames inside post-quantum TLS 1.3; \
             needs `tls trust-anchor` or `tls fingerprint`, default port 6514). `delete` \
             restores udp.",
        ),
        Topic::SyslogRoutingTable => (
            "Send syslog from inside a routing table's VRF.",
            "Names an existing routing table: the socket is scoped into its VRF, so a \
             collector reachable only through that table can be used. `delete` uses the \
             default network namespace.",
        ),
        Topic::SyslogLevel => (
            "Set a syslog collector's minimum severity.",
            "Entries below this level are not sent: error, warn, info, debug or trace (debug \
             and trace both map to syslog severity 7). `delete` restores info.",
        ),
        Topic::SyslogFacility => (
            "Set a syslog collector's facility.",
            "The facility of every message sent to it, local0 to local7. `delete` restores \
             local7.",
        ),
        Topic::SyslogTls => (
            "Configure how a TLS syslog collector is authenticated.",
            "Needed by (and only valid with) transport `tls`: set exactly one of `trust-anchor` \
             and `fingerprint`. nos presents no client certificate. `delete` removes the \
             whole block.",
        ),
        Topic::SyslogTlsTrustAnchor => (
            "Trust the collector's certificate through a CA (RFC 5425 §4.2.1).",
            "PEM CA certificate(s) the collector's certificate must chain to; its name is \
             checked against `tls server-name`, or against its IP address SANs by default. \
             Exclusive with `fingerprint`.",
        ),
        Topic::SyslogTlsFingerprint => (
            "Trust one collector certificate by its SHA-256 fingerprint (RFC 5425 §4.2.2).",
            "`SHA-256:` followed by 32 colon-separated hex octets, the hash of the collector's \
             own certificate. Exclusive with `trust-anchor`.",
        ),
        Topic::SyslogTlsServerName => (
            "Set the DNS name the collector's certificate must carry.",
            "Default: the collector's address is matched against the certificate's IP address \
             SANs. Not checked with `fingerprint`. `delete` restores the default.",
        ),
        Topic::SyslogTlsAllowTls12 => (
            "Also allow TLS 1.2 with classical key exchange, for collectors that need RFC 9662.",
            "Also allows TLS 1.2 with classical (non-post-quantum) ECDHE-AES-GCM suites, for \
             collectors that cannot do the post-quantum TLS 1.3 key exchange. TLS 1.3 stays \
             post-quantum only, but traffic sent over TLS 1.2 can be recorded now and \
             decrypted by a future quantum computer. A collector that offers TLS 1.3 without \
             X25519MLKEM768 must have TLS 1.3 turned off on that listener. Turn it on only \
             while such a collector cannot be upgraded; `delete` turns it off.",
        ),
        Topic::BgpInstance => (
            "Create a BGP instance in the transaction if it doesn't already exist.",
            concat!(
                "Adds a new BGP instance with the given name to the transaction's in-progress \
             config if none exists with that name yet; if one already exists, this is a \
             no-op. Does not itself set any fields on the instance.",
                " ",
                "Delete a BGP instance from the transaction.",
            ),
        ),
        Topic::BgpInstanceAsn => (
            "Set a BGP instance's autonomous system number.",
            "Sets the ASN field on a BGP instance in the transaction's in-progress config. \
             Must be a valid, non-reserved 32-bit ASN; validity is checked at commit time, \
             not when the edit is applied.",
        ),
        Topic::BgpInstanceRouterId => (
            "Set a BGP instance's router ID.",
            "Sets the router-id field on a BGP instance in the transaction's in-progress \
             config. A router ID is a 32-bit identifier written in dotted-quad notation — \
             the same notation an IPv4 address uses, but it is not itself a routable \
             address and need not correspond to one. Validity is checked at commit time, \
             not when the edit is applied.",
        ),
        Topic::BgpInstanceClusterId => (
            "Set a BGP instance's RFC 4456 route-reflector cluster ID.",
            concat!(
                "Sets the cluster-id field on a BGP instance, written into the CLUSTER_LIST \
             attribute of every route this instance reflects. Only meaningful when at least \
             one peer-group has route-reflector-client set; multiple route reflectors serving \
             the same cluster should share the same cluster-id for correct loop detection.",
                " ",
                "Clear a BGP instance's route-reflector cluster ID override.",
            ),
        ),
        Topic::BgpInstanceMaximumPaths => (
            "Set how many equal BGP paths a prefix installs (multipath).",
            concat!(
                "Installs the best path plus every path that ties with it on local-pref, \
             AS_PATH length, origin, MED, peer type and IGP cost to the next hop, and \
             comes from the same neighbouring AS, up to this many next hops (1-64), as \
             one equal-cost kernel route. Only the best path is advertised to peers.",
                " ",
                "Clear it to install the best path alone.",
            ),
        ),
        Topic::AclRuleNextHop => (
            "Forward what this rule permits to a next hop (policy-based routing).",
            concat!(
                "`next-hop <address>` on a permit rule of an `acl in`: matching packets are \
             forwarded to this directly connected next hop instead of by the routing table. \
             When the next hop is not on a connected subnet, the rule only counts and the \
             packets follow normal routing. Not allowed on an ACL attached out.",
                " ",
                "Stop steering: the rule permits only.",
            ),
        ),
        Topic::AclRuleRoutingTable => (
            "Look up what this rule permits in another routing table (policy-based routing).",
            concat!(
                "`routing-table <table>` on a permit rule of an `acl in`: matching packets are \
             routed by that table instead of the ingress interface's own. A packet the table \
             has no route for follows normal routing. Not allowed on an ACL attached out.",
                " ",
                "Stop steering: the rule permits only.",
            ),
        ),
        Topic::RoutingTableImportRoutes => (
            "Import the best routes of another routing table (route leaking).",
            concat!(
                "`import routing-table <from> [policy <p>] [distance <n>] [tag <t>]` installs \
             the best routes of table <from> (every source, connected included) in this table, \
             forwarded through <from>'s VRF device. A route <from> itself imported is not \
             passed on, so two tables may import each other. The policy sees the prefix and \
             the tag (none: accept all); the distance defaults to 200.",
                " ",
                "Stop importing from that table; its routes leave this table.",
            ),
        ),
        Topic::BgpInstanceMaximumPathsWeighted => (
            "Weight the multipath set by link bandwidth (unequal-cost multipath).",
            concat!(
                "Each next hop of the multipath set gets a kernel weight from its path's \
             link-bandwidth extended community (bytes per second): the bandwidths are \
             divided by their greatest common divisor and scaled so the weights sum to at \
             most 255. A path without the community puts the whole set back to equal cost. \
             Unicast BGP only.",
                " ",
                "Clear it to install the multipath set at equal cost.",
            ),
        ),
        Topic::BgpPeerGroup => (
            "Create a peer-group in a BGP instance if it doesn't already exist.",
            concat!(
                "Adds a new peer-group with the given name to the named BGP instance's \
             peer-groups in the transaction's in-progress config, if none exists with that \
             name yet; if one already exists, this is a no-op. Does not itself set any \
             fields on the peer-group.",
                " ",
                "Delete a peer-group from a BGP instance.",
            ),
        ),
        Topic::BgpPeerGroupRemoteAs => (
            "Set a peer-group's remote autonomous system number.",
            "Sets the remote-as field on a peer-group. Must be a valid, non-reserved 32-bit \
             ASN; validity is checked at commit time, not when the edit is applied.",
        ),
        Topic::BgpPeerGroupSourceAddress => (
            "Set a peer-group's transport source address.",
            concat!(
                "Sets the source-address field on a peer-group — referenced by interface name \
             (plus an optional label, for an interface with more than one address) rather \
             than a literal address, resolved by nos-bgpd at runtime. `source-address \
             loopback` refers to this instance's own loopback interface \
             (loopback-<routing-table>) without needing to spell out its name. This is \
             independent of which address families the group exchanges: the resolved \
             source address's family may still differ from an advertised address family \
             (RFC 8950 extended next-hop encoding), so source-address and address-family \
             are never cross-validated against each other.",
                " ",
                "Clear a peer-group's transport source address.",
            ),
        ),
        Topic::BgpPeerGroupAddressFamily => (
            "Add an address family to a peer-group.",
            concat!(
                "Adds one AFI/SAFI (ipv4 or ipv6 unicast, l2vpn-evpn — RFC 7432 EVPN, whose routes \
             `nos-fdbd` originates and installs — or vpnv4/vpnv6, RFC 4364 L3VPN) to the set exchanged over this \
             peer-group's session. A no-op if it's already present. At least one address \
             family is required for the peer-group to be valid; checked at commit time.",
                " ",
                "Remove an address family from a peer-group.",
            ),
        ),
        Topic::BgpPeerGroupHoldTime => (
            "Set a peer-group's BGP hold-time.",
            concat!(
                "Sets the hold-time field on a peer-group — the value this router proposes in its \
             OPEN message. A value of 0 disables both the hold timer and keepalives entirely; \
             otherwise it must be at least 3 seconds (RFC 4271 §6.2). The value actually used \
             by a session is the lower of this and the peer's own proposed hold time. When \
             both hold-time and keepalive-interval are set, keepalive-interval must be less \
             than hold-time — checked at commit time, not when the edit is applied.",
                " ",
                "Clear a peer-group's BGP hold-time.",
            ),
        ),
        Topic::BgpPeerGroupKeepaliveInterval => (
            "Set a peer-group's BGP keepalive interval.",
            concat!(
                "Sets the keepalive-interval field on a peer-group — how often this router sends \
             KEEPALIVE messages on an established session. Must be strictly less than \
             hold-time whenever both are explicitly set (a hold-time of 0 disables keepalives \
             entirely, so no explicit keepalive-interval is valid alongside it); checked at \
             commit time, not when the edit is applied.",
                " ",
                "Clear a peer-group's BGP keepalive interval.",
            ),
        ),
        Topic::BgpPeerGroupConnectRetryTime => (
            "Set a peer-group's BGP connect-retry time.",
            concat!(
                "Sets the connect-retry-time field on a peer-group — how long this router waits \
             between outbound connection attempts to a peer in this group. Must be at least 1 \
             second; checked at commit time, not when the edit is applied.",
                " ",
                "Clear a peer-group's BGP connect-retry time.",
            ),
        ),
        Topic::BgpPeerGroupMrai => (
            "Set a peer-group's BGP MinRouteAdvertisementInterval.",
            concat!(
                "Sets the mrai field on a peer-group (RFC 4271 §9.2.1.1) — advertisements to a peer \
             in this group are batched and sent at most once per this many seconds, and repeated \
             changes to one prefix within the interval collapse into the latest. Withdrawals are \
             never delayed. Unset or 0 sends every change immediately.",
                " ",
                "Clear a peer-group's BGP MinRouteAdvertisementInterval.",
            ),
        ),
        Topic::BgpPeerGroupRouteRefreshStaleTime => (
            "Set how long a peer-group's routes stay stale during an enhanced route refresh.",
            concat!(
                "Sets route-refresh-stale-time on a peer-group (RFC 7313 §4) — after a peer sends \
             a Beginning-of-Route-Refresh, its routes it hasn't re-announced are purged this many \
             seconds later even if its End-of-Route-Refresh never arrives. Unset defaults to 360 \
             seconds; 0 keeps stale routes until the End-of-Route-Refresh or the session ends.",
                " ",
                "Clear a peer-group's route refresh stale time (back to 360 seconds).",
            ),
        ),
        Topic::BgpPeerGroupSendHoldTime => (
            "Set how long a peer-group's blocked sends may stall before the session is closed.",
            concat!(
                "Sets send-hold-time on a peer-group (RFC 9687) — an Established session whose \
             write stays blocked this many seconds (the peer stopped reading) is closed with \
             NOTIFICATION code 8 (Send Hold Timer Expired). Must be greater than hold-time. \
             Unset defaults to the greater of 480 seconds and twice the negotiated hold time; \
             0 disables it.",
                " ",
                "Clear a peer-group's send hold time (back to the RFC 9687 default).",
            ),
        ),
        Topic::BgpPeerGroupAllowasIn => (
            "Accept our own AS in received AS paths, up to N times.",
            "`allowas-in <1..=10>` on an eBGP peer-group: a route whose AS_PATH holds our AS at most N times is accepted instead of dropped as a loop. A local-as ASN stays a hard loop.",
        ),
        Topic::BgpPeerGroupAsOverride => (
            "Replace the peer AS with ours in the AS path sent to it.",
            "`as-override` on an eBGP peer-group: every occurrence of the peer AS in the AS_PATH of a route sent to it becomes our AS (the local-as ASN when set).",
        ),
        Topic::BgpPeerGroupRemovePrivateAs => (
            "Strip private AS numbers from the AS path sent to eBGP peers.",
            "`remove-private-as` (optional `all`, `replace-as`): private ASNs (RFC 6996) are removed from routes sent to the group; without `all` only when the path holds no public AS; `replace-as` substitutes our AS so the path length stays.",
        ),
        Topic::BgpPeerGroupDefaultOriginate => (
            "Send a default route to the peers of a peer-group.",
            "`default-originate ipv4|ipv6 [policy <name>]`: sends 0.0.0.0/0 or ::/0 whether or not one is in the Loc-RIB; the export policy is not applied. With a policy, only while that policy accepts a Loc-RIB route.",
        ),
        Topic::BgpInstanceListenRange => (
            "Accept dynamic neighbours from a prefix.",
            "`listen-range <prefix> peer-group <name>`: an inbound session from an address in the prefix is accepted with the peer-group settings (no active connect). A configured peer for that address wins. The longest matching prefix is used.",
        ),
        Topic::BgpInstanceListenRangePeerGroup => (
            "Peer-group applied to dynamic peers of a listen range.",
            "Name of an existing peer-group; its address families must cover the range family.",
        ),
        Topic::BgpInstanceListenLimit => (
            "Set the most dynamic peers at once.",
            "`listen-limit <1..=5000>` (default 100). Lowering it keeps live sessions and refuses new ones.",
        ),
        Topic::BgpInstanceListenIdle => (
            "Set how long a down dynamic peer is kept.",
            "`listen-idle <seconds>` (default 60): a dynamic peer whose session stays down this long is deleted.",
        ),
        Topic::BgpInstanceInterfacePeer => (
            "Peer over a link-local address learned from Router Advertisements.",
            "`interface-peer <interface> peer-group <name>`: the neighbour address is the fe80 source of the Router Advertisements heard on the interface (needs an ra-profile on both ends). No MD5/TCP-AO.",
        ),
        Topic::BgpInstanceInterfacePeerGroup => (
            "Peer-group applied to an interface peer.",
            "Name of an existing peer-group without authentication.",
        ),
        Topic::BgpPeerGroupLocalAs => (
            "Set the AS a peer-group's peers see instead of this instance's own.",
            concat!(
                "Sets local-as on an eBGP peer-group (`asn <n>`, optional `no-prepend` and `replace-as`; vendor local-as, no RFC) — the OPEN carries \
             this AS, routes sent to the peers get it prepended in front of this instance's own AS \
             (only it with replace-as), and routes received from them get it prepended to their \
             AS_PATH unless no-prepend is set. A route from these peers that already holds it is \
             dropped as a loop. Used to migrate a router to a new AS without reconfiguring every \
             neighbour at once.",
                " ",
                "Clear a peer-group's local-as (its peers see this instance's own AS again).",
            ),
        ),
        Topic::BgpPeerGroupAddPath => (
            "Set RFC 7911 ADD-PATH (several paths per prefix) for a peer-group.",
            concat!(
                "Sets ADD-PATH on a peer-group's ipv4/ipv6 unicast sessions (`receive`, `send` or \
             `both`; RFC 7911). `receive` keeps every path a peer sends for a prefix instead of \
             only the last one, so they all compete in best-path selection and can form multipath; \
             `send` advertises with path identifiers: a route-server client gets every other \
             source's path, any other peer the best `add-path-send-count` paths (2 by default). \
             What is used per family is what both \
             sides offer. A route-server client defaults to `both`, any other group to off. The \
             capability is in the OPEN, so a change restarts the group's sessions.",
                " ",
                "Clear a peer-group's ADD-PATH (back to off, or both for a route-server client).",
            ),
        ),
        Topic::BgpPeerGroupAddPathSendCount => (
            "Set how many paths per prefix a peer-group is sent over ADD-PATH.",
            concat!(
                "Sets how many paths per prefix (2-64) a peer-group's sessions are sent when \
             ADD-PATH send is negotiated: the best ones by the decision process, counted after the \
             group's own filtering (split horizon, export policy), so a refused path doesn't use \
             up a slot. Unset, a group gets 2 (the best path plus one backup), a route-server \
             client every path. Independent of the instance's maximum-paths, which only sets \
             what is installed: to let a receiver build the same multipath set, set this to at \
             least maximum-paths. Needs add-path send or both. A change restarts the group's \
             sessions.",
                " ",
                "Clear a peer-group's add-path-send-count (back to 2, or every path for a \
             route-server client).",
            ),
        ),
        Topic::BgpPeerGroupRole => (
            "Set the RFC 9234 BGP role a peer-group's peers have toward this instance.",
            concat!(
                "Sets the role the peers of an eBGP peer-group are to this router (`provider`, \
             `route-server`, `route-server-client`, `customer` or `peer`; RFC 9234) and announces \
             the matching role in the OPEN. A legal pair is provider/customer, \
             route-server/route-server-client or peer/peer; any other pair is refused with a Role \
             Mismatch NOTIFICATION. A peer that announces no role is accepted unless strict-mode is \
             set. A change restarts the group's sessions.",
                " ",
                "Clear a peer-group's role (no Role capability is sent).",
            ),
        ),
        Topic::BgpPeerGroupStrictMode => (
            "Refuse peers that do not announce a BGP role.",
            concat!(
                "With strict-mode (RFC 9234 §4.2) a session whose OPEN carries no Role capability \
             is refused with a Role Mismatch NOTIFICATION. Requires a role on the peer-group. A \
             change restarts the group's sessions.",
                " ",
                "Turn strict-mode off again.",
            ),
        ),
        Topic::BgpPeerGroupMaxHops => (
            "Set how many router hops away a peer-group's peers may be.",
            concat!(
                "Sets max-hops on a peer-group and enables the RFC 5082 Generalized TTL Security \
             Mechanism: sessions are sent with TTL/hop-limit 255 and packets arriving with a \
             lower value than 256 minus this number are dropped by the kernel. 1 means \
             directly connected; up to 254. Both ends must enable it. Unset disables it.",
                " ",
                "Clear a peer-group's max-hops.",
            ),
        ),
        Topic::BgpPeerGroupDamping => (
            "Enable route flap damping on a peer-group.",
            concat!(
                "Sets the damping block on an eBGP peer-group (RFC 2439; optional arguments `half-life <s>`, `reuse <n>`, `suppress <n>`, `max-suppress <s>` in any order): each withdrawal of a route \
             received from a peer in this group adds 1000 to that prefix's penalty (500 for an \
             attribute change), the penalty halves every half-life seconds, the route is \
             suppressed while it is at or above suppress and released once it decays below \
             reuse, and max-suppress caps how long a route can stay suppressed. Unset values \
             default to RFC 7196's recommendation (half-life 900, reuse 750, suppress 6000, \
             max-suppress 3600).",
                " ",
                "Disable route flap damping on a peer-group.",
            ),
        ),
        Topic::BgpPeerGroupAuth => (
            "A peer-group's BGP session authentication: an MD5 password or TCP-AO keys.",
            "Usually set with `md5-password` or `ao-key`. `delete auth` unsets the auth field on a peer-group entirely, regardless of which mechanism \
             (MD5 password or TCP-AO keys) was set, reverting sessions to no transport \
             authentication.",
        ),
        Topic::BgpPeerGroupMd5Password => (
            "Set a peer-group's BGP MD5 password, by admin key label.",
            "`md5-password <label>` signs a peer-group's sessions (RFC 2385 TCP MD5) with the \
             secret of the admin key `<label>` (`set admin key <label> secret <value>`, 1 to \
             80 bytes), replacing any TCP-AO keys that were set — the two mechanisms are \
             mutually exclusive, since the kernel accepts only one per socket. The commit \
             fails if the label does not exist; the secret itself is never shown.",
        ),
        Topic::BgpPeerGroupAoKey => (
            "Set (or replace) one of a peer-group's TCP-AO keys.",
            concat!(
                "Adds one RFC 5925 TCP-AO key to a peer-group, identified by its send-id — adding a \
             key with a send-id that already exists replaces it in place. If the peer-group's \
             auth wasn't already TCP-AO (unset, or an MD5 password), this starts a fresh key \
             list containing just this key. Exactly one key across the whole list must be \
             marked current, and at most one may be marked rnext, for the peer-group to \
             validate at commit time; send-ids and recv-ids must each be unique — see set-bgp-peer-group-ao-current-key/rnext-key. \
             `ao-key <send-id> <recv-id> <algorithm> <label>` takes the master key from the \
             admin key `<label>` (1 to 80 bytes); the commit fails if it does not exist.",
                " ",
                "Remove one of a peer-group's TCP-AO keys by send-id.",
                " ",
                "Mark one of a peer-group's TCP-AO keys as current: the key a new connection \
             starts signing with. On an established session the peer's RNextKeyID decides \
             which key signs (RFC 5925 §7.5.2), so this never forces a switch.",
                " ",
                "Mark one of a peer-group's TCP-AO keys as rnext: the key this router asks the \
             peer to switch to. It takes effect on the live session without a reset.",
                " ",
                "`ao-key <send-id> exclude-options` makes that key's MAC skip TCP options \
             (RFC 5925 §5.2); `delete ao-key <send-id> exclude-options` clears it. Both \
             ends must agree.",
            ),
        ),
        Topic::BgpPeerGroupNextHop => (
            "Set a peer-group's advertised BGP next-hop mode.",
            concat!(
                "Sets the next-hop field on a peer-group to either 'self' (rewrite the NEXT_HOP \
             attribute to this router's own address on every advertisement — the standard \
             eBGP default) or 'unchanged' (preserve the next-hop the route already carries \
             — the standard iBGP default, avoiding the third-party-next-hop problem). \
             Overrides the mode this peer-group would otherwise default to based on whether \
             it's eBGP or iBGP (remote-as compared to the instance's own asn); a \
             route-server-client peer-group defaults to 'unchanged' (RFC 7947).",
                " ",
                "Clear a peer-group's advertised BGP next-hop mode override.",
            ),
        ),
        Topic::BgpPeerGroupRouteReflectorClient => (
            "Mark a peer-group as an RFC 4456 route-reflector client.",
            concat!(
                "Routes learned from any iBGP peer are reflected to this peer-group's sessions \
             (and routes learned from this peer-group are reflected to every other iBGP \
             peer), instead of being withheld by the usual iBGP split-horizon rule. Requires \
             an iBGP peer-group (remote-as equal to the instance's own asn) and is mutually \
             exclusive with route-server-client; both are checked at commit time.",
                " ",
                "Unmark a peer-group as a route-reflector client.",
            ),
        ),
        Topic::BgpPeerGroupRouteServerClient => (
            "Mark a peer-group as an RFC 7947 route-server client.",
            concat!(
                "This peer-group's own ASN is never prepended to AS_PATH when advertising to it, \
             and — via RFC 7911 ADD-PATH, if the peer negotiates it — it receives every other \
             route-server-client's path for a prefix, not just the one instance-wide elected \
             best path. Requires an eBGP peer-group (remote-as different from the instance's \
             own asn) and is mutually exclusive with route-reflector-client; both are checked \
             at commit time.",
                " ",
                "Unmark a peer-group as a route-server client.",
            ),
        ),
        Topic::BgpPeerGroupImportPolicy => (
            "Filter the routes this peer-group's peers send us through a routing policy.",
            "Names a policy-definition applied to every route received from this peer-group's peers before it enters the Loc-RIB. Unset, the direction defaults to the built-in deny-all: nothing is accepted. `accept-all` and `deny-all` are always available.",
        ),
        Topic::BgpPeerGroupExportPolicy => (
            "Filter the routes we advertise to this peer-group's peers through a routing policy.",
            "Names a policy-definition applied to every route before it is advertised to this peer-group's peers. Unset, the direction defaults to the built-in deny-all: nothing is advertised. `accept-all` and `deny-all` are always available.",
        ),
        Topic::BgpPeerGroupEvpnImportPolicy => (
            "Filter the EVPN routes this peer-group's peers send us through a routing policy.",
            "Names a policy-definition applied to every EVPN route (types 1, 2, 3 and 5) received from this peer-group's peers; a rejected route is dropped as if withdrawn. Match on route targets with `this.bgp.extended_communities.contains(...)`. Only accept/reject counts: attribute rewrites are ignored. Ethernet-segment routes (type 4) are never filtered. Unlike import-policy, unset accepts every EVPN route.",
        ),
        Topic::BgpPeerGroupEvpnExportPolicy => (
            "Filter the EVPN routes we send this peer-group's peers through a routing policy.",
            "Names a policy-definition applied to every EVPN route (local or received) sent to this peer-group's peers; a rejected route is withdrawn from them. Unset, local routes and iBGP-reflected routes go out unfiltered, and a received route is neither passed to nor from an eBGP peer. Set, a received route also crosses an eBGP session (the next hop stays the VTEP). Only accept/reject and standard and large communities count: other rewrites are ignored. Ethernet-segment (type 4) and multicast sync (type 7 and 8) routes bypass it. Changing it takes effect without a session reset.",
        ),
        Topic::BgpPeerGroupEnforceFirstAs => (
            "Require the first AS of a received AS_PATH to be the peer's AS.",
            "On by default for eBGP (RFC 4271 section 6.3): an UPDATE whose AS_PATH does not start with the peer's AS is treated as a withdraw and logged. Set to false to accept such paths. A route-server-client peer-group is always exempt. iBGP and confederation peers are never checked.",
        ),
        Topic::BgpPeerGroupFlowspecValidation => (
            "Tune the validation of received Flowspec rules (RFC 8955 section 6 as updated by RFC 9117).",
            "Every received rule is validated and `show bgp flowspec` prints the result; an invalid rule stays visible but is never used. `disable-dest-prefix-rule` stops requiring a destination prefix component (rule (a)); such a rule skips the unicast checks, which need a destination. `rfc8955-strict` (default false) swaps the default RFC 9117 procedure for RFC 8955 as written: RFC 9117 accepts a flow with an empty or confederation-only AS_PATH without an originator match (and without a covering route), and for eBGP compares the flow's leftmost AS with the best-match route's rather than the neighbour's (`leftmost-as-mismatch`). Validation itself cannot be disabled. Changing it restarts the peer-group's sessions.",
        ),
        Topic::BgpPeerGroupFlowspecImportPolicy => (
            "Filter the Flowspec rules this peer-group's peers send us through a routing policy.",
            "Names a policy-definition applied to every valid Flowspec rule received from this peer-group's peers, before best-path selection; a rejected rule is dropped as if withdrawn. Scripts see the rule's destination prefix as `this.prefix` (the family's default route when the rule has none), plus its communities, extended communities (the traffic actions) and AS path. Rewrites are kept, so a policy can set local-pref or retag actions. Unlike import-policy, unset accepts every rule.",
        ),
        Topic::BgpPeerGroupFlowspecExportPolicy => (
            "Filter the Flowspec rules we advertise to this peer-group's peers through a routing policy.",
            "Names a policy-definition applied to every selected Flowspec rule before it is advertised to this peer-group's peers. Scripts see the same input as flowspec-import-policy; rewrites are kept. Unlike export-policy, unset advertises every rule.",
        ),
        Topic::BgpPeerGroupShutdown => (
            "Administratively shut every peer in a peer-group.",
            concat!(
                "Sets shutdown on a peer-group (RFC 4486): no session is opened or accepted for \
             any peer in it, and an established session is closed with a Cease / \
             Administrative Shutdown NOTIFICATION. An optional message (at most 255 bytes) is \
             sent to the peer as an RFC 9003 shutdown communication. A peer with its own \
             shutdown setting is unaffected by this one.",
                " ",
                "Bring a shut peer-group back up.",
            ),
        ),
        Topic::BgpPeer => (
            "Associate a remote address with a peer-group.",
            concat!(
                "Creates the association between a remote address and a peer-group within a \
             BGP instance if it doesn't exist yet, or repoints it to a different peer-group \
             if it does. The referenced peer-group must exist for the config to be valid; \
             checked at commit time.",
                " ",
                "Remove a peer's association to its peer-group.",
            ),
        ),
        Topic::BgpPeerShutdown => (
            "Administratively shut one BGP peer.",
            concat!(
                "Sets shutdown on a single peer (RFC 4486), overriding its peer-group: no session \
             is opened or accepted, and an established one is closed with a Cease / \
             Administrative Shutdown NOTIFICATION carrying the optional message (at most 255 \
             bytes, RFC 9003). The peer must already exist.",
                " ",
                "Bring a shut BGP peer back up.",
            ),
        ),
        Topic::RoutingTable => (
            "Create a routing table in the transaction if it doesn't already exist.",
            concat!(
                "Adds a new routing table with the given name to the transaction's in-progress \
             config if none exists with that name yet; if one already exists, this is a \
             no-op. Does not itself associate a BGP instance or a static routing instance.",
                " ",
                "Delete a routing table from the transaction.",
            ),
        ),
        Topic::RoutingTableBgpInstance => (
            "Associate a BGP instance with a routing table.",
            concat!(
                "Points a routing table at a BGP instance by name. The instance must exist, and \
             a given instance may be associated with at most one routing table at a time; \
             both are checked at commit time, not when the edit is applied.",
                " ",
                "Remove a routing table's BGP instance association.",
            ),
        ),
        Topic::RoutingTableStaticRoutingInstance => (
            "Associate a static routing instance with a routing table.",
            concat!(
                "Points a routing table at a static routing instance by name. The instance must \
             exist, and a given static routing instance may be associated with at most one \
             routing table at a time; both are checked at commit time, not when the edit is \
             applied.",
                " ",
                "Remove a routing table's static routing instance association.",
            ),
        ),
        Topic::RoutingTableOspfInstance => (
            "Associate an OSPF instance with a routing table.",
            concat!(
                "Points a routing table at an OSPF instance by name (the VRF that instance \
             belongs to). The OSPF instance must exist, and at most one routing table may \
             claim a given instance at a time — both checked at commit time.",
                " ",
                "Remove a routing table's OSPF instance association.",
            ),
        ),
        Topic::RoutingTableOspfv3Instance => (
            "Associate OSPFv3 instances with a routing table.",
            "The OSPFv3 instances' routes are installed into this routing table (its VRF). A table may claim several instances; an instance can be claimed by at most one table. `set` adds one, `delete <instance>` removes it (and the redistribute rules naming it).",
        ),
        Topic::RoutingTableRedistribute => (
            "Redistribute this table's static routes into its BGP, OSPF or OSPFv3 instance.",
            concat!(
                "`redistribute <bgp|ospf|ospfv3>` adds one rule per target, so static routes can \
             feed several protocols at once (`from` is always static). Redistributing into \
             OSPF/OSPFv3 makes this router a real ASBR, originating an AS-external-LSA per \
             redistributed prefix. Both the target's instance (bgp-instance/ospf-instance/\
             ospfv3-instance) and static-routing-instance must already be set on the table for \
             the rule to be valid, checked at commit time, not when the rule is set. An \
             optional 'policy <name>' names an RPL policy (or accept-all/deny-all) to filter \
             redistributed routes through; omitted, redistribution stays unfiltered \
             (accept-all), unlike a peer-group's import-policy/export-policy, which default to \
             deny-all. For 'ospf' only, 'metric <1-16777215>' (default 20) and 'metric-type \
             <1|2>' (default 1) set the external metric and metric type of the AS-external-LSAs. For 'ospfv3' only, 'instance <name>' names one claimed instance the rule feeds; unset, the rule feeds every claimed instance without a rule of its own.",
                " ",
                "`delete redistribute <target>` removes that rule.",
            ),
        ),
        Topic::RoutingTableRestApi => (
            "Serve the REST API on an address inside this routing table.",
            "Makes nos-watchdogd run nos-restd for this routing table, listening on the given address (and port, default 8080) inside the table's VRF over mutual TLS. `delete` stops it.",
        ),
        Topic::RoutingTableGnmiApi => (
            "Serve gNMI on an address inside this routing table.",
            "Makes nos-watchdogd run nos-gnmid for this routing table, listening on the given address (and port, default 9339) inside the table's VRF over mutual TLS (the same client certificates as the REST API). `delete` stops it.",
        ),
        Topic::RoutingTableSshServer => (
            "Serve SSH on an address inside this routing table.",
            "Makes nos-watchdogd run nos-sshd for this routing table, listening on the given address (and port, default 22) inside the table's VRF. `delete` stops it.",
        ),
        Topic::RoutingTableEvpn => (
            "Make this routing table an EVPN IP-VRF with an L3 VNI.",
            "nos-ribd creates a VXLAN device for the l3-vni on a bridge in the table's VRF, \
             originates every best route of the table as an EVPN Type-5 (IP prefix) route into \
             the underlay bgp-instance, and installs the Type-5 routes it receives with an \
             import route-target through the VXLAN. Needs an l3-vni, rd, an export \
             route-target, a vtep-source and a bgp-instance. `delete` removes it all.",
        ),
        Topic::RoutingTableEvpnL3Vni => (
            "Set the table's L3 VNI.",
            "1-16777215, unique across every routing table's l3-vni and every broadcast \
             domain's vni. Carried as the label of every Type-5 route; a received one must \
             carry the same value. Also turns on symmetric IRB (RFC 9135) for every EVPN \
             broadcast domain whose SVI is in this table: their MAC+IP routes carry this L3 \
             VNI as a second label, and a remote PE installs them as host routes here.",
        ),
        Topic::RoutingTableEvpnRd => (
            "Set the Route Distinguisher of the table's Type-5 routes.",
            "Written asn:nn or a.b.c.d:nn.",
        ),
        Topic::RoutingTableEvpnRouteTarget => (
            "Add an EVPN Route Target to the table's import or export list.",
            "`import`: a received Type-5 route is installed only if it carries one of these. \
             `export`: attached to every Type-5 route the table originates (at least one is \
             required). Written asn:nn or a.b.c.d:nn.",
        ),
        Topic::RoutingTableEvpnVtepSource => (
            "Set the address the table's VXLAN tunnels are sourced from.",
            "Names an interface (and optionally the label of one of its addresses) or \
             `loopback` — the loopback of the routing table owning the evpn bgp-instance. \
             Resolved at runtime by nos-ribd; it is the next hop of every Type-5 route the \
             table originates.",
        ),
        Topic::RoutingTableEvpnBgpInstance => (
            "Name the underlay BGP instance the table's Type-5 routes are exchanged over.",
            "Must exist and must not be the table's own bgp-instance: the routes are carried \
             by the instance of the underlay VRF, which needs `address-family l2vpn-evpn` on \
             its peer-groups. It must also be the instance every EVPN broadcast domain whose \
             SVI is in this table names on `redistribute from mac` (checked at commit).",
        ),
        Topic::RoutingTableDistance => (
            "Set the administrative distance of each route source in this table.",
            "Lower wins when several sources offer the same prefix. Unset keeps the default: \
             static 1, ebgp 20, ibgp 200, ospf-intra/inter/external 110, evpn 200, vpn 200, dhcp 254. \
             Connected routes are always 0.",
        ),
        Topic::RoutingTableDistanceValue => (
            "Set the administrative distance of this route source.",
            "1-255; lower is preferred. Unset keeps the source's default.",
        ),
        Topic::RoutingTableVpn => (
            "Give this routing table an L3VPN identity (RFC 4364 VPNv4/VPNv6).",
            "Names the RD, route-targets and underlay bgp-instance of the VRF's VPN routes. \
             Needs an rd, an export route-target and a bgp-instance; label is optional. \
             `delete` removes it all.",
        ),
        Topic::RoutingTableVpnRd => (
            "Set the Route Distinguisher of the table's VPN routes.",
            "Written asn:nn or a.b.c.d:nn. Unique across every routing table's vpn rd and \
             evpn rd (an RD names one VRF, RFC 4364 section 4.2).",
        ),
        Topic::RoutingTableVpnRouteTarget => (
            "Add a VPN Route Target to the table's import or export list.",
            "`import`: a received VPN route is installed only if it carries one of these \
             (may be empty for an export-only spoke). `export`: attached to every VPN route \
             the table exports (at least one is required). Written asn:nn or a.b.c.d:nn.",
        ),
        Topic::RoutingTableVpnBgpInstance => (
            "Name the underlay BGP instance the table's VPN routes are exchanged over.",
            "Must exist and must not be the table's own bgp-instance: the routes are carried \
             by the instance of the underlay VRF, whose peer-groups need `address-family \
             vpnv4` or `vpnv6`.",
        ),
        Topic::RoutingTableVpnLabel => (
            "Set a static MPLS label for the table's exported VPN routes.",
            "16-1048575 (0-15 are reserved, RFC 3032), unique across routing tables. \
             Left unset, nos-ribd will allocate one.",
        ),
        Topic::RoutingTableVpnSiteOfOrigin => (
            "Set the Site of Origin of the table's CE site.",
            "Written asn:nn or a.b.c.d:nn (RFC 4364 section 7). Attached to every VPN route \
             the table exports; a received VPN route that already carries it is not imported \
             into this table, so a route never returns to the site it came from. A routing \
             table is one site; a foreign Site of Origin still imports.",
        ),
        Topic::RoutingTableVpnSrv6Locator => (
            "Export the table's VPN routes over SRv6 with a SID of a locator.",
            "Names a srv6-locator of the underlay table (RFC 9252): the routes carry an \
             End.DT46 SID of the locator instead of an MPLS label, and `label` is unused.",
        ),
        Topic::RoutingTableSrv6Locator => (
            "Define an SRv6 locator of the table (RFC 8986).",
            "`prefix` is the locator, `block-len` plus `node-len` its length, `function-len` \
             (default 16) and `argument-len` (default 0) the rest; the sum is at most 128. \
             `end` installs the node SID. Locators of one table must not overlap. \
             The table's IS-IS (RFC 9352) and OSPFv3 (RFC 9513) instances advertise the locator.",
        ),
        Topic::RoutingTableSrv6LocatorBehavior => (
            "Choose standard SIDs or compressed ones (uSID) for the locator.",
            "`standard` (default): End, End.X and End.DT46 (RFC 8986), a /128 each. `usid`: \
             uN, uA and uDT46 with the NEXT-C-SID flavor (RFC 9800); needs `block-len` 32 or 48, \
             `node-len` 16, `function-len` 16, no argument, and Linux 6.1 (6.6 for end-x).",
        ),
        Topic::RoutingTableSegmentRouting => (
            "Configure the SR policies of the table (RFC 9256).",
            "Named segment lists, policies keyed by color and endpoint, and on-demand colors. A BGP \
             or VPN route with a Color extended community whose next hop is the endpoint of a \
             policy follows the policy instead of the IGP path.",
        ),
        Topic::SrSegmentList => (
            "Define a segment list.",
            "The segments a packet follows, at most 16, lowest number first: SR-MPLS (`prefix`, \
             `label`) or SRv6 (`sid`, `usid`), not both. The candidate paths of the policies name it.",
        ),
        Topic::SrSegment => (
            "Add a segment to the list, by number.",
            "Exactly one of `prefix`, `label`, `sid` and `usid`. Leave gaps between the numbers to \
             insert a segment later.",
        ),
        Topic::SrUsidBlockLength => (
            "Set the length of the locator block of the list's `usid` entries.",
            "32 (default) or 48: the `block-len` of the uSID locators the entries belong to.",
        ),
        Topic::SrSegmentPrefix => (
            "Go through the router that owns this address (its Prefix-SID).",
            "The /32 or /128 must have a Prefix-SID in the IGP of the table. The first segment must \
             not be an address of this router.",
        ),
        Topic::SrSegmentAlgorithm => (
            "Use the Prefix-SID of a flexible algorithm for `prefix`.",
            "0 (default) is the normal shortest path, 128-255 a flex-algorithm this router takes \
             part in.",
        ),
        Topic::SrSegmentLabel => (
            "Push a raw MPLS label.",
            "16 to 1048574. As the first segment the label must be in this router's MPLS table (an \
             Adj-SID, for example). Dynamic Adj-SIDs can change when an IGP daemon restarts: prefer \
             `prefix`.",
        ),
        Topic::SrSegmentSid => (
            "Go through a full SRv6 SID, as a segment of its own.",
            "Any behavior. The table must have an IPv6 route to the first SID of the list.",
        ),
        Topic::SrSegmentUsid => (
            "Go through a compressed SRv6 SID (uN, uA or uDT46).",
            "Its 128-bit form, for example fcbb:bb00:2::. Consecutive `usid` entries of one block \
             are packed into one IPv6 address (RFC 9800 NEXT-C-SID).",
        ),
        Topic::SrPolicy => (
            "Define an SR policy.",
            "One per color and endpoint. Its active path is the valid candidate path with the \
             highest preference; without one the traffic takes the IGP path.",
        ),
        Topic::SrPolicyColor => (
            "Set the color of the policy.",
            "1 to 4294967295; matches the Color extended community (`color:<n>`) of a BGP route.",
        ),
        Topic::SrPolicyEndpoint => (
            "Set the endpoint of the policy.",
            "The BGP next hop it serves; for an SRv6 VPN route also the locator address of the \
             service SID. 0.0.0.0 or :: serves the routes whose color has Color-Only type 1 or 2.",
        ),
        Topic::SrPolicyBindingSid => (
            "Set an MPLS label that steers onto the policy.",
            "16 to 23999, outside every srgb, not a vpn label and unique in the configuration; use \
             15000 to 15999. No SRv6 segment list can serve it.",
        ),
        Topic::SrPolicyDropUponInvalid => (
            "Drop the traffic while no candidate path is valid.",
            "Default: the traffic falls back to the IGP path.",
        ),
        Topic::SrCandidatePath => (
            "Add a candidate path, by preference.",
            "The valid path with the highest preference is active; the next one is the backup. It \
             has segment lists or an `algorithm`.",
        ),
        Topic::SrCandidatePathList => (
            "Use a segment list in the candidate path.",
            "Several lists share the traffic by `weight`. The path is valid while one of its lists is.",
        ),
        Topic::SrCandidatePathWeight => (
            "Set the share of the traffic of the segment list.",
            "Default 1, relative to the other lists of the candidate path.",
        ),
        Topic::SrCandidatePathAlgorithm => (
            "Follow the endpoint's Prefix-SID of an algorithm.",
            "0, or 128-255: a flex-algorithm this router takes part in.",
        ),
        Topic::SrOnDemand => (
            "Steer every next hop with this color onto an algorithm.",
            "No policy per endpoint is needed: each BGP next hop with the color is reached with its \
             Prefix-SID of the algorithm. A policy with the same color and endpoint wins.",
        ),
        Topic::SrOnDemandAlgorithm => (
            "Set the algorithm of the on-demand color.",
            "0, or 128-255: a flex-algorithm this router takes part in.",
        ),
        Topic::BgpPeerGroupColorSteering => (
            "Let the colors of an eBGP peer steer its routes onto SR policies.",
            "Off by default for eBGP: a neighbour could otherwise choose your paths. iBGP and \
             confederation peers always steer, and so does a color that your import policy sets.",
        ),
        Topic::RoutingTableSrv6LocatorAlgorithm => (
            "Route the locator with a flexible algorithm.",
            "0 (default) is the normal shortest path. 128-255 names a flex-algorithm of the \
             segment-routing section of the table's IS-IS or OSPFv3 instance: only the routers \
             that take part in it reach the locator, over the links its definition admits.",
        ),
        Topic::RoutingTableSrv6EndX => (
            "Add a static End.X SID cross-connecting to a neighbour.",
            "One per interface of the table; `next-hop` is the neighbour's IPv6 address on it. \
             The IGP advertises the SID while its adjacency on the interface is up. A link-local \
             next hop needs Linux 6.17.",
        ),
        Topic::RoutingTableSrv6EndXFunction => (
            "Set the function number of the End.X SID.",
            "On a usid locator it is mandatory, 57600-65023 (0xE100-0xFDFF). On a standard \
             locator, 2-999; without it the SID follows the position of the entry in the list \
             (from 2) and changes when an entry before it is removed.",
        ),
        Topic::StaticRoutingInstance => (
            "Create a static routing instance in the transaction if it doesn't already exist.",
            concat!(
                "Adds a new static routing instance with the given name to the transaction's \
             in-progress config if none exists with that name yet; if one already exists, \
             this is a no-op. A static routing instance carries no reference to any routing \
             table — only a routing table's static-routing-instance field names it.",
                " ",
                "Delete a static routing instance from the transaction.",
            ),
        ),
        Topic::StaticRoute => (
            "Add or repoint a static route.",
            concat!(
                "Creates a route for the given subnet within a static routing instance if it \
             doesn't exist, or repoints its gateway if it does. The gateway's address family \
             must match the subnet's, and a subnet must not repeat within the same instance; \
             both are checked at commit time. Further gateways go in `next-hops`.",
                " ",
                "Remove a static route.",
            ),
        ),
        Topic::StaticRouteDistance => (
            "Set the administrative distance of a static route.",
            "1 to 255; unset keeps the source default (1). A lower distance wins against other sources for the same prefix.",
        ),
        Topic::StaticRouteTag => (
            "Tag a static route.",
            "An opaque number carried on the route, for policy matching. Unset sets none.",
        ),
        Topic::StaticRouteInterface => (
            "Pin a static route to an outgoing interface.",
            "The name of an interface, or `<interface>.<tag>` for a subinterface, that sits in a routing table bound to this static routing instance. Required when the gateway is an IPv6 link-local address. The commit is refused when the interface does not exist or is in another table.",
        ),
        Topic::StaticRouteBlackhole => (
            "Make a static route discard its traffic.",
            "With `blackhole` the gateway must be the unspecified address (`0.0.0.0` or `::`, matching the subnet), and `bfd` and `interface` must stay unset; `distance` and `tag` still apply. Without it the gateway must not be unspecified.",
        ),
        Topic::StaticRouteNextHops => (
            "Add or remove an extra gateway of a static route.",
            "Each next hop (keyed by its gateway address) joins the route's own gateway in one ECMP set; `distance` and `tag` are shared. A hop has its own optional `interface` and `bfd`. Same address family as the subnet, no repeats, none on a blackhole.",
        ),
        Topic::Interface => (
            "Create an interface in the transaction if it doesn't already exist.",
            concat!(
                "Adds a new interface with the given name to the transaction's in-progress config \
             if none exists with that name yet; if one already exists, this is a no-op. Does \
             not itself set any addresses or a routing table. For a physical (non-loopback) \
             interface, L3 config lives on a subinterface addressed as '<name>.<tag>' — '.0' \
             for the untagged/native case, '.1'-'.4094' for a real 802.1q VLAN — rather than \
             directly on the interface; a loopback interface (name 'loopback-<table>') is the \
             one exception and keeps its addresses/routing-table flat, unchanged.",
                " ",
                "Delete an interface from the transaction.",
            ),
        ),
        Topic::InterfaceAddress => (
            "Add an IP address to an interface.",
            concat!(
                "Adds an address to an interface's (or, for a physical interface, a subinterface's \
             — see 'edit interface') address list if it isn't already present — a no-op if it \
             is. Any number of addresses may be carried, including a mix of IPv4 and IPv6; a \
             given address must not repeat on the same interface/subinterface, checked at \
             commit time. Addressing a bare non-loopback interface name (no '.tag' suffix) \
             implicitly targets its tag-0 (untagged/native) subinterface.",
                " ",
                "Remove an IP address from an interface.",
            ),
        ),
        Topic::InterfaceRoutingTable => (
            "Associate a routing table with an interface.",
            concat!(
                "Points an interface — or, for a physical interface, one of its subinterfaces — at \
             a routing table by name, which doubles as its VRF assignment. The routing table \
             must exist, checked at commit time; unlike a routing table's own \
             bgp-instance/static-routing-instance associations, more than one \
             interface/subinterface may be associated with the same routing table. Addressing \
             a bare non-loopback interface name (no '.tag' suffix) implicitly targets its \
             tag-0 (untagged/native) subinterface.",
                " ",
                "Remove an interface's routing table association.",
            ),
        ),
        Topic::InterfaceOspfProfile => (
            "Associate an OSPF profile with an interface, subinterface, or broadcast domain.",
            concat!(
                "Points a loopback interface, a physical interface's subinterface, or a broadcast \
             domain's own SVI at an OSPF profile by name. The profile must exist, and the \
             same attach point must also have a routing-table set — OSPF has no meaning \
             without an L3/VRF context — both checked at commit time.",
                " ",
                "Remove an OSPF profile association.",
            ),
        ),
        Topic::InterfaceOspfv3Profile => (
            "Run OSPFv3 on this attach point under a profile.",
            "Joins OSPFv3 (RFC 5340) on this interface, subinterface or broadcast domain with the named OSPFv3 profile's timers, cost and authentication. `set` adds a profile (at most one per OSPFv3 instance, with distinct instance IDs); `delete <profile>` removes that one. Needs a routing-table on the same attach point.",
        ),
        Topic::InterfaceBfdUnsolicited => (
            "Answer unsolicited BFD on this subinterface.",
            "Names a `bfd-profile`. A BFD Control packet with Your Discriminator 0 from a peer on this subinterface's subnet then creates a passive session under that profile (RFC 9468), which is removed once it stays down. Single-hop only; needs a routing-table on the same subinterface. `delete` stops answering and drops the unsolicited sessions.",
        ),
        Topic::InterfaceSwitchingProfile => (
            "Associate a switching profile with an interface.",
            concat!(
                "Points an interface at a switching profile by name, trunking it into one or more \
             broadcast domains. The switching profile must exist, checked at commit time. A \
             tag claimed by one of the interface's own subinterfaces (an untagged/'.0' one \
             claims tag 0, a '.<n>' one claims tag n) and a tag claimed by a switching-profile \
             member (an untagged member claims tag 0, a dot1q member claims its tag) are \
             mutually exclusive on the same interface — each tag's link has only one master \
             device — checked at commit time.",
                " ",
                "Remove an interface's switching-profile association.",
            ),
        ),
        Topic::InterfacePortAggregate => (
            "Associate an interface with a port aggregate as a bonded member.",
            concat!(
                "Points an interface at a port aggregate by name, making it a bonded member. The \
             port aggregate must exist, checked at commit time. A member interface must not \
             also carry a switching-profile association or any subinterfaces — like VRF/bridge \
             enslavement, bond enslavement claims the link's one Linux master device — checked \
             at commit time.",
                " ",
                "Remove an interface's port-aggregate association.",
            ),
        ),
        Topic::SubinterfaceMtu => (
            "Override a VLAN subinterface's MTU.",
            concat!(
                "Sets the MTU (in bytes, 68-65535) of this subinterface's VLAN sub-link, \
             overriding the parent's MTU that it follows by default. Must not exceed the \
             parent interface's or port aggregate's MTU (1500 if unset), and is rejected on \
             tag 0, which is the physical link itself; both checked at commit time.",
                " ",
                "Clear the override: `delete` makes the sub-link follow the parent again.",
            ),
        ),
        Topic::InterfaceMtu => (
            "Set an interface's MTU.",
            concat!(
                "Sets the MTU (in bytes, 68-65535) on a physical or loopback interface — a \
             link-layer property of the interface itself, followed by every one of its \
             subinterfaces unless one sets its own smaller `mtu`. Unset means 1500, \
             enforced on the link.",
                " ",
                "Clear an interface's MTU: `delete` puts the link back to 1500.",
            ),
        ),
        Topic::InterfaceLldpTransmit => (
            "Enable or disable LLDP transmit on an interface.",
            "`set` makes nos-lldpd periodically send IEEE 802.1AB LLDPDUs (chassis/port \
             identity, system name/description, capabilities) out this physical interface so \
             directly-connected neighbors can discover it; `delete` turns it off again, \
             sending a final shutdown LLDPDU so neighbors drop this system immediately. \
             Independent of lldp receive. Physical interfaces only — rejected on a loopback \
             at commit time.",
        ),
        Topic::InterfaceMplsInput => (
            "Accept MPLS-labelled packets on an interface.",
            "`set` makes nos-interfaced write `net.mpls.conf.<interface>.input = 1`, so the \
             kernel accepts labelled packets arriving on this link (segment routing, the \
             L3VPN underlay); `delete` writes 0 again. Needs the host's mpls_router module.",
        ),
        Topic::InterfaceL3 => (
            "Kernel L3 settings of an interface or subinterface.",
            "Forwarding, router advertisements, proxy ARP and redirects nos-interfaced writes \
             under `net.ipv{4,6}.conf.<device>`. Defaults are a router's: both forwardings on, \
             the others off. Removing a setting restores the value NOS replaced, if this \
             nos-interfaced run recorded it. Rejected on an L2 member and on tag 0.",
        ),
        Topic::InterfaceL3Ipv4Forwarding => (
            "Forward IPv4 packets received on this link.",
            "Writes `net.ipv4.conf.<device>.forwarding`: `enabled` (default) or `disabled`.",
        ),
        Topic::InterfaceL3Ipv6Forwarding => (
            "Forward IPv6 packets received on this link.",
            "Writes `net.ipv6.conf.<device>.forwarding`: `enabled` (default) or `disabled`.",
        ),
        Topic::InterfaceL3AcceptRa => (
            "Accept IPv6 Router Advertisements and SLAAC on this link.",
            "Writes `accept_ra` and `autoconf`. The kernel ignores `accept_ra=1` while the link \
             forwards, so NOS writes 2 when IPv6 forwarding is on. Default off.",
        ),
        Topic::InterfaceL3ProxyArp => (
            "Answer ARP requests for addresses reachable through other links.",
            "Writes `net.ipv4.conf.<device>.proxy_arp`; the kernel ORs it with `conf.all`, \
             which NOS keeps at 0 while it manages a link. Default off.",
        ),
        Topic::InterfaceL3SendRedirects => (
            "Send ICMP redirects out of this link.",
            "Writes `net.ipv4.conf.<device>.send_redirects`; the kernel ORs it with `conf.all`, \
             which NOS keeps at 0 while it manages a link. Default off.",
        ),
        Topic::InterfaceL3Urpf => (
            "Reverse-path filtering of IPv4 traffic received on this link.",
            "Writes `net.ipv4.conf.<device>.rp_filter`: `strict`, `loose` or `off`. Unset (the \
             default) leaves the kernel value alone. The kernel uses the larger of `conf.all` \
             and the device value, so while any link sets `urpf` NOS holds `conf.all` at 0. \
             `strict` breaks RLFA tunnel decapsulation; use `loose` or `off` there. IPv6 is not \
             covered.",
        ),
        Topic::InterfaceLldpReceive => (
            "Enable or disable LLDP receive on an interface.",
            "`set` makes nos-lldpd listen for neighbors' LLDPDUs on this physical interface \
             and record them, visible via `show lldp neighbors`; entries age out when their \
             advertised TTL lapses. `delete` turns it off and forgets this interface's \
             neighbors. Independent of lldp transmit. Physical interfaces only — rejected on \
             a loopback at commit time.",
        ),
        Topic::InterfaceLldpDestination => (
            "Set the LLDP destination group an interface uses.",
            "Chooses which IEEE 802.1AB multicast group this interface's LLDPDUs are sent to \
             and accepted from: nearest-bridge (01:80:C2:00:00:0E, the default — never \
             forwarded by any bridge), non-tpmr (…:03, the nearest non-TPMR bridge: relayed by TPMRs, stopped by \
             every other bridge) or \
             customer-bridge (…:00). Both ends of a link must use the same group, or neither \
             will ever see the other. `delete` restores nearest-bridge. Physical interfaces \
             only — rejected on a loopback at commit time.",
        ),
        Topic::Subinterface => (
            "Create or delete a subinterface: one 802.1q tag's L3 attach point.",
            "A physical interface or port aggregate carries its L3 config per tag: tag 0 is the untagged link, 1-4094 an 802.1q VLAN sub-interface. Each has its own addresses, routing-table and OSPF profiles. `delete` removes the subinterface and its config.",
        ),
        Topic::BroadcastDomain => (
            "Create a broadcast domain in the transaction if it doesn't already exist.",
            concat!(
                "Adds a new broadcast domain with the given name to the transaction's in-progress \
             config if none exists with that name yet; if one already exists, this is a \
             no-op. Does not itself set any addresses or a routing table — a switching \
             profile's members reference the domain for L2 membership, while its own \
             addresses/routing-table (set separately) make its bridge device an SVI (switch \
             virtual interface), a routed L3 attachment point for the domain as a whole.",
                " ",
                "Delete a broadcast domain from the transaction.",
            ),
        ),
        Topic::BroadcastDomainAddress => (
            "Add an IP address to a broadcast domain's SVI.",
            concat!(
                "Adds an address to a broadcast domain's own address list if it isn't already \
             present — a no-op if it is. Any number of addresses may be carried, including a \
             mix of IPv4 and IPv6; a given address must not repeat on the same domain, checked \
             at commit time. This addresses the domain's own bridge device (its SVI), not any \
             interface enslaved into it as an L2 member.",
                " ",
                "Remove an IP address from a broadcast domain's SVI.",
            ),
        ),
        Topic::BroadcastDomainRoutingTable => (
            "Associate a routing table with a broadcast domain's SVI.",
            concat!(
                "Points a broadcast domain's own bridge device at a routing table by name, which \
             doubles as its VRF assignment. The routing table must exist, checked at commit \
             time; as with an interface, more than one broadcast domain (or interface) may be \
             associated with the same routing table. For a domain with a vni, a table with an \
             evpn l3-vni makes its MAC+IP routes symmetric IRB (RFC 9135); the table's evpn \
             bgp-instance must then be the domain's `redistribute from mac` instance.",
                " ",
                "Remove a broadcast domain's routing table association.",
            ),
        ),
        Topic::BroadcastDomainVni => (
            "Give a broadcast domain a VXLAN Network Identifier (EVPN).",
            "Setting a VNI (1-16777215) makes nos-watchdogd run a nos-fdbd for the domain, \
             which creates a VXLAN device enslaved into the domain's bridge and programs its \
             forwarding database. rd, route-target, vtep-source and redistribute all require \
             it. `delete` clears it, which stops nos-fdbd and removes the VXLAN device.",
        ),
        Topic::BroadcastDomainRd => (
            "Set a broadcast domain's EVPN Route Distinguisher.",
            "Written asn:nn or a.b.c.d:nn (with a 4-byte asn or an address, nn must fit 16 \
             bits). Carried on every EVPN route the domain originates. Requires a vni.",
        ),
        Topic::BroadcastDomainRouteTarget => (
            "Add an EVPN Route Target to a broadcast domain's import or export list.",
            "`import`: a received EVPN route is installed into the domain's forwarding \
             database only if it carries at least one of these. `export`: attached to every \
             EVPN route the domain originates. Written asn:nn or a.b.c.d:nn; adding one \
             already present is a no-op, and `delete` removes one. Requires a vni.",
        ),
        Topic::BroadcastDomainVtepSource => (
            "Set the address a broadcast domain's VXLAN tunnels are sourced from.",
            "Names an interface (and, when it carries several addresses, the label of the one \
             to use) or `loopback` — the loopback of the routing table owning the BGP \
             instance named by `redistribute`. Resolved at runtime by nos-fdbd, so a missing \
             address is retried rather than rejected at commit. It is also the next-hop of \
             every EVPN route the domain originates. Requires a vni.",
        ),
        Topic::BroadcastDomainMacRedistribute => (
            "Redistribute a broadcast domain's MAC addresses into a BGP instance (EVPN).",
            "`redistribute from mac to bgp <instance>`: nos-fdbd originates an EVPN Type-2 \
             (MAC advertisement) route per MAC learned locally on the domain's bridge and a \
             Type-3 (inclusive multicast) route for the domain, into the named BGP instance; \
             EVPN routes that instance receives with a matching import route-target are \
             installed into the domain's forwarding database. Requires a vni, an rd and a \
             vtep-source; the peer-group must have `address-family l2vpn-evpn`.",
        ),
        Topic::BroadcastDomainArpRedistribute => (
            "Also originate a broadcast domain's ARP/ND neighbours as EVPN MAC+IP routes.",
            "`redistribute from arp to bgp <instance>`: every IPv4 ARP / IPv6 ND neighbour \
             (link-local addresses excluded) on the domain's bridge is originated as an EVPN \
             Type-2 route carrying both its MAC and IP. The instance must be the one named by \
             `redistribute from mac`. Received Type-2 routes with an IP are programmed as \
             kernel neighbours on the bridge. When the domain's SVI is in a routing table \
             with an evpn l3-vni, these routes also carry that L3 VNI (symmetric IRB), so a \
             remote PE installs a host route to each.",
        ),
        Topic::BroadcastDomainConnectedRedistribute => (
            "Originate a broadcast domain's own (SVI) addresses as EVPN MAC+IP routes.",
            "`redistribute from connected to bgp <instance>`: each of the domain's own \
             `address`es (its SVI, link-local excluded) is originated as an EVPN Type-2 route \
             carrying the bridge's MAC and that IP. The instance must be the one named by \
             `redistribute from mac`.",
        ),
        Topic::BroadcastDomainIgmpSnooping => (
            "Snoop IGMP on the domain's bridge.",
            "Turns on multicast snooping on the bridge. The kernel has one snooping flag for \
             both families, so enabling either IGMP or MLD snooping makes it snoop both \
             (unknown groups stay flooded). Off by default: the bridge is written with \
             snooping off. `delete` turns it off.",
        ),
        Topic::BroadcastDomainMldSnooping => (
            "Snoop MLD on the domain's bridge.",
            "Turns on multicast snooping on the bridge for IPv6; see igmp-snooping for the \
             shared kernel flag. Off by default. `delete` turns it off.",
        ),
        Topic::BroadcastDomainMulticastQuerier => (
            "Make the bridge send IGMP/MLD queries.",
            "The bridge acts as multicast querier. Requires igmp-snooping or mld-snooping. \
             `delete` turns it off.",
        ),
        Topic::BroadcastDomainIgmpVersion => (
            "IGMP version the bridge speaks, 2 or 3.",
            "Requires igmp-snooping. `delete` returns to the kernel default, 2.",
        ),
        Topic::BroadcastDomainMldVersion => (
            "MLD version the bridge speaks, 1 or 2.",
            "Requires mld-snooping. `delete` returns to the kernel default, 1.",
        ),
        Topic::BroadcastDomainLeaveSyncDelta => (
            "Extra seconds an EVPN multicast Leave Synch waits, default 1.",
            "Added to the bridge's last-member query time in the Maximum Response Time of \
             the Type-8 route (RFC 9251 section 9.3), so the other PEs of an Ethernet Segment \
             keep a group until the owner PE had time to see a report. Requires \
             igmp-snooping or mld-snooping. `delete` returns to 1.",
        ),
        Topic::BroadcastDomainNeighSuppress => (
            "Answer ARP/ND locally for EVPN-learned hosts (ARP/ND suppression).",
            "Sets neighbour suppression on the domain's VXLAN bridge port: an ARP request or \
             IPv6 neighbour solicitation for a host whose MAC+IP binding the bridge already \
             holds (every received EVPN Type-2 route with an IP is installed as one) is \
             answered by the bridge itself instead of being flooded over the fabric; an \
             unknown target still floods. Gratuitous ARP is no longer flooded to the VXLAN \
             port either, so remote hosts only learn a moved local IP once their cache \
             expires. Requires a vni. `delete` turns it off.",
        ),
        Topic::BroadcastDomainMaxRemoteMacs => (
            "Cap the remote MAC addresses installed for this domain from EVPN.",
            "Ceiling on the remote MAC entries installed in the domain's bridge from received \
             EVPN Type-2 routes. Beyond it the lowest MAC addresses are kept, whatever the \
             arrival order, and a warning is logged. Unlimited when unset; at least 1. \
             Requires a vni. `delete` removes the ceiling.",
        ),
        Topic::SwitchingProfile => (
            "Create a switching profile in the transaction if it doesn't already exist.",
            concat!(
                "Adds a new switching profile with the given name to the transaction's \
             in-progress config if none exists with that name yet; if one already exists, \
             this is a no-op. A switching profile is a trunk-style container — it maps \
             multiple broadcast domains to their dot1q tagging, added via a separate op.",
                " ",
                "Delete a switching profile from the transaction.",
            ),
        ),
        Topic::SwitchingProfileMember => (
            "Add or retag a broadcast domain within a switching profile.",
            concat!(
                "Associates a broadcast domain with the given tag (a dot1q VLAN, or untagged) \
             within a switching profile — if the domain is already a member, its tag is \
             replaced. The referenced broadcast domain must exist, and no broadcast domain \
             may appear twice within the same profile; both are checked at commit time.",
                " ",
                "Remove a broadcast domain from a switching profile.",
            ),
        ),
        Topic::PortAggregate => (
            "Create a port aggregate in the transaction if it doesn't already exist.",
            concat!(
                "Adds a new Linux bonding device with the given name and mode to the transaction's \
             in-progress config if none exists with that name yet; if one already exists, this \
             is a no-op. An interface becomes a bonded member by pointing its own \
             port-aggregate field at this aggregate's name, the same way it points at a \
             switching profile for L2 trunking.",
                " ",
                "Delete a port aggregate from the transaction.",
            ),
        ),
        Topic::PortAggregateMode => (
            "Set a port aggregate's bonding mode.",
            "Updates the mode field on the named port aggregate in the transaction's \
             in-progress config. The aggregate must already exist. `xor` enslaves every member \
             interface unconditionally, with no negotiation. `lacp` negotiates membership over \
             a real IEEE 802.1AX LACPDU exchange run by nos-lacpd — a member is only enslaved \
             once negotiation with the partner confirms it, and is released again if the \
             negotiation lapses.",
        ),
        Topic::PortAggregateLacpRate => (
            "Set how fast a port aggregate's LACP partner is asked to send LACPDUs.",
            "Updates the lacp-rate field on the named port aggregate in the transaction's \
             in-progress config. The aggregate must already exist. `slow` asks the partner for \
             an LACPDU every 30 seconds (a lost partner is noticed after 90); `fast` asks for one \
             every second (noticed after 3). Only meaningful for a `lacp`-mode aggregate. Each \
             end transmits at the rate the *other* end asks for, so both ends need `fast` for \
             fast detection in both directions.",
        ),
        Topic::PortAggregateEsi => (
            "Set the EVPN Ethernet Segment Identifier of a port aggregate.",
            "Sets the esi field on the named port aggregate: ten colon-separated hex bytes, not \
             all zero. Give the same value to the aggregate on every PE the customer device is \
             multi-homed to. nos-fdbd then advertises it in the Type-2 route of every MAC learned \
             on the aggregate, originates an Ethernet Segment (Type-4) route for it, and elects \
             one PE per broadcast domain as the Designated Forwarder for BUM traffic (the others \
             stop flooding to the aggregate). `delete` removes it. Two aggregates on one router \
             cannot share an ESI.",
        ),
        Topic::PortAggregateLacpSystemId => (
            "Override a port aggregate's LACP Actor System ID.",
            "Sets the MAC address nos-lacpd advertises as the Actor System ID for the named \
             `lacp`-mode aggregate, instead of the one derived from this machine's identity. Use \
             the same value on every PE of a multi-homed Ethernet Segment so the customer device \
             sees one partner and bundles its links across them. Must be a unicast MAC. `delete` \
             goes back to the derived id.",
        ),
        Topic::PortAggregateLacpSystemPriority => (
            "Set a port aggregate's LACP Actor System Priority.",
            "Sets the priority nos-lacpd advertises as the Actor System Priority of the named \
             `lacp`-mode aggregate, 0-65535, default 32768. Lower is higher priority; the partner \
             sees it in its Partner System Priority. `delete` goes back to 32768. Changing it \
             restarts LACP on every member of the aggregate.",
        ),
        Topic::PortAggregateMinLinks => (
            "Set how many LACP members a port aggregate needs to carry traffic.",
            "Sets the minimum number of member ports of the named `lacp`-mode aggregate that must \
             be distributing for the bond to be used, default 1 (0 means the same). With fewer, \
             the kernel bond is emptied while the ports keep negotiating, and it refills as soon \
             as enough members are back. A value above the number of members keeps the bond \
             empty for good (nos-lacpd logs a warning).",
        ),
        Topic::PortAggregateMaxLinks => (
            "Cap how many LACP members of a port aggregate carry traffic.",
            "Sets the maximum number of member ports of the named `lacp`-mode aggregate that are \
             distributing at once; the best remaining ports wait as standby. Must be at least 1 \
             and at least `min-links`. `delete` removes the cap. Set it on one end only.",
        ),
        Topic::PortAggregateBfd => (
            "Run micro-BFD on every member of a port aggregate.",
            "The name of a `bfd-profile` whose timers apply to one micro-BFD session (RFC 7130) per member link. A member is only enslaved into the bond while its session is Up, so a link that still has carrier but no forwarding is released. Needs `bfd-peer` and an address of the peer's family on the aggregate's untagged subinterface; the commit is refused otherwise. Until `nos-bfdd` has pushed the Up set, no member is enslaved.",
        ),
        Topic::PortAggregateBfdPeer => (
            "Set the peer address of an aggregate's micro-BFD sessions.",
            "The L3 address of the remote end, to which the micro-BFD session of every member link is sent; the source is an address of the same family on the aggregate's untagged subinterface. Ignored without `bfd`.",
        ),
        Topic::InterfaceLacpPortPriority => (
            "Set an interface's LACP Actor Port Priority.",
            "Sets the priority nos-lacpd advertises as the Actor Port Priority for this interface \
             when it is a member of a `lacp`-mode port aggregate, 0-65535, default 32768. Lower \
             is higher priority. It breaks ties when the partner splits the aggregate's members \
             into equally sized groups: the group holding the lowest (port priority, port number) \
             is kept. `delete` goes back to 32768. Changing it restarts LACP on this member only.",
        ),
        Topic::InterfaceLacpFallback => (
            "Let an interface carry traffic alone while no LACP partner answers.",
            "Default off. For PXE boot and other hosts that speak no LACP until the OS is up: \
             while no partner is heard, one port of the aggregate becomes active on its own. \
             `min-links` is not applied to it. Fallback starts after `lacp fallback-timeout` \
             seconds without a LACPDU (measured from the last one heard, never shorter than the \
             Receive Machine's Defaulted time) and ends at once when a partner is heard. Only \
             meaningful on a `lacp`-mode aggregate member. Changing it restarts nothing. `delete` \
             goes back to off.",
        ),
        Topic::InterfaceLacpFallbackTimeout => (
            "Set the seconds before LACP fallback activates.",
            "1-3600, default 30. Measured from the last LACPDU heard on the port. Ignored \
             without `lacp fallback`. `delete` goes back to 30.",
        ),
        Topic::InterfaceLacpLinkNumber => (
            "Set an interface's LACP Link_Number.",
            "Sets the 802.1AX-2014 Link_Number that names this interface in its `lacp`-mode \
             aggregate's conversation map, 1-65535, unique among the aggregate's members. Unset, \
             nos-lacpd picks one.",
        ),
        Topic::PortAggregateLacpVersion => (
            "Set the LACP version (1 or 2) an aggregate advertises.",
            "`1` or `2`, default 2. Version 2 is 802.1AX-2014 and adds the conversation TLVs; it \
             changes the wire format: nos-lacpd sends the version-2 TLVs only at `2`. `1` is the \
             per-aggregate opt-out. An algorithm or \
             conversation map needs version 2.",
        ),
        Topic::PortAggregateLacpPortAlgorithm => (
            "Set how an aggregate maps frames to LACP conversations.",
            "`unspecified` (the default: plain hashing, no steering), `c-vlan` or `s-vlan` \
             (conversation id = the VLAN id). Needs a `lacp`-mode aggregate with `lacp-version 2`. \
             With no `lacp-conversation-map`, distribution is automatic: conversation mod the \
             number of active links.",
        ),
        Topic::ConversationRange => (
            "Map LACP conversation ids to a member link.",
            "An explicit conversation map entry, keyed by its first conversation id: ids \
             `first` to `last` (0-4095, no overlap with another range) are carried by `member`, \
             an interface of this aggregate. Needs `lacp-port-algorithm` other than `unspecified`. \
             Ids with no entry use automatic distribution (conversation mod active links).",
        ),
        Topic::ConversationRangeFirst => (
            "Set the first conversation id of a range.",
            "The first conversation id of the range, 0-4095.",
        ),
        Topic::ConversationRangeLast => (
            "Set the last conversation id of a range.",
            "The last conversation id of the range, inclusive: at least `first`, at most 4095.",
        ),
        Topic::ConversationRangeMember => (
            "Set the member interface carrying a conversation range.",
            "The name of an interface whose `port-aggregate` is this aggregate.",
        ),
        Topic::InterfaceLacpMode => (
            "Set an interface's LACP mode (active or passive).",
            "Sets the LACP Activity nos-lacpd advertises for this interface when it is a member of \
             a `lacp`-mode port aggregate: `active` (the default) sends LACPDUs as soon as the link \
             is up; `passive` stays silent until the partner's LACPDUs show it is active, then \
             answers it. Two passive ends never bundle. Changing it restarts LACP on this member \
             only.",
        ),
        Topic::PortAggregateRedundancyMode => (
            "Set how the PEs sharing a port aggregate's Ethernet Segment divide the traffic.",
            "Sets the redundancy-mode of the named port aggregate: `all-active` (the default) lets \
             every PE forward unicast to the segment and only the Designated Forwarder flood BUM; \
             `single-active` lets only the Designated Forwarder forward anything, the other PEs \
             blocking the aggregate's bridge port outright. The mode is announced to the other PEs \
             in the per-ES Ethernet A-D route, and needs an `esi` (checked at commit time). The \
             blocked port keeps its carrier, so a single-active customer device needs end-to-end \
             failure detection (for example an ARP-monitored active-backup bond) to move over.",
        ),
        Topic::PortAggregateDfAlgorithm => (
            "Set the Designated Forwarder election algorithm of a port aggregate's Ethernet Segment.",
            "Sets the df-algorithm of the named port aggregate: `modulo` (the default, RFC 7432 \
             service carving), `hrw` (RFC 8584 Highest Random Weight), `preference` or \
             `lowest-preference` (RFC 9785, see `df-preference`). The choice is advertised \
             in the segment's Type-4 route; a non-default algorithm only takes effect when every PE on the segment \
             asks for it, otherwise every PE falls back to modulo. Needs an `esi` (checked at \
             commit time).",
        ),
        Topic::PortAggregateDfPreference => (
            "Set the RFC 9785 DF Preference of a port aggregate's Ethernet Segment.",
            "Sets the df-preference (0-65535, default 32767) announced in the segment's Type-4 \
             route. With `df-algorithm preference` the highest preference is the Designated \
             Forwarder (a tie goes to the lowest PE address); with `lowest-preference` the lowest. \
             Only valid with one of those two algorithms (checked at commit time). NOS reads the \
             Don't-Preempt bit of other PEs for the tie-break but never sends it.",
        ),
        Topic::OspfInstance => (
            "Create an OSPF instance in the transaction if it doesn't already exist.",
            concat!(
                "Adds a new OSPF instance with the given name to the transaction's in-progress \
             config if none exists with that name yet; if one already exists, this is a \
             no-op. Does not itself set any fields on the instance.",
                " ",
                "Delete an OSPF instance from the transaction.",
            ),
        ),
        Topic::OspfInstanceRouterId => (
            "Set an OSPF instance's router id.",
            "Updates the router-id field on the named OSPF instance in the transaction's \
             in-progress config. The instance must already exist.",
        ),
        Topic::OspfInstanceGracefulRestart => (
            "Announce an RFC 3623 graceful restart before a planned shutdown.",
            "On a planned shutdown the instance sends a Grace-LSA to every Full neighbor, which then keeps the adjacency and this router's routes for this many seconds (1-1800) while it restarts. `delete` turns it off. Helping a restarting neighbor needs no config.",
        ),
        Topic::OspfInstanceMaxLsa | Topic::Ospfv3InstanceMaxLsa => (
            "Cap the LSAs another router can make this router hold (LSDB overload limit).",
            "Most LSAs not originated by this router that one store holds: each area, the AS scope, and each link's Link-LSAs (1-1000000, default 100000). A new LSA past it is discarded, not acknowledged, and logged `ospf lsdb limit reached`; LSAs already held can still be updated, this router's own and MaxAge LSAs never count, and no adjacency is reset. Takes effect without restarting links. `delete` restores the default.",
        ),
        Topic::OspfInstanceReferenceBandwidth => (
            "Set the reference bandwidth the default link cost is derived from.",
            "Mbit/s (1-4294967, default 10000). A link whose profile sets no `cost` costs reference-bandwidth / link speed, at least 1 and at most 65535 (RFC 2328 Appendix B.1); a link of unknown speed and a loopback cost 1. The speed is re-read every 10 seconds, so a bond gaining a member changes the cost without restarting the link. `delete` restores 10000. Mind the default: a 1 Gbit/s link costs 10 and anything from 10 Gbit/s up costs 1.",
        ),
        Topic::Ospfv3InstanceReferenceBandwidth => (
            "Set the reference bandwidth the default OSPFv3 link cost is derived from.",
            "Mbit/s (1-4294967, default 10000). A link whose profile sets no `cost` costs reference-bandwidth / link speed, at least 1 and at most 65535 (RFC 2328 Appendix B.1); a link of unknown speed and a loopback cost 1. The speed is re-read every 10 seconds, so a bond gaining a member changes the cost without restarting the link. `delete` restores 10000. Mind the default: a 1 Gbit/s link costs 10 and anything from 10 Gbit/s up costs 1.",
        ),
        Topic::Ospfv3InstanceAddressFamily => (
            "Choose the RFC 5838 address family this OSPFv3 instance routes.",
            "ipv6-unicast (default) uses instance IDs 0-31; ipv4-unicast uses 64-95, so every profile of the instance must set an `instance-id` in that range (checked at commit). An ipv4-unicast instance sets the AF-bit in its Hellos, DBDs and LSAs and discards Hellos without it. `delete` restores ipv6-unicast.",
        ),
        Topic::OspfInstanceGracefulRestartHelperMaxGracePeriod => (
            "Cap the grace period this router grants a restarting neighbor (RFC 3623 helper).",
            "A neighbor's Grace-LSA is honoured for its remaining grace period (grace period minus the LSA's age) but never longer than this many seconds (1-3600, default 1800). Helping also ends at once when another router's type 1-5 LSA changes (strict LSA checking). `delete` restores the default.",
        ),
        Topic::OspfInstancePrefixSuppression => (
            "Hide transit-only networks (RFC 6860 prefix suppression).",
            "Leaves every point-to-point link's subnet out of this router's Router-LSA and gives the Network-LSA it originates as DR a /32 mask, so the rest of the area installs no route to those transit networks while still routing through them. Loopbacks are never hidden. The setting is instance-wide; enable it on every router attached to a network to hide it fully. `delete` turns it off.",
        ),
        Topic::OspfInstanceMaxMetricOnStartup => (
            "Advertise this router as a stub router for a while after it starts (RFC 6987).",
            "For this many seconds (5-86400) after nos-ospfd starts, every transit link in this router's Router-LSA costs 65535, so traffic avoids the router while its routes converge; its own prefixes stay reachable at their normal cost. Takes effect on the next start. Skipped after a graceful restart, whose helpers keep the old topology. `delete` turns it off, and ends a period that is still running.",
        ),
        Topic::OspfInstanceMaxMetricOnShutdown => (
            "Advertise this router as a stub router before it stops (RFC 6987).",
            "When nos-ospfd stops (not a graceful restart), it first advertises every transit link at cost 65535 and holds that for this many seconds (1-3) before withdrawing its LSAs, so traffic moves away before the router disappears. Skipped when its Router-LSA changed in the last 5 seconds. 3 seconds is what fits in nos-watchdogd's 10-second stop budget beside the withdrawal. `delete` turns it off.",
        ),
        Topic::OspfInstanceMaxMetricAdministrative => (
            "Advertise this router as a stub router until removed (RFC 6987).",
            "Every transit link in this router's Router-LSA costs 65535 while set, so traffic avoids the router whenever another path exists — for draining it before maintenance. Its own prefixes stay reachable, and neighbors stop using it as a loop-free alternate. `delete` turns it off.",
        ),
        Topic::OspfInstanceHostRouter => (
            "Make this router a host router that never carries transit traffic (RFC 8770).",
            "Sets the H-bit in this router's Router-LSA: routers that support RFC 8770 never route through it, only to it, once every router in the area advertises that support; its transit links also cost 65535, for routers that don't. Its own prefixes stay reachable, and it is never a loop-free alternate. Can't be combined with `redistribute … to ospf` on its routing table, since a host router is not an AS boundary router. `delete` turns it off.",
        ),
        Topic::OspfInstanceTrafficEngineering => (
            "Advertise this router's links in an RFC 3630 traffic engineering LSA.",
            "Originates area-scope opaque LSAs (type 10, opaque type 1): one with this router's address and one per fully adjacent point-to-point or broadcast link with its link type, link id, local and remote interface address, TE metric (the OSPF cost), maximum bandwidth, maximum reservable bandwidth, unreserved bandwidth and administrative group. Advertisement only: nothing computes a constrained path from it. Bandwidth is advertised as 0 because the kernel link speed is not reported to nos-ospfd. `delete` turns it off.",
        ),
        Topic::OspfInstanceSegmentRouting => (
            "Segment routing for this instance (RFC 8665): SRGB and Prefix-SIDs.",
            "Advertises this router's SR-Algorithm (0, SPF) and SRGB in its Router Information LSA and one Extended Prefix LSA per `prefix-sid`; the other routers log them. The MPLS label routes of the Prefix-SIDs are installed through `nos-ribd`. Needs `enabled`.",
        ),
        Topic::OspfInstanceSegmentRoutingEnabled => (
            "Turn segment routing advertisement on.",
            "Off by default. `delete` turns it off and withdraws the SRGB and every Prefix-SID.",
        ),
        Topic::OspfInstanceSegmentRoutingSrgbStart => (
            "First label of the SRGB (default 16000).",
            "The block is `start` to `start + range - 1` and must lie within labels 16 to 1048574 and cover no `vpn label`. Every router should use the same block, or a Prefix-SID maps to different labels per router.",
        ),
        Topic::OspfInstanceSegmentRoutingSrgbRange => (
            "Number of labels in the SRGB (default 8000).",
            "At least 1; see `srgb start`.",
        ),
        Topic::OspfInstanceSegmentRoutingPrefixSid => (
            "Advertise a Prefix-SID for a host prefix, keyed by the /32.",
            "Typically the loopback address. The label other routers use is the SRGB base plus the `index`. Prefixes and indexes must be unique.",
        ),
        Topic::OspfPrefixSidIndex => (
            "Index of the SID in the SRGB.",
            "Below the SRGB range and unique among this instance's Prefix-SIDs.",
        ),
        Topic::OspfPrefixSidNoPhp => (
            "Ask the penultimate hop not to pop the label (NP-flag).",
            "By default the penultimate hop pops it (PHP).",
        ),
        Topic::OspfPrefixSidExplicitNull => (
            "Ask the penultimate hop to swap to explicit null (E-flag).",
            "Needs `no-php`.",
        ),
        Topic::Ospfv3InstanceSegmentRouting => (
            "Segment routing for this instance (RFC 8666): SRGB, Prefix-SIDs and flexible algorithms.",
            "Advertises this router's SR-Algorithms and SRGB in its Router Information LSA and one Prefix-SID sub-TLV per `prefix-sid` in its extended LSAs (RFC 8362); the MPLS label routes are installed through `nos-ribd`. Needs `enabled`, `extended-lsa` and the `ipv6-unicast` address family.",
        ),
        Topic::Ospfv3InstanceSegmentRoutingPrefixSid => (
            "Advertise a Prefix-SID for a host prefix, keyed by the /128.",
            "Typically the loopback address. The label other routers use is the SRGB base plus the `index`. Prefixes and indexes must be unique.",
        ),
        Topic::OspfInstanceRemoteLfa => (
            "Protect links that have no loop-free alternate with a tunnel to a remote node (RFC 7490).",
            "For a destination whose only next hop has no basic loop-free alternate, installs a backup route that tunnels the traffic (IP-in-IP) to a PQ node: a router reachable without the protected link that itself reaches the destination without it — typical on rings of five or more routers. Link protection only. Also creates an IP-in-IP device in this router's routing table that decapsulates tunnelled traffic from any source, so this router can be another one's PQ node: enable it on every router of the area. `delete` turns it off.",
        ),
        Topic::OspfInstanceTiLfa => (
            "Protect a link or node with a TI-LFA repair path of SR labels (RFC 9855).",
            "`link` or `node`. For a route with one next hop (in OSPF: an intra-area route with a Prefix-SID), installs a backup that follows the post-convergence path: a stack of up to 6 labels (a Node-SID of a P node, then an Adj-SID or Node-SID of a Q node) pushed toward a neighbour other than the protected one. `node` protects the neighbour router where a path avoiding it exists, else the link with every local link that shares an `srlg` with it, else the link alone. On a broadcast link the whole LAN is avoided when possible, else only this router's interface. It takes precedence over `remote-lfa` and the basic loop-free alternate, which remain the fallback when no repair path exists. In IS-IS the repair is computed per level and topology, and a prefix with several originators in the level gets none. Ingress protection and algorithm 0 only. Needs `segment-routing enabled`. `delete` turns it off.",
        ),
        Topic::OspfInstanceFlexAlgorithm => (
            "A flexible algorithm (RFC 9350), keyed by its number 128 to 255.",
            "Makes this router participate in the algorithm (SR-Algorithm TLV) while a valid and supported definition exists and, with `advertise-definition`, originate its definition (FAD). The winning definition among the reachable routers of the area or level (highest priority, then highest router or system id) prunes the graph by admin group and selects the metric; a Prefix-SID of that algorithm is then routed on the pruned topology as an MPLS label route. Not an IP route.",
        ),
        Topic::OspfFlexAlgorithmMetricType => (
            "Metric the algorithm minimises: `igp`, `delay` or `te`.",
            "`igp` is the OSPF cost or IS-IS metric, `delay` the minimum unidirectional link delay and `te` the TE metric of the Application-Specific Link Attributes (RFC 8920, RFC 8919). A link without that attribute is pruned. Default `igp`.",
        ),
        Topic::OspfFlexAlgorithmPriority => (
            "Priority of this router's definition (0 to 255, default 128).",
            "The router with the highest priority wins; ties go to the highest router id or system id.",
        ),
        Topic::OspfFlexAlgorithmExclude => (
            "Admin groups (0 to 31) a link must not carry.",
            "Link admin groups come from `admin-groups` on the profile (RFC 7308 extended administrative group). Applied first.",
        ),
        Topic::OspfFlexAlgorithmIncludeAny => (
            "A link must carry at least one of these admin groups (0 to 31).",
            "Empty means no restriction.",
        ),
        Topic::OspfFlexAlgorithmIncludeAll => (
            "A link must carry all of these admin groups (0 to 31).",
            "Empty means no restriction.",
        ),
        Topic::OspfFlexAlgorithmAdvertise => (
            "Originate the definition of this algorithm (Router Information LSA, or TLV 242 in IS-IS).",
            "Without it this router only participates and uses the definition other routers advertise.",
        ),
        Topic::OspfPrefixSidFlex => (
            "A Prefix-SID of a flexible algorithm for this prefix, keyed by the algorithm.",
            "The algorithm must be configured under `flex-algorithm`. Index and flags as for the algorithm 0 SID; indexes are unique across all SIDs.",
        ),
        Topic::OspfFlexSidIndex => (
            "Index of the flexible-algorithm SID in the SRGB.",
            "Below the SRGB range and unique among all Prefix-SIDs of the instance.",
        ),
        Topic::OspfProfileAdminGroups => (
            "Administrative groups (0 to 31) of the links of this profile.",
            "Advertised as the extended administrative group (RFC 7308) in an Application-Specific Link Attributes sub-TLV (RFC 8920 in OSPF, RFC 8919 in IS-IS), for the flexible algorithm application. Needs segment routing on the instance.",
        ),
        Topic::OspfProfileTeMetric => (
            "Static TE metric of the links of this profile.",
            "Advertised in the flexible-algorithm ASLA; used by an algorithm with `metric-type te`. At most 16777215 in IS-IS.",
        ),
        Topic::OspfProfileDelay => (
            "Static minimum unidirectional link delay of the links of this profile, in microseconds (1 to 16777215).",
            "Advertised in the flexible-algorithm ASLA (RFC 7471, RFC 8570); used by an algorithm with `metric-type delay`.",
        ),
        Topic::IgpProfileSrlg => (
            "Shared risk link groups of the links of this profile (numbers).",
            "Links that fail together, for example in one duct. A TI-LFA repair for a protected link first tries a path that also avoids every local link with a common group, then the link alone. Local to this router: not advertised, and not used by the flexible algorithms.",
        ),
        Topic::OspfInstanceSpfThrottle => (
            "Tune the SPF back-off timers of this instance (RFC 8405).",
            "After an LSDB change the route computation waits `initial` milliseconds; while changes keep arriving it waits `short`, and once they outlast `time-to-learn` it waits `long`; `holddown` without a change returns to `initial`. Unset values keep the defaults (initial 50, short 200, long 5000, holddown 10000, time-to-learn 3000). Needs initial <= short <= long and a non-zero holddown. Applied without restarting any link.",
        ),
        Topic::OspfInstanceSpfThrottleInitial => (
            "Delay of the first SPF run after a quiet period, in milliseconds (default 50).",
            "Must not exceed `short`. `delete` restores the default.",
        ),
        Topic::OspfInstanceSpfThrottleShort => (
            "Delay of SPF runs while changes keep arriving, in milliseconds (default 200).",
            "Between `initial` and `long`. `delete` restores the default.",
        ),
        Topic::OspfInstanceSpfThrottleLong => (
            "Delay of SPF runs once the churn outlasts `time-to-learn`, in milliseconds (default 5000).",
            "At least `short`. `delete` restores the default.",
        ),
        Topic::OspfInstanceSpfThrottleHolddown => (
            "Time without a change that returns SPF to the initial delay, in milliseconds (default 10000).",
            "Must be above 0. `delete` restores the default.",
        ),
        Topic::OspfInstanceSpfThrottleTimeToLearn => (
            "How long the short delay lasts before the long one applies, in milliseconds (default 3000).",
            "`delete` restores the default.",
        ),
        Topic::OspfArea => (
            "Create an OSPF area in the transaction if it doesn't already exist.",
            concat!(
                "Adds a new area with the given dotted-quad area id to the named OSPF instance's \
             area list if none exists with that id yet; if one already exists, this is a \
             no-op. Does not itself set any fields on the area.",
                " ",
                "Delete an OSPF area from an instance.",
            ),
        ),
        Topic::OspfProfile => (
            "Create an OSPF profile in the transaction if it doesn't already exist.",
            concat!(
                "Adds a new profile with the given name to the named area's profile list if none \
             exists with that name yet; if one already exists, this is a no-op. Profile names \
             are unique across the whole config, not just within their owning area, checked \
             at commit time.",
                " ",
                "Delete an OSPF profile from an area.",
            ),
        ),
        Topic::OspfProfileHelloInterval => (
            "Set an OSPF profile's Hello interval.",
            concat!(
                "Sets the hello-interval field on a profile — how often nos-ospfd sends Hello \
             packets on any link using it. When both hello-interval and dead-interval are set, \
             dead-interval must be strictly greater than hello-interval — checked at commit \
             time, not when the edit is applied.",
                " ",
                "Clear an OSPF profile's Hello interval.",
            ),
        ),
        Topic::OspfProfileDeadInterval => (
            "Set an OSPF profile's router dead interval.",
            concat!(
                "Sets the dead-interval field on a profile — how long nos-ospfd waits without a \
             Hello from a neighbor before declaring it down. Must be strictly greater than \
             hello-interval whenever both are explicitly set — checked at commit time, not \
             when the edit is applied.",
                " ",
                "Clear an OSPF profile's router dead interval.",
            ),
        ),
        Topic::OspfProfileCost => (
            "Set an OSPF profile's interface cost.",
            concat!(
                "Sets the cost field on a profile — the RFC 2328 §16 metric this link advertises in \
             its Router-LSA and that SPF sums along a path (lower is preferred). 1-65535, \
             1 when unset.",
                " ",
                "Clear an OSPF profile's interface cost.",
            ),
        ),
        Topic::OspfProfilePriority => (
            "Set an OSPF profile's Router Priority.",
            concat!(
                "Sets the priority field on a profile — used by RFC 2328 §9.4 DR/BDR election on \
             a broadcast link (a priority of 0 makes a router ineligible to become DR/BDR); \
             sent on the wire, but functionally inert, on a point-to-point link.",
                " ",
                "Clear an OSPF profile's Router Priority.",
            ),
        ),
        Topic::OspfProfileMtu => (
            "Override the MTU OSPF believes this link has.",
            concat!(
                "Sets the mtu field on a profile — what this NOS advertises in the DBD packet's own \
             interface_mtu field and uses to size DBD pagination for every attach point using \
             this profile, independent of the interface's real kernel MTU (mirrors real OSPF \
             implementations' mtu-bytes-style override). Left unset, the attach point's real \
             interface MTU (queried from nos-interfaced) is used instead, falling back to 1500 \
             if unavailable.",
                " ",
                "Clear an OSPF profile's MTU override.",
            ),
        ),
        Topic::OspfProfileMtuIgnore => (
            "Enable or disable the DBD Interface MTU check.",
            "Sets mtu-ignore on a profile. By default (RFC 2328 §10.6) a Database Description \
             packet advertising an Interface MTU larger than this link's effective MTU is \
             dropped, which leaves the neighbor stuck in ExStart. With mtu-ignore set the \
             check is skipped and the adjacency forms regardless.",
        ),
        Topic::OspfProfileLls => (
            "Enable or disable RFC 5613 Link-Local Signaling.",
            "Sets lls on a profile. When on, Hello and Database Description packets carry the \
             RFC 5613 LLS block (an Extended Options and Flags TLV, plus a Cryptographic \
             Authentication TLV under cryptographic authentication) and the L-bit; a peer \
             without LLS ignores the block. The peer's LLS data is recorded and shown by show \
             ospf neighbor. Has no effect with extended-sequence-numbers (RFC 7474).",
        ),
        Topic::OspfProfileOobResync => (
            "Resynchronize the LSDB out of band (RFC 4811) now.",
            "Setting oob-resync on a profile (it takes effect on the change to on; turn it off \
             and on again to repeat) restarts the database exchange with every Full neighbor \
             on its links that announced the LR bit, while the adjacency stays advertised: \
             no Router-LSA change and no route flap. Needs lls on both routers. A resync that \
             has not reached Full within the dead interval falls back to the ordinary \
             resynchronization.",
        ),
        Topic::OspfProfileRestartSignalOnly => (
            "Signal a restart without a Grace-LSA (test fixture).",
            "Sets restart-signal-only on a profile. On a planned restart the router sends the \
             RFC 4812 restart-signal Hello but no Grace-LSA, so a helper's hold comes from the \
             signal alone. Needs lls.",
        ),
        Topic::OspfProfilePassive => (
            "Enable or disable passive mode on an OSPF profile.",
            "Sets passive on a profile. An attach point using a passive profile advertises its \
             subnet as a stub network in the Router-LSA but sends no Hello and forms no \
             adjacency. Cannot be combined with authentication, BFD or point-to-multipoint.",
        ),
        Topic::OspfProfileNetworkType => (
            "Set an OSPF profile's network type.",
            concat!(
                "Sets the network-type field on a profile to point-to-point, broadcast, point-to-multipoint (RFC 2328 §9.5, RFC 5340 §4.2) or hybrid (RFC 6845, \
             OSPFv3 on a broadcast domain only), \
             overriding the default that would otherwise be derived from each attach point's \
             own kind (a subinterface defaults to point-to-point, a broadcast domain defaults \
             to broadcast). Never validated against the attach point's actual kind — this NOS \
             allows forcing either behavior on either kind of attach point, matching real OSPF.",
                " ",
                "Clear an OSPF profile's network type override.",
            ),
        ),
        Topic::OspfProfileExtendedSequenceNumbers => (
            "Enable or disable RFC 7474 extended cryptographic sequence numbers.",
            "Sets extended-sequence-numbers on a profile. When enabled, every attach point using \
             this profile signs with authentication type 3: a 64-bit sequence number (a boot \
             count persisted by nos-ospfd in the high 32 bits, a per-packet counter in the low \
             32) and a digest bound to the sender's IP address, so a captured packet cannot be \
             replayed after a router restart. Requires crypto auth with hmac-sha keys only (not \
             md5), and both ends of a link must enable it — type 3 and type 2 packets are not \
             accepted by each other.",
        ),
        Topic::OspfProfileAuth => (
            "An OSPF profile's authentication: a simple password or crypto keys.",
            "Usually set with `simple-password` or `crypto-key`. `delete auth` unsets the auth field on a profile entirely, regardless of which mechanism \
             (simple password or crypto keys) was set, reverting to RFC 2328 AuType 0 (no \
             authentication).",
        ),
        Topic::OspfProfileSimplePassword => (
            "Set an OSPF profile's simple password, by admin key label.",
            "`simple-password <label>` puts the secret of the admin key `<label>` (`set admin key \
             <label> secret <value>`, up to 8 bytes) in an RFC 2328 Appendix D.2 plaintext \
             password on a profile's Hello/DBD/LSR/LSU/LSAck packets, replacing any crypto keys \
             that were set — the two mechanisms are mutually exclusive. The commit fails if the \
             label does not exist; the secret itself is never shown.",
        ),
        Topic::OspfProfileCryptoKey => (
            "Set (or replace) one of an OSPF profile's cryptographic auth keys.",
            concat!(
                "Adds one RFC 2328 Appendix D.3 / RFC 5709 cryptographic auth key to a profile, \
             identified by its key-id and algorithm (md5, hmac-sha1, hmac-sha256, hmac-sha384, \
             or hmac-sha512) — adding a key with a key-id that already exists replaces it in \
             place. If the profile's auth wasn't already crypto (unset, or a simple password), \
             this starts a fresh key list containing just this key. Exactly one key across the \
             whole list must be marked current, for the profile to validate at commit time — \
             see set-ospf-profile-crypto-current-key. `crypto-key <key-id> <algorithm> <label>` \
             takes the secret (1 to 80 bytes) from the admin key `<label>`; the commit fails if \
             it does not exist.",
                " ",
                "Remove one of an OSPF profile's cryptographic auth keys by key-id.",
                " ",
                "Mark one of an OSPF profile's cryptographic auth keys as current.",
            ),
        ),
        Topic::Ospfv3Instance => (
            "Create or delete an OSPFv3 instance.",
            "An OSPFv3 (RFC 5340) routing process; nos-watchdogd runs one nos-ospfv3d per instance. `edit` creates it if missing and navigates into it; `delete` removes it with its areas and profiles.",
        ),
        Topic::Ospfv3InstanceRouterId => (
            "Set an OSPFv3 instance's router-id.",
            "The dotted-quad identifier this OSPFv3 instance uses in its Hellos and LSAs; it must be unique across the OSPFv3 domain.",
        ),
        Topic::Ospfv3InstanceExtendedLsa => (
            "Originate RFC 8362 extended LSAs (Full mode).",
            "Makes the instance originate and use the RFC 8362 E-Router/E-Link/E-Intra-Area-Prefix LSAs instead of the legacy formats. Every router in the area must agree. `delete` returns to legacy LSAs.",
        ),
        Topic::Ospfv3InstanceExtendedLsaSparse => (
            "Use RFC 8362 Sparse mode (legacy LSAs plus extended LSAs from neighbors).",
            "Makes the instance originate the legacy RFC 5340 LSAs, which carry topology and prefixes, so full-mode and legacy-only routers in the same area interoperate, and merge any extended LSAs of neighbors into SPF. Exclusive with extended-lsa. `delete` turns it off.",
        ),
        Topic::Ospfv3InstanceGracefulRestart => (
            "Announce an RFC 5187 graceful restart before a planned shutdown.",
            "On a planned shutdown the instance sends a Grace-LSA to every Full neighbor, which then keeps the adjacency and this router's routes for this many seconds (1-1800) while it restarts. `delete` turns it off. Helping a restarting neighbor needs no config.",
        ),
        Topic::Ospfv3InstanceGracefulRestartHelperMaxGracePeriod => (
            "Cap the grace period this router grants a restarting neighbor (RFC 5187 helper).",
            "A neighbor's Grace-LSA is honoured for its remaining grace period (grace period minus the LSA's age) but never longer than this many seconds (1-3600, default 1800). Helping also ends at once when another router's topology LSA changes (strict LSA checking). `delete` restores the default.",
        ),
        Topic::Ospfv3InstanceMaxMetricOnStartup => (
            "Advertise this router as a stub router for a while after it starts (RFC 6987).",
            "For this many seconds (5-86400) after nos-ospfv3d starts, every transit and point-to-point link in this router's Router-LSA costs 65535, so traffic avoids the router while its routes converge; its own prefixes stay reachable at their normal cost. Takes effect on the next start. Skipped after a graceful restart, whose helpers keep the old topology. `delete` turns it off, and ends a period that is still running.",
        ),
        Topic::Ospfv3InstanceMaxMetricOnShutdown => (
            "Advertise this router as a stub router before it stops (RFC 6987).",
            "When nos-ospfv3d stops (not a graceful restart), it first advertises every transit and point-to-point link at cost 65535 and holds that for this many seconds (1-3) before exiting, so traffic moves away before the router disappears. Skipped when its Router-LSA changed in the last 5 seconds. `delete` turns it off.",
        ),
        Topic::Ospfv3InstanceMaxMetricAdministrative => (
            "Advertise this router as a stub router until removed (RFC 6987).",
            "Every transit and point-to-point link in this router's Router-LSA costs 65535 while set, so traffic avoids the router whenever another path exists, for draining it before maintenance. Its own prefixes stay reachable, and neighbors stop using it as a loop-free alternate. `delete` turns it off.",
        ),
        Topic::Ospfv3Area => (
            "Create or delete an OSPFv3 area.",
            "An area of an OSPFv3 instance, identified by a dotted-quad area-id. `edit` creates it if missing and navigates into it; `delete` removes it with its profiles.",
        ),
        Topic::Ospfv3Profile => (
            "Create or delete an OSPFv3 profile.",
            "A named set of OSPFv3 link settings (timers, cost, priority, network-type, mtu, authentication) that interfaces join with `ospfv3 <profile>`. Profile names are unique across every instance and area.",
        ),
        Topic::Ospfv3ProfileAuth => (
            "An OSPFv3 profile's RFC 7166 authentication-trailer keys.",
            "Set with `crypto-key`. `delete auth` removes every RFC 7166 authentication-trailer key from the profile, so its packets are sent and accepted without a trailer.",
        ),
        Topic::Ospfv3ProfileCryptoKey => (
            "Add, remove or select an RFC 7166 authentication-trailer key.",
            "`crypto-key <sa-id> <algorithm> <label>` adds or replaces a key (SA ID 1-65535, an HMAC-SHA algorithm; md5 is not allowed) whose secret is the admin key `<label>`; `crypto-key <sa-id> current` makes it the key that signs outgoing packets; `delete crypto-key <sa-id>` removes it.",
        ),
        Topic::Ospfv3ProfileInstanceId => (
            "Set an OSPFv3 profile's instance id.",
            "The RFC 5340 Instance ID (0-31) this profile's links put in every packet header; packets carrying another Instance ID are dropped, so both ends of a link must agree. `delete instance-id` resets it to 0.",
        ),
        Topic::PolicyDefinition => (
            "Create or delete a routing policy.",
            "A named RPL script that BGP peer-groups and redistribution rules reference as their import, export or redistribution policy. `edit` creates it (empty) if missing and navigates into it, where its source is edited; `delete` removes it.",
        ),
        Topic::PolicyDefinitionSource => (
            "Set a routing policy's RPL source.",
            "The whole RPL script, compiled at commit time: a script that doesn't compile, or doesn't end every path with accept or reject, is refused. `call <policy>` runs another stored policy inline; its accept returns here, its reject rejects the route.",
        ),
        Topic::CommunityAlias => (
            "Create or delete a community alias.",
            "A name for one BGP community literal that routing policies can use in place of the literal. `edit` creates it if missing; `delete` removes it.",
        ),
        Topic::CommunityAliasValue => (
            "Set the community a community alias stands for.",
            "A standard (AA:NN), extended (type:subtype:value) or large (ga:ld1:ld2) community literal.",
        ),
        Topic::CommunityGroup => (
            "Create or delete a community group.",
            "A named set of community aliases and/or literals: a policy's `.contains(group)` matches if any member matches, and `.add`/`.remove` apply to every member. `edit` creates it if missing; `delete` removes it.",
        ),
        Topic::CommunityGroupMember => (
            "Add or remove a member of a community group.",
            "A member is a community alias name or a community literal.",
        ),
        Topic::PrefixList => (
            "Create or delete a prefix list.",
            "A named set of prefix entries a policy matches with `this.prefix in <name>`. `edit` creates it if missing; `delete` removes it.",
        ),
        Topic::PrefixListEntry => (
            "Add or remove a prefix-list entry.",
            "A bare CIDR matches that exact prefix only. `range <min> <max>` matches any prefix inside the CIDR whose length is within [min, max]; `orlonger` is the CIDR's own length up to the maximum, and `upto <max>` its own length up to <max>.",
        ),
        Topic::AsPathList => (
            "Create or delete an AS-path list.",
            "A named set of AS-path regular expressions a policy matches with `this.bgp.as_path in <name>`: the route matches if any pattern does. `edit` creates it if missing; `delete` removes it.",
        ),
        Topic::AsPathListPattern => (
            "Add or remove an AS-path list pattern.",
            "A regular expression matched against the AS path rendered as space-separated ASNs, where `_` matches the start, the end, or a space.",
        ),
        Topic::BgpPeerGroupMaximumPrefix => (
            "Limit how many prefixes a peer-group's peers may send, per address family.",
            "Takes an address family (`ipv4`, `ipv6`, `l2vpn-evpn`, `vpnv4`, `vpnv6`) then `limit <n>` and optionally \
             `warning-only` and `restart-interval <s>` (RFC 4486). Prefixes are counted per peer \
             after the import policy. Over the limit the session is closed with Cease/Maximum \
             Number of Prefixes Reached and the peer stays down until `clear bgp <instance> <peer>`, \
             a shutdown and un-shutdown, or the restart interval elapses. The family must be one \
             the peer-group negotiates. Changing it restarts the peer-group's sessions. \
             `delete maximum-prefix <family>` removes that family's limit.",
        ),
        Topic::BgpPeerGroupMaximumPrefixLimit => (
            "Set the most prefixes a peer may send in this address family.",
            "One more accepted prefix than this trips the limit. 0 means explicitly uncapped: nothing is enforced, and the commit warning for an eBGP peer-group without a limit is silenced.",
        ),
        Topic::BgpPeerGroupMaximumPrefixWarningOnly => (
            "Only log when the maximum-prefix limit is exceeded.",
            "Logs a warning each time a peer crosses the limit instead of closing the session.",
        ),
        Topic::BgpPeerGroupMaximumPrefixRestartInterval => (
            "Retry a peer held down by its maximum-prefix limit after this many seconds.",
            "0 (the default) keeps the peer down until `clear bgp <instance> <peer>` or a \
             shutdown and un-shutdown.",
        ),
        Topic::BgpInstanceGracefulRestart => (
            "Tune or turn off a BGP instance's graceful restart (RFC 4724, RFC 8538).",
            "On by default. A peer that advertises graceful restart keeps its routes in use \
             across a session reset: they are marked stale until it comes back within \
             restart-time (default 120s, also what we advertise) and sends End-of-RIB, or \
             stale-time (default 180s) passes after it returns. selection-deferral-time (default \
             360s) bounds how long a restarting instance waits for its peers' End-of-RIB. \
             `disable` turns it off: no capability is advertised and nothing is kept. \
             long-lived-stale-time (RFC 9494, unset = off) keeps a peer's routes that long more, \
             as least-preferred `LLGR_STALE` routes, once restart-time ran out; routes tagged \
             `NO_LLGR` go at that point. llgr-partial-deployment (needs long-lived-stale-time) \
             sends such a route to an iBGP peer without LLGR with `NO_EXPORT` and LOCAL_PREF 0 \
             instead of withdrawing it. Changing it restarts the instance's sessions.",
        ),
        Topic::BgpInstanceConfederation => (
            "Make a BGP instance a member of an RFC 5065 confederation.",
            "Takes `identifier <asn>` and `peer <asn>` (repeatable). With an identifier, the \
             instance's asn is its member AS: peers whose remote-as is a confederation peer are \
             confederation-external (AS_CONFED_SEQUENCE prepended, next hop, MED and LOCAL_PREF \
             kept as for iBGP), and peers outside the confederation see only the identifier, in \
             their OPEN and in AS_PATH. Changing it restarts the instance's sessions.",
        ),
        Topic::BgpInstanceConfederationIdentifier => (
            "Set the AS a confederation shows to peers outside it.",
            concat!(
                "A valid asn (1..=4294967294), different from the instance's own asn (its member \
             AS). Setting it is what makes the instance a confederation member.",
                " ",
                "Leave the confederation; the instance's asn is its AS to everyone again.",
            ),
        ),
        Topic::BgpInstanceConfederationPeer => (
            "Add another member AS of the confederation.",
            concat!(
                "A peer-group whose remote-as is listed here is confederation-external rather than \
             external. Must differ from the instance's asn and from the confederation identifier.",
                " ",
                "Remove a member AS from the confederation's peer list.",
            ),
        ),
        Topic::BgpInstanceBmpStation => (
            "Export this instance's BGP monitoring data to a BMP station (RFC 7854).",
            concat!(
                "`bmp-station <name>`, then `address <ip>` and `port <n>` on it (both required): the \
             instance's nos-bgpd dials the station inside the instance's VRF and sends \
             Initiation, a Peer Up per Established peer, Route Monitoring (see `monitor`), \
             Statistics Reports (see `statistics-interval`), Peer Down and Termination.",
                " ",
                "Stop exporting to this BMP station.",
            ),
        ),
        Topic::BgpInstanceBmpStationAddress => (
            "Set the BMP station's address.",
            "The collector: an IPv4 or IPv6 address, or a DNS name (a name needs a `dns server`); reached inside the instance's VRF.",
        ),
        Topic::BgpInstanceBmpStationPort => (
            "Set the BMP station's TCP port.",
            "Mandatory and non-zero: BMP has no default port, so the commit is refused without it.",
        ),
        Topic::BgpInstanceRpkiCache => (
            "Take RPKI origin validation data from an RPKI-to-Router cache.",
            concat!(
                "`rpki-cache <address>`, then `port <n>` / `preference <n>` on it: the instance's nos-bgpd \
             connects to the cache over RTR version 2 (falling back to 1, then 0) inside the \
             instance's VRF, and validates every received route's origin AS against the VRPs it \
             serves (RFC 6811). Only one cache is used at a time: the lowest preference that \
             answers. Validation changes nothing by itself: an import policy reads \
             `this.bgp.validation_state` (`rpki.valid`, `rpki.invalid`, `rpki.not_found`). A \
             version 2 cache also serves the ASPA records behind `this.bgp.aspa_state` and \
             `aspa-reject-invalid`.",
                " ",
                "Stop using this RPKI cache.",
            ),
        ),
        Topic::BgpInstanceRpkiCachePort => (
            "Set the RPKI cache's TCP port.",
            "Defaults to 323, the IANA rpki-rtr port, or to 324 (rpki-rtr-tls) with `tls`.",
        ),
        Topic::BgpInstanceRpkiCachePreference => (
            "Set the RPKI cache's preference.",
            "Lower is preferred (RFC 8210 §10); defaults to 0. A cache is used only while every \
             more preferred one is unreachable.",
        ),
        Topic::BgpInstanceRpkiCacheAuth => (
            "The RPKI cache's RTR session authentication: an MD5 password or TCP-AO keys.",
            "Usually set with `md5-password` or `ao-key`; the cache must be configured with the \
             same key. `delete auth` reverts the session to no transport authentication. \
             Protects the integrity of the RTR session (RFC 8210 §9), not the confidentiality \
             of the VRPs.",
        ),
        Topic::BgpInstanceRpkiCacheMd5Password => (
            "Set the RPKI cache's TCP MD5 password, by admin key label.",
            "`md5-password <label>` signs the RTR session (RFC 2385) with the secret (1 to 80 \
             bytes) of the admin key `<label>`, replacing any TCP-AO keys: the two are \
             mutually exclusive.",
        ),
        Topic::BgpInstanceRpkiCacheAoKey => (
            "Set (or replace) one of the RPKI cache's TCP-AO keys.",
            "Adds one RFC 5925 TCP-AO key to the RTR session, identified by its send-id; same \
             key rules as a peer-group's `ao-key` (exactly one current key, unique ids); the \
             master key is the secret of the admin key `<label>`.",
        ),
        Topic::BgpInstanceRpkiCacheTls => (
            "Reach the RPKI cache over TLS and check its certificate.",
            "Post-quantum TLS 1.3 only (X25519MLKEM768), default port 324. Set exactly one of \
             `trust-anchor` (with `server-name`) and `fingerprint`. Exclusive with `md5-password` \
             and `ao-key`. nos presents no client certificate. `delete` goes back to plain TCP.",
        ),
        Topic::BgpInstanceRpkiCacheTlsTrustAnchor => (
            "Trust the RPKI cache's certificate through a CA.",
            "PEM CA certificate(s) the cache's certificate must chain to. `server-name` is \
             mandatory with it. Exclusive with `fingerprint`.",
        ),
        Topic::BgpInstanceRpkiCacheTlsFingerprint => (
            "Trust one RPKI cache certificate by its SHA-256 fingerprint.",
            "`SHA-256:` followed by 32 colon-separated hex octets, the hash of the cache's own \
             certificate. Exclusive with `trust-anchor`.",
        ),
        Topic::BgpInstanceRpkiCacheTlsServerName => (
            "Set the DNS name the RPKI cache's certificate must carry.",
            "Checked against the certificate's subjectAltName. Mandatory with `trust-anchor`, \
             not checked with `fingerprint`.",
        ),
        Topic::BgpPeerGroupAspaRejectInvalid => (
            "Never use the routes of these peers that are ASPA Invalid.",
            "An IPv4 or IPv6 unicast route whose AS path is a proven route leak or forged path \
             (`show bgp routes`: aspa invalid) stays in the table but is not selected and not \
             sent on. It comes back by itself when the ASPA data changes. Needs a `role` and an \
             RPKI cache that speaks RTR version 2. Off by default, applied without a session \
             reset.",
        ),
        Topic::BgpInstanceLinkStateSource => (
            "Export the topology of an IGP instance as BGP-LS (RFC 9552).",
            concat!(
                "`link-state-source <name>`, then `protocol <isis|ospf|ospfv3>`, `igp-instance <name>` \
             and `instance-id <n>` on it: nos-bgpd takes the nodes, links and prefixes of that IGP \
             instance and sends them to every peer-group with the `link-state` family. The data \
             shows the whole network: send it to trusted peers only, best on a session of its own.",
                " ",
                "Stop exporting this IGP instance; its objects are withdrawn at once.",
            ),
        ),
        Topic::BgpInstanceLinkStateSourceProtocol => (
            "Set the protocol of the exported IGP instance.",
            "`isis` (default, both levels), `ospf` (OSPFv2) or `ospfv3`.",
        ),
        Topic::BgpInstanceLinkStateSourceInstance => (
            "Set the name of the exported IGP instance.",
            "It must exist, and cannot be deleted while a source names it. It may belong to \
             another routing table than the BGP instance.",
        ),
        Topic::BgpInstanceLinkStateSourceInstanceId => (
            "Set the BGP-LS identifier of the IGP domain.",
            "0 to 18446744073709551615, default 0. Use the same value on every router that \
             exports the same IGP domain, and different values for two domains: nos cannot see a \
             wrong value on another router.",
        ),
        Topic::BgpInstanceLinkStateAs => (
            "Set the AS number in the BGP-LS node descriptors.",
            "Default: the instance's asn. Every router that exports the same IGP domain must use \
             the same number.",
        ),
        Topic::BgpPeerGroupLinkStateReceive => (
            "Store the BGP-LS objects these peers send.",
            "Off by default: BGP-LS received from the peers is dropped. Set it on a route \
             reflector for its producers. Needs the `link-state` family; limit the number of \
             objects with `maximum-prefix link-state`. A change restarts the sessions of the \
             peer-group.",
        ),
        Topic::BgpPeerGroupVpnNextHopSelf => (
            "Send VPN routes to these peers with this router as the next hop.",
            "Off by default: the received next hop and label go out unchanged. On, this router \
             gives each (next hop, label) a label of its own and swaps it (RFC 4364 option B, or \
             next-hop-self on a reflector). Needs the vpnv4 or vpnv6 family. A route with an SRv6 \
             SID is not sent. A change restarts the sessions of the peer-group.",
        ),
        Topic::BgpPeerGroupSiteOfOrigin => (
            "Set the Site of Origin of the site these peers are at.",
            "Written asn:nn or a.b.c.d:nn (RFC 4364 section 7). Attached to every route the peers \
             send, in place of the one of the routing table; a route that carries it is never sent \
             to them. Use one peer-group for each CE site. A change restarts the sessions of the \
             peer-group.",
        ),
        Topic::BgpInstanceAggregate => (
            "Originate an aggregate route covering more specific BGP routes.",
            concat!(
                "`aggregate-address <prefix>`: while at least one more specific route is in the \
             instance's Loc-RIB, nos-bgpd originates the prefix itself (RFC 4271 §9.2.2.2) with \
             the worst ORIGIN of its contributors, an AGGREGATOR of this instance's asn and \
             router-id, and ATOMIC_AGGREGATE when contributors' AS paths are dropped. It's \
             withdrawn when the last contributor goes. No discard route is installed in the \
             kernel.",
                " ",
                "Stop originating this aggregate.",
            ),
        ),
        Topic::BgpInstanceAggregateAsSet => (
            "Keep the contributors' AS numbers in the aggregate's AS_PATH.",
            "The path becomes the contributors' common leading AS_SEQUENCE followed by one AS_SET \
             of every other ASN (RFC 4271 Appendix F.6), instead of an empty path with \
             ATOMIC_AGGREGATE. A peer whose ASN is in the set rejects the aggregate as a loop.",
        ),
        Topic::BgpInstanceAggregateSummaryOnly => (
            "Advertise only the aggregate, not its more specific routes.",
            "While the aggregate is active, every route it covers is withdrawn from (or never \
             sent to) every peer. They're still installed in the kernel.",
        ),
        Topic::OspfAreaType => (
            "Make an OSPF area a stub, totally-stubby or not-so-stubby area.",
            concat!(
                "Sets area-type to normal, stub, totally-stubby, nssa or nssa-no-summary (RFC \
             2328 §3.6, RFC 3101). A stub area carries no AS-external LSAs and its Hellos have \
             the E-bit clear; an area border router sends a default summary route into it \
             instead. A totally-stubby area gets only that default, no other summary. An NSSA \
             also carries no AS-external LSA, but a router in it may still redistribute: its \
             routes travel as Type-7 LSAs, which one area border router translates into \
             AS-external LSAs for the rest of the network. nssa-no-summary is an NSSA that \
             gets only a default summary. Every router on the area's links must agree, or they \
             won't form adjacencies — changing it restarts the area's links. The backbone \
             (0.0.0.0) can't be any of them.",
                " ",
                "Reset the area to normal.",
            ),
        ),
        Topic::OspfAreaStubDefaultCost => (
            "Set the cost of the default route an ABR sends into this stub area.",
            concat!(
                "Sets stub-default-cost (1-65535) — the metric of the 0.0.0.0/0 default this \
             router originates into the area when it is an area border router. Only allowed \
             on a stub area or an NSSA.",
                " ",
                "Clear it, back to 1.",
            ),
        ),
        Topic::OspfAreaRange => (
            "Summarize this area's prefixes into one range (RFC 2328 §3.5).",
            concat!(
                "Adds an address range to the area. As an area border router, every prefix of \
             this area that falls inside the range is no longer summarized on its own into the \
             other areas: the range itself is, as one summary whose metric is the largest \
             covered cost, and a discard route for it is installed locally. With \
             not-advertise, the covered prefixes are hidden from the other areas entirely.",
                " ",
                "Remove an address range.",
            ),
        ),
        Topic::OspfAreaVirtualLink => (
            "Join the backbone across this area with an OSPF virtual link (RFC 2328 §15).",
            concat!(
                "Adds a virtual link whose transit area is this one, to the area border router \
             with the given router id, which must also be attached to the backbone. Not \
             allowed on the backbone, a stub area or an NSSA. The backbone adjacency comes up \
             while that router is reachable inside this area, at that path's cost.",
                " ",
                "Remove a virtual link.",
            ),
        ),
        Topic::OspfVirtualLinkHelloInterval => (
            "Set a virtual link's Hello interval, in seconds.",
            concat!("Sets the Hello interval (default 10).", " ", "Back to the default."),
        ),
        Topic::OspfVirtualLinkDeadInterval => (
            "Set a virtual link's dead interval, in seconds.",
            concat!(
                "Sets the dead interval (default 40); it must exceed the Hello interval when both are set.",
                " ",
                "Back to the default.",
            ),
        ),
        Topic::OspfVirtualLinkAuth => (
            "A virtual link's authentication: a simple password or crypto keys.",
            "Usually set with `simple-password` or `crypto-key`. `delete auth` removes it, back to \
             AuType 0 (no authentication).",
        ),
        Topic::OspfVirtualLinkSimplePassword => (
            "Set a virtual link's simple password, by admin key label.",
            "`simple-password <label>` sets one RFC 2328 Appendix D.2 plaintext password (up to \
             8 bytes) from the secret of the admin key `<label>`, replacing any crypto keys.",
        ),
        Topic::OspfVirtualLinkCryptoKey => (
            "Set (or replace) one of a virtual link's cryptographic auth keys.",
            concat!(
                "Adds one RFC 2328 Appendix D.3 / RFC 5709 key, by key-id and algorithm, \
             replacing a key with the same id; `<label>` names the admin key holding the secret; \
             exactly one key must be current to validate.",
                " ",
                "Remove one of a virtual link's cryptographic auth keys by key-id.",
                " ",
                "Mark one of a virtual link's cryptographic auth keys as current.",
            ),
        ),
        Topic::OspfAreaNssaTranslateAlways => (
            "Always translate this NSSA's Type-7 routes, as its area border router.",
            concat!(
                "Sets nssa-translate-always: this router translates the NSSA's Type-7 LSAs into \
             AS-external LSAs whenever it is one of the area's border routers, instead of only \
             when elected translator (the border router with the highest router id, RFC 3101 \
             §3.1). Only allowed on an NSSA.",
                " ",
                "Go back to translating only when elected.",
            ),
        ),
        Topic::OspfAreaNssaDefaultOriginate => (
            "Send a default route into this NSSA, as its area border router.",
            concat!(
                "Sets nssa-default-originate: as one of the NSSA's border routers, this router \
             originates a 0.0.0.0/0 Type-7 LSA into it (RFC 3101 §2.7), at stub-default-cost. \
             It is never translated out of the area. Only allowed on an NSSA.",
                " ",
                "Stop originating it.",
            ),
        ),
        Topic::OspfAreaNssaTranslatorHoldDown => (
            "Delay a new NSSA translator election win before translating.",
            concat!(
                "Sets nssa-translator-hold-down (0-300 seconds, default 5): a border router \
             that newly wins the NSSA translator election waits this long, still winning, \
             before it turns Type-7s into Type-5s. This avoids a short win that is lost as \
             soon as the other border router's Router-LSA arrives. The wait also holds while an NSSA link is still forming adjacencies or waiting for its DR election, or a Full neighbor is not yet reachable. 0 translates at once; \
             nssa-translate-always skips the wait. Only allowed on an NSSA.",
                " ",
                "Go back to 5 seconds.",
            ),
        ),
        Topic::OspfAreaRangeAdvertise => (
            "Hide every prefix an OSPF area range covers from the other areas.",
            concat!(
                "Sets not-advertise on a range: nothing it covers is summarized into the other \
             areas, and no discard route is installed for it.",
                " ",
                "Advertise the range again, as one summary.",
            ),
        ),
        Topic::BgpClearPeer => (
            "Reset one BGP peer's session.",
            "Releases a peer held down by its maximum-prefix limit so it can reconnect. A peer \
             with an established session is closed with Cease/Administrative Reset (RFC 4486) \
             and reconnects. Changes no configuration.",
        ),
        Topic::BgpPeerGroupAnnounceRpkiState => (
            "Exchange RPKI origin validation state with a peer-group's iBGP peers (RFC 8097).",
            concat!(
                "Every route advertised to these peers carries its validation state (valid, \
             not-found, invalid) as a non-transitive extended community, and a route received \
             from them takes its state from that community while this instance has no RPKI \
             data of its own (no rpki-cache, none synced yet, or expired). Requires an iBGP \
             peer-group, checked at commit time. Changing it restarts the peer-group's sessions.",
                " ",
                "Stop exchanging RPKI validation state with the peer-group's peers.",
            ),
        ),
        Topic::BgpPeerGroupSoftReconfigurationInbound => (
            "Keep the peer-group's received routes so import-policy changes apply without a reset.",
            concat!(
                "Every route received from these peers is kept as received, before import policy. \
             A change to the import policy is then re-evaluated locally against the kept routes: \
             no session reset, no Route Refresh. `clear ... soft-in` also re-evaluates locally. \
             Enabling it on an established session asks the peer for a Route Refresh when it \
             supports one and otherwise restarts the session. Costs roughly one extra copy of \
             each peer's received routes. IPv4/IPv6 unicast only.",
                " ",
                "Stop keeping received routes and free the memory; the session is not reset.",
            ),
        ),
        Topic::BgpPeerGroupGracefulShutdown => (
            "Drain traffic from this router before maintenance (RFC 8326).",
            concat!(
                "Every route advertised to the peer-group's eBGP peers, in unicast, VPN and EVPN \
             families, gets the GRACEFUL_SHUTDOWN community (65535:0), and routes received from \
             them are tagged too and demoted to LOCAL_PREF 0, so both directions move to \
             another path. Enable it, wait for convergence, then `shutdown`. eBGP peer-groups \
             only, checked at commit time. Applied live: no session reset. Unicast and VPN \
             routes already received are re-learned through a Route Refresh. A policy can strip \
             or override the community on unicast and VPN; EVPN has no export policy and is \
             always tagged. Flowspec is not tagged.",
                " ",
                "Stop tagging and demoting.",
            ),
        ),
        Topic::BgpPeerGroupGracefulShutdownReceiveDisabled => (
            "Ignore the GRACEFUL_SHUTDOWN community (65535:0) received from the peer-group's peers.",
            concat!(
                "By default (RFC 8326 section 4.1) a route received from an eBGP peer carrying \
             65535:0 gets LOCAL_PREF 0 before import policy, which can still override it. This \
             turns that off for the peer-group. iBGP peers are never affected. Applied live: no \
             session reset; routes already received are re-learned through a Route Refresh.",
                " ",
                "Honour the community again.",
            ),
        ),
        Topic::BgpPeerGroupBlackhole => (
            "Honour the RFC 7999 BLACKHOLE community (65535:666) from this peer-group, within a prefix-list.",
            concat!(
                "WARNING: the route still goes through the import policy, and the default is \
             deny-all, so the policy must accept it (for example `this.bgp.communities` contains \
             65535:666 and `this.prefix in <list>`) or nothing happens. A unicast route carrying \
             65535:666 whose prefix matches the prefix-list is tagged NO_EXPORT and, when best, \
             installed as a discard route by the RIB; the prefix-list uses the normal `range` \
             rules, so write `10.0.0.0/8 upto 32` to cover host routes. Any other route stays \
             ordinary. RPKI state does not block it. eBGP peer-groups only, and the prefix-list \
             must exist, both checked at commit time.",
                " ",
                "Stop honouring the community; discard routes are removed.",
            ),
        ),
        Topic::BfdProfile => (
            "Create or delete a BFD profile.",
            "A named set of BFD (RFC 5880) session parameters. BGP peer-groups, OSPF and OSPFv3 profiles and static routes reference it with `bfd <name>`. `edit` creates it with defaults (300 ms intervals, multiplier 3, minimum TTL 254) if missing; `delete` removes it, and the commit is refused while anything still references it.",
        ),
        Topic::BfdProfileMinTx => (
            "Set the desired minimum transmit interval.",
            "Milliseconds between BFD control packets, 10 to 4294967. The interval actually used is the larger of this and the peer's required minimum receive interval.",
        ),
        Topic::BfdProfileMinRx => (
            "Set the required minimum receive interval.",
            "The fastest rate, in milliseconds (10 to 4294967), at which this system accepts BFD control packets from the peer.",
        ),
        Topic::BfdProfileDetectMultiplier => (
            "Set the detection multiplier.",
            "How many consecutive control packets may be missed before the session is declared down, at least 1.",
        ),
        Topic::BfdProfilePassive => (
            "Make the BFD role passive.",
            "A passive system waits for the peer's first control packet instead of starting the session itself (RFC 5880 section 6.1). `delete passive` returns to active.",
        ),
        Topic::BfdProfileMinimumTtl => (
            "Set the minimum accepted TTL.",
            "Multihop BFD packets with an IP TTL or hop limit below this value are dropped. It wins over `max-hops`. Unset: `max-hops` decides, and without it any TTL is accepted. Single-hop sessions always require 255 (RFC 5881 section 5).",
        ),
        Topic::BfdProfileMaxHops => (
            "Set how many hops away a multihop peer may be.",
            "GTSM (RFC 5082) for multihop BFD: packets are accepted when their TTL is at least 256 minus this value, 1 to 254. `max-hops 2` accepts a peer up to two router hops away (TTL 254 and 255). `minimum-ttl`, when set, wins. Unset with no `minimum-ttl`: any TTL is accepted. Single-hop sessions are unaffected.",
        ),
        Topic::BfdProfileShutdown => (
            "Administratively shut down the profile's sessions.",
            "Sessions using this profile stay in AdminDown. `delete shutdown` re-enables them.",
        ),
        Topic::BfdProfileAuth => (
            "Set BFD authentication.",
            "Key id, method (simple-password, keyed-md5, meticulous-md5, keyed-sha1, meticulous-sha1) and the label of an admin key holding the secret (`set admin key <label> secret <value>`). Secret length limits follow RFC 5880: 1 to 16 bytes for a password or an MD5 key, 1 to 20 for a SHA1 key. Unset means no authentication.",
        ),
        Topic::BfdProfileEchoMode => (
            "Set the BFD Echo function mode.",
            "`affiliated` runs the Echo function (RFC 5880 section 6.4) next to the Control session once both ends are Up and the peer accepts echo: this system sends packets addressed to itself, the peer forwards them back, and the session goes down (diagnostic echo-function-failed) when they stop returning. Control packets then slow to one per second. Single-hop sessions only; the peer must forward IP. `unaffiliated` (RFC 9747) is the whole session for a peer that runs no BFD: Control packets are looped back through the peer's forwarding (TTL 255 out, 254 back), the session reaches up when they return and goes down (echo-function-failed) after echo-interval times the detect multiplier without one; min-rx-interval, passive and auth are ignored, and the peer must forward IP without strict uRPF. `disabled` (default) advertises that echo cannot be looped.",
        ),
        Topic::BfdProfileEchoInterval => (
            "Set the BFD Echo interval.",
            "Milliseconds between Echo packets, 10 to 4294967, and the Required Min Echo RX Interval advertised to the peer. The interval used is the larger of this and the peer's advertised value; the session goes down after that interval times the detect multiplier without a returned packet.",
        ),
        Topic::BfdProfilePaddedPduSize => (
            "Pad BFD Control packets to a size.",
            "RFC 9764: the UDP payload of every Control packet is padded with zeros to this many bytes, 24 to 9000, to test that the path carries packets that large (a path MTU, not the link MTU). The packet is never smaller than a bare Control packet. Set it on both ends to test both directions; a peer that cannot receive such packets drops them and the session goes down by detection time. Packets that do not fit are sent with the don't-fragment bit, so the session also goes down when the path cannot carry them. Unset sends the bare packet.",
        ),
        Topic::BfdProfileMode => (
            "Choose classical or Seamless BFD.",
            "`async` (default) is the RFC 5880 handshake with a BFD peer. `sbfd` is the RFC 7880 S-BFD initiator: it probes a reflector on UDP 7784 that keeps no state for it, and the session is up while the reflector answers (Down/Up only). The peer needs `sbfd reflector discriminator` for the value in `sbfd-remote-discriminator`. Not combinable with `echo-mode`, `padded-pdu-size` or `demand`; S-BFD takes `auth`.",
        ),
        Topic::BfdProfileSbfdRemoteDiscriminator => (
            "Set the S-BFD discriminator to probe.",
            "For `mode sbfd`: the reflector's S-BFD discriminator, written as an IPv4 address (its 32 bits). Unset uses the session peer's own IPv4 address, so a reflector configured with its own address needs nothing here. An IPv6 peer needs it.",
        ),
        Topic::BfdProfileDemand => (
            "Ask the peer for BFD Demand mode.",
            "RFC 5880 section 6.6: once the session is Up, this system asks the peer to stop sending periodic Control packets; the peer polls only when it needs to verify the path. Not combinable with `mode sbfd` or `echo-mode`. The peer's own Demand request is always honoured, whatever this says. Off (default) keeps Asynchronous mode. Not valid on a profile used by a port aggregate (RFC 7130 uses Asynchronous mode only).",
        ),
        Topic::PortAggregateEsiAuto => (
            "Derive a port aggregate's Ethernet Segment Identifier from its LACP partner.",
            "Turns on `esi-auto` for the named `lacp`-mode aggregate: nos-lacpd builds a Type-1 \
             ESI (RFC 7432 section 5) from the partner's LACP system id and operational key, so \
             every PE the customer device is dual-homed to derives the same value with no `esi` \
             to configure. Shown as `derived-esi` in `show port-aggregate`; it is withdrawn 30 \
             seconds after the partner is lost. Exclusive with `esi`; needs `lacp` mode and a \
             switching profile. `delete` turns it off.",
        ),
        Topic::Aaa => (
            "Configure login backends.",
            "Where `nos-watchdogd` checks a password: the local users, RADIUS servers (RFC 2865, over UDP), or both in `login-order`. A RADIUS user with no local entry is logged in as a transient user whose role comes from the reply (`role-attribute`); a local user keeps its configured role. RADIUS secrets are shared secrets: MD5 is the protocol's own primitive, so use RADIUS only over networks you trust.",
        ),
        Topic::AaaRadiusServer => (
            "Add a RADIUS server.",
            "Servers are tried in the order they are listed; a server that does not answer within `timeout-secs` (after `retries` more attempts) is skipped. An Access-Reject from any server ends the login.",
        ),
        Topic::AaaTacacsServer => (
            "Add a TACACS+ server.",
            "Servers are tried in the order they are listed; one that does not answer within `timeout-secs` is skipped. A user logs in with PAP authentication, then `service=nos` authorization: the `role` AV pair (`admin`, `operator`, `read-only`; missing means read-only) is the role, and an authorization FAIL refuses the login. Reject from any server ends the login. The shared key obfuscates the body with MD5 (the protocol's own scheme, RFC 8907 section 4.5): use TACACS+ only over networks you trust.",
        ),
        Topic::TacacsAddress => (
            "Set a TACACS+ server's address.",
            "An IP address or a DNS name (a name needs a `dns server`).",
        ),
        Topic::TacacsPort => (
            "Set a TACACS+ server's TCP port.",
            "1-65535. `delete` restores 49.",
        ),
        Topic::TacacsRoutingTable => (
            "Connect to a TACACS+ server through a routing table's VRF.",
            "Names an existing routing table: the socket is scoped into its VRF. `delete` uses the default network namespace.",
        ),
        Topic::TacacsKeyRef => (
            "Name the admin key holding the shared key.",
            "The label of an `admin key` entry; the key itself is never shown. The server needs the same value (a mismatch looks like an unreachable server).",
        ),
        Topic::TacacsTimeout => (
            "Set the seconds to wait for one exchange.",
            "1 to 30. `delete` restores 5.",
        ),
        Topic::TacacsAuthentication => (
            "Choose how a TACACS+ server checks the password.",
            "`pap` (default): the password rides in the first packet. `ascii`: the server prompts for the user name and password and the login answers each prompt (up to 6 rounds); use it for servers that only offer ASCII login.",
        ),
        Topic::TacacsSingleConnect => (
            "Reuse one TCP connection to a TACACS+ server.",
            "On: every login and accounting exchange runs over one connection when the server agrees (RFC 8907 section 4.5); it is reopened after an error and dropped after 60 idle seconds. A server that does not agree is used one connection per exchange. Off by default.",
        ),
        Topic::AaaLoginOrder => (
            "Set the order login backends are tried in.",
            "`local`, `radius` and `tacacs`. Empty means `local` only. A RADIUS reject never falls through to the next backend; it does when no server answered. After `local`, the next backend is tried only for a name with no local user.",
        ),
        Topic::AaaAccounting => (
            "Send RADIUS and TACACS+ accounting.",
            "RFC 2866 records to every RADIUS server, and the same events as RFC 8907 accounting (START, STOP, and a STOP-flagged record per commit with `task_id=commit:<transaction>`) to every TACACS+ server: a Start at each login, a Stop when its session ends (within a few seconds of the certificate being revoked or expiring) and an Interim-Update per config commit (`Acct-Session-Id commit:<transaction>`, `User-Name` the committer). Sent through a bounded queue: a slow or dead server drops records, it never delays a login or a commit. Default off.",
        ),
        Topic::RadiusAccountingPort => (
            "Set a RADIUS server's accounting UDP port.",
            "1-65535. `delete` restores 1813.",
        ),
        Topic::AaaRoleAttribute => (
            "Set the RADIUS attribute that carries the role.",
            "`filter-id` (default), `class` or `reply-message`; its text is `admin`, `operator` or `read-only`. Missing or unrecognised means read-only.",
        ),
        Topic::RadiusAddress => (
            "Set a RADIUS server's address.",
            "An IP address or a DNS name (a name needs a `dns server`). See `routing-table` for the VRF it is reached through.",
        ),
        Topic::RadiusPort => (
            "Set a RADIUS server's UDP port.",
            "1-65535. `delete` restores 1812.",
        ),
        Topic::RadiusRoutingTable => (
            "Send RADIUS requests from inside a routing table's VRF.",
            "Names an existing routing table: the socket is scoped into its VRF, so a server reachable only through that table can be used. `delete` uses the default network namespace.",
        ),
        Topic::RadiusSecretRef => (
            "Name the admin key holding the shared secret.",
            "The label of an `admin key` entry; the secret itself is never shown. The server needs the same value.",
        ),
        Topic::RadiusTimeout => (
            "Set the seconds to wait for one reply.",
            "1 to 30. `delete` restores 3.",
        ),
        Topic::RadiusRetries => (
            "Set the extra attempts before the next server.",
            "0 to 10. `delete` restores 2.",
        ),
        Topic::RadiusRequireMessageAuthenticator => (
            "Ignore a reply that has no Message-Authenticator.",
            "`true` by default (BlastRADIUS, CVE-2024-3596): a reply without it is dropped and the server counts as unreachable. Set `false` only for an old server that cannot send it. `delete` restores `true`.",
        ),
        Topic::BgpInstanceMacMobility => (
            "Set EVPN MAC mobility duplicate detection.",
            "`move-limit` (default 5) moves of one MAC inside `move-window` seconds (default 180) freeze it. `auto-release` (default true) lifts the freeze when the window passes quietly; with `false` only `clear mac-mobility` does.",
        ),
        Topic::LoginPolicy => (
            "Set the login lockout.",
            "Failed logins are counted per source address and user over a window; reaching the limit locks that pair out (HTTP 429 on the REST API) until the window ends. Applied live by `nos-restd` and `nos-watchdogd`.",
        ),
        Topic::LoginPolicyMaxFailures => (
            "Set the failed logins that lock an account.",
            "1 to 100, default 5.  `nos-watchdogd` drops a direct-login connection after this many bad logins (before #1148: 3); it has no window.",
        ),
        Topic::LoginPolicyLockoutWindow => (
            "Set the lockout window in seconds.",
            "1 to 86400, default 60. Failures are counted from the first one; a lockout lasts until the window ends. Counters already held are kept when the policy changes.",
        ),
        Topic::SbfdReflector => (
            "Answer Seamless BFD probes.",
            "The RFC 7880 S-BFD reflector: stateless, listens on UDP 7784 in the VRF of every routing table, and answers a probe whose Your Discriminator is one of its discriminators. Off while no discriminator is set.",
        ),
        Topic::SbfdReflectorDiscriminator => (
            "Add an S-BFD discriminator to answer for.",
            "Written as an IPv4 address, the 32 bits of the discriminator (10.0.0.1 is 167772161); not 0.0.0.0. A probe for any other discriminator is dropped, which an initiator sees as the target being down. Remove one to take its initiators down.",
        ),
        Topic::SbfdReflectorAllowFrom => (
            "Only answer probes from these sources.",
            "RFC 7881 section 7 source filtering: a prefix per entry. With none, any non-martian source is answered; martian sources (unspecified, multicast, loopback, broadcast) never are.",
        ),
        Topic::SbfdReflectorAuth => (
            "Authenticate S-BFD probes with a key.",
            "RFC 7880 section 11: a key per Auth Key ID, its secret an admin key label. A probe with the A bit set is verified with the key of its type and key id and the reply is signed with that key and the probe's sequence number; a probe that does not verify is dropped. Probes without the A bit are still answered, so unauthenticated initiators keep working. Simple password is allowed but discouraged.",
        ),
        Topic::BfdReference => (
            "Run BFD with a BFD profile.",
            "The name of a `bfd-profile` whose parameters apply to the sessions of this peer-group, OSPF or OSPFv3 profile, or static route. The commit is refused when the profile does not exist. Unset runs no BFD.",
        ),
        Topic::SpanningTree => (
            "Configure spanning tree.",
            "The bridge-wide IEEE 802.1Q spanning-tree parameters. The default mode is `rstp`. `nos-stpd` reads them. An ESI port aggregate already needs a guard profile (see `stp-port-profile`) unless `mode disabled`.",
        ),
        Topic::SpanningTreeMode => (
            "Choose the spanning-tree protocol.",
            "`rstp` (default): one tree for the bridge. `mstp`: VLANs map to `mst-instance`s through each broadcast domain's `stp-instance`. `rapid-pvst`: one RSTP tree per VLAN. `disabled`: no spanning tree. With `mstp` or `rapid-pvst` every broadcast domain in use must have exactly one VLAN (an untagged-only membership is VLAN 1) and no two domains may share one.",
        ),
        Topic::SpanningTreePriority => (
            "Set the bridge priority.",
            "A multiple of 4096 from 0 to 61440, default 32768. The lowest priority wins the root election; ties go to the lowest MAC address.",
        ),
        Topic::SpanningTreeHelloTime => (
            "Set the hello time.",
            "Seconds between BPDUs from the root, 1 to 10, default 2. Must satisfy max-age >= 2 * (hello-time + 1).",
        ),
        Topic::SpanningTreeMaxAge => (
            "Set the maximum age.",
            "Seconds a BPDU is kept before it is aged out, 6 to 40, default 20. Must satisfy 2 * (forward-delay - 1) >= max-age >= 2 * (hello-time + 1) (IEEE 802.1Q 13.25).",
        ),
        Topic::SpanningTreeForwardDelay => (
            "Set the forward delay.",
            "Seconds spent in each of the listening and learning states of legacy STP, 4 to 30, default 15. Must satisfy 2 * (forward-delay - 1) >= max-age.",
        ),
        Topic::SpanningTreeTxHoldCount => (
            "Set the transmit hold count.",
            "The most BPDUs a port may send per second, 1 to 10, default 6.",
        ),
        Topic::SpanningTreeMaxHops => (
            "Set the MSTP hop budget.",
            "How many bridges an MSTP BPDU crosses before it is discarded, 6 to 40, default 20.",
        ),
        Topic::SpanningTreeForceVersion => (
            "Force a protocol version.",
            "`stp` or `rstp` forces every port to that compatibility mode (IEEE 802.1Q 13.7 ForceProtocolVersion). Unset negotiates per port. Accepted with `mstp` and `rapid-pvst`; the daemon decides what it means.",
        ),
        Topic::SpanningTreeRegion => (
            "Set the MST region identity.",
            "A `name` (at most 32 bytes) and a `revision` number. Bridges share MST instance trees only when both are equal. Used with `mode mstp`.",
        ),
        Topic::SpanningTreeMstInstance => (
            "Define an MST instance.",
            "An instance id from 1 to 4094, at most 64 of them. `edit` creates it with the default priority; `delete` removes it, and the commit is refused while a broadcast domain or port profile still references it.",
        ),
        Topic::SpanningTreeMstInstancePriority => (
            "Set this bridge's priority in the instance.",
            "A multiple of 4096 from 0 to 61440, default 32768.",
        ),
        Topic::StpPortProfile => (
            "Create or delete a spanning-tree port profile.",
            "A named set of spanning-tree port settings. An interface or port aggregate attaches one with `stp-port-profile <name>`. `edit` creates it with defaults (edge-port auto, link-type auto, automatic cost, priority 128); `delete` removes it, and the commit is refused while anything still references it.",
        ),
        Topic::StpPortProfileEdgePort => (
            "Set the edge-port behaviour.",
            "`admin`: always an edge port (forwards at once) until a BPDU arrives. `auto` (default): becomes one after three hello times without a BPDU. `disabled`: never.",
        ),
        Topic::StpPortProfileLinkType => (
            "Set the link type.",
            "`point-to-point` allows rapid transitions, `shared` does not, `auto` (default) follows the link's duplex.",
        ),
        Topic::StpPortProfileCost => (
            "Set the port path cost.",
            "1 to 200000000. Unset derives it from the link speed (IEEE 802.1Q Table 13-4).",
        ),
        Topic::StpPortProfilePriority => (
            "Set the port priority.",
            "A multiple of 16 from 0 to 240, default 128. The lower value wins ties between ports of one bridge.",
        ),
        Topic::StpPortProfileBpduGuard => (
            "Shut the port when a BPDU arrives.",
            "The port goes err-disabled on receiving any BPDU. Use it on edge ports. `delete bpdu-guard` turns it off.",
        ),
        Topic::StpPortProfileBpduGuardRecovery => (
            "Bring an err-disabled port back.",
            "Seconds after which a port shut by `bpdu-guard` is re-enabled, at least 1. Unset: it stays down until cleared by hand.",
        ),
        Topic::StpPortProfileBpduFilter => (
            "Neither send nor process BPDUs.",
            "The port takes no part in spanning tree. A loop through it is not detected. `delete bpdu-filter` turns it off.",
        ),
        Topic::StpPortProfileRootGuard => (
            "Never become the root port.",
            "A superior BPDU received on the port blocks it instead of changing the root. `delete root-guard` turns it off.",
        ),
        Topic::StpPortProfileLoopGuard => (
            "Block the port when BPDUs stop.",
            "A port that stops receiving BPDUs goes to a loop-inconsistent state instead of forwarding. `delete loop-guard` turns it off.",
        ),
        Topic::StpPortProfileRestrictedTcn => (
            "Do not propagate topology changes from this port.",
            "A topology change received on the port is not passed on to the other ports (IEEE 802.1Q restrictedTcn). `delete restricted-tcn` turns it off.",
        ),
        Topic::StpPortProfileMstInstance => (
            "Tune the port in an MST instance.",
            "The instance must exist under `spanning-tree mst-instance`; the commit is refused otherwise.",
        ),
        Topic::StpPortProfileMstInstanceCost => (
            "Set the port cost in the instance.",
            "1 to 200000000. Unset derives it from the link speed.",
        ),
        Topic::StpPortProfileMstInstancePriority => (
            "Set the port priority in the instance.",
            "A multiple of 16 from 0 to 240, default 128.",
        ),
        Topic::Acl => (
            "Create or delete an access list.",
            "A named, ordered list of rules. The first rule that matches a packet decides; a packet no rule matches gets `default-action` (`deny` unless set). `edit` creates it; `delete` removes it, and the commit is refused while an interface or port aggregate still attaches it. Attach it with `acl in <name>` / `acl out <name>` on an interface, a subinterface or a port aggregate. `nos-acld` programs every attached ACL into the kernel (tc) a moment after the commit.",
        ),
        Topic::AclDefaultAction => (
            "Set what happens when no rule matches.",
            "`permit` or `deny`, default `deny`. Only IPv4 and IPv6 packets are filtered: ARP, LACP, LLDP and STP always pass.",
        ),
        Topic::AclRule => (
            "Add or edit a rule.",
            "Rules are evaluated in order. `set rule <name> ...` appends a new rule; add `first`, `last`, `before <rule>` or `after <rule>` to place it, and `move rule <name> before <rule>` to reorder. A field left unset matches anything. Port, flag and ICMP matches never match non-first IP fragments.",
        ),
        Topic::AclRuleAction => (
            "Set what the rule does.",
            "`permit` or `deny`.",
        ),
        Topic::AclRuleProtocol => (
            "Match an IP protocol.",
            "`tcp`, `udp`, `icmp`, `icmpv6`, or a protocol number 0 to 255 (`89` is OSPF). Needed by the port, `established` and ICMP matches.",
        ),
        Topic::AclRuleSource => (
            "Match the source prefix.",
            "An IPv4 or IPv6 prefix. A rule with a prefix only matches that address family; `source` and `destination` must agree.",
        ),
        Topic::AclRuleDestination => (
            "Match the destination prefix.",
            "An IPv4 or IPv6 prefix, in the same family as `source`.",
        ),
        Topic::AclRuleSourcePort => (
            "Match the TCP/UDP source port.",
            "A port (`80`) or an inclusive range (`1024-65535`), 1 to 65535. Needs `protocol tcp` or `udp`.",
        ),
        Topic::AclRuleDestinationPort => (
            "Match the TCP/UDP destination port.",
            "A port (`179`) or an inclusive range (`1024-65535`), 1 to 65535. Needs `protocol tcp` or `udp`.",
        ),
        Topic::AclRuleEstablished => (
            "Match TCP segments of an existing connection.",
            "Matches TCP packets with ACK or RST set. It is stateless, with no connection tracking. Needs `protocol tcp`. `delete established` turns it off.",
        ),
        Topic::AclRuleIcmpType => (
            "Match the ICMP message type.",
            "0 to 255. Needs `protocol icmp` or `icmpv6`.",
        ),
        Topic::AclRuleIcmpCode => (
            "Match the ICMP message code.",
            "0 to 255. Needs `icmp-type` and `protocol icmp` or `icmpv6`.",
        ),
        Topic::AclRuleLog => (
            "Log the packets the rule matches.",
            "Logs a sample of the packets the rule matches (one in 100, through psample) as `acl log` lines; the verdict counters stay exact. The rule filters as usual. `delete log` turns it off.",
        ),
        Topic::AclRuleFragments => (
            "Match non-first IP fragments only.",
            "Matches IPv4 and IPv6 fragments with a non-zero offset: first fragments and unfragmented packets never match. `source`, `destination` and `protocol` still apply; ports, `established` and `icmp-type`/`icmp-code` are refused, since only the first fragment carries the L4 header. Pair it with a port rule to also catch the later fragments of the same packet. `delete fragments` turns it off.",
        ),
        Topic::AclRuleDscp => (
            "Match the DSCP of the IP header.",
            "0 to 63, the six high bits of the IPv4 TOS or IPv6 traffic class (46 is EF, 48 is CS6); the ECN bits are ignored. Applies to IPv4 and IPv6 alike. `delete dscp` turns it off.",
        ),
        Topic::AclRuleTtl => (
            "Match the exact TTL or hop limit.",
            "0 to 255: the IPv4 TTL or the IPv6 hop limit, one exact value (no ranges). Neighbor Discovery has hop limit 255, so a rule with another `ttl` never matches it. `delete ttl` turns it off.",
        ),
        Topic::AclRuleSourceMac => (
            "Match the source MAC address.",
            "`aa:bb:cc:dd:ee:ff`, or a prefix of 1 to 48 bits such as `aa:bb:cc:00:00:00/24` (an OUI). Host bits past the prefix are cleared. A rule with only MAC and non-IP keys matches every frame, ARP and LLDP included; the `default-action` still applies to IP only, so a MAC rule never turns a default `deny` into a block of ARP or LACP. `delete source-mac` turns it off.",
        ),
        Topic::AclRuleDestinationMac => (
            "Match the destination MAC address.",
            "The same forms as `source-mac`; `ff:ff:ff:ff:ff:ff` matches broadcast. `delete destination-mac` turns it off.",
        ),
        Topic::AclRuleEthertype => (
            "Match the EtherType of the frame.",
            "`ipv4`, `ipv6`, `arp`, `lldp`, `mpls`, or a number `0x0600` to `0xffff` (below is an 802.3 length). The VLAN tag types 0x8100 and 0x88a8 are refused. IP keys (`protocol`, prefixes, ports, `dscp` and so on) need `ethertype ipv4` or `ipv6`, or none. Untagged frames only. `delete ethertype` turns it off.",
        ),
        Topic::InterfaceAclIn => (
            "Filter the IP packets received on this link.",
            "The name of an `acl`. The commit is refused when it does not exist, on a loopback, a port aggregate member (attach it to the aggregate) or a switching-profile port, and when the interface and its untagged subinterface (one device) both set one. The ACL also filters BGP, OSPF, BFD and REST traffic to the router: permit your control plane first, and `icmpv6` on IPv6 (the default deny drops Neighbor Discovery). A physical interface sees untagged frames only; attach to the subinterface for tagged traffic.",
        ),
        Topic::InterfaceAclOut => (
            "Filter the IP packets sent on this link.",
            "The name of an `acl`, with the same placement rules and caveats as `acl in`.",
        ),
        Topic::InterfaceFlowspec => (
            "Enforce BGP flowspec rules on the IP packets received on this link.",
            "On or off, default off. The valid best flowspec routes of the BGP instance whose routing table owns this device (an interface uses its untagged subinterface's table) become tc filters on ingress (RFC 8955: inbound only). The commit is refused on a loopback, a port aggregate member (set it on the aggregate), a switching-profile port, on both an interface and its untagged subinterface, and on a device whose routing table no BGP instance uses. `show bgp flowspec` shows which rules are installed.",
        ),
        Topic::InterfaceStpPortProfile => (
            "Attach a spanning-tree port profile.",
            "The name of a `stp-port-profile`. The commit is refused when it does not exist, and on an interface that is a member of a port aggregate (the spanning-tree port is the aggregate). Only an interface with a switching profile is a spanning-tree port; on another one the setting is kept but unused.",
        ),
        Topic::PortAggregateStpPortProfile => (
            "Attach a spanning-tree port profile.",
            "The name of a `stp-port-profile`. The commit is refused when it does not exist. An aggregate with an `esi` needs a profile with `edge-port admin` and `bpdu-guard` while spanning tree is not `disabled`, so a BPDU from the other PE or the customer cannot block the segment.",
        ),
        Topic::BroadcastDomainStpInstance => (
            "Map the domain's VLAN to an MST instance.",
            "An id defined under `spanning-tree mst-instance`; the commit is refused otherwise. Unset leaves the VLAN in the CIST. Used with `mode mstp`.",
        ),
        Topic::BroadcastDomainStpPriority => (
            "Set the per-VLAN bridge priority.",
            "A multiple of 4096 from 0 to 61440. Unset inherits `spanning-tree priority`. Used with `mode rapid-pvst`.",
        ),
        Topic::BroadcastDomainStpHelloTime => (
            "Set the per-VLAN hello time.",
            "Seconds, 1 to 10. Unset inherits the global value. The timer relations of `spanning-tree max-age` are checked on the effective values.",
        ),
        Topic::BroadcastDomainStpMaxAge => (
            "Set the per-VLAN maximum age.",
            "Seconds, 6 to 40. Unset inherits the global value.",
        ),
        Topic::BroadcastDomainStpForwardDelay => (
            "Set the per-VLAN forward delay.",
            "Seconds, 4 to 30. Unset inherits the global value.",
        ),
        Topic::SwitchingProfileMemberStpCost => (
            "Set the spanning-tree port cost.",
            "1 to 200000000, for the ports using this membership. Unset: automatic.",
        ),
        Topic::SubinterfaceShutdown | Topic::InterfaceShutdown | Topic::PortAggregateShutdown => (
            "Administratively shut the link down.",
            "The link is written down and stays down across restarts. An err-disabled port stays down too; removing `shutdown` brings the link up again.",
        ),
        Topic::SubinterfaceDescription
        | Topic::InterfaceDescription
        | Topic::PortAggregateDescription
        | Topic::BroadcastDomainDescription
        | Topic::RoutingTableDescription => (
            "Set a description.",
            "1 to 255 printable ASCII characters. On a physical interface, bond or bridge it is also the kernel interface alias.",
        ),
        Topic::InterfaceUdld => (
            "Run UDLD (unidirectional link detection) on the interface.",
            "`off` (default), `log` (log a unidirectional link) or `shutdown` (also take the link down, err-disabled, until `clear udld` or the recovery timer). UDLD is the Cisco protocol of RFC 5171; no interoperability with other vendors is claimed. Both ends need it on. Physical interfaces only.",
        ),
        Topic::InterfaceUdldRecovery => (
            "Release a UDLD err-disabled link after a delay.",
            "Seconds, 30 to 86400. Unset: only `clear udld <interface>` releases it. If the cause is still there the link is err-disabled again.",
        ),
        Topic::SwitchingProfileMemberIsolated => (
            "Make the member an isolated port.",
            "Isolated members of one bridge cannot exchange frames with each other, only with non-isolated ports (uplink, VXLAN port, SVI). Use a second profile with the same domain and `isolated` off for the uplink.",
        ),
        Topic::SwitchingProfileMacLimit => (
            "Limit the MAC addresses learned per port.",
            "At most this many dynamic MAC addresses per bridge port that uses the profile, 1 to 65535 (a trunk with two tags has two limits). The kernel has no per-port limit: `nos-interfaced` counts and turns learning off at the limit.",
        ),
        Topic::SwitchingProfileMacLimitAction => (
            "Choose what happens at the MAC limit.",
            "`log` stops learning (new sources still flood), `drop` also drops frames from unknown sources, `shutdown` err-disables the port. Known entries keep forwarding but are no longer refreshed, so they age out.",
        ),
        Topic::SwitchingProfileStormBroadcast => (
            "Limit broadcast frames per port, in packets per second.",
            "Applied on the physical or bond-member ingress by `nos-acld`; the excess is dropped. Unicast and the control plane are untouched.",
        ),
        Topic::SwitchingProfileStormMulticast => (
            "Limit multicast frames per port, in packets per second.",
            "Counts IPv4 (`01:00:5e`) and IPv6 (`33:33`) multicast MACs; broadcast frames are never counted twice. Unknown-unicast storm control does not exist (tc cannot match it on ingress).",
        ),
        Topic::SwitchingProfileStormBurst => (
            "Allow a burst above the storm rate.",
            "Packets, 1 or more; unset means the rate (one second of traffic).",
        ),
        Topic::SwitchingProfileStormAction => (
            "Choose what happens above a storm limit.",
            "`drop` drops the excess and logs it every 5 seconds; `shutdown` err-disables the port (source `storm`) on the first excess.",
        ),
        Topic::QosProfile => (
            "Define egress QoS for interfaces.",
            "A profile classifies traffic into 8 classes (0 to 7, higher is served first) on the ingress of each of its interfaces (by DSCP or PCP, or an ACL `set-class`), serves the classes on their egress with an `ets` qdisc (strict and weighted classes) and optional `tbf` shapers, and can rewrite the DSCP. `nos-qosd` applies it. An interface is in at most one profile.",
        ),
        Topic::QosProfileTrust => (
            "Choose what classifies incoming packets.",
            "`none` (the default) classifies nothing, `dscp` reads the IPv4 DSCP / IPv6 traffic class, `pcp` reads the 802.1Q priority of tagged frames. An ACL `set-class` overrides the class.",
        ),
        Topic::QosProfileDscpMap => (
            "Map a DSCP to a class.",
            "Needs `trust dscp`. A DSCP that is not listed maps to its precedence (`dscp / 8`).",
        ),
        Topic::QosProfileDscpMapClass => (
            "Set the class of a DSCP.",
            "0 to 7.",
        ),
        Topic::QosProfilePcpMap => (
            "Map a PCP to a class.",
            "Needs `trust pcp`. A PCP that is not listed maps to the class of the same number.",
        ),
        Topic::QosProfilePcpMapClass => (
            "Set the class of a PCP.",
            "0 to 7.",
        ),
        Topic::QosProfileClass => (
            "Set how a class is served.",
            "A class that is not listed is `dwrr` with weight 1. The strict classes must be the highest consecutive ones (7, then 6, ...): the `ets` qdisc serves its strict bands first.",
        ),
        Topic::QosProfileClassScheduler => (
            "Choose strict or weighted service.",
            "`dwrr` (the default) shares by weight; `strict` is served before every lower class.",
        ),
        Topic::QosProfileClassWeight => (
            "Set the DWRR weight.",
            "1 to 100, `dwrr` classes only; unset is 1.",
        ),
        Topic::QosProfileClassShaperRate => (
            "Limit the rate of a class.",
            "Kilobits per second. Needs `shaper-burst`. A `tbf` qdisc is installed under the class.",
        ),
        Topic::QosProfileClassShaperBurst => (
            "Set the shaper burst of a class.",
            "Bytes, not zero; use at least one MTU. Needs `shaper-rate`.",
        ),
        Topic::QosProfilePortShaperRate => (
            "Limit the rate of the whole port.",
            "Kilobits per second. Needs `port-shaper-burst`. A `tbf` qdisc is the root, the `ets` qdisc its child.",
        ),
        Topic::QosProfilePortShaperBurst => (
            "Set the port shaper burst.",
            "Bytes, not zero; use at least one MTU. Needs `port-shaper-rate`.",
        ),
        Topic::QosProfileRemark => (
            "Rewrite the DSCP of a class on egress.",
            "IPv4 and IPv6 packets of the class leave with the DSCP. The class travels in byte 3 of the packet mark (`0xFF000000`) from the ingress classifier to the egress filter. A PCP remark is not offered: the kernel's `vlan modify` needs the VLAN id.",
        ),
        Topic::QosProfileRemarkDscp => (
            "Set the DSCP written on egress.",
            "0 to 63.",
        ),
        Topic::QosProfileInterface => (
            "Attach the profile to an interface.",
            "An interface or a port aggregate (not an aggregate member). Ingress: the classifier; egress: the scheduler, shapers and remark.",
        ),
        Topic::MacsecProfile => (
            "Define a MACsec connectivity association.",
            "A profile holds the pre-shared CAK (by admin key label), its name CKN, the cipher suite and the policy of a MACsec link. `nos-macsecd` runs MKA (IEEE 802.1X-2010) with it and `nos-interfaced` programs the kernel. The key exchange is symmetric: use `gcm-aes-xpn-256` with a 256-bit CAK for post-quantum safety; a 128-bit CAK is accepted and warned about.",
        ),
        Topic::MacsecProfileCakRef => (
            "Name the admin key that holds the CAK.",
            "The label of an `admin key` whose secret is the CAK in hex: 32 digits for a 128-bit cipher suite, 64 for a 256-bit one. The CAK is never shown or returned.",
        ),
        Topic::MacsecProfileCkn => (
            "Set the connectivity association key name.",
            "1 to 32 bytes in hex. Both ends need the same CKN and CAK.",
        ),
        Topic::MacsecProfileCipherSuite => (
            "Choose the cipher suite.",
            "`gcm-aes-128`, `gcm-aes-256`, `gcm-aes-xpn-128` or `gcm-aes-xpn-256` (the default). The XPN suites use 64-bit packet numbers and need no rekey for packet-number exhaustion in practice.",
        ),
        Topic::MacsecProfileKeyServerPriority => (
            "Set the key server priority.",
            "0 to 255, lower wins the election; ties go to the lower SCI. Unset is 16.",
        ),
        Topic::MacsecProfileKeyServer => (
            "Allow this system to become the key server.",
            "Off: this system never generates a SAK and takes the one of the peer. At least one system of a link must have it on.",
        ),
        Topic::MacsecProfileConfidentialityOffset => (
            "Set the confidentiality offset.",
            "Only 0 is supported: the Linux kernel encrypts the whole payload.",
        ),
        Topic::MacsecProfileReplayWindow => (
            "Turn on replay protection.",
            "The window in packets; 0 means strict order. Unset: replay protection is off.",
        ),
        Topic::MacsecProfileValidate => (
            "Choose how received frames are checked.",
            "`strict` (the default) drops untagged frames and frames that fail the check, `check` accepts untagged ones, `disabled` accepts everything and only counts.",
        ),
        Topic::MacsecProfileIncludeSci => (
            "Send the SCI in every frame.",
            "Off: the SCI is implied by the source MAC (point to point links).",
        ),
        Topic::InterfaceMacsec => (
            "Make this interface a MACsec link.",
            "Set `parent` and `profile`: `nos-interfaced` creates a kernel `macsec` device with this name on the physical parent and keeps its secure associations. Put the addresses on subinterface 0 like on any physical interface. A parent carries one MACsec link; MKA frames travel on the parent, in the clear.",
        ),
        Topic::InterfaceMacsecParent => (
            "Set the physical interface under the MACsec link.",
            "Not a bond member, a bridge port, a loopback or another MACsec link.",
        ),
        Topic::InterfaceMacsecProfile => (
            "Set the MACsec profile of the link.",
            "The name of a `macsec-profile`.",
        ),
        Topic::StampProfile => (
            "Define STAMP measurement parameters.",
            "A profile holds the probe interval, the measurement and advertisement intervals, the alarm thresholds and the damping of the delay that the IGPs advertise. A `stamp-session` uses it. `nos-stampd` runs the sessions (RFC 8762).",
        ),
        Topic::StampProfileInterval => (
            "Set the time between two probes.",
            "Milliseconds, 100 to 60000; the default is 1000.",
        ),
        Topic::StampProfileMeasurementInterval => (
            "Set the length of a measurement interval.",
            "Seconds, 1 to 3600; the default is 30. The minimum, maximum and average delay, the jitter and the loss are computed once per interval. It cannot be shorter than `interval`.",
        ),
        Topic::StampProfileAdvertiseInterval => (
            "Set the time between two advertisement decisions.",
            "Seconds, up to 86400; the default is 120. At the end of each one the minimum delay of the last measurement interval is compared with the advertised one. It cannot be shorter than `measurement-interval`.",
        ),
        Topic::StampProfileDelayThreshold => (
            "Set the delay alarm.",
            "Microseconds. The event `stamp-threshold-exceeded` is logged when the average delay of a measurement interval is above it, `stamp-threshold-cleared` when it is not any more. Unset: no delay alarm.",
        ),
        Topic::StampProfileLossThreshold => (
            "Set the loss alarm.",
            "Percent, 0 to 99. The event `stamp-threshold-exceeded` is logged when the round-trip loss of a measurement interval is above it. Unset: no loss alarm.",
        ),
        Topic::StampProfilePort | Topic::StampReflectorPort => (
            "Set the UDP port of the reflector.",
            "1 to 65535; the default is 862.",
        ),
        Topic::StampProfileDscp => (
            "Set the DSCP of the probes.",
            "0 to 63; the default is 48 (CS6), so that the probes see the propagation delay of the link and not its queues.",
        ),
        Topic::StampAuthKey => (
            "Use the STAMP authenticated mode.",
            "The label of an `admin key` whose secret is the HMAC-SHA-256 key. Both ends need the same secret. A side with a key drops unauthenticated packets, and a side without a key drops authenticated ones.",
        ),
        Topic::StampProfileAdvertiseThreshold => (
            "Set the relative change that is advertised.",
            "Percent of the advertised minimum delay, 0 to 1000; the default is 10. A smaller change is not sent to the IGPs. `advertise-minimum-change` must be reached too.",
        ),
        Topic::StampProfileAdvertiseMinimumChange => (
            "Set the absolute change that is advertised.",
            "Microseconds; the default is 100. A smaller change of the minimum delay is not sent to the IGPs. `advertise-threshold` must be reached too.",
        ),
        Topic::StampProfileAcceleratedThreshold => (
            "Advertise a large change early.",
            "Percent, 1 to 1000. When the minimum delay of one measurement interval differs by at least this from the advertised one, the change is sent at the end of that interval and not at the end of the advertisement interval. Unset: off.",
        ),
        Topic::StampProfileHoldTime => (
            "Set how long a lost measurement stays advertised.",
            "Seconds, up to 86400; the default is `advertise-interval`. After it the IGPs advertise the static `delay` of their profile, or no delay when there is none.",
        ),
        Topic::StampSession => (
            "Measure the delay and the loss of a path.",
            "A session sends STAMP probes to one reflector, over a link (`interface`) or in a routing table (`routing-table`). At most 256 sessions, and one per interface.",
        ),
        Topic::StampSessionInterface => (
            "Measure this link.",
            "`<interface>.<tag>`, for example `eth1.0`; tag 0 is the untagged subinterface. An IGP profile with `delay-measurement enable` on the link advertises the measured delay. Excludes `routing-table`.",
        ),
        Topic::StampSessionRoutingTable => (
            "Probe in this routing table.",
            "The probes follow the routes of the table. The delay of such a session is shown but never advertised. Excludes `interface`.",
        ),
        Topic::StampSessionDestination => (
            "Set the address of the reflector.",
            "The far end of the link, or any address with a STAMP reflector. An IPv6 link-local address needs `interface`.",
        ),
        Topic::StampSessionProfile => (
            "Set the measurement parameters.",
            "The name of a `stamp-profile`.",
        ),
        Topic::StampReflector => (
            "Answer STAMP probes in a routing table.",
            "The reflector answers the probes of other routers on UDP port 862 (RFC 8762, stateless). It is off until a routing table has this section, and it answers only the prefixes of `allow-from`.",
        ),
        Topic::StampReflectorAllowFrom => (
            "Set who may probe.",
            "Prefixes, at least one. A probe from another source is dropped and counted.",
        ),
        Topic::IgpProfileDelayMeasurement => (
            "Advertise the measured link delay.",
            "The delay that the `stamp-session` of each link measures replaces the static `delay`. The static value is used before the first result and after the measurement stops. Turn it off to force the static value.",
        ),
        Topic::AclRuleSetClass => (
            "Set the QoS class of the packets.",
            "0 to 7, on a `permit` rule. The class overrides the one a `qos-profile` trust gave; `nos-qosd` schedules by it on the egress interface.",
        ),
        Topic::AclRuleRateLimit => (
            "Limit the rate of the packets a rule permits.",
            "Bits per second, at least 8, on a `permit` rule. One policer per rule, interface and direction: the excess is dropped, `show acl` counts it. `log` and `mirror` still see every matched packet.",
        ),
        Topic::AclRuleRateLimitBurst => (
            "Set the burst of the rate limit.",
            "Bytes, not zero. Needs `rate-limit`. Unset is one second of rate, at least 16 KiB.",
        ),
        Topic::QosProfileClassAqm => (
            "Manage the queue of the class (active queue management).",
            "`fq-codel` puts a fq_codel qdisc under the class: ECT packets are marked CE instead of dropped. Needs `aqm-limit`. `none` keeps the plain FIFO.",
        ),
        Topic::QosProfileClassAqmLimit => (
            "Bound the queue of the class.",
            "Packets, at least 1; mandatory with `aqm fq-codel` (the shaper limit does not bound an fq_codel queue). Rule of thumb: shaper rate times the delay the class tolerates, divided by the packet size.",
        ),
        Topic::QosProfileClassEcnThreshold => (
            "Mark CE above a queue delay (DCTCP step marking).",
            "Microseconds, 1 to 1000000. Needs `aqm fq-codel`. Every ECT packet that waited longer is marked CE.",
        ),
        Topic::MirrorSession => (
            "Mirror traffic to an interface or an ERSPAN collector.",
            "A session copies the frames of its sources (in, out or both) to a local interface (SPAN) or through an ERSPAN type II/III tunnel to a collector. At most four sessions. The copy happens in `tc` on the source's clsact, before storm control and the ACL; the original frame is unchanged.",
        ),
        Topic::MirrorSessionSource => (
            "Add a mirrored interface.",
            "An interface or port aggregate (the aggregate, not its members, is the source). The destination interface cannot be a source.",
        ),
        Topic::MirrorSessionSourceDirection => (
            "Choose the mirrored direction.",
            "`in` copies received frames, `out` sent frames, `both` (the default) both.",
        ),
        Topic::MirrorSessionDestinationInterface => (
            "Mirror to a local interface (SPAN).",
            "An existing physical interface that is neither a bridge port nor a bond member. Exclusive with `erspan-destination`.",
        ),
        Topic::MirrorSessionErspanSource => (
            "Set the ERSPAN tunnel's local address.",
            "An IP address of this router, in the same family as the destination.",
        ),
        Topic::MirrorSessionErspanDestination => (
            "Mirror to an ERSPAN collector.",
            "The collector's unicast IP address. Exclusive with `destination-interface`. `nos-interfaced` creates the tunnel device (`erspan<n>`), `nos-acld` mirrors into it.",
        ),
        Topic::MirrorSessionErspanRoutingTable => (
            "Route the ERSPAN underlay in a VRF.",
            "The routing table the tunnel's route lookup uses; unset: the default VRF.",
        ),
        Topic::MirrorSessionErspanId => (
            "Set the ERSPAN session id.",
            "0 to 1023; the collector tells sessions apart by it.",
        ),
        Topic::MirrorSessionErspanVersion => (
            "Choose the ERSPAN version.",
            "`ii` (type II, the default) or `iii` (type III).",
        ),
        Topic::AclRuleMirror => (
            "Copy the matched packets to a mirror session.",
            "Names a `mirror-session`. The rule still permits or denies as set; the copy is made before the verdict. Without the session (or its ERSPAN device) the rule installs without the copy and `nos-acld` logs `mirror pending`.",
        ),
        Topic::SwitchingProfileMemberInnerVlan => (
            "Carry an inner (customer) VLAN of the domain inside its VNI.",
            "1 to 4094 (QinVNI, RFC 7432 section 6.3 VLAN-aware bundle). The domain needs a `vni` and no `address`, and every member of it must list inner VLANs. A VLAN maps to one Ethernet Tag across all profiles. Inert until `nos-interfaced` consumes it.",
        ),
        Topic::SwitchingProfileMemberInnerVlanEthernetTag => (
            "Set the EVPN Ethernet Tag ID of the inner VLAN.",
            "1 to 4294967294. Unset: the VLAN id. Peers must use the same tag for the same customer VLAN.",
        ),
        Topic::SwitchingProfileMemberStpPriority => (
            "Set the spanning-tree port priority.",
            "A multiple of 16 from 0 to 240. Unset: the port profile's, else 128.",
        ),
        Topic::BgpInstanceBmpStationStatisticsInterval => (
            "Send the BMP station a Statistics Report per peer every N seconds.",
            concat!(
                "1 to 86400 seconds. Unset: no Statistics Reports. Changing it restarts the \
             station and re-dumps.",
                " ",
                "Stop sending Statistics Reports.",
            ),
        ),
        Topic::BgpInstanceBmpStationMonitor => (
            "Choose which policy view the BMP station gets as Route Monitoring.",
            concat!(
                "`post-policy` (routes after the import policy), `pre-policy` (routes as received, \
             before the policy) or `both` (default). Every negotiated family is monitored except \
             RT-Constraint. The initial pre-policy dump needs `soft-reconfiguration inbound` on the \
             peer-group; without it the station only gets pre-policy changes from then on. \
             Changing it restarts the station and re-dumps.",
                " ",
                "Reset the view to `both`.",
            ),
        ),
        Topic::BgpPeerGroupOrfReceive => (
            "Accept a prefix list from these peers and send them only what it permits (RFC 5291/5292).",
            concat!(
                "Advertises the Outbound Route Filter capability (prefix ORF, receive) for IPv4 \
             and IPv6 unicast. A peer that also sends one gets only the routes its list permits, \
             on top of the export policy; the list lives as long as the session. Without a \
             matching entry a route is not sent. A list above 10000 entries is dropped. After \
             the session comes up the first dump waits up to 30 seconds for the peer's first \
             refresh. A change restarts the sessions.",
                " ",
                "Turn it off again.",
            ),
        ),
        Topic::BgpPeerGroupOrfSend => (
            "Send this prefix list to the peers as their outbound route filter (RFC 5291/5292).",
            concat!(
                "Names an existing prefix-list (`range` rules apply); each entry is sent as a \
             permit entry for IPv4 and IPv6 unicast, so a peer that honours ORF sends only \
             those routes; a family (IPv4 or IPv6) with no entry in the list gets a \
             deny-all, so the peer sends none of its routes. It does not replace the \
             import policy: a peer may ignore it. \
             Changing the list re-sends it in place; setting or removing it restarts the \
             sessions. The prefix-list cannot be deleted while a peer-group uses it.",
                " ",
                "Stop sending an ORF.",
            ),
        ),
        Topic::BgpInstanceBmpStationMonitorLocRib => (
            "Also send this BMP station the Loc-RIB (RFC 9069): the routes this instance selected.",
            concat!(
                "Adds one emulated peer (peer type 3, named after the routing table) whose \
             Route Monitoring carries the best path of every prefix, local routes included, in \
             every family the instance holds, with Statistics 8 and 10. Off by default. \
             Changing it restarts the station and re-dumps.",
                " ",
                "Turn it off.",
            ),
        ),
        Topic::BgpInstanceBmpStationMonitorOut => (
            "Choose which Adj-RIB-Out views (RFC 8671) the BMP station gets.",
            concat!(
                "`none` (default), `pre-policy` (unicast candidates before the export policy, \
             next hop zero), `post-policy` (exactly the UPDATEs put on the wire, every family) \
             or `both`. Costs one encode per advertised prefix for a monitored peer. Changing \
             it restarts the station and re-dumps.",
                " ",
                "Reset to `none`.",
            ),
        ),
        Topic::ShowConfigurationDiff => (
            "Show what changed between two points of the commit history.",
            "Compares the running config as it was N commits ago with a later point of the \
             history; `0` is the running config itself, `1` the config the latest commit \
             replaced. Both come from the same history that `show history` lists and \
             `rollback` restores, so an index beyond it is refused.",
        ),
        Topic::ShowAaaUsers => (
            "Show the externally authenticated users that have an ssh account entry.",
            "Lists the names (RADIUS or TACACS+ users) nos-configd gave a persistent \
             uid after an accepted login, or an administrator allocated. Admin only.",
        ),
        Topic::ShowHistory => (
            "Show the commit history that `rollback` can go back to.",
            "Lists the last 20 running configs a commit replaced, newest first, with the \
             time and the user of the commit that replaced each one. The number in the first \
             column is the argument of `rollback`. The history is kept on disk next to the \
             config file and survives a restart; it is independent of `save`.",
        ),
        Topic::Rollback => (
            "Restore the running config as it was N commits ago.",
            "`rollback 1` undoes the latest commit, `rollback 2` the two latest. It is a \
             normal commit of the old config: it is validated (a rollback that would leave \
             no user is refused), broadcast to every daemon, and recorded as a new history \
             entry, so a rollback can itself be rolled back. `rollback 0` does nothing. The \
             result is not saved to disk until `save`.",
        ),
        Topic::ConfirmCommit => (
            "Confirm a pending `commit confirmed`.",
            "Keeps the configuration a `commit confirmed` applied: disarms its automatic \
             rollback. A plain `commit` by an administrator confirms it too. Only an \
             administrator may confirm. A pending confirmation is not kept over a restart \
             of the config daemon: it starts from the saved configuration.",
        ),
        Topic::CancelCommit => (
            "Roll a pending `commit confirmed` back now.",
            "Restores the configuration as it was before the pending `commit confirmed`, \
             as a normal commit recorded in the history, without waiting for the timeout.",
        ),
        Topic::ShowLog => (
            "Show the log lines the daemons pushed to nos-logd.",
            "`show log [<source>] [last <n>] [level <l>] [--follow] [match <text>]`. \
             `<source>` is an exact daemon identity such as `nos-ribd[rt1]`. `last <n>` \
             keeps the most recent n lines (default 200; 0 is refused). `level <l>` is a \
             minimum severity: `warn` shows warn and error. `match <text>` is a \
             case-insensitive substring and takes the rest of the line, so it comes last; \
             the CLI matches against the whole rendered line (timestamp and level name \
             included). `--follow` streams new lines after the backlog; the filters apply \
             to them too.",
        ),
        Topic::DisplaySet => (
            "Print the configuration as flat `set` lines.",
            "`show config [<path>] | display set` and `show this | display set` print the \
             configuration as one absolute `set` line per value, each pasteable from the \
             top of the config. A secret is a `# ... <hidden>` comment; a policy's source \
             is an `edit` block of `set source line <n> <text>` closed by `top`. Any other \
             command, and `show config admin`, is refused.",
        ),
        Topic::PipeJson => (
            "Print a show command's output as JSON.",
            "`show <command> | json` prints the same data `nos-restd` serves, as JSON, \
             instead of text. Only commands that list `| json` support it; any other \
             command is refused and nothing runs. `show route <table>` and `show bgp \
             routes` stream one JSON array (`show bgp routes` over several instances: one \
             object keyed by instance name); if the walk fails midway the array is left \
             unterminated and the error goes to stderr, so a consumer never mistakes \
             truncated data for a complete result.",
        ),
        Topic::RaProfile => (
            "Create or delete an IPv6 Router Advertisement profile.",
            "A named set of Router Advertisement settings (RFC 4861). An interface or subinterface attaches one with `ra-profile <name>`. `edit` creates it with defaults (max-interval 600, hop-limit 64, router lifetime three times the interval, medium preference); `delete` removes it, and the commit is refused while anything still references it.",
        ),
        Topic::RaProfileMaxInterval => (
            "Set the longest time between unsolicited advertisements.",
            "4 to 1800 seconds, default 600 (`MaxRtrAdvInterval`).",
        ),
        Topic::RaProfileMinInterval => (
            "Set the shortest time between unsolicited advertisements.",
            "3 seconds up to three quarters of `max-interval`. Unset is a third of `max-interval`, at least 3 (`MinRtrAdvInterval`).",
        ),
        Topic::RaProfileRouterLifetime => (
            "Set how long hosts use this router as a default router.",
            "0 (not a default router) or `max-interval` to 9000 seconds. Unset is three times `max-interval`.",
        ),
        Topic::RaProfileHopLimit => (
            "Set the hop limit hosts should use.",
            "0 to 255, default 64. 0 leaves it unspecified.",
        ),
        Topic::RaProfileManaged => (
            "Tell hosts to use DHCPv6 for addresses.",
            "Sets the Managed (M) flag. Off by default.",
        ),
        Topic::RaProfileOtherConfig => (
            "Tell hosts to use DHCPv6 for other settings.",
            "Sets the Other-config (O) flag. Off by default.",
        ),
        Topic::RaProfilePreference => (
            "Set the default router preference.",
            "`low`, `medium` (default) or `high` (RFC 4191).",
        ),
        Topic::RaProfileReachableTime => (
            "Set the reachable time hosts use.",
            "0 to 3600000 milliseconds. 0, the default, leaves it unspecified.",
        ),
        Topic::RaProfileRetransTimer => (
            "Set the retransmit timer hosts use.",
            "In milliseconds. 0, the default, leaves it unspecified.",
        ),
        Topic::RaProfileAdvertiseMtu => (
            "Advertise the link MTU.",
            "Adds the MTU option with the MTU of the link. Off by default.",
        ),
        Topic::RaProfilePrefix => (
            "Advertise an IPv6 prefix.",
            "`prefix <prefix> ...` adds one (at most 8). The prefix must have no host bits set and may not be link-local or multicast; it must be a /64 unless `no-autonomous` is on. `delete` removes it.",
        ),
        Topic::RaProfileRdnss => (
            "Advertise a recursive DNS server.",
            "`rdnss <address> ...` adds a unicast IPv6 address (at most 16), RFC 8106. `delete` removes it.",
        ),
        Topic::RaProfileDnssl => (
            "Advertise a DNS search domain.",
            "`dnssl <domain> ...` adds a domain name (at most 8), RFC 8106. `delete` removes it. The whole advertisement must fit 1240 bytes.",
        ),
        Topic::RaPrefixOffLink => (
            "Clear the on-link flag of the prefix.",
            "Off by default: the L flag is set and hosts treat the prefix as on-link. Turn this on to clear it.",
        ),
        Topic::RaPrefixNoAutonomous => (
            "Clear the autonomous flag of the prefix.",
            "Off by default: the A flag is set and hosts build addresses from the prefix (that needs a /64). Turn this on to clear it.",
        ),
        Topic::RaPrefixValidLifetime => (
            "Set the valid lifetime of the prefix.",
            "In seconds, default 2592000 (30 days).",
        ),
        Topic::RaPrefixPreferredLifetime => (
            "Set the preferred lifetime of the prefix.",
            "In seconds, default 604800 (7 days); at most the valid lifetime.",
        ),
        Topic::RaRdnssLifetime => (
            "Set the lifetime of the DNS server.",
            "0, or `max-interval` and up (no upper limit). Unset is three times `max-interval`.",
        ),
        Topic::RaDnsslLifetime => (
            "Set the lifetime of the search domain.",
            "0, or `max-interval` and up (no upper limit). Unset is three times `max-interval`.",
        ),
        Topic::IsisInstance => (
            "Create or delete an IS-IS instance.",
            "An IS-IS (ISO 10589, RFC 1195) router. `nos-isisd` runs one process per instance. A routing table claims it with `isis-instance`; interfaces join it through an `isis-profile`. `edit` creates it with defaults (level-1-2, wide metrics) if missing.",
        ),
        Topic::IsisInstanceNet => (
            "Set the Network Entity Title.",
            "`area.system-id.00` in hex, for example `49.0001.0000.0000.0001.00`. The area is 1 to 13 bytes, the system ID exactly 6 bytes and the NSEL must be `00`. The system ID must differ between instances on this host.",
        ),
        Topic::IsisInstanceType => (
            "Set the levels this router takes part in.",
            "`level-1`, `level-2` or `level-1-2` (default). A profile's circuit type must lie inside it.",
        ),
        Topic::IsisInstanceHostname => (
            "Set the dynamic hostname.",
            "Advertised in the Dynamic Hostname TLV (RFC 5301) so neighbors show a name instead of the system ID. Unset advertises none.",
        ),
        Topic::IsisInstanceMetricStyle => (
            "Set the metric format.",
            "Only `wide` (RFC 5305, 24-bit metrics) exists.",
        ),
        Topic::IsisInstanceOverload => (
            "Set the overload bit.",
            "When on, every LSP carries the overload bit (ISO 10589 section 7.3.19) so other routers send no transit traffic through this one.",
        ),
        Topic::IsisInstanceLeak => (
            "Leak level-2 routes into level 1.",
            "RFC 5302 route leaking, with the up/down bit set. Off by default.",
        ),
        Topic::IsisProfile => (
            "Create or delete an IS-IS circuit profile.",
            "A named set of IS-IS circuit parameters: levels, link type, metrics, hello timers, DIS priority. Interfaces and subinterfaces reference it with `isis <name>`. `edit` creates it with defaults (level-1-2, broadcast, metric 10, hello 10 s x 3, priority 64, padding on).",
        ),
        Topic::IsisProfileCircuitType => (
            "Set the levels of the circuit.",
            "`level-1`, `level-2` or `level-1-2` (default). Must lie inside the instance's `is-type`.",
        ),
        Topic::IsisProfileNetworkType => (
            "Set the link type.",
            "`broadcast` (LAN IIHs, DIS election; default) or `point-to-point` (RFC 5303 three-way handshake). A loopback cannot be `broadcast`.",
        ),
        Topic::IsisProfileMetric => (
            "Set the link metric of a level.",
            "1 to 16777214 (RFC 5305). Default 10.",
        ),
        Topic::IsisProfileHelloInterval => (
            "Set the hello interval of a level.",
            "Seconds, 1 to 600. Default 10.",
        ),
        Topic::IsisProfileHelloMultiplier => (
            "Set the hello multiplier.",
            "2 to 100, default 3. The holding time sent in hellos is multiplier x interval; a neighbor that stays silent that long goes down.",
        ),
        Topic::IsisProfilePriority => (
            "Set the DIS priority of a level.",
            "0 to 127, default 64. The highest priority wins the Designated IS election on a broadcast circuit; the highest MAC address breaks a tie.",
        ),
        Topic::IsisProfilePassive => (
            "Make the circuit passive.",
            "A passive circuit sends and accepts no hellos.",
        ),
        Topic::IsisProfilePadding => (
            "Pad hellos to the MTU.",
            "On by default (ISO 10589 section 8.4.2.1): hellos are padded with TLV 8 so a link that cannot carry full-size frames never reaches Up.",
        ),
        Topic::InterfaceIsisProfile => (
            "Attach an IS-IS profile.",
            "The name of an `isis-profile`. The commit is refused when it does not exist or when the same interface or subinterface has no `routing-table`.",
        ),
        Topic::RoutingTableIsisInstance => (
            "Bind an IS-IS instance to this table.",
            "One IS-IS instance per table and one table per instance. The commit is refused when the instance does not exist or another table claims it.",
        ),
        Topic::IsisInstanceAreaAuthentication => (
            "Authenticate level-1 LSPs and SNPs (area key).",
            "RFC 5304 HMAC-MD5 or RFC 5310 HMAC-SHA. A level-1 LSP or SNP that fails the check is dropped and counted; a purge without authentication is refused.",
        ),
        Topic::IsisInstanceDomainAuthentication => (
            "Authenticate level-2 LSPs and SNPs (domain key).",
            "Same rules as `area-authentication`, for level 2.",
        ),
        Topic::IsisAuthKey => (
            "One authentication key.",
            "A key id, an algorithm (`hmac-md5`, `hmac-sha1`, `hmac-sha224`, `hmac-sha256`, `hmac-sha384`, `hmac-sha512`), the label of an admin key holding the secret, and `current` on exactly one key. Every key is accepted on receive, so keys roll over without a flap. The id is on the wire for SHA only.",
        ),
        Topic::IsisAuthSendOnly => (
            "Sign but do not check.",
            "Transition mode: what we send is signed, what we receive is accepted with or without valid authentication. Turn it off once every router has the key.",
        ),
        Topic::IsisInstanceGracefulRestart => (
            "RFC 8706 graceful restart.",
            "`helper` (default) keeps a restarting neighbor's adjacency and routes; `restarter` also restarts gracefully itself after a SIGTERM or a crash; `off` ignores TLV 211.",
        ),
        Topic::IsisInstanceGracefulRestartTimers => (
            "Graceful restart timers, seconds.",
            "`t1` (default 3) resends the restart request; `t2` (default 60) bounds the database sync per level; `hold-time` (default 60) is how long neighbors keep us during a planned restart.",
        ),
        Topic::IsisInstanceMultiTopology => (
            "Route IPv6 in its own topology.",
            "RFC 5120 MT 2: IPv6 reachability and links go in TLVs 222, 237 and 229, and the IPv6 SPF uses only circuits in MT 2. Results go to the normal IPv6 table.",
        ),
        Topic::IsisInstanceSegmentRouting => (
            "RFC 8667 segment routing.",
            "The SRGB, the Prefix-SIDs and the flexible algorithms (RFC 9350) of this router in IS-IS. Give OSPF and IS-IS different SRGB ranges.",
        ),
        Topic::IsisInstanceSegmentRoutingEnabled => (
            "Turn segment routing on.",
            "Advertises TLV 242 SR capabilities, the Prefix-SIDs and an Adj-SID per adjacency, and installs labelled routes and MPLS entries.",
        ),
        Topic::IsisInstanceSegmentRoutingSrgb => (
            "The SRGB, the label block of Prefix-SIDs.",
            "`start` (default 16000) and `range` (default 8000). It must lie within labels 16 to 1048574 and cover no VPN label.",
        ),
        Topic::IsisPrefixSid => (
            "A Prefix-SID on a host prefix.",
            "A /32 or /128 (usually a loopback) and its index in the SRGB, unique in this instance.",
        ),
        Topic::IsisPrefixSidNoPhp => (
            "Penultimate-hop popping of this SID.",
            "`no-php` makes the hop before us keep the label; `explicit-null` (needs `no-php`) makes it send explicit null.",
        ),
        Topic::IsisInstanceLfa => (
            "Pre-install loop-free alternates.",
            "RFC 5286: each route with one next hop gets a backup next hop that does not loop back, used as soon as the primary link fails.",
        ),
        Topic::IsisInstanceRemoteLfa => (
            "Remote LFA through a PQ node.",
            "RFC 7490, with `lfa`: when no direct backup exists, tunnel to a PQ node, by IP-in-IP or, with `segment-routing enabled`, by the PQ node's Prefix-SID label. Enable it on every router of the level.",
        ),
        Topic::IsisProfileHelloAuthentication => (
            "Authenticate this circuit's hellos.",
            "Same key rules as `area-authentication`, for IIHs only: a neighbor with another key never comes Up.",
        ),
        Topic::IsisProfileBfd => (
            "BFD for this circuit's adjacencies.",
            "The name of a `bfd-profile`. RFC 6213: TLV 148 is sent; when both ends send it, the adjacency waits for the BFD session and goes down with it.",
        ),
        Topic::IsisProfileMultiTopology => (
            "Join the IPv6 topology.",
            "On by default. `disabled` keeps the circuit in MT 0 only, so no IPv6 route uses it when the instance runs `multi-topology ipv6`.",
        ),
        Topic::AnycastGatewayMac => (
            "Give EVPN SVI bridges one shared gateway MAC.",
            "A unicast MAC like `02:00:5e:10:00:01`. At top level it applies to every broadcast domain; on a broadcast domain it overrides the top-level one. The SVI bridge takes it in place, so a host that moves to another PE keeps a valid ARP entry for its gateway. Set the same value on every PE. Refused with a `vrrp-group` on the same domain and for the VRRP ranges `00:00:5e:00:01:xx` and `00:00:5e:00:02:xx`.",
        ),
        Topic::VrrpGroup => (
            "Run a VRRPv3 virtual router (RFC 9568) on this link.",
            "The key is the virtual router id, 1 to 255. The IPv4 and IPv6 virtual addresses of one group run as two virtual routers, each with its own virtual MAC (`00:00:5e:00:01:<vrid>`, `00:00:5e:00:02:<vrid>`). Needs a `routing-table` on the same attach point and, for IPv4, an IPv4 address there. Not on a port-aggregate subinterface, and not on a broadcast domain that has an `anycast-gateway-mac`.",
        ),
        Topic::VrrpVirtualAddress => (
            "Add a virtual address.",
            "An IPv4 or IPv6 address the Active router holds and answers ARP or ND for with the virtual MAC. Must not be an address of the device itself: the address owner (priority 255) is not supported.",
        ),
        Topic::VrrpPriority => (
            "Set the priority, 1 to 254.",
            "Default 100. The router with the highest priority becomes Active; on a tie, the higher primary address wins. 255 (the address owner) is not supported.",
        ),
        Topic::VrrpPreempt => (
            "Control preemption.",
            "`preempt enabled` (the default) lets a higher-priority Backup take over from the Active router; `preempt disabled` does not. `preempt-delay <seconds>` (0 to 3600) holds preemption off for that long after the group starts.",
        ),
        Topic::VrrpAdvertisementInterval => (
            "Set the advertisement interval, in centiseconds.",
            "1 to 4095, default 100 (one second). A Backup declares the Active router down after three intervals plus a skew that depends on its priority.",
        ),
        Topic::VrrpAcceptMode => (
            "Accept packets addressed to the virtual addresses.",
            "Off by default: while Active, packets addressed to a virtual address are dropped, except Neighbor Discovery; ARP is always answered. `show vrrp` counts the drops.",
        ),
        Topic::VrrpTrack => (
            "Lower the priority when a link or a BFD session fails.",
            "`track interface <device> decrement <n>`: while the device is down. `track bfd <peer> profile <bfd-profile> decrement <n>`: while the BFD session to the peer is not Up. `n` is 1 to 254; the effective priority never drops below 1.",
        ),
        Topic::VrrpShutdown => (
            "Stop the virtual router.",
            "The group sends a priority-0 advertisement, drops its virtual addresses and stays down until `shutdown` is removed.",
        ),
        Topic::RoutingTableMulticastRouting => (
            "Routed multicast (IGMP/MLD, PIM-SM, PIM-SSM, BSR) in this table.",
            "`nos-mrouted` opens one multicast routing socket per family for the table. Links take part through their own `multicast` section. See docs/protocols/multicast.md.",
        ),
        Topic::MulticastRoutingEnabled => (
            "Turn multicast routing on in this table.",
            "Required by every link of the table that sets `multicast igmp`, `mld` or `pim enabled`.",
        ),
        Topic::MulticastSsmRange => (
            "A Source-Specific Multicast group range.",
            "Empty means 232.0.0.0/8 and ff3x::/32. In an SSM range only (S,G) state exists: (*,G) joins and IGMPv2/MLDv1 reports are ignored and counted. Must be a multicast range and must not overlap an `rp` group range.",
        ),
        Topic::MulticastRp => (
            "A static Rendezvous Point.",
            "The unicast address of the RP for its `group` ranges (all groups of its family when empty). A BSR-learned RP wins for the same group unless `override` is set.",
        ),
        Topic::MulticastRpGroups => (
            "A group range served by this RP.",
            "A multicast prefix of the RP's family, outside the SSM ranges. Empty means all groups of the family.",
        ),
        Topic::MulticastRpOverride => (
            "This static RP wins over a BSR-learned RP.",
            "Off by default: the RFC 7761 hash over the BSR RP-Set decides for a group the BSR covers.",
        ),
        Topic::MulticastRpCandidate => (
            "Offer this router as RP through the BSR (C-RP-Adv).",
            "The key is a local address of a link in this table; one candidate per address family.",
        ),
        Topic::MulticastCandidatePriority => (
            "Candidate priority.",
            "For an RP candidate lower is preferred (default 192); for a BSR candidate higher is preferred (default 64).",
        ),
        Topic::MulticastRpAdvPeriod => (
            "Seconds between Candidate-RP Advertisements.",
            "Default 60. The RP-Set holdtime the RP advertises is 2.5 times this period.",
        ),
        Topic::MulticastBsrCandidate => (
            "Stand for Bootstrap Router election (RFC 5059).",
            "The key is a local address of a link in this table; one candidate per address family. Highest priority, then highest address, wins.",
        ),
        Topic::MulticastBsrHashMaskLen => (
            "Hash mask length the BSR advertises.",
            "Default 30 for IPv4 and 126 for IPv6. Groups that share the masked bits map to the same RP.",
        ),
        Topic::MulticastSptThreshold => (
            "When a last-hop router switches to the source tree.",
            "`immediate` (default) joins the source on the first packet; `infinity` stays on the shared tree.",
        ),
        Topic::MulticastRegisterSuppression => (
            "Seconds a DR stops registering after a Register-Stop.",
            "Default 60. The DR sends a Null-Register 5 seconds before the timer expires.",
        ),
        Topic::MulticastRegisterSource => (
            "Source address of the Registers this router sends.",
            "Must be an address of a link in this table. Default: the address of the interface toward the RP.",
        ),
        Topic::MulticastAnycastRp => (
            "An RP address that several routers share (Anycast-RP, RFC 4610).",
            "The key is the shared address, a local address of this table (usually on its loopback). The address also needs an `rp` or `rp-candidate` entry, on every router of the domain for `rp`. The router that gets a Register copies it to every `peer`.",
        ),
        Topic::MulticastAnycastRpSelf => (
            "This router's own address in the Anycast-RP set.",
            "A local address of this table, not the shared address: the source of the Register copies. The other routers of the set name it as a `peer`.",
        ),
        Topic::MulticastAnycastRpPeer => (
            "The own address of another router of the Anycast-RP set.",
            "Its `self` address, never the shared one. Every router of the set must list all the others.",
        ),
        Topic::MulticastSsmMap => (
            "A static SSM mapping for hosts without IGMPv3 or MLDv2.",
            "The key is a group range inside an SSM range. An IGMPv1/v2 or MLDv1 report for a group of it joins (S,G) for each `source`; several matching ranges add up. Without a mapping such a report is ignored and counted.",
        ),
        Topic::MulticastSsmMapSource => (
            "A source that this SSM mapping joins.",
            "A unicast address of the range's family.",
        ),
        Topic::InterfaceMulticast => (
            "IGMP/MLD router side and PIM on this link.",
            "Needs a routing table with `multicast-routing enabled`. On a broadcast domain it is exclusive with the bridge `multicast-querier`: the router side queries on the SVI.",
        ),
        Topic::MulticastIgmp => (
            "Run the IGMP router side on this link.",
            "Querier election and group membership (IGMPv1/2/3, RFC 3376); members become outgoing interfaces of the multicast routes.",
        ),
        Topic::MulticastMld => (
            "Run the MLD router side on this link.",
            "Querier election and group membership (MLDv1/2, RFC 3810).",
        ),
        Topic::MulticastIgmpVersion => (
            "IGMP version of the queries, 2 or 3.",
            "Default 3. Requires `igmp`. Older hosts are handled in compatibility mode either way.",
        ),
        Topic::MulticastMldVersion => (
            "MLD version of the queries, 1 or 2.",
            "Default 2. Requires `mld`.",
        ),
        Topic::MulticastQueryInterval => (
            "Seconds between general queries.",
            "Default 125.",
        ),
        Topic::MulticastQueryResponse => (
            "Maximum response time of a general query, seconds.",
            "Default 10. Must be smaller than the query interval.",
        ),
        Topic::MulticastRobustness => (
            "IGMP/MLD robustness variable.",
            "Default 2, at least 2. Membership lasts robustness times the query interval plus the response time.",
        ),
        Topic::MulticastLastMemberQuery => (
            "Milliseconds between group-specific queries after a leave.",
            "Default 1000.",
        ),
        Topic::MulticastTtlThreshold => (
            "Minimum TTL (hop limit) to forward out of this link.",
            "Default 1: every packet that can still be forwarded.",
        ),
        Topic::Pim => (
            "PIM on this link.",
            "PIM-SM outside the SSM ranges and PIM-SSM inside them (RFC 7761).",
        ),
        Topic::PimEnabled => (
            "Run PIM on this link.",
            "Sends Hellos, elects the DR and exchanges Join/Prune with the neighbors.",
        ),
        Topic::PimHelloInterval => (
            "Seconds between PIM Hellos.",
            "Default 30; the advertised holdtime is 3.5 times this value.",
        ),
        Topic::PimDrPriority => (
            "DR priority, higher wins.",
            "Default 1. Ties go to the highest address.",
        ),
        Topic::PimJoinPruneInterval => (
            "Seconds between periodic Join/Prune messages.",
            "Default 60; the holdtime is 3.5 times this value.",
        ),
        Topic::PimPruneDelay => (
            "LAN Prune Delay propagation delay, milliseconds.",
            "Default 500 (RFC 7761 section 4.9.2).",
        ),
        Topic::BroadcastDomainOismSbd => (
            "This domain is the OISM Supplementary Broadcast Domain of its table.",
            "RFC 9625: the SBD carries routed multicast between PEs that do not share the source's domain. It needs a vni, an SVI in a routing table with `multicast-routing oism enabled`, `multicast igmp|mld` and no member ports. One per table.",
        ),
        Topic::BroadcastDomainOismPmsiVni => (
            "Second VNI of this domain: the label of its OISM S-PMSI A-D route.",
            "RFC 9625 section 5.2: needed when the table runs `oism ipmg`. It must differ from every domain VNI, every other oism-pmsi-vni and every l3-vni.",
        ),
        Topic::MulticastOism => (
            "EVPN Optimized Inter-Subnet Multicast (RFC 9625) in this IP-VRF.",
            "Routes tenant multicast between the table's EVPN domains on every PE, with the SBD between PEs. Needs an evpn l3-vni and multicast routing.",
        ),
        Topic::OismEnabled => (
            "Turn OISM on in this table.",
            "Every EVPN domain of the table then needs igmp/mld snooping and `multicast igmp|mld`; exactly one domain is `oism-sbd`.",
        ),
        Topic::OismTenantRouterCase => (
            "Where tenant multicast routers may sit (RFC 9625 section 3.3).",
            "`no-router` (case 1, default), `multi-bd` (case 2: only SBD-SMET routes) or `single-bd` (case 3).",
        ),
        Topic::OismGatewayBd => (
            "Domain of the external PIM router (RFC 9625 section 6.2).",
            "Its attachment circuits are interested in every flow; the domain originates a SMET `(*,*)`.",
        ),
        Topic::OismIpmg => (
            "Act as IP Multicast Gateway toward non-OISM PEs (RFC 9625 section 5).",
            "Sets the IPMG flag; the elected IPMG-DF of a domain relays and routes for the non-OISM PEs. Every domain then needs an `oism-pmsi-vni`.",
        ),
        Topic::OismPeg => (
            "Act as PIM/EVPN Gateway (RFC 9625 section 6.1.4).",
            "Sets the PEG flag on the SBD; the elected PEG DR of a domain without PIM is its first-hop router toward the external PIM domain.",
        ),
        Topic::InterfaceRaProfile => (
            "Attach an IPv6 Router Advertisement profile.",
            "The name of an `ra-profile`. The commit is refused when it does not exist, on a loopback, on a port aggregate member, and, on a subinterface, without a `routing-table` on that subinterface.",
        ),
        Topic::PipeJq => (
            "Filter a show command's JSON output with a jq expression.",
            "`show <command> | jq <expression>` runs a small subset of jq over the `| json` \
             data and prints each result as compact JSON, one per line (strings stay quoted). \
             Supported: paths (`.a.b`, `.a[2]`, `.[]`, `.\"key\"`), `|`, `select(path)`, \
             `select(path == != < <= > >= literal)`, `length` and `{key: path, ...}`. A \
             missing key is `null`; comparing different kinds is false (`!=` true). The \
             expression holds at most 512 bytes and 16 stages, and a run at most 100000 \
             results. Example: `show bfd sessions | jq '.[] | select(.state == \"up\")'`. \
             Only commands that list `| json` support it. `show route <table>` and `show \
             bgp routes` stream: the program must start with `.[]` (it then runs per row, in \
             one page of memory) or be `length` (a row count); `show bgp routes` presents the \
             rows of every instance as one stream.",
        ),
        Topic::LldpMedProfile => (
            "Create or delete an LLDP-MED profile.",
            "A named set of LLDP-MED (ANSI/TIA-1057) settings: network policies, PoE values and `advertise-always`. An interface attaches one with `lldp-med-profile <name>`. `edit` creates it empty; `delete` removes it, and the commit is refused while an interface still references it.",
        ),
        Topic::LldpMedProfileNetworkPolicy => (
            "Add or remove a network policy.",
            "Tells the neighbor which VLAN, 802.1p priority and DSCP to use for one application type: `voice`, `voice-signaling`, `guest-voice`, `guest-voice-signaling`, `softphone-voice`, `video-conferencing`, `streaming-video` or `video-signaling`. At most one policy per type, at most 8 per profile.",
        ),
        Topic::LldpMedPolicyVlan => (
            "Set the policy's VLAN id.",
            "From 0 to 4094. 0 means priority-tagged frames only. Unset means no VLAN (untagged).",
        ),
        Topic::LldpMedPolicyTagged => (
            "Mark the policy's frames as 802.1Q tagged.",
            "On or off, default off. Needs a `vlan`; the commit is refused otherwise.",
        ),
        Topic::LldpMedPolicyPriority => (
            "Set the 802.1p priority.",
            "From 0 to 7, default 0.",
        ),
        Topic::LldpMedPolicyDscp => (
            "Set the DSCP value.",
            "From 0 to 63, default 0.",
        ),
        Topic::LldpMedPolicyUnknown => (
            "Flag the policy as required but unknown.",
            "On or off, default off. The TIA-1057 `U` flag: the port needs this application type but has no policy for it, so the neighbor should ignore the other fields.",
        ),
        Topic::LldpMedProfilePoe => (
            "Set the power-via-MDI values to advertise.",
            "The values are advertised as configured and never measured: NOS has no PoE hardware. Unset sends no power TLV.",
        ),
        Topic::LldpMedPoeSource => (
            "Set the power source.",
            "`primary` (default) or `backup`.",
        ),
        Topic::LldpMedPoePriority => (
            "Set the power priority.",
            "`critical`, `high` or `low` (default).",
        ),
        Topic::LldpMedPoePower => (
            "Set the advertised power.",
            "In units of 0.1 W, from 0 to 1023. 154 means 15.4 W.",
        ),
        Topic::LldpMedProfileAdvertiseAlways => (
            "Send the LLDP-MED TLVs without waiting for a neighbor.",
            "On or off, default off. By default a port stays silent until a neighbor sends LLDP-MED capabilities. On makes it send first, which a NOS-to-NOS link needs.",
        ),
        Topic::InterfaceLldpMedProfile => (
            "Attach an LLDP-MED profile.",
            "The name of an `lldp-med-profile`. The commit is refused when it does not exist, and on a loopback.",
        ),
        Topic::InterfaceLldpLocation => (
            "Set this port's location.",
            "Where the port is, as an emergency number (`elin`), a civic address and/or coordinates. It is per port because a profile is shared by many ports. The commit is refused without an `lldp-med-profile` on the same interface, and on a loopback.",
        ),
        Topic::LldpLocationElin => (
            "Set the Emergency Location Identification Number.",
            "10 to 25 ASCII digits.",
        ),
        Topic::LldpLocationCivic => (
            "Set the civic address.",
            "An RFC 4776 civic address: `what`, `country` and a list of `element`s. It encodes to at most 250 bytes.",
        ),
        Topic::LldpLocationCoordinate => (
            "Set the coordinates.",
            "An RFC 3825 location: latitude, longitude, optional altitude and the datum. Values are decimal strings.",
        ),
        Topic::LldpCivicWhat => (
            "Set which location the address describes.",
            "0: the DHCP server, 1: the network element, 2: the client. Default 0.",
        ),
        Topic::LldpCivicCountry => (
            "Set the country code.",
            "Two uppercase letters (ISO 3166), for example `FR`.",
        ),
        Topic::LldpCivicElementList => (
            "Add or remove a civic element.",
            "Keyed by the RFC 4776 CAtype (for example 3 city, 6 street, 19 building number). At most 16 elements.",
        ),
        Topic::LldpCivicElementValue => (
            "Set the element's text.",
            "Not empty. The whole address encodes to at most 250 bytes.",
        ),
        Topic::LldpCoordinateLatitude => (
            "Set the latitude.",
            "A decimal number of degrees from -90 to 90, for example `48.8566`.",
        ),
        Topic::LldpCoordinateLatitudeResolution => (
            "Set the latitude resolution.",
            "The number of valid bits, from 0 to 34, default 34. 0 means unknown.",
        ),
        Topic::LldpCoordinateLongitude => (
            "Set the longitude.",
            "A decimal number of degrees from -180 to 180, for example `2.3522`.",
        ),
        Topic::LldpCoordinateLongitudeResolution => (
            "Set the longitude resolution.",
            "The number of valid bits, from 0 to 34, default 34. 0 means unknown.",
        ),
        Topic::LldpCoordinateAltitude => (
            "Set the altitude.",
            "A decimal number in `altitude-unit`. Unset sends no altitude.",
        ),
        Topic::LldpCoordinateAltitudeUnit => (
            "Set the altitude unit.",
            "`meters` (default) or `floors`.",
        ),
        Topic::LldpCoordinateAltitudeResolution => (
            "Set the altitude resolution.",
            "The number of valid bits, from 0 to 30, default 0 (unknown).",
        ),
        Topic::LldpCoordinateDatum => (
            "Set the geodetic datum.",
            "`wgs84` (default), `nad83-navd88` or `nad83-mllw`.",
        ),
    };
    CommandDoc {
        topic,
        summary: summary.to_string(),
        detail: detail.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every topic a client might ever ask for, kept here (not in
    /// `nos-proto`) purely so this test can enumerate them — no client
    /// needs the full list, since `Request::Describe` is scoped to one
    /// topic at a time.

    #[test]
    fn every_topic_has_non_empty_doc() {
        for &topic in Topic::ALL {
            let doc = command_doc(topic);
            assert_eq!(doc.topic, topic);
            assert!(!doc.summary.is_empty(), "{topic:?} has empty summary");
            assert!(!doc.detail.is_empty(), "{topic:?} has empty detail");
        }
    }
}
