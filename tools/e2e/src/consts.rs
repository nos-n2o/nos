//! Addresses, ASNs, names and IDs shared by the phases. Every prefix/address
//! comes from an RFC 5737 (IPv4) / RFC 3849 (IPv6) documentation block, with a
//! distinct sub-block per scenario so log lines from different phases are
//! never confusable.

use crate::lab::Addr;
/// The user every router's *seeded* config carries, and what the harness logs
/// in as (`POST /v1/login`) to get the client certificate its REST calls use.
/// Kernel table of `rt1`: the first and only routing table each router
/// configures, and `table_registry` allocates from 100, so it is always 100
/// (same reasoning as the other table ids).
pub const RT1_KERNEL_TABLE: u32 = 100;
pub const E2E_USER: &str = "e2e";
pub const E2E_PASSWORD: &str = "e2e-password";
/// The `pam` phase: the service file the image ships (`pam/nos-sshd.pam`), a wrong
/// password and a user that does not exist (no NSS is needed: `pamtester` names the user).
pub const PAM_SERVICE: &str = "nos-sshd";
pub const PAM_WRONG_PASSWORD: &str = "not-the-password";
/// The `pam` phase's NSS step (#999): a user created and deleted over REST.
pub const NSS_USER: &str = "nss-alice";
pub const NSS_PASSWORD: &str = "nss-alice-pw";
pub const NSS_TX: &str = "pam-nss";
pub const PAM_UNKNOWN_USER: &str = "nobody-here";
/// The `rest` phase's throwaway user for password-change checks.
pub const REST_USER: &str = "rest-user";
/// Where `nos-watchdogd` publishes the CA REST client certificates chain to —
/// read out of the container over the docker API, never fetched over the network.
pub const REST_CA_PATH: &str = "/run/nos/pki/rest-ca.crt";

pub const NET: &str = "nos-verify-net";
/// Two extra single-purpose docker networks, connected only to router-a, for
/// `port-aggregate` — bonding needs >=2 real distinct links, which no other
/// scenario's shared eth0 can provide. Docker names interfaces in connection
/// order, so router-a ends up with eth1/eth2.
pub const NET_BOND1: &str = "nos-verify-net-bond1";
pub const NET_BOND2: &str = "nos-verify-net-bond2";
pub const SUBNET: Addr = Addr("10.50.0.0/24");
/// A fixed ULA (RFC 4193) block so the docker network itself — and thus each
/// container's eth0 — has IPv6 enabled at the kernel level at all. Never
/// assigned to nos's own config.
pub const SUBNET6: Addr = Addr("fd00:10:50::/64");

pub const IP_A: Addr = Addr("10.50.0.2");
pub const IP_B: Addr = Addr("10.50.0.3");
pub const IP_C: Addr = Addr("10.50.0.4");
/// The throwaway router of the `rest` phase's destructive checks.
pub const IP_R: Addr = Addr("10.50.0.5");
/// The `ztp` phase (#1841): the router that boots with no config, the stub that
/// serves it (DHCP, DNS, HTTP, HTTPS), the address the stub leases, and the
/// host name its DNS answers.
pub const IP_Z: Addr = Addr("10.50.0.70");
pub const ZTP_STUB: &str = "ztp-stub";
pub const IP_ZTP_STUB: Addr = Addr("10.50.0.71");
pub const IP_ZTP_OFFER: Addr = Addr("10.50.0.72");
pub const ZTP_HOST: &str = "ztp.lab";
/// `ospf-remote-lfa`'s fourth and fifth ring routers.
pub const IP_D: Addr = Addr("10.50.0.13");
pub const IP_E: Addr = Addr("10.50.0.14");
/// The `lldp` phase's second management address on router-b: TEST-NET-1, on
/// no interface, so it is advertised with the "unknown" interface numbering.
pub const MGMT_NOWHERE: &str = "192.0.2.1";
/// The `evpn` phase's third-party speaker (GoBGP), which originates the EVPN
/// routes no NOS router can yet.
pub const IP_G: Addr = Addr("10.50.0.6");
pub const ASN_G: u32 = 65010;
pub const RID_G: &str = "6.6.6.6";
pub const GOBGP_IMAGE: &str = "nos-e2e-gobgp:local";
/// `stp-mstp-interop`'s peer (#1593): mstpd (https://github.com/mstpd/mstpd,
/// GPL-2.0-or-later, see its `LICENSE`), the Linux user-space RSTP/MSTP daemon.
/// A test fixture built by the harness from the pinned release tarball, never
/// shipped. The version is in the image tag so a bump rebuilds. The build
/// patches its packet socket (see `phases::stp_interop`).
pub const MSTPD_VERSION: &str = "0.2.0";
pub const MSTPD_IMAGE: &str = "nos-e2e-mstpd:0.2.0";
/// SHA-256 of `https://github.com/mstpd/mstpd/archive/refs/tags/0.2.0.tar.gz`
/// (tag object -> commit 8995e5d11ee89f2251734e34cea711bb5a5bb911).
pub const MSTPD_SHA256: &str = "37cbc03ab14763a2d477d2230508ab98c2acec43fa869b985c264d44e125c386";
/// router-m, the mstpd container of `stp-mstp-interop`.
pub const IP_M: Addr = Addr("10.50.0.60");
/// Same release `tools/bench-bgp.sh` pins.
pub const GOBGP_VERSION: &str = "4.9.0";
pub const ASN_A: u32 = 65001;
/// `as4`: router-a's four-octet ASN, and the 2-byte-only ExaBGP speaker
/// (`router-g`) it peers, which an RFC 6793 "old" speaker sees as AS_TRANS.
pub const AS_TRANS: u32 = 23456;
pub const ASN_A4: u32 = 4_200_000_001;
/// ExaBGP's route for router-a to learn, and the four-octet ASN hidden in its
/// AS4_PATH (0xFA56EA02) behind an AS_TRANS in the 2-byte AS_PATH.
pub const AS4_LEARNED_PREFIX: &str = "203.0.113.0/24";
pub const AS4_HIDDEN_ASN: u32 = 4_200_000_002;
/// The four-octet AGGREGATOR ASN ExaBGP hides behind AS_TRANS + AS4_AGGREGATOR
/// (RFC 6793 §4.2.3) in the `as4` phase, and the aggregating router-id.
pub const AS4_AGGREGATOR_ASN: u32 = 4_200_000_003;
pub const AS4_AGGREGATOR_ID: &str = "192.0.2.9";
/// RFC 7606: ExaBGP announces this with a 3-byte (malformed) COMMUNITY, which
/// router-a must treat as a withdraw instead of resetting the session.
pub const AS4_BAD_PREFIX: &str = "203.0.114.0/24";
/// `malformed-update`, RFC 6793 §4.1: ExaBGP sends an AS4_PATH on a four-octet
/// session; router-a learns the route and drops the attribute.
pub const AS4_FORGED_PREFIX: &str = "203.0.134.0/24";
/// `malformed-update`, RFC 7606 §7.9: an ORIGINATOR_ID equal to router-a's own
/// id from an eBGP peer is discarded, not a reflection loop; the route is learned.
pub const ORIGINATOR_EBGP_PREFIX: &str = "203.0.135.0/24";
/// `malformed-update`, RFC 7606 §7.8: a zero-length COMMUNITY is a withdraw.
pub const EMPTY_COMMUNITY_PREFIX: &str = "203.0.136.0/24";
/// RFC 4271 §6.3: ExaBGP announces this with the class-E next hop `240.0.0.1`,
/// which router-a must treat as a withdraw (session kept).
pub const BAD_NEXT_HOP_PREFIX: &str = "203.0.130.0/24";
/// `unknown-attribute` (#1035): ExaBGP's routes carrying an unrecognized
/// optional transitive attribute (type 153), two 600-byte ones (the second is
/// over the 1024-byte cap) and an unknown well-known attribute (type 152).
pub const UNKNOWN_ATTR_PREFIX: &str = "203.0.131.0/24";
pub const UNKNOWN_CAP_PREFIX: &str = "203.0.132.0/24";
pub const UNKNOWN_WELL_KNOWN_PREFIX: &str = "203.0.133.0/24";
/// `bgp-role`: the route ExaBGP, a customer of router-b, announces carrying an
/// OTC attribute (RFC 9234 §5: a leak, since a customer never sets it).
pub const OTC_LEAK_PREFIX: &str = "203.0.115.0/24";
/// `bgp-role` (#872): a plain route from the role-less ExaBGP customer, to
/// show an unset `this.bgp.remote_role` compares `!=` true and `==` false.
pub const OTC_PLAIN_PREFIX: &str = "203.0.131.0/24";
/// `maximum-prefix`: the IPv4 routes ExaBGP announces to router-a — one more
/// than the limit the phase trips.
pub const MAX_PREFIX_ROUTES: [&str; 3] = ["203.0.113.0/24", "203.0.115.0/24", "203.0.116.0/24"];
/// `confederation` (RFC 5065): router-a and router-b are member ASes of
/// `CONFED_ID`; ExaBGP (router-g, `ASN_G`) is outside it, peering router-a.
/// ExaBGP announces `CONFED_LEARNED_PREFIX` normally, `CONFED_LOOP_PREFIX`
/// with `CONFED_ID` in its path, and `CONFED_BAD_PREFIX` with an
/// AS_CONFED_SEQUENCE (which an external peer must never send).
pub const CONFED_ID: u32 = 65100;
pub const CONFED_ASN_A: u32 = 65101;
pub const CONFED_ASN_B: u32 = 65102;
pub const CONFED_LEARNED_PREFIX: &str = "203.0.117.0/24";
pub const CONFED_LOOP_PREFIX: &str = "203.0.118.0/24";
pub const CONFED_BAD_PREFIX: &str = "203.0.119.0/24";
/// `local-as`: the AS router-a (`ASN_A`) presents to ExaBGP (router-g,
/// `ASN_G`, configured with `peer-as LOCAL_AS`). ExaBGP announces
/// `LOCAL_AS_LEARNED_PREFIX` normally and `LOCAL_AS_LOOP_PREFIX` with
/// `LOCAL_AS` in its path.
pub const LOCAL_AS: u32 = 65020;
pub const LOCAL_AS_LEARNED_PREFIX: &str = "203.0.122.0/24";
pub const LOCAL_AS_LOOP_PREFIX: &str = "203.0.123.0/24";
/// `local-as` (#392): announced with a first AS (`FORGED_FIRST_AS`) that is
/// not ExaBGP's (`ASN_G`), the peer AS router-a is configured with.
pub const LOCAL_AS_FORGED_PREFIX: &str = "198.18.77.0/24";
pub const FORGED_FIRST_AS: u32 = 65777;
/// `add-path`: the prefix ExaBGP (router-g) announces to router-a as RFC
/// 7911 path 1 (MED `ADD_PATH_MED_1`), path 2 (`ADD_PATH_MED_2`, the best)
/// and, for the send half, path 3 (`ADD_PATH_MED_3`): router-a ranks them 2,
/// 3, 1. Path N carries community 65000:N (`add_path_community`), which —
/// unlike MED — crosses router-a's eBGP session to router-b.
pub const ADD_PATH_PREFIX: &str = "203.0.124.0/24";
pub const ADD_PATH_MED_1: u32 = 50;
pub const ADD_PATH_MED_2: u32 = 10;
pub const ADD_PATH_MED_3: u32 = 30;

/// Community 65000:`id` as the `u32` nos-bgpd logs.
pub const fn add_path_community(id: u32) -> u32 {
    (65000 << 16) | id
}
/// `rpki`: the StayRTR cache (RFC 8210) router-a validates against, and an
/// address nothing answers on, configured as the more preferred cache so the
/// phase sees the failover. The ASN the first VRP set wrongly authorizes for
/// `REDISTRIBUTE_PREFIX` (router-b, `ASN_B`, really originates it).
pub const RPKI_CACHE: &str = "rpki-cache";
pub const IP_RPKI: Addr = Addr("10.50.0.8");
pub const IP_RPKI_DEAD: Addr = Addr("10.50.0.9");
pub const RPKI_WRONG_ASN: u32 = 64999;
/// `rpki`, #498: `nos-rtr-stub`, a cache requiring TCP-MD5 from router-a
/// (StayRTR cannot sign its session), and the key it and router-a share.
pub const RTR_STUB: &str = "rtr-stub";
pub const IP_RTR_STUB: Addr = Addr("10.50.0.10");
pub const RTR_STUB_KEY: &str = "rtr-s3cr3t";
/// `aaa`, #1153: `nos-radius-stub`, the scripted RADIUS server router-a logs
/// users in against, and the shared secret both sides hold.
pub const RADIUS_STUB: &str = "radius-stub";
pub const IP_RADIUS_STUB: Addr = Addr("10.50.0.16");
pub const RADIUS_SECRET: &str = "radius-sh4red";
/// `aaa`, #1155: `nos-tacacs-stub`, the scripted TACACS+ server, its port and key.
pub const TACACS_STUB: &str = "tacacs-stub";
pub const IP_TACACS_STUB: Addr = Addr("10.50.0.17");
pub const TACACS_PORT: u16 = 4949;
pub const TACACS_KEY: &str = "tacacs-sh4red";
/// `rpki`, RFC 8097 (#162): ExaBGP's two routes to router-a — one a VRP makes
/// invalid (authorizes `RPKI_WRONG_ASN`), one no VRP covers but tagged with
/// RFC 8097 "invalid", which router-a must ignore from eBGP.
pub const RPKI_INVALID_PREFIX: &str = "203.0.120.0/24";
pub const RPKI_TAGGED_PREFIX: &str = "203.0.121.0/24";
pub const STAYRTR_IMAGE: &str = "rpki/stayrtr:v0.6.4";
/// `rpki`, ASPA (#2062): a cache speaking RTR version 2 over TLS. No version of
/// `StayRTR` does either. Its data is one SLURM file, no trust anchor.
pub const ROUTINATOR: &str = "routinator";
pub const IP_ROUTINATOR: Addr = Addr("10.50.0.41");
pub const ROUTINATOR_IMAGE: &str =
    "nlnetlabs/routinator@sha256:425f5a6fce8e57960b89d28b7a8387b0677f789823922687686042f7ae369961";
/// ExaBGP's four ASPA routes to its provider router-a. The origin's record
/// names ExaBGP; another provider; there is none; and an `AS_SET`.
pub const ASPA_VALID_PREFIX: &str = "203.0.126.0/24";
pub const ASPA_LEAKED_PREFIX: &str = "203.0.127.0/24";
pub const ASPA_UNKNOWN_PREFIX: &str = "203.0.128.0/24";
pub const ASPA_SET_PREFIX: &str = "203.0.129.0/24";
pub const ASPA_VALID_ORIGIN: u32 = 65201;
pub const ASPA_LEAKED_ORIGIN: u32 = 65202;
pub const ASPA_UNKNOWN_ORIGIN: u32 = 65203;
/// The only provider of `ASPA_LEAKED_ORIGIN` at first.
pub const ASPA_OTHER_PROVIDER: u32 = 65209;
/// `bmp` (#878): the GoBMP collector, pinned by digest (its last tagged
/// release is from 2022; `:latest` moves), dumping to the console. 10.50.0.40
/// is free in the lab network. `FROM scratch`: no shell, no healthcheck.
pub const GOBMP_IMAGE: &str =
    "sbezverk/gobmp@sha256:e905f70d90f30d1eee60d04ac74c1fc4d41116fd3e53ba8bba7ae9b4201bfb30";
pub const BMP_COLLECTOR: &str = "bmp-collector";
pub const IP_BMP: Addr = Addr("10.50.0.40");
pub const BMP_PORT: u16 = 5000;
pub const EXABGP_IMAGE: &str = "nos-e2e-exabgp:local";
/// Same release `tools/bench-bgp.sh` pins.
pub const EXABGP_VERSION: &str = "5.0.13";
/// `route-refresh-stale`: the ExaBGP image's own python3, running the scripted
/// speaker `phases/borr.py` instead of ExaBGP.
pub const PY_SPEAKER_IMAGE: &str = "nos-e2e-pyspeaker:local";
/// `route-refresh-stale`: the prefix the scripted speaker re-announces inside
/// its unterminated refresh, and the one it doesn't.
pub const RR_STALE_KEPT: &str = "203.0.130.0/24";
pub const RR_STALE_PURGED: &str = "203.0.131.0/24";
/// `unnegotiated-family`: what the scripted speaker announces for a family it
/// never negotiated (SAFI 2, AFI 2) and the IPv4 unicast control after them.
pub const UNNEG_MCAST: &str = "203.0.132.0/24";
/// #2063: the routes the scripted speaker sends around its malformed MP_REACH.
pub const UNNEG_V6_GOOD: &str = "2001:db8:dd1::/48";
pub const UNNEG_V6_LATE: &str = "2001:db8:dd2::/48";
pub const UNNEG_CONTROL2: &str = "198.18.221.0/24";
pub const UNNEG_V6: &str = "2001:db8:622::/48";
pub const UNNEG_CONTROL: &str = "203.0.133.0/24";
/// `evpn-fdb`: router-a's broadcast domain and its EVPN identity. The import
/// Route Target is the one GoBGP tags its routes with (`65010:10000`); the
/// export one is router-a's own. `EVPN_LOCAL_MAC` is what the helper pins on
/// the bridge, `EVPN_REMOTE_MAC` what GoBGP announces.
pub const EVPN_DOMAIN: &str = "bd-evpn";
pub const EVPN_VNI: u32 = 10100;
pub const EVPN_RD: &str = "65001:1";
pub const EVPN_RT_IMPORT: &str = "65010:10000";
pub const EVPN_RT_EXPORT: &str = "65001:10100";
pub const EVPN_LOCAL_MAC: &str = "02:00:00:00:00:01";
pub const EVPN_REMOTE_MAC: &str = "aa:bb:cc:00:00:01";
pub const EVPN_OTHER_RT_MAC: &str = "aa:bb:cc:00:00:02";
/// A second matching-RT MAC, numerically above `EVPN_REMOTE_MAC`: the one a
/// `max-remote-macs 1` ceiling evicts (the lowest MAC address wins).
pub const EVPN_EXTRA_MAC: &str = "aa:bb:cc:00:00:03";
pub const EVPN_EXTRA_IP: &str = "192.0.2.11";
/// How `nos_proto::bgp::community_name` renders RFC 8326 GRACEFUL_SHUTDOWN.
pub const EVPN_GS_NAME: &str = "graceful-shutdown";
pub const EVPN_PORT: &str = "evpn0";
/// `evpn-fdb` (#626): the tunnel endpoint of GoBGP's ingress-replication PMSI,
/// deliberately not GoBGP's own address (`IP_G`, the Originating Router IP and
/// next hop): the flood entry must follow the PMSI.
pub const EVPN_PMSI_ENDPOINT: &str = "10.50.0.77";
/// `evpn-fdb`'s Type-2-with-IP checks: an ARP binding pinned on the bridge for
/// `EVPN_LOCAL_MAC`, the domain's SVI address (`redistribute from connected`),
/// and the address GoBGP's `macadv` carries (`macadv` in `evpn_fdb`).
pub const EVPN_HOST_IP: &str = "198.51.100.7";
pub const EVPN_SVI_ADDRESS: &str = "203.0.113.1/24";
pub const EVPN_SVI_IP: &str = "203.0.113.1";
pub const EVPN_REMOTE_IP: &str = "192.0.2.10";
/// `evpn-fdb`'s MAC mobility check (RFC 7432 §7.7/§15): GoBGP announces this
/// one first, then the local helper pins the *same* MAC on `EVPN_PORT` — a
/// local-vs-remote conflict — and router-a's own local claim must win.
pub const EVPN_MOBILE_MAC: &str = "aa:bb:cc:00:00:03";
/// `evpn-fdb`'s mobility-across-a-withdraw leg (#1785, `evpn_mobility.py`): one
/// MAC announced from two VTEPs in turn.
pub const EVPN_MOVE_MAC: &str = "aa:bb:cc:00:00:09";
pub const EVPN_MOVE_PE1: &str = "10.50.0.78";
pub const EVPN_MOVE_PE2: &str = "10.50.0.79";
/// `lacp`: each router's configured LACP Actor System ID (`lacp-system-id`).
pub const LACP_SYSTEM_ID_A: &str = "02:00:00:00:0a:01";
pub const LACP_SYSTEM_ID_B: &str = "02:00:00:00:0b:01";
/// Actor System/Port Priorities the `lacp` phase configures per router (any
/// distinct non-default values do), and the system priority it changes
/// router-a to afterwards to prove a change restarts and renegotiates.
pub const LACP_SYSTEM_PRIORITY_A: u16 = 100;
pub const LACP_SYSTEM_PRIORITY_B: u16 = 200;
pub const LACP_PORT_PRIORITY_A: u16 = 1000;
pub const LACP_PORT_PRIORITY_B: u16 = 2000;
pub const LACP_SYSTEM_PRIORITY_A_CHANGED: u16 = 150;
/// `evpn-esi`: the Ethernet Segment on router-a's bond, the origin address of
/// the peer PE GoBGP plays (below router-a's, so it wins the DF election for
/// the even `EVPN_VNI`), and a MAC pinned behind the bond.
pub const ESI: &str = "00:11:22:33:44:55:66:77:88:99";
pub const ESI_PEER_ORIGIN: Addr = Addr("10.50.0.1");
/// Where `evpn-esi`'s FRR PE sits on the docker net: `ESI_PEER_ORIGIN` (.1) is
/// the network gateway, so FRR originates its Type-4 from that VTEP address on
/// `lo` and peers GoBGP from here.
pub const ESI_PEER_FRR: Addr = Addr("10.50.0.31");
/// `evpn-esi`: a PE that advertises only a bare Type-4 for `ESI` — no per-EVI
/// A-D for `EVPN_VNI` — and, being GoBGP, no DF Election community, so no
/// AC-DF. RFC 8584 §2.2.3 (strictly): the per-EVI filter only applies when
/// every PE advertises AC-DF, so this PE *is* a candidate (RFC 7432's list),
/// and router-a's `hrw` falls back to modulo. Ranked [10.49.0.1, `IP_A`
/// (10.50.0.2)], 10100 % 2 == 0: it wins and router-a is the non-DF. The
/// filter itself (AC-DF everywhere) is covered by `nos-fdb`'s unit tests:
/// GoBGP's CLI can't attach a DF Election community to its Type-4.
pub const ESI_PEER_NO_EVI_ORIGIN: &str = "10.49.0.1";
/// `evpn-esi`: router-a's `--df-wait` — long enough to read the port's real
/// flood flags while it is still blocked.
pub const DF_WAIT_SECS: u32 = 12;
pub const DF_WAIT_ARG: &str = "--fdbd-arg=--df-wait=12";
/// `evpn-esi`: a second segment router-a is *not* attached to, on which GoBGP
/// plays the PE that advertises two MACs (with an IP each, GoBGP requires one)
/// and, later, its per-ES A-D route. GoBGP's spelling, and how its RIB prints it.
pub const ESI2: [&str; 2] = ["arbitrary", "11:22:33:44:55:66:77:88:aa"];
pub const ESI2_MACS: [(&str, &str); 2] = [
    ("aa:bb:cc:00:00:03", "192.0.2.31"),
    ("aa:bb:cc:00:00:04", "192.0.2.32"),
];
pub const ESI2_RD: &str = "65010:9";
/// `evpn-esi`, aliasing: a third segment router-a is not on, served by two PEs
/// GoBGP plays with distinct next hops (fake VTEPs — only the kernel state
/// router-a builds for them is read back) and one MAC advertised by the first.
pub const ESI3: [&str; 2] = ["arbitrary", "11:22:33:44:55:66:77:88:bb"];
pub fn esi3_pes() -> [(&'static str, &'static str); 2] {
    [
        (Addr("10.50.0.11").s(), "65010:11"),
        (Addr("10.50.0.12").s(), "65010:12"),
    ]
}
pub const ESI3_MAC: (&str, &str) = ("aa:bb:cc:00:00:05", "192.0.2.35");
/// `evpn-dataplane`: the two PEs share one Route Target both ways, each has
/// its own RD; a dual-homed CE (`ce`, one link to each PE) and a host (`h`)
/// behind router-b sit in the same L2 domain. Docker networks are the wires.
pub const EVPN_DP_RT: &str = "65000:10100";
pub const EVPN_DP_RD_A: &str = "65001:1";
pub const EVPN_DP_RD_B: &str = "65002:1";
// `evpn-dataplane` runs HRW on both PEs. The HRW DF depends on the lab's
// addresses, so the phase asks `hrw::df_for_lab` (RFC 8584 §3.2, with
// `ESI`/`EVPN_VNI`): router-b on labs 0 and 1, router-a on lab 2 (pinned by
// `hrw`'s unit tests). Modulo ([.2, .3][10100 % 2]) is router-a on every lab.
pub const NET_CE_A: &str = "nos-verify-net-ce-a";
pub const NET_CE_B: &str = "nos-verify-net-ce-b";
pub const NET_H: &str = "nos-verify-net-h";
pub const HOST_IMAGE: &str = "nos-verify-host:local";
pub const CE_HOST: &str = "e2e-ce";
pub const H_HOST: &str = "e2e-h";
pub const CE_IP: &str = "192.168.10.10";
pub const H_IP: &str = "192.168.10.20";
pub const ESI_MAC: &str = "02:00:00:00:00:0e";
/// `evpn-mcast`: a sender behind router-a and a listener behind router-b, one docker network each.
pub const NET_MS: &str = "nos-verify-net-ms";
pub const NET_ML: &str = "nos-verify-net-ml";
pub const MS_HOST: &str = "e2e-ms";
pub const ML_HOST: &str = "e2e-ml";
/// `evpn-l3`: each PE's IP-VRF (`L3_TABLE`, one shared Route Target, its own
/// RD) with a host on its own docker network behind it. The subnets differ
/// (RFC 2544 benchmarking blocks, so no other docker network on the host
/// collides), so only a Type-5 route can join them.
pub const L3_TABLE: &str = "tenant";
/// `vpn`: router-a's L3VPN VRF (RFC 4364 import, #579), `nos-provision`'s
/// `--vpn-table` default.
pub const VPN_TABLE: &str = "vrf-red";
/// The VLAN tag of the `flowspec` subinterface `flowspec-vpn` puts in `VPN_TABLE` (#1083).
pub const VPN_FS_TAG: u16 = 200;
/// `vpn`'s chunked stage (#715): single-path VPNv4 routes GoBGP announces.
/// Each weighs 2 (`VpnRoute::weight`, paths + 1), so 20 000 are 40 000 >
/// `VPN_PUSH_CHUNK` (32 768): `vrf-red`'s `Full` crosses as two frames.
pub const VPN_CHUNKED_ROUTES: usize = 20_000;
/// `vpn`/`vpn-export`: router-a's RD (also its export RT toward GoBGP).
pub const VPN_RD_A: &str = "65000:100";
/// `vpn-export`: router-b's RD and the RT both PEs export and import.
pub const VPN_RD_B: &str = "65000:200";
pub const VPN_RT: &str = "65000:1";
/// `rtc`: router-a's VRF import RT (originated as RT-Constraint membership
/// with origin AS `ASN_A`) and the one a commit swaps it for.
pub const RTC_IMPORT: &str = "65000:1";
pub const RTC_IMPORT_2: &str = "65000:2";
/// `vpn-export`: each PE's VRF loopback, the connected route it exports.
pub const VPN_EXPORT_A: &str = "192.0.2.10/32";
pub const VPN_EXPORT_B: &str = "192.0.2.20/32";
/// `reflector` (#2071): router-c's RD and VRF loopback, a third PE beside
/// `VPN_RD_A`/`VPN_RD_B`.
pub const VPN_RD_C: &str = "65000:300";
pub const VPN_EXPORT_C: &str = "192.0.2.30/32";
/// `vpn-export`: `VPN_TABLE` is the first VRF any scenario gives a `vpn`
/// (`vpn-export-chunked` adds a second one after it), with no explicit label,
/// so `nos-ribd`'s registry always hands it the first allocated label
/// (`LABEL_BASE`), and never frees it.
pub const VPN_LABEL: u32 = 1000;
/// `vpn-v6`: router-a's VRF loopback (the VPNv6 route GoBGP must see) and the
/// IPv6 twin of `vpn-dataplane`'s CE networks (ULA, next to their IPv4
/// `L3_SUBNET_*`): each PE's address, the host's, and the subnet.
pub const VPN6_EXPORT_A: &str = "2001:db8:a::1/128";
pub const L3V6_SUBNET_A: Addr = Addr("fd18:1::/64");
pub const L3V6_SUBNET_B: Addr = Addr("fd18:2::/64");
pub const L3V6_GW_A: Addr = Addr("fd18:1::2");
pub const L3V6_GW_B: Addr = Addr("fd18:2::2");
pub const L3V6_HOST_A: Addr = Addr("fd18:1::10");
pub const L3V6_HOST_B: Addr = Addr("fd18:2::10");
pub const L3_VNI: u32 = 5000;
pub const L3_RT: &str = "65000:5000";
pub const L3_RD_A: &str = "65001:5000";
pub const L3_RD_B: &str = "65002:5000";
pub const NET_L3_A: &str = "nos-verify-net-l3-a";
pub const NET_L3_B: &str = "nos-verify-net-l3-b";
pub const L3_SUBNET_A: Addr = Addr("198.18.1.0/24");
pub const L3_SUBNET_B: Addr = Addr("198.18.2.0/24");
/// Each PE's address on its host's network (docker assigns it, nos configures
/// the same one), and the host's own.
pub const L3_GW_A: Addr = Addr("198.18.1.2");
pub const L3_GW_B: Addr = Addr("198.18.2.2");
pub const L3_HOST_IP_A: Addr = Addr("198.18.1.10");
pub const L3_HOST_IP_B: Addr = Addr("198.18.2.10");
/// `evpn`'s interop check: the Type-5 GoBGP announces into router-a's IP-VRF.
pub const L3_GOBGP_PREFIX: &str = "198.18.9.0/24";
pub const L3_GOBGP_RT: &str = "65010:5000";
pub const L3_GOBGP_RMAC: &str = "aa:bb:cc:00:00:50";
/// `evpn-l3`'s burst stage (#763): how many Type-5 host routes GoBGP announces
/// at once, and the seconds to install (or remove) all of them. The old
/// per-route whole-table reconcile managed about 12 routes/s, so 2000 took
/// minutes; the incremental path is limited by GoBGP's announce rate.
pub const L3_BURST_ROUTES: usize = 2000;
pub const L3_BURST_SECS: u64 = 90;
/// `evpn`'s symmetric IRB interop check: GoBGP's MAC+IP with Label2 = the L3
/// VNI, installed by router-a's IP-VRF as a host route.
pub const L3_GOBGP_HOST: &str = "198.18.8.9";
/// `evpn-l3`'s symmetric IRB stage (RFC 9135): a domain stretched over both
/// PEs with its SVI (the same anycast gateway on each) in `L3_TABLE`, and a
/// host behind router-b only, on its own docker network (router-b's eth2).
pub const NET_IRB: &str = "nos-verify-net-irb";
pub const IRB_DOMAIN: &str = "irb";
pub const IRB_VNI: u32 = 10300;
pub const IRB_RT: &str = "65000:10300";
pub const IRB_RD_A: &str = "65001:10300";
pub const IRB_RD_B: &str = "65002:10300";
pub const IRB_GW: &str = "198.18.3.1";
pub const IRB_HOST: &str = "e2e-irb";
pub const IRB_HOST_IP: &str = "198.18.3.20";
/// `vrrp`'s LAN (both routers' eth1 and `VRRP_HOST`) and router-a's tracked link (eth2).
pub const NET_VRRP: &str = "nos-verify-net-vrrp";
pub const NET_VRRP_TRACK: &str = "nos-verify-net-vrrp-track";
pub const VRRP_HOST: &str = "e2e-vrrp";
pub const VRRP_DOMAIN: &str = "vrrpbd";
/// `evpn-l3`'s anycast gateway MAC (#1748), on both PEs.
pub const ANYCAST_MAC: &str = "02:00:5e:10:00:01";
/// The per-domain override router-b takes at the end of the stage.
pub const ANYCAST_MAC_B: &str = "02:00:5e:10:00:02";
/// `evpn-v6`: each PE's IPv6 VTEP/BGP address on eth0 (in `SUBNET6`, above
/// the low addresses docker hands out — nos-interfaced removes docker's own
/// anyway), selected as the VTEP by its label.
pub const V6_A: Addr = Addr("fd00:10:50::a");
pub const V6_B: Addr = Addr("fd00:10:50::b");
pub const V6_C: Addr = Addr("fd00:10:50::c");
pub const V6_LABEL: &str = "v6";
/// `evpn-esi`, DF-aware backup: a fourth, single-active segment router-a is
/// not on, served by four PEs GoBGP plays (fake VTEPs). The MAC's own PE is
/// the first; once it loses its per-ES A-D the other three are the backup
/// candidates, ordered .22 .23 .24: 10100 % 3 == 2 elects .24, where the
/// lowest-address fallback picks .22. Only .24 sends a Type-4 (a real FRR),
/// so with the Type-4 held the backup is .24, and without it .22.
pub const ESI4: [&str; 2] = ["arbitrary", "11:22:33:44:55:66:77:88:cc"];
pub fn esi4_pes() -> [(&'static str, &'static str); 4] {
    [
        (Addr("10.50.0.21").s(), "65010:21"),
        (Addr("10.50.0.22").s(), "65010:22"),
        (Addr("10.50.0.23").s(), "65010:23"),
        (Addr("10.50.0.24").s(), "65010:24"),
    ]
}
/// The AS of the FRR PE (`router-f`) that originates ESI4's Type-4 with its
/// ES-Import RT, which GoBGP's CLI can't set (`evpn-esi` uses FRR for every
/// Type-4 router-a must import: it ignores one without the RT, #1521).
pub const ESI4_FRR_ASN: u32 = 65024;
pub const ESI4_MAC: (&str, &str) = ("aa:bb:cc:00:00:06", "192.0.2.36");
pub const ASN_B: u32 = 65002;
/// Only `route-server` (router-b and router-c must be in distinct ASes from
/// each other and from router-a) and `ospf-dr`'s router-c use this.
pub const ASN_C: u32 = 65003;
pub const RID_A: &str = "1.1.1.1";
pub const RID_B: &str = "2.2.2.2";
pub const RID_C: &str = "3.3.3.3";

/// `redistribute`, `ospf-asbr`, `ospfv3-asbr` (#1529): a router-a loopback
/// address redistributed through `redistribute from connected`; no other
/// phase uses these.
pub const CONNECTED_LOOPBACK: &str = "203.0.113.150/32";
pub const CONNECTED_LOOPBACK_V6: &str = "2001:db8:150::1/128";
/// TEST-NET-2 — a fake redistributed prefix.
pub const REDISTRIBUTE_PREFIX: &str = "198.51.100.0/24";

/// #1767: the `n`th marker prefix (`100.127.<n>.0/24`, shared address space
/// no phase or fixture uses). A marker sent after a stimulus through the same
/// ordered channel (one BGP session, one OSPF adjacency) proves, when it
/// arrives, that everything sent before it was processed. Each check takes its
/// own `n`, so a marker never answers for another check.
pub fn marker_prefix(n: u8) -> String {
    format!("100.127.{n}.0/24")
}
/// `bgp-route-tag` (#1744): router-b's tagged static, outside `AGGREGATE_PREFIX`.
pub const ROUTE_TAG_PREFIX_B: &str = "198.18.174.0/24";
/// `routes-paging` (#1444): the interface `show route` names for a gateway in
/// `SUBNET`. Deterministic: router-a's seeded config puts `IP_A/24` in `rt1`
/// on `eth0` (nos-provision's default `--interface`, subinterface tag 0), so
/// the connected prefix `SUBNET` is named `eth0` and `REDISTRIBUTE_GATEWAY`
/// (10.50.0.99, inside it) resolves to it by the connected-prefix match.
pub const ROUTES_PAGING_IFACE: &str = "eth0";
/// `static-variants` (#1523): benchmark-range prefixes no other phase uses.
pub const FLOAT_PREFIX: &str = "198.18.77.0/24";
pub const BLACKHOLE_STATIC: &str = "198.18.78.0/24";
pub const LINK_LOCAL_STATIC: &str = "2001:db8:1523::/48";
/// `static-variants` next-hops (#1556): a second gateway inside router-a's
/// connected SUBNET (no host owns it; the kernel only needs it on-link-reachable
/// for the nexthop), beside `REDISTRIBUTE_GATEWAY` (10.50.0.99).
pub const ECMP_STATIC: &str = "198.18.79.0/24";
pub const ECMP_EXTRA_GATEWAY: Addr = Addr("10.50.0.98");
/// `ecmp-nexthop-groups` (#1587): three more benchmark-range prefixes. The first two
/// share two gateways (one nexthop group), the third has another second gateway.
pub const NHG_P1: &str = "198.18.80.0/24";
pub const NHG_P2: &str = "198.18.81.0/24";
pub const NHG_P3: &str = "198.18.82.0/24";
pub const NHG_GATEWAY_2: Addr = Addr("10.50.0.98");
pub const NHG_GATEWAY_3: Addr = Addr("10.50.0.97");
/// `static-variants` per-hop interface (#1616): an IPv6 prefix through router-b's
/// fe80 address on `eth0` and its fe80 address on `eth1` (a direct veth pair,
/// `link_veths`); eth1 gets an address on each router so `nos-interfaced`
/// brings it up and it joins `rt1`. Phase-only, removed afterwards.
pub const IFACE_STATIC: &str = "2001:db8:1616::/48";
pub const IFACE_ETH1_V4_A: &str = "10.80.16.1/24";
/// `connected-oper` (#1533): router-a's eth1 network (router-b's end stays unaddressed).
pub const OPER_PREFIX: &str = "10.80.16.0/24";
pub const IFACE_ETH1_V4_B: &str = "10.80.16.2/24";
pub const IFACE_ETH1_V6_A: &str = "fd16:16::1/64";
pub const IFACE_ETH1_V6_B: &str = "fd16:16::2/64";
/// `static-variants` recursion (#1527): a static through `REDISTRIBUTE_GATEWAY`
/// and a static whose gateway lies inside it.
pub const RECURSIVE_COVER: &str = "198.18.80.0/24";
pub const RECURSIVE_STATIC: &str = "198.18.81.0/24";
pub const RECURSIVE_GATEWAY: &str = "198.18.80.5";
pub const REDISTRIBUTE_GATEWAY: Addr = Addr("10.50.0.99");
/// `blackhole` (#861): TEST-NET-3 host routes router-a tags BLACKHOLE;
/// router-b's prefix-list covers `BLACKHOLE_NET` at /32 only, so the first is
/// authorised and the second (TEST-NET-1) is not.
pub const BLACKHOLE_NET: &str = "203.0.113.64/28";
pub const BLACKHOLE_COVERED: &str = "203.0.113.66/32";
pub const BLACKHOLE_UNCOVERED: &str = "192.0.2.77/32";
/// `aggregate`: router-a's aggregate, covering `REDISTRIBUTE_PREFIX` and the
/// static router-b redistributes for the phase.
pub const AGGREGATE_PREFIX: &str = "198.51.0.0/16";
pub const AGGREGATE_CONTRIBUTOR_B: &str = "198.51.200.0/24";
/// TEST-NET-3 — the loopback scenario's address.
pub const LOOPBACK_ADDRESS: &str = "203.0.113.1/32";
/// `loopback` (#655): the same IPv6 host address, /64 then /48 — the kernel
/// refuses a second copy of an IPv6 address, so the old one must go first.
pub const LOOPBACK_V6_OLD: &str = "2001:db8:655::1/64";
pub const LOOPBACK_V6_NEW: &str = "2001:db8:655::1/48";
/// TEST-NET-3 — `port-aggregate`'s bond address (tag 0, in rt1), and the
/// connected route nos-ribd derives from it.
pub const PORT_AGGREGATE_ADDRESS: &str = "203.0.113.33/29";
pub const PORT_AGGREGATE_SUBNET: &str = "203.0.113.32/29";
/// TEST-NET-1 — the routed-subinterface scenario. The tag is distinct from
/// `switching`'s 100/200 and the ospf broadcast tag (400).
pub const SUBINTERFACE_TAG: u16 = 300;
pub const SUBINTERFACE_ADDRESS: &str = "192.0.2.1/24";
/// router-a's table-id registry starts empty and allocates from 100; `rt1` is
/// the only routing table any scenario configures, so it is always the first
/// and gets id 100 and kernel device name `lo100`.
pub const LOOPBACK_DEVICE: &str = "lo100";
pub const SVI_ADDRESS: &str = "203.0.113.9/32";

pub const OSPF_INSTANCE: &str = "ospf1";
pub const OSPF_ROUTER_ID: &str = "9.9.9.9";
pub const OSPF_ROUTER_ID_B: &str = "9.9.9.10";
/// `ospf-dr`: router-b's temporary router-id, so its restart finds its old
/// Network-LSA (advertised under `OSPF_ROUTER_ID_B`) as a stale own LSA.
pub const OSPF_ROUTER_ID_B_RENUMBERED: &str = "9.9.9.11";
/// Deliberately lower than both, so router-b stays DR and router-a Backup
/// (RFC 2328 §9.4 incumbent stickiness) and router-c settles as DrOther.
pub const OSPF_ROUTER_ID_C: &str = "9.9.9.8";
pub const OSPF_AREA: &str = "0.0.0.0";
pub const OSPF_PROFILE: &str = "ospf-profile1";
pub const OSPF_BROADCAST_DOMAIN: &str = "bd-ospf";
pub const OSPF_BROADCAST_TAG: u16 = 400;
pub const OSPF_BROADCAST_ADDRESS_A: &str = "203.0.113.65/28";
pub const OSPF_BROADCAST_ADDRESS_B: &str = "203.0.113.66/28";
pub const OSPF_BROADCAST_ADDRESS_C: &str = "203.0.113.67/28";
/// A destination with no neighbor of its own, on router-b's loopback, so
/// router-a can only learn it through a real SPF computation.
pub const OSPF_SPF_LOOPBACK_ADDRESS: &str = "203.0.113.80/32";
/// router-a's loopback for the `ospf-flood` event-driven flooding proof (#1517).
pub const OSPF_FLOOD_LOOPBACK_ADDRESS: &str = "203.0.113.140/32";
/// router-c's loopback for the `ospf-dr` multicast data-plane proof (#879).
pub const OSPF_DR_LOOPBACK_ADDRESS_C: &str = "203.0.113.98/32";
/// `ospf-remote-lfa`: the five-router ring a-b-c-d-e-a. Ring link `i` (from
/// the `i`-th router's eth1 to the next one's eth2) is `10.61.i.0/24`, `.1`
/// on eth1 and `.2` on eth2; router `i`'s loopback is `10.62.0.i/32`.
pub const RLFA_RING_PREFIX: &str = "10.61";
pub const RLFA_LOOPBACK_PREFIX: &str = "10.62.0";
/// The ring's routing table is every router's first (`rt1`), kernel table
/// id 100 (see `LOOPBACK_DEVICE`), so its VRF and tunnel device names are fixed.
pub const RLFA_VRF: &str = "vrf100";
/// `bfd` (#660): router-a's only table is `rt1`, kernel table 100, so the VRF is `vrf100` too.
pub const BFD_VRF: &str = RLFA_VRF;
pub const RLFA_DEVICE: &str = "rlfa100";
/// `next-hop-reachability`: what router-b advertises with its own loopback
/// (`OSPF_SPF_LOOPBACK_ADDRESS`) as NEXT_HOP — a TEST-NET-2 sub-block, so a
/// log grep for it never matches `REDISTRIBUTE_PREFIX`'s /24 line and vice
/// versa (the strings differ).
pub const NHR_PREFIX: &str = "198.51.100.192/26";
/// A host of `NHR_PREFIX` on router-b (dummy `NHR_PORT` in its VRF), to ping.
pub const NHR_HOST: &str = "198.51.100.193";
pub const NHR_PORT: &str = "nhr0";
/// The connected subnet of `OSPF_BROADCAST_ADDRESS_A`, as nos-ribd lists it.
pub const OSPF_BROADCAST_SUBNET: &str = "203.0.113.64/28";
/// `abr`: a fresh prefix in a second area (reusing the same prefix would
/// recompute to the identical next-hop and produce no new "added route").
pub const OSPF_AREA_1: &str = "0.0.0.1";
pub const OSPF_PROFILE_AREA1: &str = "ospf-profile-area1";
pub const OSPF_ABR_LOOPBACK_ADDRESS: &str = "203.0.113.96/32";
/// `ospf-virtual-link`: router-c's area-2 loopback, behind a virtual link
/// through area 1 — a prefix no other phase uses.
pub const OSPF_AREA_2: &str = "0.0.0.2";
pub const OSPF_PROFILE_AREA2: &str = "ospf-profile-area2";
pub const OSPF_VLINK_LOOPBACK_ADDRESS: &str = "203.0.113.104/32";
/// `ospf-stub`: router-b's (the ABR's) area-0 loopback, and the area range
/// over it. Not the range's own network address, so its Type-3 keeps a
/// different link-state id from the range's and is flushed, not rewritten.
pub const OSPF_STUB_LOOPBACK_ADDRESS: &str = "203.0.113.121/32";
pub const OSPF_STUB_RANGE: &str = "203.0.113.120/29";
/// `ospf-graceful-restart`: router-a's loopback, which router-b must keep a
/// route to through router-a's `nos-ospfd` restart. A prefix no earlier phase
/// installs.
pub const OSPF_GR_LOOPBACK_ADDRESS: &str = "203.0.113.112/32";
/// `ospf-graceful-restart`: a loopback added to router-b's OSPF while it
/// helps, so its own Router-LSA changes (a topology change). No other phase
/// uses it.
pub const OSPF_GR_TOPOLOGY_LOOPBACK_ADDRESS: &str = "203.0.113.113/32";
/// `ospf-graceful-restart`: router-b's loopback in OSPF from the start, so
/// router-a (the restarter) holds an OSPF route whose kernel entry must never
/// be removed while its `nos-ospfd` restarts (#1145). No other phase uses it.
pub const OSPF_GR_PEER_LOOPBACK_ADDRESS: &str = "203.0.113.114/32";
/// `ospf-opaque`: an FRR router (`router-f`, pulled, same tag as
/// `tools/bench-bgp.sh`'s `FRR_IMAGE`) on its own network with router-a's
/// eth1 only, so router-b can hear FRR's LSAs only through router-a.
pub const FRR_IMAGE: &str = "quay.io/frrouting/frr:10.7.1@sha256:e995beaa50fdc9edb35eadcfefa29b7f062cc06f2b812613789b68fa541554d2";
/// `bgp-gr-frr`: the prefix FRR (`router-f`, at `IP_G` on `NET`) announces to
/// router-a over eBGP.
pub const FRR_BGP_PREFIX: &str = "198.18.210.0/24";
/// `bgp-v6-over-v4` (#623): the IPv6 prefix GoBGP announces over the IPv4
/// session (IPv4-mapped next hop, RFC 4798).
pub const V6_OVER_V4_PREFIX: &str = "2001:db8:210::/48";
/// `bfd`: the BFD-guarded static route each router holds towards the other
/// (`BFD_PREFIX_B` on router-a via router-b, `BFD_PREFIX_A` on router-b via
/// router-a) and the one router-a holds via FRR (`BFD_PREFIX_F`).
pub const BFD_PREFIX_A: &str = "198.18.230.0/24";
pub const BFD_PREFIX_B: &str = "198.18.231.0/24";
pub const BFD_PREFIX_F: &str = "198.18.232.0/24";
/// `bgp-graceful-restart`: a static router-b redistributes, so router-a's
/// `nos-ribd` holds a BGP route when its `nos-bgpd` restarts.
pub const GR_B_PREFIX: &str = "198.18.211.0/24";
/// `ribd-crash-hold` (#1894), `vrf-unknown`: a static router-a holds via
/// `REDISTRIBUTE_GATEWAY`, so its kernel table has a NOS route of its own.
pub const HOLD_STATIC: &str = "198.18.212.0/24";
/// `vpn-export-chunked`/`evpn-l3-chunked`: static /32s per static routing
/// instance. One instance is one list, a list must fit one REST `PUT`, and a
/// route is about 140 B of JSON with its default members (#1747).
pub const CHUNKED_PER_TABLE: u32 = 12_500;
/// `bgp-push-chunked`: extra /32 statics router-a redistributes (in
/// 100.64.0.0/16). With `REDISTRIBUTE_PREFIX` router-b's push is 5001 routes,
/// over two `BGP_PUSH_CHUNK`s (2048): a `Full` of 3 frames.
pub const CHUNKED_ROUTES: usize = 5000;

/// `send-hold-timer`: /32 statics router-a floods toward a frozen peer (about 5
/// UPDATE bytes each), enough to fill the 4 KiB TCP buffers the phase sets.
/// Kept under the 2 MB REST body limit of one static-route list.
pub const SEND_HOLD_ROUTES: usize = 12_000;
/// `ospf-push-chunked`: extra /32 statics router-a redistributes into OSPF
/// (in 100.64.0.0/16). With `ASBR_PREFIX` and
/// the intra-area routes router-b holds 80-odd single-hop routes (weight 2
/// each, `OspfRoute::weight`), so `OSPF_PUSH_CHUNK_TEST` cuts its `Full` into
/// 32-route frames: 3 of them. Kept under ~100: every Type-5 travels in one
/// unsplit LSU and the 4 KB receive buffer truncates a bigger one (#606).
pub const OSPF_CHUNKED_ROUTES: usize = 80;
/// `ospf-push-chunked`: `nos-ospfd --push-chunk` (the real
/// `OSPF_PUSH_CHUNK` is 65 536, far too many routes for a CI phase).
pub const OSPF_PUSH_CHUNK_TEST: usize = 64;
/// `ospf-push-chunked`: `nos-ribd --redistribute-chunk` (the real
/// `REDISTRIBUTE_CHUNK` is 65 536 routes). router-a redistributes
/// `OSPF_CHUNKED_ROUTES` plus `ASBR_PREFIX`, so its `RedistributeRoutes`
/// `Full` is 3 frames.
pub const REDISTRIBUTE_CHUNK_TEST: usize = 32;
pub const NET_OSPF_FRR: &str = "nos-verify-net-ospf-frr";
pub const OSPF_FRR_SUBNET: Addr = Addr("10.51.0.0/24");
pub const OSPF_FRR_IP_A: Addr = Addr("10.51.0.2");
pub const OSPF_FRR_IP_F: Addr = Addr("10.51.0.6");
pub const OSPF_ROUTER_ID_F: &str = "9.9.9.6";
/// `ospf-dr-frr`: FRR's address on the OSPF broadcast domain (dot1q 400 over
/// `NET`), next to `OSPF_BROADCAST_ADDRESS_A`/`_B`.
pub const OSPF_BROADCAST_ADDRESS_F: &str = "203.0.113.68/28";
/// Scales nos-ospfd's LSA age clock: 1800/180 = 10s, 3600/180 = 20s.
pub const OSPF_AGE_MULTIPLIER: u32 = 180;
pub const ASBR_PREFIX: &str = "192.0.2.128/25";
/// `asbr`/`ospf-opaque`: shares `ASBR_PREFIX`'s network address, so RFC 2328
/// Appendix E gives its Type-5 the host-bits ID `ASBR_PREFIX_SPECIFIC_LSID`.
pub const ASBR_PREFIX_SPECIFIC: &str = "192.0.2.128/26";
pub const ASBR_PREFIX_SPECIFIC_LSID: &str = "192.0.2.191";
/// `ospf-opaque`: FRR redistributes this overlapping pair; FRR's Appendix E
/// is stateful, so which one carries host bits depends on origination order.
pub const OSPF_FRR_EXTERNAL_WIDE: &str = "198.18.100.0/24";
pub const OSPF_FRR_EXTERNAL_NARROW: &str = "198.18.100.0/25";
/// `ospf-opaque`: FRR's static with a next hop on the router-a/FRR subnet
/// (nobody owns `OSPF_FRR_FA`); FRR puts that address in the Type-5's
/// forwarding address, and router-a must route via it, not via FRR (#215).
pub const OSPF_FRR_FA_PREFIX: &str = "198.18.101.0/24";
pub const OSPF_FRR_FA: Addr = Addr("10.51.0.9");
pub const ASBR_GATEWAY: Addr = Addr("10.50.0.98");
pub const MTU_VALUE: u32 = 9000;
/// `ospf-mtu-pagination` (v2 LSU/LSR/LSAck split, #806): with no auth the LSU
/// budget is 200-20-24-4 = 152 bytes (4 Type-5s of 36), the LSR/LSAck budget
/// 156 (13 requests, 7 acks), a DBD holds ~7 headers: several entries per
/// packet yet `OSPF_SPLIT_ROUTES` LSAs still need several packets.
pub const OSPF_SPLIT_MTU_VALUE: u32 = 200;
/// Type-5 LSAs router-a originates in `ospf-mtu-pagination`: `ASBR_PREFIX`
/// plus 19 /32s from `ospf_chunked_routes` (so 21 LSAs with the Router-LSA).
pub const OSPF_SPLIT_ROUTES: usize = 20;

pub const OSPFV3_INSTANCE: &str = "ospfv3-1";
pub const OSPFV3_ROUTER_ID: &str = "9.9.9.9";
pub const OSPFV3_ROUTER_ID_B: &str = "9.9.9.10";
pub const OSPFV3_ROUTER_ID_C: &str = "9.9.9.8";
/// router-b's temporary router-id in `ospfv3-p2p-rid-change` (#957). A fixed
/// value is deterministic: no other phase uses 9.9.9.11, and router-b is the
/// only router that changes id, once, then back.
pub const OSPFV3_ROUTER_ID_B_NEW: &str = "9.9.9.11";
pub const OSPFV3_AREA: &str = "0.0.0.0";
pub const OSPFV3_PROFILE: &str = "ospfv3-profile1";
/// `ospfv3-hybrid`'s second profile, forced to RFC 6845 hybrid.
pub const OSPFV3_HYBRID_PROFILE: &str = "ospfv3-hybrid";
pub const OSPFV3_ADDRESS_A: &str = "2001:db8:1::1/64";
pub const OSPFV3_ADDRESS_B: &str = "2001:db8:1::2/64";
/// router-b's secondary address in `ospfv3` (#952) and the network the peer
/// routes; `2001:db8:a::/64` collides with none of the phases' prefixes.
pub const OSPFV3_EXTRA_PREFIX_B: &str = "2001:db8:a::2/64";
pub const OSPFV3_EXTRA_NET_B: &str = "2001:db8:a::/64";
/// The second OSPFv3 link of `ospfv3` (#276): `eth1`, a direct veth pair.
pub const OSPFV3_ETH1_ADDRESS_A: &str = "2001:db8:5::1/64";
pub const OSPFV3_ETH1_ADDRESS_B: &str = "2001:db8:5::2/64";
pub const OSPFV3_LOOPBACK_ADDRESS: &str = "2001:db8:2::1/128";
/// router-b's loopback for `ospfv3-lfa` (`OSPFV3_LOOPBACK_ADDRESS` is router-a's).
pub const OSPFV3_LFA_LOOPBACK_ADDRESS: &str = "2001:db8:4::1/128";
/// router-b's loopback for `ospfv3-spf-ecmp` (#1135).
pub const OSPFV3_ECMP_LOOPBACK_ADDRESS: &str = "2001:db8:9::1/128";
/// Replaces it in one commit (#2071).
pub const OSPFV3_ECMP_LOOPBACK_ADDRESS_2: &str = "2001:db8:9::2/128";
/// `ospfv3-vlan-nexthop-move` (#618): router-b's loopback, and the two VLAN
/// subinterfaces of `eth1` (a veth) that carry OSPFv3 between the routers
/// (`/64` per VLAN; the IPv4 address is incidental, `--address` is required).
/// A prefix no other phase uses: `ospfv3-area-range` used `2001:db8:6::1/128` here (#1313).
pub const OSPFV3_VLAN_LOOPBACK_ADDRESS_B: &str = "2001:db8:b::1/128";
pub const OSPFV3_VLAN_TAGS: [u16; 2] = [10, 20];
/// router-a's cost on VLAN 10 / 20 profiles, then VLAN 10's raised cost that
/// moves the next hop to VLAN 20. `eth0.0` and the bridge (profile `OSPFV3_PROFILE`,
/// default cost 1) is raised to `OSPFV3_VLAN_OTHER_COST` for the phase so
/// those paths never win.
pub const OSPFV3_VLAN_COSTS: [u16; 2] = [1, 2];
pub const OSPFV3_VLAN_MOVED_COST: u16 = 5;
pub const OSPFV3_VLAN_OTHER_COST: u16 = 1000;
/// router-c's loopback for the `ospfv3-dr` multicast data-plane proof (#879).
pub const OSPFV3_DR_LOOPBACK_ADDRESS_C: &str = "2001:db8:4::8/128";
/// `ospfv3-extended-lsa-sparse`: one loopback per router (a, b, c).
pub const OSPFV3_SPARSE_LOOPBACKS: [&str; 3] = [
    "2001:db8:a::1/128",
    "2001:db8:a::2/128",
    "2001:db8:a::3/128",
];
/// 0x2001 (legacy Router-LSA) as `lsa_type` prints in the logs.
pub const LSA_TYPE_ROUTER_V3: u16 = 0x2001;
/// 0xA021 (E-Router-LSA) as `lsa_type` prints in the logs.
pub const LSA_TYPE_E_ROUTER: u16 = 0xA021;
/// RFC 5340 AS-External-LSA (0x4005) and RFC 8362 E-AS-External-LSA (0xC025),
/// as `lsa_type` prints in the logs — `ospfv3-asbr` matches either, since
/// `ospfv3` leaves both routers in extended mode.
pub const LSA_TYPE_AS_EXTERNAL_V3: u16 = 0x4005;
pub const LSA_TYPE_E_AS_EXTERNAL: u16 = 0xC025;
/// RFC 5340 §A.4.8 NSSA-LSA (0x2007, RFC 3101 Type-7), as `lsa_type` prints.
pub const LSA_TYPE_NSSA_V3: u16 = 0x2007;
/// RFC 8362 §4.8 E-NSSA-LSA (0xA027), the TLV form of the above.
pub const LSA_TYPE_E_NSSA: u16 = 0xA027;
/// RFC 5340 Inter-Area-Prefix-LSA (0x2003) and E-Inter-Area-Prefix (0xA023).
pub const LSA_TYPE_INTER_AREA_PREFIX_V3: u16 = 0x2003;
pub const LSA_TYPE_E_INTER_AREA_PREFIX: u16 = 0xA023;
/// `ospfv3-asbr`'s redistributed IPv6 static: via router-b's eth0 address,
/// so router-a's kernel can install it too.
pub const OSPFV3_ASBR_PREFIX: &str = "2001:db8:77::/48";
/// AS-External-LSAs router-a originates in `ospfv3-mtu-pagination` (#807): at
/// `OSPF_SPLIT_MTU_VALUE` the LSU budget is 200-40-16-4 = 140 bytes (~3 of
/// ~44), so 20 of them need several LSUs.
pub const OSPFV3_SPLIT_ROUTES: usize = 20;
pub const OSPFV3_ASBR_GATEWAY: &str = "2001:db8:1::2";
/// `ospfv3-abr`'s second area, its profile and router-b's loopback in it (a
/// prefix no other phase uses, so `nos-ribd` logs a fresh install).
pub const OSPFV3_AREA_1: &str = "0.0.0.1";
pub const OSPFV3_PROFILE_AREA1: &str = "ospfv3-profile-area1";
pub const OSPFV3_ABR_LOOPBACK_ADDRESS: &str = "2001:db8:5::1/128";
/// `ospfv3-area-range`: router-b's area-1 loopback (the daemon advertises
/// only a loopback's first IPv6 address) and the RFC 5340 §4.4.3.3 range
/// over it (prefixes no other phase uses).
pub const OSPFV3_RANGE_LOOPBACK: &str = "2001:db8:6::1/128";
pub const OSPFV3_RANGE: &str = "2001:db8:6::/48";
/// `ospfv3-stub`: router-b's area-0 loopback (a prefix no other phase uses).
pub const OSPFV3_STUB_LOOPBACK: &str = "2001:db8:7::1/128";
/// `ospfv3-lsinfinity-asbr`: the area-1 link between router-b (the ABR) and
/// router-c (the ASBR), a docker network of its own so the two areas sit on
/// different L2 segments (docker names it `eth1` on both).
pub const NET_OSPFV3_A1: &str = "nos-verify-net-ospfv3-a1";
pub const OSPFV3_A1_SUBNET: Addr = Addr("10.52.0.0/24");
pub const OSPFV3_A1_SUBNET6: Addr = Addr("fd19:3::/64");
pub const OSPFV3_A1_IP_B: Addr = Addr("10.52.0.2");
pub const OSPFV3_A1_IP_C: Addr = Addr("10.52.0.3");
pub const OSPFV3_A1_ADDRESS_B: Addr = Addr("fd19:3::2/64");
pub const OSPFV3_A1_ADDRESS_C: Addr = Addr("fd19:3::3/64");
/// `ospfv3-bfd-two-link`: a second docker network between router-a and router-b,
/// so each has `eth0` (the shared lab net) and `eth1` (this one): docker names the
/// second NIC `eth1` deterministically, like `NET_OSPFV3_A1`.
pub const NET_OSPFV3_BFD2: &str = "nos-verify-net-ospfv3-bfd2";
pub const OSPFV3_BFD2_SUBNET: Addr = Addr("10.53.0.0/24");
pub const OSPFV3_BFD2_SUBNET6: Addr = Addr("fd19:4::/64");
pub const OSPFV3_BFD2_IP_A: Addr = Addr("10.53.0.2");
pub const OSPFV3_BFD2_IP_B: Addr = Addr("10.53.0.3");
pub const OSPFV3_BFD2_ADDRESS_A: Addr = Addr("fd19:4::2/64");
pub const OSPFV3_BFD2_ADDRESS_B: Addr = Addr("fd19:4::3/64");
/// RFC 5340 A.4.1 Inter-Area-Router-LSA (0x2004) and RFC 8362 E-Inter-Area-Router (0xA024).
pub const LSA_TYPE_INTER_AREA_ROUTER: u16 = 0x2004;
pub const LSA_TYPE_E_INTER_AREA_ROUTER: u16 = 0xA024;
/// router-c's redistributed IPv6 static, behind router-b's address on the area-1 link.
pub const OSPFV3_A1_ASBR_PREFIX: &str = "2001:db8:78::/48";
pub const OSPFV3_BROADCAST_ADDRESS_A: &str = "2001:db8:3::1/64";
pub const OSPFV3_BROADCAST_ADDRESS_B: &str = "2001:db8:3::2/64";
pub const OSPFV3_BROADCAST_ADDRESS_C: &str = "2001:db8:3::3/64";

/// Distinct from `port-aggregate`'s "bond1" so the two phases' log greps never collide.
pub const LACP_AGGREGATE: &str = "bond-lacp";
/// `micro-bfd`'s aggregate and the two routers' bond addresses (a /30 no other phase uses).
pub const MICRO_AGGREGATE: &str = "bond-micro";
pub const MICRO_ADDRESS_A: &str = "203.0.113.201/30";
pub const MICRO_ADDRESS_B: &str = "203.0.113.202/30";
pub const NETNS_HELPER_IMAGE: &str = "nos-verify-netns-helper:local";
/// Debian + python3 (raw `AF_PACKET` injection, `lacp`'s Marker PDU).
/// Debian + iproute2 + ethtool (`evpn-esi-srl`: tx checksum offload off on veths).
pub const ETHTOOL_HELPER_IMAGE: &str = "nos-verify-ethtool-helper:local";
pub const PYTHON_HELPER_IMAGE: &str = "nos-verify-python-helper:local";

pub const COMMUNITY_AA: u32 = 65001;
pub const COMMUNITY_NN: u32 = 100;
pub const COMMUNITY_PACKED: u32 = (COMMUNITY_AA << 16) | COMMUNITY_NN;
/// RFC 1997 NO_EXPORT (`65535:65281`), packed.
pub const NO_EXPORT_PACKED: u32 = 0xFFFF_FF01;
/// RFC 8326 GRACEFUL_SHUTDOWN (`65535:0`), packed (`communities`, #860).
pub const GRACEFUL_SHUTDOWN_PACKED: u32 = 0xFFFF_0000;
/// `communities` (#873): router-b's own, untagged prefix, the control that
/// router-c must learn while the NO_EXPORT-tagged one never reaches it.
pub const CONTROL_PREFIX: &str = "198.18.101.0/24";
/// `communities`: tagged on then stripped by `remove_matching("^<STRIP_AA>:")`,
/// so it must never reach router-b.
pub const STRIP_AA: u32 = 65002;
pub const STRIP_PACKED: u32 = (STRIP_AA << 16) | 7;
/// MED set by an export policy: router-a's in `communities`, router-b's in `route-server`.
pub const MED: u32 = 4242;

pub const REST_PORT: u16 = 8080;
/// Not assigned to any interface, so binding it fails with EADDRNOTAVAIL.
pub const REST_ABSENT_ADDRESS: Addr = Addr("10.50.0.77");
pub const REST_TX: &str = "rest-e2e";
/// Where every router's `nos-acld --flowspec-file` looks (#561): the data
/// volume, writable by the harness through `bollard`.
pub const FLOWSPEC_DIR: &str = "/var/lib/nos";
pub const FLOWSPEC_FILE: &str = "flowspec.json";

/// The `syslog` phase's collector (syslog-ng, an independent RFC 5424
/// receiver) on the shared network.
pub const SYSLOG_COLLECTOR: &str = "syslog-collector";
pub const IP_SYSLOG: Addr = Addr("10.50.0.30");
pub const SYSLOG_IMAGE: &str = "nos-e2e-syslog:local";
/// Router-a's hostname while the phase runs (the default `nos` says nothing).
pub const SYSLOG_HOSTNAME: &str = "e2e-a";
/// The DNS server of `syslog-dns` (dnsmasq, #1773).
pub const DNS_CONTAINER: &str = "dns-lab";
pub const IP_DNS: Addr = Addr("10.50.0.34");
pub const DNS_IMAGE: &str = "nos-e2e-dns:local";
/// `nos-ntp-stub` (#1769): plain ports 123-125, NTS-KE on 4460.
pub const NTP_STUB: &str = "ntp-stub";
pub const IP_NTP_STUB: Addr = Addr("10.50.0.35");
/// chrony, the NTS oracle of `ntp-chrony`.
pub const CHRONY: &str = "chrony-lab";
pub const IP_CHRONY: Addr = Addr("10.50.0.36");
pub const CHRONY_IMAGE: &str = "nos-e2e-chrony:local";
/// `sflowtool` (InMon v6.12, built from the pinned tarball), the `sflow`
/// phase's collector and independent sFlow decoder (#1800).
pub const SFLOW_COLLECTOR: &str = "sflow-collector";
pub const IP_SFLOW: Addr = Addr("10.50.0.37");
pub const SFLOW_IMAGE: &str = "nos-e2e-sflowtool:local";

/// `pki-rotation` runs the watchdog with certificates this short-lived and a
/// rotation this frequent, so a daemon that never applied a rotation would be
/// holding an *expired* certificate within seconds. Rotation must come well
/// inside the lifetime (the watchdog refuses a config where it doesn't).
pub const PKI_LEAF_LIFETIME_SECS: u64 = 20;
pub const PKI_ROTATE_EVERY_SECS: u64 = 6;
/// `--pki-ipc-session-max` for `pki-rotation` (#637): short enough to pass
/// during the phase's rotation wait, long enough for the first renewal.
pub const PKI_IPC_SESSION_MAX_SECS: u64 = 15;
/// `--pki-user-cert-limit` for `pki-rotation` (#1881): a throwaway user hits it
/// in a few logins; `E2E_USER` makes 3 in that phase, below it.
pub const PKI_USER_CERT_LIMIT: usize = 5;
/// `--pki-user-cert-limit` for `pki-crl` (#1881): its 30,000 logins of one
/// user stay under it (the default is 1024).
pub const PKI_CRL_USER_CERT_LIMIT: usize = 30_000;

/// `ospf-forged-lsa` (#959): the router id of a router that does not exist,
/// and the prefixes its forged (one-sided) and control (reciprocal) LSAs carry.
pub const FORGED_ROUTER_ID: &str = "9.9.9.99";
pub const FORGED_V4_PREFIX: &str = "198.18.110.0/24";
pub const FORGED_V4_CONTROL: &str = "198.18.111.0/24";
pub const FORGED_V6_PREFIX: &str = "2001:db8:99::/64";
pub const FORGED_V6_CONTROL: &str = "2001:db8:98::/64";

/// `ospfv3-abr-transit`: router-a's second area and its loopback there, which
/// makes it an ABR behind the backbone.
pub const OSPFV3_AREA_2: &str = "0.0.0.2";
pub const OSPFV3_PROFILE_AREA2: &str = "ospfv3-profile-area2";
pub const OSPFV3_TRANSIT_LOOPBACK_ADDRESS: &str = "2001:db8:8::1/128";
/// `ospfv3-flood` (#1518): router-c's area-1 loopback.
pub const OSPFV3_FLOOD_LOOPBACK_ADDRESS: &str = "2001:db8:c::1/128";
/// `ospfv3-virtual-link`: the two ends' area-1 loopbacks, whose `/128` LA
/// prefixes are the virtual link's addresses (prefixes no other phase uses).
pub const OSPFV3_VLINK_LOOPBACK_B: &str = "2001:db8:a::2/128";
pub const OSPFV3_VLINK_LOOPBACK_C: &str = "2001:db8:a::3/128";
/// The backbone-only a-b segment (`OSPFV3_ADDRESS_A`/`_B`) router-c routes over the link.
pub const OSPFV3_VLINK_BACKBONE: &str = "2001:db8:1::/64";

/// `sandbox-nnp` (#1211): the effective capability mask each daemon must keep through
/// `nos-sandbox-exec`, written out from the capability numbers (NET_BIND_SERVICE=10,
/// NET_ADMIN=12, NET_RAW=13), never read back from the image's manifest, so a
/// trampoline bug cannot hide itself.
pub const CAP_EFF_NET_ADMIN_RAW: &str = "0000000000003000";
pub const CAP_EFF_NET_RAW_BIND: &str = "0000000000002400";
/// `cap_net_bind_service` only.
pub const CAP_EFF_NET_BIND: &str = "0000000000000400";
pub const CAP_EFF_NET_RAW: &str = "0000000000002000";
pub const CAP_EFF_NONE: &str = "0000000000000000";
/// `nos-ntpd` (#1769): CAP_SYS_TIME is capability 25, so bit 25.
pub const CAP_EFF_SYS_TIME: &str = "0000000002000000";

// `ospfv3-instance-id`'s extra instances on router-a/b's one link (#1280). The
// daemon's log lines do not name the instance, so each gets its own router-id
// per side: `ospfv3 neighbor reached full ... neighbor=<rid>` is then unique
// per instance. They are fixed because this phase always creates them as the
// second and third instance of the lab, after `ospfv3` made the first.
pub const OSPFV3_INSTANCE_2: &str = "ospfv3-2";
pub const OSPFV3_PROFILE_2: &str = "ospfv3-profile2";
pub const OSPFV3_RID_2_A: &str = "9.9.9.20";
pub const OSPFV3_RID_2_B: &str = "9.9.9.21";
/// RFC 5838 `ipv4-unicast` instance (Instance ID 64, `OSPFV3_INSTANCE_3_ID`).
pub const OSPFV3_INSTANCE_3: &str = "ospfv3-3";
pub const OSPFV3_PROFILE_3: &str = "ospfv3-profile3";
pub const OSPFV3_RID_3_A: &str = "9.9.9.22";
pub const OSPFV3_RID_3_B: &str = "9.9.9.23";
pub const OSPFV3_INSTANCE_3_ID: &str = "64";
/// `ospfv3-ipv4-af`: router-b's IPv4 loopback in instance 3 (TEST-NET-2 benchmark block, unused elsewhere).
pub const OSPFV3_IPV4_LOOPBACK: &str = "198.18.3.1/32";
/// The IPv6 static only instance 2 originates (`--redistribute-to-ospfv3-instance`);
/// no other phase uses it, so `nos-ribd` logs a fresh install.
pub const OSPFV3_INSTANCE_2_PREFIX: &str = "2001:db8:79::/48";
/// The IPv6 static router-b feeds into instance 1 only (a fresh prefix, like
/// `OSPFV3_INSTANCE_2_PREFIX`), via router-a's address on the shared link.
pub const OSPFV3_INSTANCE_1_PREFIX: &str = "2001:db8:7b::/48";
pub const OSPFV3_GATEWAY_A: &str = "2001:db8:1::1";

/// `mpls-ilm` (#1165): the incoming labels of its three ILM entries (inside
/// the 16..=1048574 unreserved range and `mpls_ready`'s label space) and the
/// label the swap goes out with.
pub const ILM_SWAP: u32 = 16001;
pub const ILM_SWAP_OUT: u32 = 16002;
pub const ILM_PHP: u32 = 16003;
pub const ILM_LOCAL: u32 = 16004;
/// `mpls-ilm` (#1897): a predecessor's ILM entry no owner pushes again.
pub const ILM_STALE: u32 = 16005;

/// `ospf-sr` (#1383): each router's loopback (the Prefix-SID prefix) and SID
/// index; labels are the default SRGB base 16000 + index. Prefixes no other
/// phase uses.
pub const OSPF_SR_LOOPBACK_A: &str = "203.0.113.130";
pub const OSPF_SR_LOOPBACK_B: &str = "203.0.113.131";
pub const OSPF_SR_LOOPBACK_C: &str = "203.0.113.132";
pub const OSPF_SR_INDEX_A: u32 = 11;
pub const OSPF_SR_INDEX_B: u32 = 12;
pub const OSPF_SR_INDEX_C: u32 = 13;

/// `acl` step 5b (#1530): both routers' `eth0` IPv6 addresses on one /64
/// (ULA, unused elsewhere); the ACL's implicit ND permit lets them resolve
/// each other under `default-action deny`.
pub const ACL_ND_A: &str = "fd53:1530::1";
pub const ACL_ND_B: &str = "fd53:1530::2";

/// Hello and dead interval (s) the harness gives OSPF/OSPFv3 profiles and virtual
/// links that set neither (#1751); the product default is 10/40.
pub const OSPF_HELLO_SECS: u16 = 1;
pub const OSPF_DEAD_SECS: u16 = 10;

/// `bfd-multihop-frr` (#1846): router-a (eth1) - network X - `router-h` (FRR
/// image used as a forwarder, so the packet crosses one hop and arrives with
/// TTL 254) - network Y - FRR `router-f`.
pub const NET_BFD_X: &str = "nos-verify-net-bfd-x";
pub const BFD_X_SUBNET: Addr = Addr("10.54.0.0/24");
pub const BFD_X_IP_A: Addr = Addr("10.54.0.2");
pub const BFD_X_IP_H: Addr = Addr("10.54.0.3");
pub const NET_BFD_Y: &str = "nos-verify-net-bfd-y";
pub const BFD_Y_SUBNET: Addr = Addr("10.55.0.0/24");
pub const BFD_Y_IP_H: Addr = Addr("10.55.0.3");
pub const BFD_Y_IP_F: Addr = Addr("10.55.0.6");

/// Third-party fixtures of #1848/#1849/#1850. Every pulled image is pinned by
/// digest (a moved tag cannot change a run; `thirdparty::tests` checks it).
pub const DEBIAN_BASE: &str =
    "debian:trixie-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2";
pub const FREERADIUS_IMAGE: &str = "freeradius/freeradius-server:3.2.8@sha256:bbb399476d804b710c8289559c5a6ce4ac20cb81113554ea371614f30ee0ad41";
/// Nokia SR Linux 26.7.2 (`evpn-esi-srl`, #1850), public on ghcr.io.
pub const SRL_IMAGE: &str = "ghcr.io/nokia/srlinux:26.7.2@sha256:0096fe3ebcafabb7253492e2060425fe027a168e0e066766d1e85efbb0b48be8";
/// Images the harness pulls.
#[cfg(test)]
pub const PULLED_IMAGES: [&str; 3] = [FRR_IMAGE, FREERADIUS_IMAGE, SRL_IMAGE];
/// Built by the harness: Debian + iproute2 + lldpd (`lacp-linux-bond`,
/// `lldp-lldpd`), and tac_plus-ng (`aaa-tacplus`).
pub const L2PEER_IMAGE: &str = "nos-e2e-l2peer:local";
/// Debian + iproute2 + python3: `l2-protect` and `mirror` (#1777, #1778, #1779).
pub const L2PROTECT_IMAGE: &str = "nos-e2e-l2protect:local";
pub const TACPLUS_COMMIT: &str = "b2bdda5c7ccb7aec57ef1439a4b6bfa148851fd6";
pub const TACPLUS_IMAGE: &str = "nos-e2e-tacplus:b2bdda5c";
/// SHA-256 of `https://github.com/tacplus-ng/event-driven-servers/archive/<TACPLUS_COMMIT>.tar.gz`.
pub const TACPLUS_SHA256: &str = "cb6a69f5212f921b3ccc07b0ca8c78268f37c936a677c6c988f08458b42c0158";
/// Containers with no `nos` user: `Dock::exec` runs them as their image's user.
/// `router-f` FRR, `router-g` ExaBGP/GoBGP, `router-m` mstpd, `router-l` lldpd
/// and the Linux bond peer, `router-q` FreeRADIUS, `router-t` tac_plus-ng,
/// `router-s` SR Linux.
pub const THIRD_PARTY: [&str; 7] = [
    "router-f", "router-g", "router-m", "router-l", "router-q", "router-t", "router-s",
];
/// Their addresses (unused elsewhere; `IP_RADIUS_STUB`/`IP_TACACS_STUB` are .16/.17).
pub const IP_L: Addr = Addr("10.50.0.61");
pub const IP_Q: Addr = Addr("10.50.0.62");
pub const IP_T: Addr = Addr("10.50.0.63");
pub const IP_S: Addr = Addr("10.50.0.64");

/// `bgp-listen-range`: router-a's static peer while router-b is dynamic
/// (`nos-provision` always writes one); nothing answers there.
pub const DUMMY_PEER: Addr = Addr("10.50.0.98");
/// `bgp-listen-range`: a range holding router-b, and one that does not.
pub const LISTEN_RANGE: Addr = Addr("10.50.0.0/29");
pub const LISTEN_RANGE_NARROW: Addr = Addr("10.50.0.4/32");
/// `peer-group-as-knobs`: ExaBGP's routes holding `ASN_A` twice and three times.
pub const ALLOWAS_TWICE_PREFIX: &str = "203.0.140.0/24";
pub const ALLOWAS_THRICE_PREFIX: &str = "203.0.141.0/24";
/// `bgp-lu`: GoBGP's labeled routes and router-a's local one.
pub const LU_V4: &str = "10.20.0.0/24";
pub const LU_V6: &str = "2001:db8:20::/48";
pub const LU_LOCAL: &str = "10.21.0.0/24";
/// `bgp-lu` (#2071): GoBGP's labeled route over a next hop off the shared
/// network, which router-a reaches by a static route via router-b.
pub const LU_FAR: &str = "10.23.0.0/24";
pub const LU_FAR_NEXT_HOP: &str = "10.22.0.9";
