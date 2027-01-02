//! Every phase, by its command-line name, and the CI groups that chain them.

mod aaa_interop;
mod acl;
mod bfd;
mod bfd_auth;
mod bfd_echo;
mod bfd_frr;
mod bfd_link;
mod bgp;
mod bgp_ls;
mod bgp_orf;
mod bgp_peering;
mod bmp;
mod capture;
mod dhcp_client;
mod dhcp_relay;
mod drivers;
mod evpn_frr;
mod evpn_oism;
mod evpn_reflector;
mod evpn_srl;
mod frr;
mod gnmi;
mod inter_as;
mod isis_ext_frr;
mod isis_flex_frr;
mod isis_frr;
mod isis_lfa;
mod l2_interop;
mod l2_protect;
mod leak;
mod macsec;
mod mirror;
mod multicast;
mod multicast_pim;
mod ntp;
mod ntp_chrony;
pub mod order;
mod ospf;
mod ospf_frr;
mod ospf_sr_lfa;
mod pam;
mod ping;
mod pki;
mod qos;
mod redistribute;
mod restconf;
mod sflow;
mod srv6;
mod srv6_usid;
mod ssh;
mod stamp;
mod stp_interop;
mod syslog_dns;
mod thirdparty;
mod vrrp;
mod ztp;

use anyhow::bail;

use crate::router::log;
use crate::world::World;

/// Runs one phase (or `up`) by name.
pub async fn run(name: &str, w: &mut World) -> anyhow::Result<()> {
    log(format!("=== {name} ==="));
    match name {
        "up" => {
            // NOS_E2E_WATCHDOG_ARGS: space-separated extra nos-watchdogd args
            // (dhat output paths for `mem-wave`, #767).
            let extra = std::env::var("NOS_E2E_WATCHDOG_ARGS").unwrap_or_default();
            w.up(&extra.split_whitespace().collect::<Vec<_>>()).await
        }
        "established" => bgp::established(w).await,
        "reconnect" => bgp::reconnect(w).await,
        "collision" => bgp::collision(w).await,
        "redistribute" => bgp::redistribute_phase(w).await,
        "bgp-graceful-restart" => bgp::bgp_graceful_restart(w).await,
        "ribd-crash-hold" => bgp::ribd_crash_hold(w).await,
        "bgp-routes-paging" => bgp::bgp_routes_paging(w).await,
        "bgp-push-chunked" => bgp::bgp_push_chunked(w).await,
        "send-hold-timer" => Box::pin(bgp::send_hold_timer(w)).await,
        "bgp-gr-frr" => bgp::bgp_gr_frr(w).await,
        "soft-reconfig-frr" => bgp::soft_reconfig_frr(w).await,
        "bgp-v6-over-v4" => bgp::bgp_v6_over_v4(w).await,
        "bfd" => Box::pin(bfd::bfd(w)).await,
        "bgp-bfd" => Box::pin(bfd::bgp_bfd(w)).await,
        "bfd-auth" => Box::pin(bfd_auth::bfd_auth(w)).await,
        "bfd-padded" => bfd::bfd_padded(w).await,
        "bfd-sbfd" => bfd::bfd_sbfd(w).await,
        "bfd-echo" => bfd_echo::bfd_echo(w).await,
        "bfd-echo-unaffiliated" => bfd_echo::bfd_echo_unaffiliated(w).await,
        "bfd-unsolicited" => bfd::bfd_unsolicited(w).await,
        "bfd-demand" => bfd::bfd_demand(w).await,
        "auth" => bgp::auth(w).await,
        "ao" => bgp::ao(w).await,
        "gtsm" => bgp::gtsm(w).await,
        "policy" => bgp::policy(w).await,
        "redistribute-policy" => bgp::redistribute_policy(w).await,
        "communities" => bgp::communities(w).await,
        "blackhole" => bgp::blackhole(w).await,
        "mrai" => bgp::mrai(w).await,
        "damping" => bgp::damping(w).await,
        "aggregate" => bgp::aggregate(w).await,
        "shutdown" => bgp::shutdown(w).await,
        "reflector" => bgp::reflector(w).await,
        "route-server" => bgp::route_server(w).await,
        "bgp-multipath" => bgp::bgp_multipath(w).await,
        "bgp-route-tag" => bgp::bgp_route_tag(w).await,
        "redistribute-ospf-bgp" => redistribute::redistribute_ospf_bgp(w).await,
        "redistribute-loop" => redistribute::redistribute_loop(w).await,
        "as4" => bgp::as4(w).await,
        "malformed-update" => bgp::malformed_update(w).await,
        "unknown-attribute" => bgp::unknown_attribute(w).await,
        "maximum-prefix" => bgp::maximum_prefix(w).await,
        "add-path" => bgp::add_path(w).await,
        "route-refresh-stale" => bgp::route_refresh_stale(w).await,
        "unnegotiated-family" => bgp::unnegotiated_family(w).await,
        "confederation" => bgp::confederation(w).await,
        "local-as" => bgp::local_as(w).await,
        "peer-group-as-knobs" => bgp_peering::peer_group_as_knobs(w).await,
        "bgp-listen-range" => bgp_peering::bgp_listen_range(w).await,
        "bgp-unnumbered" => bgp_peering::bgp_unnumbered(w).await,
        "bgp-lu" => Box::pin(bgp_peering::bgp_lu(w)).await,
        "bgp-role" => bgp::bgp_role(w).await,
        "rpki" => bgp::rpki(w).await,
        "bmp" => bmp::bmp(w).await,
        "evpn" => bgp::evpn(w).await,
        "flowspec" => bgp::flowspec(w).await,
        "flowspec-vpn" => bgp::flowspec_vpn(w).await,
        "flowspec-vpn-add-path" => bgp::flowspec_vpn_add_path(w).await,
        "vpn-add-path" => bgp::vpn_add_path(w).await,
        "evpn-mcast-nlri" => bgp::evpn_mcast_nlri(w).await,
        "evpn-mcast" => bgp::evpn_mcast(w).await,
        "evpn-oism" => evpn_oism::evpn_oism(w).await,
        "evpn-oism-ipmg" => evpn_oism::evpn_oism_ipmg(w).await,
        "evpn-oism-peg" => evpn_oism::evpn_oism_peg(w).await,
        "evpn-reflector" => evpn_reflector::evpn_reflector(w).await,
        "vpn" => bgp::vpn(w).await,
        "vpn-export" => bgp::vpn_export(w).await,
        "vpn-export-chunked" => bgp::vpn_export_chunked(w).await,
        "vpn-dataplane" => bgp::vpn_dataplane(w).await,
        "vpn-v6" => bgp::vpn_v6(w).await,
        "vpn-multipath" => bgp::vpn_multipath(w).await,
        "srv6-l3vpn" => srv6::srv6_l3vpn(w).await,
        "srv6-ospfv3" => srv6::srv6_ospfv3(w).await,
        "srv6-ospfv3-abr" => srv6::srv6_ospfv3_abr(w).await,
        "srv6-usid" => srv6_usid::srv6_usid(w).await,
        "srv6-frr" => srv6_usid::srv6_frr(w).await,
        "evpn-fdb" => bgp::evpn_fdb(w).await,
        "evpn-qinvni" => bgp::evpn_qinvni(w).await,
        "rtc" => bgp::rtc(w).await,
        "evpn-esi" => bgp::evpn_esi(w).await,
        "evpn-dataplane" => bgp::evpn_dataplane(w).await,
        "evpn-single-active" => bgp::evpn_single_active(w).await,
        "evpn-v6" => bgp::evpn_v6(w).await,
        "evpn-l3" => bgp::evpn_l3(w).await,
        "evpn-l3-chunked" => bgp::evpn_l3_chunked(w).await,
        "events" => drivers::events(w).await,
        "loopback" => drivers::loopback(w).await,
        "connected-oper" => drivers::connected_oper(w).await,
        "adopted-link-guard" => drivers::adopted_link_guard(w).await,
        "foreign-route" => drivers::foreign_route(w).await,
        "static-variants" => drivers::static_variants(w).await,
        "mpls-ilm" => drivers::mpls_ilm(w).await,
        "ecmp-nexthop-groups" => drivers::ecmp_nexthop_groups(w).await,
        "ecmp-nexthop-convergence" => drivers::ecmp_nexthop_convergence(w).await,
        "mpls-input" => drivers::mpls_input(w).await,
        "sandbox-nnp" => drivers::sandbox_nnp(w).await,
        "routes-paging" => drivers::routes_paging(w).await,
        "vrf-unknown" => drivers::vrf_unknown(w).await,
        "mtu" => drivers::mtu(w).await,
        "interface-sysctl" => drivers::interface_sysctl(w).await,
        "interface-speed" => drivers::interface_speed(w).await,
        "port-aggregate" => drivers::port_aggregate(w).await,
        "lacp" => drivers::lacp(w).await,
        "evpn-esi-auto" => drivers::evpn_esi_auto(w).await,
        "micro-bfd" => drivers::micro_bfd(w).await,
        "micro-bfd-lacp" => drivers::micro_bfd_lacp(w).await,
        "lldp" => drivers::lldp(w).await,
        "radv" => drivers::radv(w).await,
        "l2-socket-race" => drivers::l2_socket_race(w).await,
        "switching" => drivers::switching(w).await,
        "stp-failsafe" => drivers::stp_failsafe(w).await,
        "stp-legacy" => drivers::stp_legacy(w).await,
        "stp-protections" => drivers::stp_protections(w).await,
        "stp-mstp" => drivers::stp_mstp(w).await,
        "stp-pvst" => drivers::stp_pvst(w).await,
        "stp-mstp-interop" => stp_interop::stp_mstp_interop(w).await,
        "l2-protect" => l2_protect::l2_protect(w).await,
        "mirror" => mirror::mirror(w).await,
        "sflow" => sflow::sflow(w).await,
        "qos" => qos::qos(w).await,
        "macsec" => macsec::macsec(w).await,
        "stp" => drivers::stp(w).await,
        "svi" => drivers::svi(w).await,
        "l2-mcast-snooping" => drivers::l2_mcast_snooping(w).await,
        "udld" => drivers::udld(w).await,
        "vrrp" => vrrp::vrrp(w).await,
        "ztp" => ztp::ztp(w).await,
        "l2-qinq-pvlan" => drivers::l2_qinq_pvlan(w).await,
        "routed-subinterface" => drivers::routed_subinterface(w).await,
        "source-address" => drivers::source_address(w).await,
        "rest" => drivers::rest(w).await,
        "restconf-conformance" => restconf::restconf_conformance(w).await,
        "gnmi" => gnmi::gnmi(w).await,
        "acl" => acl::acl(w).await,
        "flowspec-dataplane" => acl::flowspec_dataplane(w).await,
        "daemon-heartbeat" => drivers::daemon_heartbeat(w).await,
        "syslog" => drivers::syslog(w).await,
        "syslog-dns" => syslog_dns::syslog_dns(w).await,
        "ntp" => ntp::ntp(w).await,
        "ping" => ping::ping(w).await,
        "capture" => capture::capture(w).await,
        "dhcp-relay" => dhcp_relay::dhcp_relay(w).await,
        "dhcp-client" => dhcp_client::dhcp_client(w).await,
        "ntp-chrony" => ntp_chrony::ntp_chrony(w).await,
        "ospf" => ospf::ospf_phase(w).await,
        "ospf-flood" => ospf::ospf_flood(w).await,
        "ospf-p2mp" => ospf::ospf_p2mp(w).await,
        "asbr" => ospf::asbr_phase(w).await,
        "admin-distance" => ospf::admin_distance(w).await,
        "ospf-dr" => ospf::ospf_dr(w).await,
        "ospf-spf" => ospf::ospf_spf(w).await,
        "next-hop-reachability" => bgp::next_hop_reachability(w).await,
        "ospf-lfa" => ospf::ospf_lfa(w).await,
        "ospf-stub-router" => ospf::ospf_stub_router(w).await,
        "ospf-host-router" => ospf::ospf_host_router(w).await,
        "ospf-te" => ospf::ospf_te(w).await,
        "ospf-sr-sid" => ospf::ospf_sr_sid(w).await,
        "ospf-prefix-suppression" => ospf::ospf_prefix_suppression(w).await,
        "abr" => ospf::abr(w).await,
        "ospf-aging" => ospf::ospf_aging(w).await,
        "ospf-throttle" => ospf::ospf_throttle(w).await,
        "ospf-lls" => ospf::ospf_lls(w).await,
        "ospf-lls-resync" => ospf::ospf_lls_resync(w).await,
        "ospf-auth" => ospf::ospf_auth(w).await,
        "ospf-mtu-mismatch" => ospf::ospf_mtu_mismatch(w).await,
        "ospf-passive" => ospf::ospf_passive(w).await,
        "ospf-bfd" => ospf::ospf_bfd(w).await,
        "ospf-graceful-restart" => ospf::ospf_graceful_restart(w).await,
        "ospf-dbd-pagination" => ospf::ospf_dbd_pagination(w).await,
        "ospf-mtu-pagination" => ospf::ospf_mtu_pagination(w).await,
        "ospf-push-chunked" => ospf::ospf_push_chunked(w).await,
        "ospf-stub" => ospf::ospf_stub(w).await,
        "ospf-nssa" => ospf::ospf_nssa(w).await,
        "ospf-external-flood" => ospf::ospf_external_flood(w).await,
        "ospf-virtual-link" => ospf::ospf_virtual_link(w).await,
        "ospf-abr-transit" => ospf::ospf_abr_transit(w).await,
        "ospf-sr" => ospf::ospf_sr(w).await,
        "ospfv3-abr-transit" => ospf::ospfv3_abr_transit(w).await,
        "ospfv3-flood" => ospf::ospfv3_flood(w).await,
        "ospf-opaque" => ospf::ospf_opaque(w).await,
        "ospf-dr-frr" => ospf::ospf_dr_frr(w).await,
        "ospf-auth-frr" => ospf_frr::ospf_auth_frr(w).await,
        "ospf-nssa-frr" => ospf_frr::ospf_nssa_frr(w).await,
        "ospf-gr-frr" => ospf_frr::ospf_gr_frr(w).await,
        "ospf-gr-dr-frr" => ospf::ospf_gr_dr_frr(w).await,
        "ospf-sr-frr" => ospf_frr::ospf_sr_frr(w).await,
        "ospfv3-frr" => ospf_frr::ospfv3_frr(w).await,
        "isis-frr-lan" => isis_frr::isis_frr_lan(w).await,
        "isis-frr-p2p" => isis_frr::isis_frr_p2p(w).await,
        "isis-frr-holdtimer" => isis_frr::isis_frr_holdtimer(w).await,
        "isis-frr-routes" => isis_frr::isis_frr_routes(w).await,
        "isis-frr-lsp" => isis_frr::isis_frr_lsp(w).await,
        "isis-auth-frr" => isis_ext_frr::isis_auth_frr(w).await,
        "isis-bfd-frr" => isis_ext_frr::isis_bfd_frr(w).await,
        "isis-gr-frr" => isis_ext_frr::isis_gr_frr(w).await,
        "isis-lfa" => isis_lfa::isis_lfa(w).await,
        "isis-remote-lfa" => isis_lfa::isis_remote_lfa(w).await,
        "isis-remote-lfa-sr" => isis_lfa::isis_remote_lfa_sr(w).await,
        "isis-ti-lfa" => isis_lfa::isis_ti_lfa(w).await,
        "isis-flex-algo-frr" => isis_flex_frr::isis_flex_algo_frr(w).await,
        "mroute" => multicast::mroute(w).await,
        "pim-ssm" => multicast_pim::pim_ssm(w).await,
        "pim-sm" => multicast_pim::pim_sm(w).await,
        "pim-bsr" => multicast_pim::pim_bsr(w).await,
        "pim-anycast-rp" => multicast_pim::pim_anycast_rp(w).await,
        "inter-as-frr" => inter_as::inter_as_frr(w).await,
        "vpn-ce-bgp" => inter_as::vpn_ce_bgp(w).await,
        "bgp-ls" => bgp_ls::bgp_ls(w).await,
        "bgp-ls-reflect" => bgp_ls::bgp_ls_reflect(w).await,
        "isis-mt-frr" => isis_ext_frr::isis_mt_frr(w).await,
        "isis-sr-frr" => isis_ext_frr::isis_sr_frr(w).await,
        "ospfv3-auth-frr" => ospf_frr::ospfv3_auth_frr(w).await,
        "ospfv3-linklocal-frr" => ospf_frr::ospfv3_linklocal_frr(w).await,
        "bgp-orf-frr" => bgp_orf::bgp_orf_frr(w).await,
        "bfd-timers-frr" => bfd_frr::bfd_timers_frr(w).await,
        "bfd-multihop-frr" => bfd_frr::bfd_multihop_frr(w).await,
        "bfd-admindown-frr" => bfd_frr::bfd_admindown_frr(w).await,
        "lacp-linux-bond" => l2_interop::lacp_linux_bond(w).await,
        "lldp-lldpd" => l2_interop::lldp_lldpd(w).await,
        "aaa-freeradius" => aaa_interop::aaa_freeradius(w).await,
        "aaa-tacplus" => aaa_interop::aaa_tacplus(w).await,
        "evpn-esi-frr" => evpn_frr::evpn_esi_frr(w).await,
        "evpn-mobility-frr" => evpn_frr::evpn_mobility_frr(w).await,
        "evpn-esi-srl" => evpn_srl::evpn_esi_srl(w).await,
        "ospfv3" => ospf::ospfv3_phase(w).await,
        "ospfv3-asbr" => ospf::ospfv3_asbr(w).await,
        "ospfv3-abr" => ospf::ospfv3_abr(w).await,
        "ospfv3-area-range" => ospf::ospfv3_area_range(w).await,
        "ospfv3-stub" => ospf::ospfv3_stub(w).await,
        "ospfv3-nssa" => ospf::ospfv3_nssa(w).await,
        "ospfv3-virtual-link" => ospf::ospfv3_virtual_link(w).await,
        "ospfv3-lsinfinity" => ospf::ospfv3_lsinfinity(w).await,
        "ospfv3-lsinfinity-asbr" => ospf::ospfv3_lsinfinity_asbr(w).await,
        "ospfv3-graceful-restart" => ospf::ospfv3_graceful_restart(w).await,
        "ospfv3-auth" => ospf::ospfv3_auth(w).await,
        "ospfv3-mtu-mismatch" => ospf::ospfv3_mtu_mismatch(w).await,
        "ospfv3-passive" => ospf::ospfv3_passive(w).await,
        "ospfv3-instance-id" => ospf::ospfv3_instance_id(w).await,
        "ospfv3-ipv4-af" => ospf::ospfv3_ipv4_af(w).await,
        "ospfv3-p2p-rid-change" => ospf::ospfv3_p2p_rid_change(w).await,
        "ospfv3-p2mp" => ospf::ospfv3_p2mp(w).await,
        "ospfv3-bfd" => ospf::ospfv3_bfd(w).await,
        "ospfv3-bfd-two-link" => bfd_link::ospfv3_bfd_two_link(w).await,
        "ospfv3-dr" => ospf::ospfv3_dr(w).await,
        "ospfv3-hybrid" => ospf::ospfv3_hybrid(w).await,
        "ospfv3-lfa" => ospf::ospfv3_lfa(w).await,
        "ospfv3-extended-lsa-sparse" => ospf::ospfv3_extended_lsa_sparse(w).await,
        "ospfv3-spf-ecmp" => ospf::ospfv3_spf_ecmp(w).await,
        "ospfv3-stub-router" => ospf::ospfv3_stub_router(w).await,
        "ospfv3-vlan-nexthop-move" => ospf::ospfv3_vlan_nexthop_move(w).await,
        "ospfv3-flush" => ospf::ospfv3_flush(w).await,
        "ospfv3-mtu-pagination" => ospf::ospfv3_mtu_pagination(w).await,
        "ospfv3-router-lsa-split" => ospf::ospfv3_router_lsa_split(w).await,
        "ospf-forged-lsa" => ospf::ospf_forged_lsa(w).await,
        "ospf-max-lsa" => ospf::ospf_max_lsa(w).await,
        "ospf-cost" => ospf::ospf_cost(w).await,
        "ospfv3-cost" => ospf::ospfv3_cost(w).await,
        "ospf-remote-lfa" => ospf::ospf_remote_lfa(w).await,
        "ospf-ti-lfa" => ospf_sr_lfa::ospf_ti_lfa(w).await,
        "ospfv3-ti-lfa" => ospf_sr_lfa::ospfv3_ti_lfa(w).await,
        "ospf-flex-algo" => ospf_sr_lfa::ospf_flex_algo(w).await,
        "stamp" => stamp::stamp(w).await,
        "sr-policy" => ospf_sr_lfa::sr_policy(w).await,
        "sr-policy-bgp" => ospf_sr_lfa::sr_policy_bgp(w).await,
        "ospfv3-sr" => ospf_sr_lfa::ospfv3_sr(w).await,
        "pam" => pam::pam(w).await,
        "ssh" => ssh::ssh(w).await,
        "ssh-hostkey" => ssh::ssh_hostkey(w).await,
        "route-leak" => leak::route_leak(w).await,
        "ssh-login-shell" => ssh::ssh_login_shell(w).await,
        "pki" => pki::pki(w).await,
        "pki-crl" => pki::pki_crl(w).await,
        "pki-rotation" => pki::pki_rotation(w).await,
        "aaa" => pki::aaa(w).await,
        "logd-memory" => crate::logd_mem::phase(w).await,
        "config-mem" => crate::logd_mem::config_phase(w).await,
        other => bail!("unknown phase '{other}'"),
    }
}

/// Every group CI runs, one job each (#1764): the one list `verify-e2e.yml`'s
/// matrix, `nos-e2e all` (minus `pki-crl`), `nos-e2e groups` and
/// `tools/ci/e2e-paths.txt` are checked against. An area (`ospf`, `multi`) is
/// every group equal to it or starting with `<area>-`.
pub const CI_GROUPS: &[&str] = &[
    "base",
    "drivers",
    "rpl",
    "ospf-core",
    "ospf-resilience",
    "ospf-area",
    "ospf-v3-core",
    "ospf-v3-dr",
    "multi-bgp",
    "multi-vpn",
    "multi-evpn",
    "pki-suite",
    "pki-crl",
    "interop",
    "isis",
    "isis-ext",
    "vrrp",
    "multicast",
];

/// Phases that measure a protocol timer on receive stamps (`gap(..).within(..)`, a
/// `// timer:` quiet window, `assert_delay_under`) or whose subject is a timer (#2035).
/// A standby lab never boots while one runs (`orchestrate::standby_allowed`). Synced
/// with the `## Timer phases` list of `docs/e2e-phases.md` by a unit test.
pub const TIMER_PHASES: &[&str] = &[
    "ao",
    "auth",
    "bgp-role",
    "damping",
    "mrai",
    "route-refresh-stale",
    "shutdown",
    "send-hold-timer",
    "bgp-graceful-restart",
    "vrf-unknown",
    "foreign-route",
    "bfd",
    "bfd-auth",
    "bfd-demand",
    "bfd-sbfd",
    "bfd-unsolicited",
    "micro-bfd",
    "bgp-bfd",
    "ospf-dr",
    "ospf-spf",
    "ospf-nssa",
    "ospf-opaque",
    "ospf-remote-lfa",
    "ospf-stub",
    "ospf-stub-router",
    "ospf-aging",
    "ospf-throttle",
    "ospf-lls",
    "ospf-lls-resync",
    "ospf-bfd",
    "ospf-graceful-restart",
    "ospf-gr-dr-frr",
    "ospfv3-bfd",
    "ospfv3-bfd-two-link",
    "ospfv3-lsinfinity",
    "ospfv3-lsinfinity-asbr",
    "ospfv3-stub-router",
    "ospfv3-graceful-restart",
    "isis-auth-frr",
    "isis-frr-lan",
    "isis-frr-holdtimer",
    "isis-gr-frr",
    "isis-bfd-frr",
    "lacp",
    "stp",
    "stp-legacy",
    "stp-mstp",
    "stp-mstp-interop",
    "udld",
    "l2-mcast-snooping",
    "evpn-dataplane",
    "evpn-esi-frr",
    "evpn-esi-srl",
    "evpn-fdb",
    "evpn-single-active",
    "mpls-ilm",
    "pim-bsr",
    "pki-rotation",
    "aaa-freeradius",
    "vrrp",
];

/// Whether `name` has a timer check.
pub fn is_timer(name: &str) -> bool {
    TIMER_PHASES.contains(&name)
}

/// The self-contained groups: each starts its own routers and tears them
/// down on exit (unless `VERIFY_E2E_KEEP=1`). A shard is a plain list: members
/// in table order, each `Requires` earlier in the same group (`group_error`),
/// so a phase may sit in two groups (`ospf`).
pub fn group(name: &str) -> Option<&'static [&'static str]> {
    Some(match name {
        "base" => &[
            "up",
            "established",
            "sandbox-nnp",
            "ntp",
            "ping",
            "capture",
            "events",
            "dhcp-relay",
            "reconnect",
            "collision",
            "shutdown",
            "redistribute",
            "bgp-graceful-restart",
            "ribd-crash-hold",
            "bgp-routes-paging",
            "bgp-push-chunked",
            "send-hold-timer",
            "auth",
            "ao",
            "gtsm",
            "pam",
            "ssh",
            "ssh-login-shell",
            "ssh-hostkey",
            "route-leak",
        ],
        "drivers" => &[
            "up",
            "established",
            "sandbox-nnp",
            "loopback",
            "connected-oper",
            "adopted-link-guard",
            "foreign-route",
            "static-variants",
            "routes-paging",
            "vrf-unknown",
            "mtu",
            "interface-speed",
            "port-aggregate",
            "lacp",
            "micro-bfd",
            "micro-bfd-lacp",
            "lldp",
            "radv",
            "dhcp-client",
            "l2-socket-race",
            "switching",
            "stp-failsafe",
            "stp",
            "stp-legacy",
            "stp-protections",
            "stp-mstp",
            "stp-pvst",
            "stp-mstp-interop",
            "l2-protect",
            "mirror",
            "sflow",
            "qos",
            "macsec",
            "svi",
            "l2-mcast-snooping",
            "udld",
            "l2-qinq-pvlan",
            "routed-subinterface",
            "source-address",
            "rest",
            "restconf-conformance",
            "gnmi",
            "syslog",
            "syslog-dns",
            "acl",
            "flowspec-dataplane",
            "daemon-heartbeat",
            "interface-sysctl",
            "mpls-ilm",
            "mpls-input",
            "ecmp-nexthop-groups",
            "ecmp-nexthop-convergence",
            "ztp",
        ],
        "rpl" => &[
            "up",
            "established",
            "redistribute",
            "bgp-route-tag",
            "policy",
            "redistribute-policy",
            "communities",
            "blackhole",
            "mrai",
            "damping",
            "aggregate",
        ],
        "ospf-core" => &[
            "up",
            "established",
            "ospf",
            "ospf-flood",
            "ospf-p2mp",
            "asbr",
            "admin-distance",
            "ospf-dr",
            "ospf-spf",
            "next-hop-reachability",
            "ospf-lfa",
            "ospf-stub-router",
            "ospf-host-router",
            "ospf-te",
            "ospf-sr-sid",
            "ospf-prefix-suppression",
            "abr",
            "ospf-mtu-mismatch",
            "ospf-aging",
            "ospf-throttle",
            "ospf-dbd-pagination",
            "ospf-mtu-pagination",
            "ospf-push-chunked",
        ],
        "ospf-resilience" => &[
            "up",
            "established",
            "ospf",
            "ospf-lls",
            "ospf-auth",
            "ospf-passive",
            "ospf-bfd",
            "ospf-graceful-restart",
            "ospf-lls-resync",
            "ospf-forged-lsa",
            "ospf-max-lsa",
            "ospf-cost",
            "ospf-remote-lfa",
            "ospf-ti-lfa",
            "ospfv3-ti-lfa",
        ],
        "ospf-area" => &[
            "up",
            "established",
            "ospfv3-abr-transit",
            "srv6-ospfv3-abr",
            "ospf-stub",
            "ospfv3-stub",
            "ospf-nssa",
            "ospfv3-nssa",
            "ospfv3-virtual-link",
            "ospf-external-flood",
            "ospf-virtual-link",
            "ospf-abr-transit",
            "ospf-sr",
            "ospf-opaque",
            "ospf-dr-frr",
            "ospf-flex-algo",
            "sr-policy",
            "sr-policy-bgp",
            "ospfv3-sr",
            "stamp",
        ],
        "ospf-v3-core" => &[
            "up",
            "established",
            "ospfv3",
            "ospfv3-asbr",
            "ospfv3-abr",
            "ospfv3-area-range",
            "ospfv3-graceful-restart",
            "ospfv3-auth",
            "ospfv3-mtu-mismatch",
            "ospfv3-passive",
            "ospfv3-instance-id",
            "ospfv3-ipv4-af",
            "ospfv3-p2p-rid-change",
            "ospfv3-p2mp",
            "ospfv3-bfd",
        ],
        "ospf-v3-dr" => &[
            "up",
            "established",
            "ospfv3-lsinfinity",
            "ospfv3-lsinfinity-asbr",
            "ospfv3-flood",
            "ospfv3-bfd-two-link",
            "ospfv3-dr",
            "ospfv3-hybrid",
            "ospfv3-lfa",
            "ospfv3-extended-lsa-sparse",
            "ospfv3-spf-ecmp",
            "ospfv3-stub-router",
            "ospfv3-vlan-nexthop-move",
            "ospfv3-flush",
            "ospfv3-mtu-pagination",
            "ospfv3-router-lsa-split",
            "ospfv3-cost",
        ],
        "multi-bgp" => &[
            "up",
            "established",
            "as4",
            "redistribute-ospf-bgp",
            "redistribute-loop",
            "malformed-update",
            "unknown-attribute",
            "maximum-prefix",
            "add-path",
            "route-refresh-stale",
            "unnegotiated-family",
            "confederation",
            "local-as",
            "peer-group-as-knobs",
            "bgp-listen-range",
            "bgp-unnumbered",
            "bgp-role",
            "rpki",
            "bmp",
            "reflector",
            "route-server",
            "bgp-multipath",
            "bgp-gr-frr",
            "soft-reconfig-frr",
            "bgp-v6-over-v4",
        ],
        "multi-vpn" => &[
            "up",
            "established",
            "flowspec",
            "flowspec-vpn",
            "flowspec-vpn-add-path",
            "vpn-add-path",
            "vpn",
            "vpn-export",
            "vpn-export-chunked",
            "vpn-dataplane",
            "vpn-v6",
            "vpn-multipath",
            "srv6-l3vpn",
            "srv6-ospfv3",
            "bgp-lu",
            "rtc",
            "bfd",
            "bgp-bfd",
            "bfd-auth",
            "bfd-padded",
            "bfd-sbfd",
            "bfd-echo",
            "bfd-echo-unaffiliated",
            "bfd-unsolicited",
            "bfd-demand",
        ],
        "multi-evpn" => &[
            "up",
            "established",
            "evpn",
            "evpn-fdb",
            "evpn-qinvni",
            "evpn-mcast-nlri",
            "evpn-mcast",
            "evpn-esi",
            "evpn-esi-frr",
            "evpn-mobility-frr",
            "evpn-esi-srl",
            "evpn-esi-auto",
            "evpn-dataplane",
            "evpn-single-active",
            "evpn-v6",
            "evpn-l3",
            "evpn-l3-chunked",
            "evpn-oism",
            "evpn-oism-ipmg",
            "evpn-oism-peg",
            "evpn-reflector",
        ],
        // Self-contained like `ospf-aging`: it needs its own short-lived
        // certificates, so it restarts the routers with them.
        "pki-suite" => &["up", "established", "pki", "aaa", "pki-rotation"],
        // Its own CI job and group, off the fast pki-suite (#677): 30,000 certificates (1 login, the rest renewals, #1754), and a fresh `up` for the default 24 h IPC session cap.
        "pki-crl" => &["up", "established", "pki-crl"],
        "interop" => &[
            "up",
            "established",
            "ospf-auth-frr",
            "ospf-nssa-frr",
            "ospf-gr-frr",
            "ospf-gr-dr-frr",
            "ospf-sr-frr",
            "ospfv3-frr",
            "ospfv3-auth-frr",
            "ospfv3-linklocal-frr",
            "bgp-orf-frr",
            "bfd-timers-frr",
            "bfd-multihop-frr",
            "bfd-admindown-frr",
            "lacp-linux-bond",
            "lldp-lldpd",
            "aaa-freeradius",
            "aaa-tacplus",
            "ntp-chrony",
            "inter-as-frr",
            "vpn-ce-bgp",
        ],
        // IS-IS against FRR (#1965): a LAN circuit, then a point-to-point one
        // (`isis-frr-holdtimer` reuses its FRR and veth).
        "isis" => &[
            "up",
            "established",
            "isis-frr-lan",
            "isis-frr-p2p",
            "isis-frr-holdtimer",
            "isis-frr-routes",
            "isis-frr-lsp",
            "isis-flex-algo-frr",
        ],
        // IS-IS extensions against FRR and the LFA ring (#1967, #1968).
        "vrrp" => &["up", "established", "vrrp"],
        "isis-ext" => &[
            "up",
            "established",
            "isis-auth-frr",
            "isis-bfd-frr",
            "isis-gr-frr",
            "isis-mt-frr",
            "isis-sr-frr",
            "isis-lfa",
            "isis-remote-lfa",
            "isis-remote-lfa-sr",
            "isis-ti-lfa",
            "srv6-usid",
            "srv6-frr",
            "bgp-ls",
            "bgp-ls-reflect",
        ],
        // Routed multicast (#1827, #1830): IGMP/MLD, PIM-SSM, PIM-SM, BSR,
        // Anycast-RP (#2066).
        "multicast" => &[
            "up",
            "established",
            "mroute",
            "pim-ssm",
            "pim-sm",
            "pim-bsr",
            "pim-anycast-rp",
        ],
        // Not run by CI (minutes of runtime, memory thresholds are the flakiest
        // class): `cargo run -p nos-e2e -- logd-memory-lab` by hand (#756).
        "logd-memory-lab" => &["up", "established", "logd-memory"],
        // Same: `cargo run -p nos-e2e -- config-memory-lab` by hand (#776).
        "config-memory-lab" => &["up", "established", "config-mem"],
        _ => return None,
    })
}

/// Every phase, for the docs-table and group tests (`nos-e2e all` runs `ALL_GROUPS`).
pub const ALL: &[&str] = &[
    "up",
    "established",
    "sandbox-nnp",
    "ntp",
    "ping",
    "capture",
    "events",
    "dhcp-relay",
    "reconnect",
    "collision",
    "shutdown",
    "redistribute",
    "bgp-graceful-restart",
    "ribd-crash-hold",
    "bgp-routes-paging",
    "bgp-push-chunked",
    "send-hold-timer",
    "auth",
    "ao",
    "gtsm",
    "pam",
    "ssh",
    "ssh-login-shell",
    "ssh-hostkey",
    "route-leak",
    "loopback",
    "connected-oper",
    "adopted-link-guard",
    "foreign-route",
    "static-variants",
    "routes-paging",
    "vrf-unknown",
    "mtu",
    "interface-speed",
    "port-aggregate",
    "lacp",
    "micro-bfd",
    "micro-bfd-lacp",
    "lldp",
    "radv",
    "dhcp-client",
    "l2-socket-race",
    "switching",
    "stp-failsafe",
    "stp",
    "stp-legacy",
    "stp-protections",
    "stp-mstp",
    "stp-pvst",
    "stp-mstp-interop",
    "l2-protect",
    "mirror",
    "sflow",
    "qos",
    "macsec",
    "svi",
    "l2-mcast-snooping",
    "udld",
    "l2-qinq-pvlan",
    "routed-subinterface",
    "source-address",
    "rest",
    "restconf-conformance",
    "gnmi",
    "syslog",
    "syslog-dns",
    "acl",
    "flowspec-dataplane",
    "daemon-heartbeat",
    "interface-sysctl",
    "mpls-ilm",
    "mpls-input",
    "ecmp-nexthop-groups",
    "ecmp-nexthop-convergence",
    "ztp",
    "bgp-route-tag",
    "policy",
    "redistribute-policy",
    "communities",
    "blackhole",
    "mrai",
    "damping",
    "aggregate",
    "as4",
    "redistribute-ospf-bgp",
    "redistribute-loop",
    "malformed-update",
    "unknown-attribute",
    "maximum-prefix",
    "add-path",
    "route-refresh-stale",
    "unnegotiated-family",
    "confederation",
    "local-as",
    "peer-group-as-knobs",
    "bgp-listen-range",
    "bgp-unnumbered",
    "bgp-role",
    "rpki",
    "bmp",
    "evpn",
    "flowspec",
    "flowspec-vpn",
    "flowspec-vpn-add-path",
    "vpn-add-path",
    "vpn",
    "vpn-export",
    "vpn-export-chunked",
    "vpn-dataplane",
    "vpn-v6",
    "vpn-multipath",
    "srv6-l3vpn",
    "srv6-ospfv3",
    "bgp-lu",
    "evpn-fdb",
    "evpn-qinvni",
    "evpn-mcast-nlri",
    "evpn-mcast",
    "rtc",
    "evpn-esi",
    "evpn-esi-frr",
    "evpn-mobility-frr",
    "evpn-esi-srl",
    "evpn-esi-auto",
    "evpn-dataplane",
    "evpn-single-active",
    "evpn-v6",
    "evpn-l3",
    "evpn-l3-chunked",
    "evpn-oism",
    "evpn-oism-ipmg",
    "evpn-oism-peg",
    "evpn-reflector",
    "reflector",
    "route-server",
    "bgp-multipath",
    "bgp-gr-frr",
    "soft-reconfig-frr",
    "bgp-v6-over-v4",
    "bfd",
    "bgp-bfd",
    "bfd-auth",
    "bfd-padded",
    "bfd-sbfd",
    "bfd-echo",
    "bfd-echo-unaffiliated",
    "bfd-unsolicited",
    "bfd-demand",
    "ospf",
    "ospf-flood",
    "ospf-p2mp",
    "asbr",
    "admin-distance",
    "ospf-dr",
    "ospf-spf",
    "next-hop-reachability",
    "ospf-lfa",
    "ospf-stub-router",
    "ospf-host-router",
    "ospf-te",
    "ospf-sr-sid",
    "ospf-prefix-suppression",
    "abr",
    "ospf-lls",
    "ospf-auth",
    "ospf-mtu-mismatch",
    "ospf-passive",
    "ospf-bfd",
    "ospf-graceful-restart",
    "ospf-lls-resync",
    "ospf-aging",
    "ospf-throttle",
    "ospf-dbd-pagination",
    "ospf-mtu-pagination",
    "ospf-push-chunked",
    "ospfv3-lsinfinity",
    "ospfv3-lsinfinity-asbr",
    "ospfv3-abr-transit",
    "srv6-ospfv3-abr",
    "ospfv3-flood",
    "ospf-stub",
    "ospfv3-stub",
    "ospf-nssa",
    "ospfv3-nssa",
    "ospfv3-virtual-link",
    "ospf-external-flood",
    "ospf-virtual-link",
    "ospf-abr-transit",
    "ospf-sr",
    "ospf-opaque",
    "ospf-dr-frr",
    "ospfv3",
    "ospfv3-asbr",
    "ospfv3-abr",
    "ospfv3-area-range",
    "ospfv3-graceful-restart",
    "ospfv3-auth",
    "ospfv3-mtu-mismatch",
    "ospfv3-passive",
    "ospfv3-instance-id",
    "ospfv3-ipv4-af",
    "ospfv3-p2p-rid-change",
    "ospfv3-p2mp",
    "ospfv3-bfd",
    "ospfv3-bfd-two-link",
    "ospfv3-dr",
    "ospfv3-hybrid",
    "ospfv3-lfa",
    "ospfv3-extended-lsa-sparse",
    "ospfv3-spf-ecmp",
    "ospfv3-stub-router",
    "ospfv3-vlan-nexthop-move",
    "ospfv3-flush",
    "ospfv3-mtu-pagination",
    "ospfv3-router-lsa-split",
    "ospf-forged-lsa",
    "ospf-max-lsa",
    "ospf-cost",
    "ospfv3-cost",
    "ospf-remote-lfa",
    "ospf-ti-lfa",
    "ospfv3-ti-lfa",
    "ospf-flex-algo",
    "sr-policy",
    "sr-policy-bgp",
    "ospfv3-sr",
    "stamp",
    "pki",
    "aaa",
    "pki-rotation",
    "pki-crl",
    "logd-memory",
    "config-mem",
    "ospf-auth-frr",
    "ospf-nssa-frr",
    "ospf-gr-frr",
    "ospf-gr-dr-frr",
    "ospf-sr-frr",
    "ospfv3-frr",
    "ospfv3-auth-frr",
    "ospfv3-linklocal-frr",
    "bgp-orf-frr",
    "bfd-timers-frr",
    "bfd-multihop-frr",
    "bfd-admindown-frr",
    "lacp-linux-bond",
    "lldp-lldpd",
    "aaa-freeradius",
    "aaa-tacplus",
    "ntp-chrony",
    "inter-as-frr",
    "vpn-ce-bgp",
    "isis-frr-lan",
    "isis-frr-p2p",
    "isis-frr-holdtimer",
    "isis-frr-routes",
    "isis-frr-lsp",
    "isis-flex-algo-frr",
    "isis-auth-frr",
    "isis-bfd-frr",
    "isis-gr-frr",
    "isis-mt-frr",
    "isis-sr-frr",
    "isis-lfa",
    "isis-remote-lfa",
    "isis-remote-lfa-sr",
    "isis-ti-lfa",
    "srv6-usid",
    "srv6-frr",
    "bgp-ls",
    "bgp-ls-reflect",
    "vrrp",
    "mroute",
    "pim-ssm",
    "pim-sm",
    "pim-bsr",
    "pim-anycast-rp",
];

#[cfg(test)]
mod tests {
    use std::cmp::Ordering;

    use super::order::{rows, Row};
    use super::*;

    /// Add new groups here. (`run`'s match is not introspectable, so a name in
    /// `ALL` that `run` does not dispatch only fails when run: "unknown phase".)
    fn groups() -> impl Iterator<Item = &'static str> {
        CI_GROUPS
            .iter()
            .copied()
            .chain(["logd-memory-lab", "config-memory-lab"])
    }

    /// A shard over this many phases makes a CI job long enough to want
    /// another split (#1764).
    const MAX_GROUP: usize = 25;

    #[test]
    fn no_group_is_too_long() {
        for g in groups() {
            // `drivers` stays whole (#1764 decision 3): its phases share
            // interface fixtures and it is 29 min on its own.
            if g == "drivers" {
                continue;
            }
            let n = group(g).map_or(0, <[_]>::len);
            assert!(n <= MAX_GROUP, "group `{g}` has {n} phases > {MAX_GROUP}");
        }
    }

    /// `tools/ci/e2e-paths.txt` (#1761) names only CI groups, names each of
    /// them, and covers every workspace member, so a new crate or shard must
    /// decide which groups a PR touching it runs.
    #[test]
    fn path_map_is_in_sync() {
        const MAP: &str = include_str!("../../../ci/e2e-paths.txt");
        const CARGO: &str = include_str!("../../../../Cargo.toml");
        let rules: Vec<(&str, Vec<&str>)> = MAP
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|l| {
                let mut w = l.split_whitespace();
                let pat = w.next().unwrap_or_default();
                (pat, w.filter(|g| *g != "-").collect())
            })
            .collect();
        for (pat, groups) in &rules {
            for g in groups {
                assert!(
                    CI_GROUPS.contains(g),
                    "e2e-paths.txt: `{pat}` names `{g}`, not a CI group"
                );
            }
        }
        for g in CI_GROUPS {
            assert!(
                rules.iter().any(|(_, gs)| gs.contains(g)),
                "e2e-paths.txt names no rule for CI group `{g}`"
            );
        }
        let members = CARGO
            .split_once("members = [")
            .and_then(|(_, rest)| rest.split_once(']'))
            .map(|(m, _)| m)
            .expect("Cargo.toml members");
        for m in members
            .split(',')
            .map(|s| s.trim().trim_matches('"'))
            .filter(|s| !s.is_empty())
        {
            let dir = format!("{m}/");
            assert!(
                rules
                    .iter()
                    .any(|(p, _)| dir.starts_with(p) && p.ends_with('/')),
                "e2e-paths.txt has no rule covering workspace member `{m}`"
            );
        }
    }

    /// #1767: a timed `assert_quiet` stays only with a reason on the call: a
    /// `// timer: <name> <value>` comment when a protocol timer is the
    /// subject, or `// quiet: <why no marker>` for a window kept until a
    /// marker exists. Every other negative check uses `assert_absent_after`,
    /// `assert_absent`, `assert_unchanged` or `assert_no_flap`.
    #[test]
    fn every_timed_quiet_check_says_why() {
        const FILES: &[(&str, &str)] = &[
            ("bgp.rs", include_str!("bgp.rs")),
            ("ospf.rs", include_str!("ospf.rs")),
            ("drivers.rs", include_str!("drivers.rs")),
            ("redistribute.rs", include_str!("redistribute.rs")),
            ("bmp.rs", include_str!("bmp.rs")),
            ("bfd.rs", include_str!("bfd.rs")),
            ("bfd_auth.rs", include_str!("bfd_auth.rs")),
            ("bfd_echo.rs", include_str!("bfd_echo.rs")),
            ("bfd_link.rs", include_str!("bfd_link.rs")),
            ("stp_interop.rs", include_str!("stp_interop.rs")),
            ("ospf_frr.rs", include_str!("ospf_frr.rs")),
            ("bfd_frr.rs", include_str!("bfd_frr.rs")),
        ];
        let mut missing = Vec::new();
        for (file, src) in FILES {
            let lines: Vec<&str> = src.lines().collect();
            for (i, l) in lines.iter().enumerate() {
                if l.contains(".assert_quiet(") || l.trim_start().starts_with("assert_quiet(") {
                    let above = &lines[i.saturating_sub(3)..=i];
                    if !above
                        .iter()
                        .any(|x| x.contains("// timer: ") || x.contains("// quiet: "))
                    {
                        missing.push(format!("{file}:{}", i + 1));
                    }
                }
            }
        }
        assert!(
            missing.is_empty(),
            "assert_quiet without `// timer:` or `// quiet:` within 3 lines above: {missing:?}"
        );
    }

    /// The workflow's `all` matrix list is `CI_GROUPS`, so a new shard cannot
    /// be left out of CI.
    #[test]
    fn workflow_runs_ci_groups() {
        const WF: &str = include_str!("../../../../.github/workflows/verify-e2e.yml");
        let line = WF
            .lines()
            .find_map(|l| l.trim().strip_prefix("all='"))
            .expect("verify-e2e.yml has an all='[...]' line");
        let list = line.trim_end_matches('\'');
        let want = format!(
            "[{}]",
            CI_GROUPS
                .iter()
                .map(|g| format!("\"{g}\""))
                .collect::<Vec<_>>()
                .join(",")
        );
        assert_eq!(list, want);
    }

    /// Why a group with these members, in this order, cannot work. `rows` are in
    /// table order. It trusts the `Requires` cells, not the phase code.
    fn group_error(members: &[&str], rows: &[Row]) -> Option<String> {
        let at = |p: &str| {
            rows.iter()
                .position(|r| r.phase == p)
                .unwrap_or_else(|| panic!("no row for `{p}`"))
        };
        for (i, m) in members.iter().enumerate() {
            let row = &rows[at(m)];
            if row.self_contained || *m == "up" {
                continue;
            }
            let before = &members[..i];
            // Every other phase runs on the lab of `up` and `established`.
            let base: &[&str] = if *m == "established" {
                &["up"]
            } else {
                &["up", "established"]
            };
            let listed: Vec<&str> = row.requires.iter().map(String::as_str).collect();
            if let Some(need) = base.iter().chain(&listed).find(|n| !before.contains(n)) {
                return Some(format!("`{m}` needs `{need}` earlier in the group"));
            }
            // What `m` builds on must survive until it runs.
            let kept = if listed.is_empty() { base } else { &listed };
            for k in kept {
                let mut since = before.iter().skip_while(|p| *p != k).skip(1);
                if let Some(x) = since.find(|x| rows[at(x)].self_contained) {
                    return Some(format!("`{x}` replaces the lab between `{k}` and `{m}`"));
                }
            }
        }
        // Rising strictly: in table order, and no phase twice.
        members
            .windows(2)
            .find_map(|w| match at(w[0]).cmp(&at(w[1])) {
                Ordering::Less => None,
                Ordering::Equal => Some(format!("`{}` is listed twice", w[1])),
                Ordering::Greater => Some(format!(
                    "`{}` is not in table order: it comes after `{}`",
                    w[1], w[0]
                )),
            })
    }

    #[test]
    fn group_error_finds_a_group_that_cannot_work() {
        let row = |phase: &str, requires: &[&str], self_contained| Row {
            phase: phase.to_owned(),
            groups: Vec::new(),
            requires: requires.iter().map(|s| (*s).to_owned()).collect(),
            self_contained,
        };
        let rows = [
            row("up", &[], false),
            row("established", &[], false),
            row("a", &[], false),
            row("x", &[], true),
            row("y", &[], true),
            row("b", &["a"], false),
            row("c", &["x"], false),
        ];
        let check = |members: &str| {
            group_error(&members.split(' ').collect::<Vec<_>>(), &rows).unwrap_or_default()
        };
        assert_eq!(check("up established a b"), "");
        // A chain may start at a self-contained phase.
        assert_eq!(check("up established x c"), "");
        for (members, why) in [
            ("x a", "`a` needs `up`"),
            ("up established b", "`b` needs `a`"),
            (
                "up established x a",
                "`x` replaces the lab between `up` and `a`",
            ),
            (
                "up established a x b",
                "`x` replaces the lab between `a` and `b`",
            ),
            ("x x", "`x` is listed twice"),
            ("y x", "`x` is not in table order"),
        ] {
            let got = check(members);
            assert!(got.starts_with(why), "{members}: {got}");
        }
    }

    #[test]
    fn doc_table_matches_registry() {
        let rows = rows();
        let names: Vec<&str> = rows.iter().map(|r| r.phase.as_str()).collect();
        for p in ALL {
            assert!(names.contains(p), "docs/e2e-phases.md has no row for `{p}`");
        }
        for n in &names {
            assert!(
                ALL.contains(n),
                "docs/e2e-phases.md row `{n}` is not in phases::ALL"
            );
        }
        assert_eq!(
            names, ALL,
            "table order must equal phases::ALL order (or a row is duplicated)"
        );

        for g in groups() {
            let members = group(g).unwrap_or_else(|| panic!("group `{g}` missing"));
            for m in members {
                assert!(ALL.contains(m), "group `{g}` member `{m}` is not in ALL");
            }
            if let Some(why) = group_error(members, &rows) {
                panic!("group `{g}`: {why}");
            }
        }
        for (i, r) in rows.iter().enumerate() {
            let mut want: Vec<&str> = groups()
                .filter(|g| group(g).is_some_and(|m| m.contains(&r.phase.as_str())))
                .collect();
            let mut have: Vec<&str> = r.groups.iter().map(String::as_str).collect();
            want.sort_unstable();
            have.sort_unstable();
            assert_eq!(have, want, "Groups cell of `{}`", r.phase);
            for q in &r.requires {
                let at = ALL.iter().position(|p| p == q);
                assert!(
                    at.is_some_and(|at| at < i),
                    "`{}` requires `{q}`, which must be in ALL before it",
                    r.phase
                );
            }
        }
    }

    /// `TIMER_PHASES` names real phases and equals the `## Timer phases` list of the doc.
    #[test]
    fn timer_phases_are_real_and_documented() {
        for p in TIMER_PHASES {
            assert!(ALL.contains(p), "TIMER_PHASES lists unknown phase {p}");
        }
        let doc = include_str!("../../../../docs/e2e-phases.md");
        let listed: Vec<&str> = doc
            .split("## Timer phases")
            .nth(1)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| l.strip_prefix("- `")?.strip_suffix('`'))
            .collect();
        assert_eq!(
            listed, TIMER_PHASES,
            "docs/e2e-phases.md `## Timer phases` drifted"
        );
    }
}
