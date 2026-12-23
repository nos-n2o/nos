//! OSPF against FRR (`router-f`), group `interop` (#1845): FRR peers router-a
//! over router-a's eth1 (a docker network for OSPFv2, a veth for OSPFv3).
//! Each phase is self-contained and removes `router-f` at the end.

use std::time::Duration;

use super::frr::{frr_dump_on_err, frr_start, frr_until};
use super::ospf::{ospf, ospfv3_instance_only, with_base};
use crate::consts::*;
use crate::events::{kv1 as kv, pat};
use crate::router::{log, strings, A};
use crate::world::World;

/// FRR originates this static as an AS-external (or NSSA type 7) route.
const FRR_EXTERNAL: &str = OSPF_FRR_EXTERNAL_WIDE;
const FRR_EXTERNAL6: &str = "2001:db8:100::/48";

/// router-a's eth1 flags: `--interface eth1` plus the base of router-a.
pub(super) fn eth1(v4: &str, v6: Option<&str>, extra: Vec<String>) -> Vec<String> {
    let mut f = strings(&[
        "--interface",
        "eth1",
        "--address",
        v4,
        "--asn",
        &A.asn.to_string(),
        "--router-id",
        A.rid,
        "--remote-as",
        &A.remote_as.to_string(),
        "--peer",
        A.peer_ip.s(),
    ]);
    if let Some(v6) = v6 {
        f.extend(strings(&["--address6", v6]));
    }
    f.extend(extra);
    f
}

/// FRR's `frr.conf` for an OSPFv2 point-to-point link on eth0.
fn frr_conf2(top: &str, area: &str, iface: &str, router: &str) -> String {
    format!(
        "frr defaults traditional\nhostname router-f\n!\n{top}\
         ip route {FRR_EXTERNAL} blackhole\n!\n\
         interface eth0\n ip ospf network point-to-point\n ip ospf area {area}\n \
         ip ospf hello-interval {OSPF_HELLO_SECS}\n ip ospf dead-interval {OSPF_DEAD_SECS}\n{iface}exit\n!\n\
         router ospf\n ospf router-id {OSPF_ROUTER_ID_F}\n redistribute static\n{router}exit\n"
    )
}

/// Docker network between router-a's eth1 and FRR, FRR started with `conf`,
/// router-a given `eth0` flags (on its eth0.0) and `eth1_extra` (on eth1.0).
async fn up2(
    w: &mut World,
    eth0_extra: Vec<String>,
    eth1_extra: Vec<String>,
    daemons_conf: &str,
) -> anyhow::Result<()> {
    w.up(&[]).await?;
    if !w.dock.network_exists(NET_OSPF_FRR).await {
        w.dock
            .network_create(NET_OSPF_FRR, &[OSPF_FRR_SUBNET.s()], false)
            .await?;
    }
    w.dock
        .network_connect_ip(NET_OSPF_FRR, "router-a", OSPF_FRR_IP_A.s())
        .await?;
    let a = w.a()?;
    a.provision_flags(&with_base(A, eth0_extra)).await?;
    a.provision_flags(&eth1(&format!("{OSPF_FRR_IP_A}/24"), None, eth1_extra))
        .await?;
    frr_start(
        w,
        "router-f",
        NET_OSPF_FRR,
        OSPF_FRR_IP_F.s(),
        &["ospfd"],
        "",
        daemons_conf,
    )
    .await
}

async fn down2(w: &World) {
    w.dock.container_remove("router-f").await;
    // Give eth1 back (#456), as `ospf-opaque` does.
    w.dock.network_disconnect(NET_OSPF_FRR, "router-a").await;
}

fn full2(neighbor: &str) -> crate::events::Pat {
    pat(
        "ospf-neighbor-reached-full",
        &[kv("link", "eth1.0"), kv("neighbor", neighbor)],
    )
}

/// RFC 5709 HMAC-SHA-256 with a 48-octet key against FRR's key chain, then a
/// wrong key. FRR 10.7 has no RFC 7474 extended sequence numbers (AuType 3),
/// so that half is not run.
// start-ok: fresh lab: the first Full, SR capabilities and grace events of this phase
pub async fn ospf_auth_frr(w: &mut World) -> anyhow::Result<()> {
    const KEY: &str = "frr-interop-secret-0123456789-0123456789-abcdefg";
    const WRONG: &str = "wrong-interop-secret-9876543210-9876543210-hijk";
    let lo = OSPF_SPF_LOOPBACK_ADDRESS;
    let with_key = |k: &str| {
        let mut f = ospf(OSPF_ROUTER_ID);
        f.extend(strings(&[
            "--ospf-crypto-key",
            &format!("1:hmac-sha256:{k}"),
            "--loopback-address",
            lo,
            "--ospf-loopback-profile",
            OSPF_PROFILE,
        ]));
        f
    };
    let conf = frr_conf2(
        &format!(
            "key chain nos\n key 1\n  key-string {KEY}\n  cryptographic-algorithm hmac-sha-256\n exit\nexit\n!\n"
        ),
        OSPF_AREA,
        " ip ospf authentication key-chain nos\n",
        "",
    );
    up2(w, with_key(KEY), with_key(KEY), &conf).await?;
    let a = w.a()?;
    let waited = async {
        a.wait_pat(crate::events::Cursor::START, full2(OSPF_ROUTER_ID_F), 90)
            .await?;
        a.wait_ospf_route_present(FRR_EXTERNAL, 60).await
    }
    .await;
    if let Err(e) = waited {
        return Err(frr_dump_on_err(
            w,
            e,
            &["show ip ospf neighbor", "show ip ospf interface"],
            &[(a, "ospf")],
        )
        .await);
    }
    frr_until(w, "show ip ospf route", 60, |out| out.contains(lo)).await?;

    log("router-a gets a wrong key: it rejects FRR's packets and drops Full");
    let fail0 = a.events.cursor();
    a.provision_flags(&eth1(&format!("{OSPF_FRR_IP_A}/24"), None, with_key(WRONG)))
        .await?;
    a.wait_ms(
        fail0,
        "ospf-packet-authentication-failed",
        &[("link".to_string(), "eth1.0".to_string())],
        30,
    )
    .await?;
    a.assert_no_pat(fail0, full2(OSPF_ROUTER_ID_F))?;

    log("the matching key again: Full and the route come back");
    a.provision_flags(&eth1(&format!("{OSPF_FRR_IP_A}/24"), None, with_key(KEY)))
        .await?;
    a.wait_pat(fail0, full2(OSPF_ROUTER_ID_F), 90).await?;
    down2(w).await;
    Ok(())
}

/// NSSA area 1 shared by router-a (an ABR to router-b in area 0) and FRR
/// (an ASBR in the NSSA): FRR's static is a type 7, router-a translates it to
/// a type 5 that router-b installs. FRR is not an ABR here, so the NSSA
/// default route (`default-information-originate`) is not covered.
// start-ok: fresh lab: the first Full, SR capabilities and grace events of this phase
pub async fn ospf_nssa_frr(w: &mut World) -> anyhow::Result<()> {
    let nssa = || {
        strings(&[
            "--ospf-instance",
            OSPF_INSTANCE,
            "--ospf-router-id",
            OSPF_ROUTER_ID,
            "--ospf-area",
            OSPF_AREA_1,
            "--ospf-area-type",
            "nssa",
            "--ospf-profile",
            OSPF_PROFILE_AREA1,
        ])
    };
    let mut eth1_flags = nssa();
    eth1_flags.extend(strings(&["--ospf-interface-profile", OSPF_PROFILE_AREA1]));
    let conf = frr_conf2("", OSPF_AREA_1, "", " area 1 nssa\n");
    w.up(&[]).await?;
    up2(w, ospf(OSPF_ROUTER_ID), eth1_flags, &conf).await?;
    let (a, b) = (w.a()?, w.b()?);
    b.provision_flags(&with_base(crate::router::B, ospf(OSPF_ROUTER_ID_B)))
        .await?;
    let lsid = FRR_EXTERNAL.split('/').next().unwrap();
    let waited = async {
        a.wait_pat(crate::events::Cursor::START, full2(OSPF_ROUTER_ID_F), 90)
            .await?;
        a.wait_pat(
            crate::events::Cursor::START,
            pat(
                "ospf-lsa-installed",
                &[
                    kv("link", "eth1.0"),
                    kv("neighbor", OSPF_ROUTER_ID_F),
                    kv("lsa_type", "7"),
                    kv("advertising_router", OSPF_ROUTER_ID_F),
                ],
            ),
            60,
        )
        .await?;
        a.wait_ospf_route_present(FRR_EXTERNAL, 60).await?;
        // The NSSA border router translates (RFC 3101 section 3.1).
        b.wait_pat(
            crate::events::Cursor::START,
            pat(
                "ospf-lsa-installed",
                &[
                    kv("link", "eth0.0"),
                    kv("lsa_type", "5"),
                    kv("link_state_id", lsid),
                    kv("advertising_router", OSPF_ROUTER_ID),
                ],
            ),
            60,
        )
        .await?;
        b.wait_ospf_route_present(FRR_EXTERNAL, 60).await
    }
    .await;
    if let Err(e) = waited {
        return Err(frr_dump_on_err(
            w,
            e,
            &[
                "show ip ospf neighbor",
                "show ip ospf database",
                "show ip ospf route",
            ],
            &[
                (a, "ospf neighbor\\|ospf nssa\\|lsa_type=[57]"),
                (b, "ospf neighbor\\|lsa_type=5"),
            ],
        )
        .await);
    }
    down2(w).await;
    Ok(())
}

/// RFC 3623 against FRR, both directions: FRR as helper while router-a (the
/// restarter) takes a SIGTERM, then router-a as helper for FRR's Grace-LSA
/// with FRR's ospfd stopped (SIGSTOP, not restarted) for longer than the
/// dead interval.
// start-ok: fresh lab: the first Full, SR capabilities and grace events of this phase
pub async fn ospf_gr_frr(w: &mut World) -> anyhow::Result<()> {
    let lo = OSPF_SPF_LOOPBACK_ADDRESS;
    let gr = |mut f: Vec<String>| {
        f.extend(strings(&[
            "--ospf-graceful-restart-grace-period",
            "120",
            "--loopback-address",
            lo,
            "--ospf-loopback-profile",
            OSPF_PROFILE,
        ]));
        f
    };
    let conf = frr_conf2(
        "",
        OSPF_AREA,
        "",
        " capability opaque\n graceful-restart grace-period 120\n graceful-restart helper enable\n \
         no graceful-restart helper strict-lsa-checking\n",
    );
    up2(w, gr(ospf(OSPF_ROUTER_ID)), gr(ospf(OSPF_ROUTER_ID)), &conf).await?;
    let a = w.a()?;
    a.wait_pat(crate::events::Cursor::START, full2(OSPF_ROUTER_ID_F), 90)
        .await?;
    a.wait_ospf_route_present(FRR_EXTERNAL, 60).await?;
    frr_until(w, "show ip ospf route", 60, |out| out.contains(lo)).await?;

    log("(a) router-a restarts with a grace period: FRR helps and keeps the route");
    let restart_out = pat("ospf-restart-mode-exited", &[kv("reason", "complete")]);
    let c_gr = a.events.cursor();
    w.dock
        .signal_process("router-a", "nos-ospfd", "-TERM")
        .await?;
    let restart = async {
        a.wait_ms(
            c_gr,
            "ospf-graceful-restart-grace-lsa-sent",
            &[
                ("link".to_string(), "eth1.0".to_string()),
                ("neighbor".to_string(), OSPF_ROUTER_ID_F.to_string()),
                ("grace_period".to_string(), "120".to_string()),
            ],
            90,
        )
        .await?;
        // FRR acts on it: the neighbor is in graceful-restart helper mode.
        frr_until(
            w,
            "show ip ospf graceful-restart helper detail",
            30,
            |out| out.contains("Number of Active neighbours in graceful restart: 1"),
        )
        .await?;
        a.wait_pat(c_gr, full2(OSPF_ROUTER_ID_F), 90).await?;
        a.wait_pat(c_gr, &restart_out, 90).await
    };
    // FRR keeps router-a's loopback route in every sample (the helper holds
    // the topology; its neighbor state may read Init, as router-a's Hellos
    // do not list FRR yet).
    let sample = async {
        loop {
            let out = w
                .dock
                .exec("router-f", &["vtysh", "-c", "show ip ospf route"])
                .await?
                .1;
            anyhow::ensure!(
                out.contains(lo),
                "FRR dropped router-a's route during its restart: {out}"
            );
            tokio::time::sleep(Duration::from_millis(500)).await; // pace: sample rate of the route watcher
        }
        #[allow(unreachable_code)]
        anyhow::Ok(())
    };
    let outcome = tokio::select! {
        r = restart => r,
        r = sample => r,
    };
    if let Err(e) = outcome {
        return Err(frr_dump_on_err(
            w,
            e,
            &[
                "show ip ospf graceful-restart helper detail",
                "show ip ospf neighbor",
                "show ip ospf database opaque-link",
            ],
            &[(a, "ospf graceful\\|ospf neighbor\\|ospf restart")],
        )
        .await);
    }
    frr_until(w, "show ip ospf neighbor json", 30, |out| {
        out.replace([' ', '\n', '\\'], "")
            .contains("\"nbrState\":\"Full/")
    })
    .await?;
    a.wait_ospf_route_present(FRR_EXTERNAL, 60).await?;

    log("(b) FRR announces a grace period and goes silent: router-a keeps the adjacency and the route");
    let torn = pat(
        "ospf-neighbor-state-changed-to-down",
        &[kv("link", "eth1.0")],
    );
    let c_helper = a.events.cursor();
    let (code, out) = w
        .dock
        .exec(
            "router-f",
            &["vtysh", "-c", "graceful-restart prepare ip ospf"],
        )
        .await?;
    anyhow::ensure!(code == 0, "graceful-restart prepare failed: {out}");
    a.wait_pat(
        c_helper,
        pat(
            "ospf-helper-grace-period-entered",
            &[
                kv("link", "eth1.0"),
                kv("neighbor", OSPF_ROUTER_ID_F),
                kv("grace_period", "120"),
            ],
        ),
        60,
    )
    .await?;
    let c_torn = a.events.cursor();
    w.dock.signal_process("router-f", "ospfd", "-STOP").await?;
    // Packet clock: thirteen of router-a's own hellos (1 s) pass the 10 s dead interval of
    // FRR's silence; the helper must hold.
    super::capture::clock(a, "eth1", "proto ospf", 13, 60).await?;
    a.assert_no_pat(c_torn, &torn)?;
    anyhow::ensure!(
        a.rt1_has(FRR_EXTERNAL, "Ospf").await?,
        "router-a dropped FRR's route while helping"
    );
    w.dock.signal_process("router-f", "ospfd", "-CONT").await?;
    down2(w).await;
    Ok(())
}

/// RFC 8665 against FRR: both advertise an SRGB and a Prefix-SID; router-a
/// logs FRR's, FRR's database holds router-a's Extended Prefix LSA with its
/// index. No MPLS forwarding is checked (no `mpls_router` assumed), and no
/// Adj-SID: router-a logs none on receipt.
// start-ok: fresh lab: the first Full, SR capabilities and grace events of this phase
pub async fn ospf_sr_frr(w: &mut World) -> anyhow::Result<()> {
    const FRR_LO: &str = "203.0.113.133";
    const FRR_INDEX: u32 = 14;
    let sr = |mut f: Vec<String>| {
        f.extend(strings(&[
            "--loopback-address",
            &format!("{OSPF_SR_LOOPBACK_A}/32"),
            "--ospf-loopback-profile",
            OSPF_PROFILE,
            "--ospf-prefix-sid",
            &format!("{OSPF_SR_LOOPBACK_A}={OSPF_SR_INDEX_A}"),
        ]));
        f
    };
    let top =
        format!("interface lo\n ip address {FRR_LO}/32\n ip ospf area {OSPF_AREA}\nexit\n!\n");
    let conf = frr_conf2(
        &top,
        OSPF_AREA,
        "",
        &format!(
            " capability opaque\n segment-routing on\n segment-routing global-block 16000 23999\n \
             segment-routing node-msd 8\n segment-routing prefix {FRR_LO}/32 index {FRR_INDEX}\n"
        ),
    );
    up2(w, sr(ospf(OSPF_ROUTER_ID)), sr(ospf(OSPF_ROUTER_ID)), &conf).await?;
    let a = w.a()?;
    let waited = async {
        a.wait_pat(crate::events::Cursor::START, full2(OSPF_ROUTER_ID_F), 90)
            .await?;
        a.wait_pat(
            crate::events::Cursor::START,
            pat(
                "ospf-sr-capabilities-received",
                &[
                    kv("area", OSPF_AREA),
                    kv("router", OSPF_ROUTER_ID_F),
                    kv("algorithms", "[0]"),
                    kv("srgb", "[(16000, 8000)]"),
                ],
            ),
            60,
        )
        .await?;
        a.wait_pat(
            crate::events::Cursor::START,
            pat(
                "ospf-prefix-sid-received",
                &[
                    kv("area", OSPF_AREA),
                    kv("router", OSPF_ROUTER_ID_F),
                    kv("prefix", FRR_LO),
                    kv("index", &FRR_INDEX.to_string()),
                ],
            ),
            60,
        )
        .await
    }
    .await;
    if let Err(e) = waited {
        return Err(frr_dump_on_err(
            w,
            e,
            &["show ip ospf neighbor", "show ip ospf database opaque-area"],
            &[(a, "ospf")],
        )
        .await);
    }
    // FRR parses router-a's Extended Prefix LSA (RFC 8665 section 5) with its index.
    frr_until(
        w,
        &format!("show ip ospf database opaque-area adv-router {OSPF_ROUTER_ID}"),
        60,
        |out| {
            out.contains("Extended Prefix")
                && out.contains(OSPF_SR_LOOPBACK_A)
                && out.lines().any(|l| {
                    l.contains("Index") && l.trim_end().ends_with(&OSPF_SR_INDEX_A.to_string())
                })
        },
    )
    .await?;
    down2(w).await;
    Ok(())
}

// --- OSPFv3 over a veth between router-a's eth1 and FRR's eth1 ---

fn frr_conf3(iface: &str, router: &str, addr: Option<&str>) -> String {
    let addr = addr.map_or(String::new(), |a| format!(" ipv6 address {a}\n"));
    format!(
        "frr defaults traditional\nhostname router-f\n!\nipv6 route {FRR_EXTERNAL6} blackhole\n!\n\
         interface eth1\n no shutdown\n{addr} ipv6 ospf6 area {OSPFV3_AREA}\n ipv6 ospf6 network point-to-point\n \
         ipv6 ospf6 hello-interval {OSPF_HELLO_SECS}\n ipv6 ospf6 dead-interval {OSPF_DEAD_SECS}\n{iface}exit\n!\n\
         router ospf6\n ospf6 router-id {OSPF_ROUTER_ID_F}\n redistribute static\n{router}exit\n"
    )
}

/// FRR on NET with ospf6d, a veth `eth1` to router-a, router-a configured
/// with `a_extra` on eth1 (and `v6` as its address, when there is one).
async fn up3(
    w: &mut World,
    v6: Option<&str>,
    a_extra: Vec<String>,
    conf: &str,
) -> anyhow::Result<()> {
    w.up(&[]).await?;
    w.dock.ensure_helper_image(NETNS_HELPER_IMAGE).await?;
    frr_start(w, "router-f", NET, IP_G.s(), &["ospf6d"], "", conf).await?;
    w.ensure_veth_to("router-a", "eth1", "router-f", "eth1")
        .await?;
    w.set_link("router-f", "eth1", true).await?;
    w.a()?
        .provision_flags(&eth1("10.77.0.1/24", v6, a_extra))
        .await
}

async fn down3(w: &World) {
    w.dock.container_remove("router-f").await;
    w.unlink_veth("eth1").await;
}

fn v3_flags() -> Vec<String> {
    let mut f = ospfv3_instance_only(OSPFV3_ROUTER_ID);
    f.extend(strings(&["--ospfv3-interface-profile", OSPFV3_PROFILE]));
    f
}

fn full3(neighbor: &str) -> crate::events::Pat {
    pat(
        "ospfv3-neighbor-reached-full",
        &[kv("link", "eth1.0"), kv("neighbor", neighbor)],
    )
}

/// FRR ospf6d over a point-to-point veth: Full both ways, router-a's
/// loopback (intra-area prefix) in FRR, FRR's redistributed static
/// (AS-external) on router-a. The DR election of a broadcast segment is not
/// covered: this link is point-to-point.
// start-ok: fresh lab: the first Full, SR capabilities and grace events of this phase
pub async fn ospfv3_frr(w: &mut World) -> anyhow::Result<()> {
    const A_EXTERNAL6: &str = "2001:db8:200::/48";
    let mut flags = v3_flags();
    flags.extend(strings(&[
        "--ospfv3-loopback-address",
        OSPFV3_LOOPBACK_ADDRESS,
        "--ospfv3-loopback-profile",
        OSPFV3_PROFILE,
        "--static-route",
        A_EXTERNAL6,
        "--static-gateway",
        "2001:db8:6::99",
        "--redistribute-to-ospfv3",
    ]));
    let conf = frr_conf3("", "", Some("2001:db8:6::6/64"));
    up3(w, Some("2001:db8:6::1/64"), flags, &conf).await?;
    let a = w.a()?;
    let lo = OSPFV3_LOOPBACK_ADDRESS;
    let waited = async {
        a.wait_pat(crate::events::Cursor::START, full3(OSPF_ROUTER_ID_F), 90)
            .await?;
        // FRR's AS-external on router-a (state, not a log line).
        a.wait_ospf_route_present(FRR_EXTERNAL6, 60).await?;
        frr_until(w, "show ipv6 ospf6 neighbor", 60, |o| o.contains("Full")).await?;
        // router-a's loopback is a LA-bit prefix of its Intra-Area-Prefix LSA
        // (a local address, not a route in FRR): FRR must parse it.
        frr_until(w, "show ipv6 ospf6 database", 60, |o| o.contains(lo)).await?;
        // router-a's redistributed static, AS-external, becomes an FRR route.
        frr_until(w, "show ipv6 route ospf6", 60, |o| o.contains(A_EXTERNAL6)).await
    }
    .await;
    if let Err(e) = waited {
        return Err(frr_dump_on_err(
            w,
            e,
            &[
                "show ipv6 ospf6 neighbor",
                "show ipv6 ospf6 database",
                "show ipv6 ospf6 route",
                "show ipv6 route",
            ],
            &[(a, "ospfv3")],
        )
        .await);
    }
    down3(w).await;
    Ok(())
}

/// RFC 7166 authentication trailer (key-id 300, HMAC-SHA-256) against FRR,
/// then a wrong key. FRR ospf6d has no LLS, so the LLS-before-trailer order
/// is not run (the unit tests pin it).
// start-ok: fresh lab: the first Full, SR capabilities and grace events of this phase
pub async fn ospfv3_auth_frr(w: &mut World) -> anyhow::Result<()> {
    const KEY: &str = "frr-interop-secret-0123456789abcdef";
    const WRONG: &str = "wrong-interop-secret-fedcba9876543210";
    let with_key = |k: &str| {
        let mut f = v3_flags();
        f.extend(strings(&[
            "--ospfv3-crypto-key",
            &format!("300:hmac-sha256:{k}"),
        ]));
        f
    };
    let conf = frr_conf3(
        &format!(" ipv6 ospf6 authentication key-id 300 hash-algo hmac-sha-256 key {KEY}\n"),
        "",
        Some("2001:db8:6::6/64"),
    );
    up3(w, Some("2001:db8:6::1/64"), with_key(KEY), &conf).await?;
    let a = w.a()?;
    a.wait_ms(
        crate::events::Cursor::START,
        "ospfv3-link-driver-started",
        &[
            ("link".to_string(), "eth1.0".to_string()),
            ("authenticated".to_string(), "true".to_string()),
        ],
        90,
    )
    .await?;
    a.wait_pat(crate::events::Cursor::START, full3(OSPF_ROUTER_ID_F), 90)
        .await?;
    a.wait_ospf_route_present(FRR_EXTERNAL6, 60).await?;

    log("router-a gets a wrong key: its packets fail FRR's check, FRR's fail router-a's");
    let fail0 = a.events.cursor();
    a.provision_flags(&eth1(
        "10.77.0.1/24",
        Some("2001:db8:6::1/64"),
        with_key(WRONG),
    ))
    .await?;
    a.wait_ms(
        fail0,
        "ospfv3-packet-authentication-failed",
        &[("link".to_string(), "eth1.0".to_string())],
        30,
    )
    .await?;
    a.assert_no_pat(fail0, full3(OSPF_ROUTER_ID_F))?;

    log("the matching key again");
    a.provision_flags(&eth1(
        "10.77.0.1/24",
        Some("2001:db8:6::1/64"),
        with_key(KEY),
    ))
    .await?;
    a.wait_pat(fail0, full3(OSPF_ROUTER_ID_F), 90).await?;
    down3(w).await;
    Ok(())
}

/// Link-local only (no global address on either end): FRR forms Full with
/// router-a and each learned route's next hop is the peer's fe80:: address.
// start-ok: fresh lab: the first Full, SR capabilities and grace events of this phase
pub async fn ospfv3_linklocal_frr(w: &mut World) -> anyhow::Result<()> {
    let mut flags = v3_flags();
    flags.extend(strings(&[
        "--ospfv3-loopback-address",
        OSPFV3_LOOPBACK_ADDRESS,
        "--ospfv3-loopback-profile",
        OSPFV3_PROFILE,
    ]));
    let conf = frr_conf3("", "", None);
    up3(w, None, flags, &conf).await?;
    let a = w.a()?;
    if let Err(e) = a
        .wait_pat(crate::events::Cursor::START, full3(OSPF_ROUTER_ID_F), 90)
        .await
    {
        return Err(frr_dump_on_err(
            w,
            e,
            &["show ipv6 ospf6 neighbor", "show ipv6 ospf6 interface"],
            &[(a, "ospfv3\\|address")],
        )
        .await);
    }
    let route = a.wait_rt1_candidate(FRR_EXTERNAL6, "Ospf", 60).await?;
    anyhow::ensure!(
        route.to_string().contains("fe80::"),
        "router-a's next hop for {FRR_EXTERNAL6} is not link-local: {route}"
    );
    // FRR's side: router-a's Link-LSA carries its link-local address, the next
    // hop FRR uses (router-a advertises no global prefix, so no route to it).
    frr_until(w, "show ipv6 ospf6 database", 60, |o| {
        o.lines()
            .any(|l| l.starts_with("Lnk") && l.contains(OSPF_ROUTER_ID) && l.contains("fe80::"))
    })
    .await?;
    down3(w).await;
    Ok(())
}
