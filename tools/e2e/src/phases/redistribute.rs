//! Redistribution between protocols against real containers (#1531).

use anyhow::bail;

use super::bgp::{expect_route_tag, gobgp, policy_file, start_gobgp};
use crate::consts::*;
use crate::events::{kv1 as kv, pat};
use crate::router::{log, strings, A, B};
use crate::world::World;

/// The default stamp of `redistribute from ospf`: ASCII "NOS" and a zero byte.
const STAMP: u32 = 0x4E4F_5300;
/// A prefix GoBGP announces to router-a (a `Bgp`-source route there).
const BGP_ONLY: &str = "198.51.100.0/24";

fn ospf(router_id: &str) -> Vec<String> {
    strings(&[
        "--ospf-instance",
        OSPF_INSTANCE,
        "--ospf-router-id",
        router_id,
        "--ospf-area",
        OSPF_AREA,
        "--ospf-profile",
        OSPF_PROFILE,
        "--ospf-interface-profile",
        OSPF_PROFILE,
    ])
}

/// Polls GoBGP's Adj-RIB-In from router-a until `prefix` is `present` (or
/// gone); returns the last listing.
async fn gobgp_adj_in(w: &World, prefix: &str, present: bool) -> anyhow::Result<String> {
    crate::poll::until(
        70,
        &format!(
            "GoBGP adj-in {} {prefix}",
            if present { "lists" } else { "dropped" }
        ),
        || async {
            let out = gobgp(w, &["neighbor", IP_A.s(), "adj-in"]).await?;
            Ok((out.contains(prefix) == present).then_some(out))
        },
    )
    .await
}

/// `redistribute-ospf-bgp` (#1560): router-b originates `ASBR_PREFIX` into
/// OSPF; router-a redistributes it from OSPF into BGP towards GoBGP. The
/// stamp (`REDISTRIBUTE_TAG_DEFAULT`, then `--redistribute-tag`, then a
/// policy) lives only in router-a's loc-rib: GoBGP sees no extra attribute.
// start-ok: fresh lab: the first stamped redistribution event of this phase
pub async fn redistribute_ospf_bgp(w: &mut World) -> anyhow::Result<()> {
    let mut fa = strings(&[
        "--address",
        &format!("{IP_A}/24"),
        "--asn",
        &ASN_A.to_string(),
        "--router-id",
        RID_A,
        "--remote-as",
        &ASN_G.to_string(),
        "--peer",
        IP_G.s(),
        "--redistribute-ospf-to-bgp",
    ]);
    fa.extend(ospf(OSPF_ROUTER_ID));
    let mut fb = B.base_flags();
    fb.extend(ospf(OSPF_ROUTER_ID_B));
    fb.extend(strings(&[
        "--static-route",
        ASBR_PREFIX,
        "--static-gateway",
        ASBR_GATEWAY.s(),
        "--redistribute-to-ospf",
    ]));
    w.start_many(vec![(A, Some(fa.clone()), &[]), (B, Some(fb.clone()), &[])])
        .await?;
    start_gobgp(w, &["ipv4-unicast"]).await?;
    let (a, b) = (w.a()?, w.b()?);

    let stamped = |tag: u32| {
        pat(
            "redistributing-ospf-route-into-bgp",
            &[
                kv("table", "rt1"),
                kv("prefix", ASBR_PREFIX),
                kv("tag", &format!("Some({tag})")),
            ],
        )
    };
    log("OSPF route -> BGP with the default stamp, no extra attribute on the wire");
    a.wait_pat(crate::events::Cursor::START, &stamped(STAMP), 60)
        .await?;
    let adj = gobgp_adj_in(w, ASBR_PREFIX, true).await?;
    for attr in ["Communities", "Extcomms", "Large", "Unknown"] {
        if adj.contains(attr) {
            bail!("GoBGP got an extra attribute {attr} for {ASBR_PREFIX}: {adj}");
        }
    }
    expect_route_tag(a, ASBR_PREFIX, None, Some(STAMP)).await?;

    log("a BGP-learned route is not taken for an OSPF one");
    let seen = a.count_pat(
        crate::events::Cursor::START,
        pat("redistributing-ospf-route-into-bgp", &[kv("prefix", "198")]),
    );
    gobgp(w, &["global", "rib", "add", BGP_ONLY, "-a", "ipv4"]).await?;
    // nos-ribd holds the Bgp candidate: its redistribution decision is made.
    a.wait_rt1_candidate(BGP_ONLY, "Bgp", 60).await?;
    a.assert_count_pat(
        pat("redistributing-ospf-route-into-bgp", &[kv("prefix", "198")]),
        seen,
    )?;

    log("withdraw: the OSPF route goes, so does the BGP one");
    let mut cleared: Vec<String> = fb
        .iter()
        .filter(|f| *f != "--redistribute-to-ospf")
        .cloned()
        .collect();
    cleared.push("--clear-redistribute-to-ospf".into());
    b.provision_flags(&cleared).await?;
    gobgp_adj_in(w, ASBR_PREFIX, false).await?;

    log("back, with an explicit tag: re-announced as tag 7");
    let c_seven = a.events.cursor();
    b.provision_flags(&fb).await?;
    let mut with_tag = fa.clone();
    with_tag.extend(strings(&["--redistribute-tag", "7"]));
    a.provision_flags(&with_tag).await?;
    gobgp_adj_in(w, ASBR_PREFIX, true).await?;
    a.wait_pat(c_seven, &stamped(7), 60).await?;
    expect_route_tag(a, ASBR_PREFIX, None, Some(7)).await?;

    log("a redistribute policy changes the tag locally; the session stays up");
    let flaps = a.bgp_flaps().await?;
    let file = policy_file("ospf-bgp-tag", "set this.bgp.tag = 9\naccept\n")?;
    let mut with_policy = with_tag.clone();
    with_policy.extend(strings(&[
        "--policy-name",
        "ospf-bgp-tag",
        "--policy-source-file",
        &file,
        "--redistribute-policy",
        "ospf-bgp-tag",
    ]));
    a.provision_flags(&with_policy).await?;
    expect_route_tag(a, ASBR_PREFIX, None, Some(9)).await?;
    a.assert_no_flap(&flaps).await?;
    let adj = gobgp_adj_in(w, ASBR_PREFIX, true).await?;
    if adj.contains("Communities") {
        bail!("the policy tag reached GoBGP: {adj}");
    }
    Ok(())
}

/// A prefix GoBGP announces that router-a tags locally (an import policy).
const TAGGED: &str = "203.0.113.0/24";
/// The Type-5 Link State IDs of `TAGGED` and `BGP_ONLY` (network addresses).
const TAGGED_LSID: &str = "203.0.113.0";
const BGP_ONLY_LSID: &str = "198.51.100.0";

/// `redistribute-loop` (#1561): router-a redistributes OSPF into BGP and BGP
/// into OSPF at once (GoBGP - a - b). A GoBGP route reaches OSPF stamped; a
/// route already carrying a stamp (tagged locally by an import policy) is
/// skipped; an OSPF route stamped by router-b is not sent to BGP; a
/// redistribute policy decides the LSA tag.
pub async fn redistribute_loop(w: &mut World) -> anyhow::Result<()> {
    let mut fa = strings(&[
        "--address",
        &format!("{IP_A}/24"),
        "--asn",
        &ASN_A.to_string(),
        "--router-id",
        RID_A,
        "--remote-as",
        &ASN_G.to_string(),
        "--peer",
        IP_G.s(),
        "--redistribute-ospf-to-bgp",
        "--redistribute-bgp-to-ospf",
    ]);
    fa.extend(ospf(OSPF_ROUTER_ID));
    let mut fb = B.base_flags();
    fb.extend(ospf(OSPF_ROUTER_ID_B));
    fb.extend(strings(&[
        "--static-route",
        ASBR_PREFIX,
        "--static-gateway",
        ASBR_GATEWAY.s(),
        "--redistribute-to-ospf",
    ]));
    w.start_many(vec![(A, Some(fa.clone()), &[]), (B, Some(fb.clone()), &[])])
        .await?;
    start_gobgp(w, &["ipv4-unicast"]).await?;
    let (a, b) = (w.a()?, w.b()?);

    log("positive control: router-b's static crosses OSPF -> BGP");
    gobgp_adj_in(w, ASBR_PREFIX, true).await?;

    log("router-a tags TAGGED locally by import policy; GoBGP announces both prefixes");
    let file = policy_file(
        "tag-203",
        &format!(
            "if this.prefix == {TAGGED}:\n    set this.bgp.tag = {STAMP}\n    accept\nelse:\n    accept\n"
        ),
    )?;
    let mut with_import = fa.clone();
    with_import.extend(strings(&[
        "--policy-name",
        "tag-203",
        "--policy-source-file",
        &file,
        "--import-policy",
        "tag-203",
    ]));
    a.provision_flags(&with_import).await?;
    let lsa = |lsid: &str, tag: Option<u32>| {
        let mut f = vec![kv("lsa_type", "5"), kv("link_state_id", lsid)];
        if let Some(t) = tag {
            f.push(kv("tag", &t.to_string()));
        }
        pat("ospf-lsa-originated", &f)
    };
    let c_r3 = a.events.cursor();
    gobgp(w, &["global", "rib", "add", BGP_ONLY, "-a", "ipv4"]).await?;
    gobgp(w, &["global", "rib", "add", TAGGED, "-a", "ipv4"]).await?;

    log("untagged BGP route -> OSPF external stamped with the default tag");
    a.wait_pat(c_r3, lsa(BGP_ONLY_LSID, Some(STAMP)), 90)
        .await?;
    b.wait_route(BGP_ONLY, true, Some("Ospf"), None, None, None)
        .await?;

    log("locally tagged BGP route is skipped, never reaches OSPF");
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "skipped-already-redistributed-route",
            [
                "table=rt1".to_string(),
                format!("prefix={TAGGED}"),
                format!("tag={STAMP}"),
                "source=Bgp".to_string(),
            ],
        ),
        0,
        90,
    )
    .await?;
    a.assert_no_pat(c_r3, lsa(TAGGED_LSID, None))?;

    log("an OSPF route stamped by router-b is not redistributed into BGP");
    let mut tagged_b = fb.clone();
    tagged_b.extend(strings(&["--redistribute-tag", &STAMP.to_string()]));
    b.provision_flags(&tagged_b).await?;
    a.wait_n_route(
        &crate::events::RouteQ::keys(
            "skipped-already-redistributed-route",
            [
                "table=rt1".to_string(),
                format!("prefix={ASBR_PREFIX}"),
                format!("tag={STAMP}"),
                "source=Ospf".to_string(),
            ],
        ),
        0,
        90,
    )
    .await?;
    gobgp_adj_in(w, ASBR_PREFIX, false).await?;

    log("a redistribute policy decides the LSA tag: TAGGED, untagged now, leaves with tag 7");
    let file = policy_file("lsa-tag-7", "set this.bgp.tag = 7\naccept\n")?;
    let mut with_policy = fa.clone();
    with_policy.extend(strings(&[
        "--policy-name",
        "lsa-tag-7",
        "--policy-source-file",
        &file,
        "--redistribute-to-ospf-policy",
        "lsa-tag-7",
    ]));
    let c_tag7 = a.events.cursor();
    a.provision_flags(&with_policy).await?;
    a.wait_pat(c_tag7, lsa(TAGGED_LSID, Some(7)), 90).await?;
    Ok(())
}
