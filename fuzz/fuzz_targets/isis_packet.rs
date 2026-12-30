#![no_main]
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Instant;

use libfuzzer_sys::fuzz_target;
use nos_isis::auth::{Key, KeySet};
use nos_isis::engine::{CircuitView, Engine, InstanceCfg};
use nos_isis::lsdb::Timers;
use nos_isis::originate::{AdjInfo, CircuitInfo, OwnInfo};
use nos_isis::packet::{
    adj_sids, decode, end_sids, end_xs, link_attrs, merge_fad, prefix_sids, LanId, Pdu, SystemId,
    Tlv,
};
use nos_proto::schema::{
    FlexAlgorithm, IsisAuthAlgorithm, IsisNetworkType, IsisRestartMode, IsisSegmentRouting,
    IsisType,
};
use nos_proto::{IsisLevel, TiLfaMode};

fuzz_target!(|data: &[u8]| {
    // Authentication (#1967) reads untrusted bytes before the decoder does:
    // never a panic, whatever the TLV 10 holds.
    for alg in [IsisAuthAlgorithm::HmacMd5, IsisAuthAlgorithm::HmacSha256] {
        let keys = KeySet::new(vec![Key::new(1, alg, b"k")], 1, false).expect("one key");
        let _ = keys.verify(data);
        let mut copy = data.to_vec();
        let _ = keys.sign(&mut copy);
    }

    // Decoding never panics; whatever decoded re-encodes into bytes that
    // decode again (TLV grouping may differ, so no equality).
    let Ok(pdu) = decode(data) else { return };
    decode(&pdu.encode()).expect("an encoded PDU decodes");

    // The sub-TLV readers of #1967/#1968 (SR, restart flags) never panic.
    let tlvs = match &pdu {
        Pdu::IihLan(p) => &p.tlvs,
        Pdu::IihP2p(p) => &p.tlvs,
        Pdu::Lsp(p) => &p.tlvs,
        Pdu::Csnp(p) => &p.tlvs,
        Pdu::Psnp(p) => &p.tlvs,
    };
    for t in tlvs {
        match t {
            Tlv::ExtendedIsReach(n) | Tlv::MtIsReach(_, n) => {
                n.iter()
                    .for_each(|x| drop((adj_sids(&x.sub_tlvs), link_attrs(&x.sub_tlvs), end_xs(&x.sub_tlvs))));
            }
            Tlv::ExtendedIpReach(p) | Tlv::MtIpReach(_, p) => {
                p.iter().for_each(|x| drop(prefix_sids(&x.sub_tlvs)));
            }
            Tlv::Ipv6Reach(p) | Tlv::MtIpv6Reach(_, p) => {
                p.iter().for_each(|x| drop(prefix_sids(&x.sub_tlvs)));
            }
            Tlv::Srv6Locator(_, l) => l.iter().for_each(|x| drop(end_sids(x))),
            Tlv::RouterCapability(c) => {
                let _ = (c.sr_capabilities(), c.sr_algorithms(), c.srv6());
                let mut fads = c.fads().into_iter();
                if let Some(mut first) = fads.next() {
                    fads.for_each(|f| merge_fad(&mut first, f));
                }
            }
            Tlv::Restart(r) => {
                let _ = r.valid_combination();
            }
            _ => {}
        }
    }

    // The LSDB path (#1966): the checksum, flooding, ageing, the SPF and what a
    // circuit sends next never panic on whatever decoded.
    let _ = nos_isis::fletcher::lsp_checksum_ok(data);
    let now = Instant::now();
    let mut engine = Engine::new(Timers::default());
    engine.set_config(
        Some(InstanceCfg {
            system_id: SystemId([0, 0, 0, 0, 0, 1]),
            areas: vec![vec![0x49, 0, 1]],
            hostname: None,
            is_type: IsisType::Level1And2,
            overload: false,
            leak_l2_into_l1: false,
            redistribute_metric: 0,
            auth: [None, None],
            restart_mode: IsisRestartMode::Helper,
            restart_timers: (3, 60, 60),
            mt_ipv6: false,
            segment_routing: None,
            lfa: true,
            remote_lfa: true,
            ti_lfa: None,
            links: std::collections::BTreeMap::new(),
            srv6_locators: Vec::new(),
        }),
        now,
    );
    engine.update_circuit(
        "c",
        &CircuitView {
            network: IsisNetworkType::PointToPoint,
            levels: [true, true],
            up: [true, true],
            is_dis: [false, false],
            source: LanId::default(),
            mtu: 1500,
        },
        now,
    );
    let neighbor = match &pdu {
        Pdu::Lsp(p) => Some(p.lsp_id.system_id),
        _ => None,
    };
    engine.on_pdu("c", pdu, data, now);
    let info = OwnInfo {
        system_id: SystemId([0, 0, 0, 0, 0, 1]),
        is_type: Some(IsisType::Level1And2),
        ..OwnInfo::default()
    };
    engine.regenerate(&info, now);
    engine.age(now);
    let _ = engine.run_spf(&info);
    // RFC 5120: the MT 2 decision process reads TLVs 222, 229 and 237.
    let _ = engine.run_spf(&OwnInfo {
        mt_ipv6: true,
        ..info.clone()
    });
    // TI-LFA and a flexible algorithm (#2060) over whatever the LSDB holds, in
    // MT 0 and MT 2, next to the router that sent it.
    let sr = OwnInfo {
        mt_ipv6: true,
        ti_lfa: Some(TiLfaMode::Node),
        sr: Some(IsisSegmentRouting {
            enabled: true,
            flex_algorithms: vec![FlexAlgorithm {
                id: 128,
                advertise_definition: true,
                ..FlexAlgorithm::default()
            }],
            ..IsisSegmentRouting::default()
        }),
        circuits: vec![CircuitInfo {
            name: "c".into(),
            ifindex: 1,
            levels: [true, true],
            metric: [10, 10],
            adjacencies: neighbor
                .iter()
                .flat_map(|n| {
                    [IsisLevel::L1, IsisLevel::L2].map(|level| AdjInfo {
                        level,
                        system_id: *n,
                        nh4: Some(Ipv4Addr::LOCALHOST),
                        nh6: Some(Ipv6Addr::LOCALHOST),
                        global6: None,
                        remote_id: Some(7),
                        mt_ipv6: true,
                        adj_sid: [Some(24000), Some(24001)],
                    })
                })
                .collect(),
            ..CircuitInfo::default()
        }],
        ..info
    };
    let _ = engine.run_spf(&sr);
    let _ = (engine.ilm(), engine.sr_summary());
    let _ = engine.poll_tx("c", now);
});
