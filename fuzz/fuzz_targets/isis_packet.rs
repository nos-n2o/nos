#![no_main]
use std::time::Instant;

use libfuzzer_sys::fuzz_target;
use nos_isis::auth::{Key, KeySet};
use nos_isis::engine::{CircuitView, Engine, InstanceCfg};
use nos_isis::lsdb::Timers;
use nos_isis::originate::OwnInfo;
use nos_isis::packet::{adj_sids, decode, prefix_sids, LanId, Pdu, SystemId, Tlv};
use nos_proto::schema::{IsisAuthAlgorithm, IsisNetworkType, IsisRestartMode, IsisType};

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
                n.iter().for_each(|x| drop(adj_sids(&x.sub_tlvs)));
            }
            Tlv::ExtendedIpReach(p) | Tlv::MtIpReach(_, p) => {
                p.iter().for_each(|x| drop(prefix_sids(&x.sub_tlvs)));
            }
            Tlv::Ipv6Reach(p) | Tlv::MtIpv6Reach(_, p) => {
                p.iter().for_each(|x| drop(prefix_sids(&x.sub_tlvs)));
            }
            Tlv::RouterCapability(c) => {
                let _ = (c.sr_capabilities(), c.sr_algorithms());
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
        ..info
    });
    let _ = engine.poll_tx("c", now);
});
