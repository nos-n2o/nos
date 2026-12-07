#![no_main]
use std::time::Instant;

use libfuzzer_sys::fuzz_target;
use nos_isis::engine::{CircuitView, Engine, InstanceCfg};
use nos_isis::lsdb::Timers;
use nos_isis::originate::OwnInfo;
use nos_isis::packet::{decode, LanId, SystemId};
use nos_proto::schema::{IsisNetworkType, IsisType};

fuzz_target!(|data: &[u8]| {
    // Decoding never panics; whatever decoded re-encodes into bytes that
    // decode again (TLV grouping may differ, so no equality).
    let Ok(pdu) = decode(data) else { return };
    decode(&pdu.encode()).expect("an encoded PDU decodes");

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
    let _ = engine.poll_tx("c", now);
});
