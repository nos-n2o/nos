//! The agent's state (pure): which interfaces are sampled, the per-source
//! sequence numbers and counts, the datagram being filled. No socket, no
//! clock (time is `now_ms` passed in), so every rule is a unit test.

use std::collections::BTreeMap;
use std::net::IpAddr;

use nos_proto::schema::SFLOW_PORT_DEFAULT;
use nos_proto::{LinkOper, SflowCollectorStatus, SflowInterfaceStatus, SflowSettings, SflowStatus};
use nos_tc::Sample;

use crate::encode::{
    counter_sample, datagram, flow_sample, header_len, FlowSample, IfCounters, MAX_HEADER, NA64,
};
use crate::link_client::LinkTable;

/// A datagram stays under this many bytes, so it fits a 1500 MTU path.
pub const MAX_DATAGRAM: usize = 1400;

#[derive(Debug, Default)]
struct Iface {
    ifindex: Option<u32>,
    flow_seq: u32,
    counter_seq: u32,
    flow_samples: u64,
    counter_samples: u64,
    pool: u64,
}

#[derive(Debug)]
struct Coll {
    target: String,
    datagrams: u64,
    errors: u64,
    last_error: Option<String>,
}

/// The agent state.
#[derive(Debug, Default)]
pub struct Core {
    agent: Option<IpAddr>,
    rate: u32,
    polling: u32,
    ifaces: BTreeMap<String, Iface>,
    collectors: BTreeMap<String, Coll>,
    /// Samples the kernel lost (psample `ENOBUFS`); it cannot say for which interface.
    drops: u64,
    dgram_seq: u32,
    open: Vec<Vec<u8>>,
    open_len: usize,
    ready: Vec<Vec<u8>>,
}

/// The generic counters record of `link` (with the device's speed), or
/// `None` when the driver observed no counters.
pub fn counters_of(speed_mbps: Option<u32>, link: &LinkOper) -> Option<IfCounters> {
    let c = link.counters.as_ref()?;
    Some(IfCounters {
        speed_bps: speed_mbps.map_or(NA64, |m| u64::from(m) * 1_000_000),
        status: u32::from(link.admin_up) | (u32::from(link.oper_up) << 1),
        in_octets: c.rx_bytes,
        in_packets: c.rx_packets as u32,
        in_discards: c.rx_dropped as u32,
        in_errors: c.rx_errors as u32,
        out_octets: c.tx_bytes,
        out_packets: c.tx_packets as u32,
        out_discards: c.tx_dropped as u32,
        out_errors: c.tx_errors as u32,
    })
}

impl Core {
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes the settings: keeps the counts of what stays, forgets the rest.
    pub fn configure(&mut self, s: &SflowSettings) {
        self.agent = s.agent_address;
        self.rate = s.sampling_rate;
        self.polling = s.polling_interval;
        self.ifaces.retain(|n, _| s.interfaces.contains(n));
        for n in &s.interfaces {
            self.ifaces.entry(n.clone()).or_default();
        }
        let wanted: BTreeMap<&str, String> = s
            .collectors
            .iter()
            .map(|c| {
                let target = c.address.map_or_else(String::new, |a| {
                    format!(
                        "{}",
                        std::net::SocketAddr::new(a, c.port.unwrap_or(SFLOW_PORT_DEFAULT))
                    )
                });
                (c.name.as_str(), target)
            })
            .collect();
        self.collectors
            .retain(|n, c| wanted.get(n.as_str()) == Some(&c.target));
        for (n, target) in wanted {
            self.collectors.entry(n.to_string()).or_insert(Coll {
                target,
                datagrams: 0,
                errors: 0,
                last_error: None,
            });
        }
    }

    /// Whether anything would be sent: an agent address, a collector and an interface.
    pub fn active(&self) -> bool {
        self.agent.is_some() && !self.ifaces.is_empty() && !self.collectors.is_empty()
    }

    /// Seconds between counter samples.
    pub fn polling_secs(&self) -> u64 {
        u64::from(self.polling.max(1))
    }

    /// The configured names of the sampled interfaces.
    pub fn interface_names(&self) -> Vec<String> {
        self.ifaces.keys().cloned().collect()
    }

    /// Resolves each sampled name to its device's ifindex: the interface
    /// itself, or the bond of an aggregate of that name.
    pub fn set_links(&mut self, links: &LinkTable) {
        for (name, i) in &mut self.ifaces {
            i.ifindex = links.links.get(name).map(|l| l.ifindex).or_else(|| {
                links
                    .bond(name)
                    .and_then(|b| links.links.get(b))
                    .map(|l| l.ifindex)
            });
        }
    }

    fn push(&mut self, sample: Vec<u8>, now_ms: u32) {
        if let Some(a) = self.agent
            && !self.open.is_empty()
            && header_len(a) + self.open_len + sample.len() > MAX_DATAGRAM
        {
            self.close(now_ms);
        }
        self.open_len += sample.len();
        self.open.push(sample);
    }

    fn close(&mut self, now_ms: u32) {
        let samples = std::mem::take(&mut self.open);
        self.open_len = 0;
        if let Some(a) = self.agent {
            self.ready
                .push(datagram(a, 0, self.dgram_seq, now_ms, &samples));
            self.dgram_seq = self.dgram_seq.wrapping_add(1);
        }
    }

    /// A psample sample of our group: one flow sample of the interface it came in on.
    pub fn on_sample(&mut self, s: &Sample, now_ms: u32) {
        if !self.active() {
            return;
        }
        let rate = if s.rate == 0 { self.rate } else { s.rate };
        let drops = self.drops as u32;
        let Some(i) = self
            .ifaces
            .values_mut()
            .find(|i| i.ifindex == Some(s.in_ifindex))
        else {
            return;
        };
        i.pool += u64::from(rate);
        i.flow_samples += 1;
        let seq = i.flow_seq;
        i.flow_seq = i.flow_seq.wrapping_add(1);
        let frame_len = if s.orig_size == 0 {
            s.data.len() as u32
        } else {
            s.orig_size
        };
        let bytes = flow_sample(&FlowSample {
            seq,
            source_ifindex: s.in_ifindex,
            rate,
            pool: i.pool as u32,
            drops,
            input: s.in_ifindex,
            frame_len,
            header: &s.data[..s.data.len().min(MAX_HEADER)],
        });
        self.push(bytes, now_ms);
    }

    /// Samples the kernel lost.
    pub fn on_drops(&mut self, n: u64) {
        self.drops += n;
    }

    /// A counter sample of interface `name`; unknown or unresolved: nothing.
    pub fn on_counters(&mut self, name: &str, c: &IfCounters, now_ms: u32) {
        if !self.active() {
            return;
        }
        let Some(i) = self.ifaces.get_mut(name) else {
            return;
        };
        let Some(ifindex) = i.ifindex else { return };
        let seq = i.counter_seq;
        i.counter_seq = i.counter_seq.wrapping_add(1);
        i.counter_samples += 1;
        let bytes = counter_sample(seq, ifindex, c);
        self.push(bytes, now_ms);
    }

    /// The datagrams to send now: every closed one and the one being filled.
    pub fn drain(&mut self, now_ms: u32) -> Vec<Vec<u8>> {
        if !self.open.is_empty() {
            self.close(now_ms);
        }
        std::mem::take(&mut self.ready)
    }

    /// Records the outcome of sending one datagram to collector `name`.
    pub fn record_send(&mut self, name: &str, result: Result<(), String>) {
        let Some(c) = self.collectors.get_mut(name) else {
            return;
        };
        match result {
            Ok(()) => c.datagrams += 1,
            Err(e) => {
                c.errors += 1;
                c.last_error = Some(e);
            }
        }
    }

    /// What `show sflow` prints.
    pub fn status(&self) -> SflowStatus {
        SflowStatus {
            sampling_rate: self.rate,
            polling_interval: self.polling,
            collectors: self
                .collectors
                .iter()
                .map(|(n, c)| SflowCollectorStatus {
                    name: n.clone(),
                    target: c.target.clone(),
                    datagrams: c.datagrams,
                    errors: c.errors,
                    last_error: c.last_error.clone(),
                })
                .collect(),
            interfaces: self
                .ifaces
                .iter()
                .map(|(n, i)| SflowInterfaceStatus {
                    interface: n.clone(),
                    ifindex: i.ifindex,
                    flow_samples: i.flow_samples,
                    counter_samples: i.counter_samples,
                    sample_pool: i.pool,
                    drops: self.drops,
                })
                .collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_proto::{LinkCounters, LinkState, SflowCollector};

    fn settings() -> SflowSettings {
        SflowSettings {
            collectors: vec![SflowCollector {
                name: "c1".into(),
                address: Some("192.0.2.9".parse().unwrap()),
                ..Default::default()
            }],
            agent_address: Some("192.0.2.1".parse().unwrap()),
            sampling_rate: 100,
            polling_interval: 5,
            interfaces: vec!["eth1".into(), "agg".into()],
        }
    }

    fn link(name: &str, ifindex: u32, aggregate: Option<&str>) -> LinkState {
        LinkState {
            name: name.into(),
            ifindex,
            admin_up: true,
            carrier: true,
            port_aggregate: aggregate.map(Into::into),
            mirror_session: None,
        }
    }

    fn table() -> LinkTable {
        LinkTable {
            known: true,
            links: [link("eth1", 7, None), link("bond1", 9, Some("agg"))]
                .into_iter()
                .map(|l| (l.name.clone(), l))
                .collect(),
        }
    }

    fn core() -> Core {
        let mut c = Core::new();
        c.configure(&settings());
        c.set_links(&table());
        c
    }

    fn sample(ifindex: u32) -> Sample {
        Sample {
            in_ifindex: ifindex,
            data: vec![0xab; 64],
            rate: 100,
            orig_size: 1500,
            ..Sample::default()
        }
    }

    fn counters() -> IfCounters {
        counters_of(
            Some(1000),
            &LinkOper {
                admin_up: true,
                oper_up: true,
                down_reason: None,
                last_change_secs: None,
                counters: Some(LinkCounters {
                    rx_packets: 10,
                    rx_bytes: 1000,
                    rx_errors: 1,
                    rx_dropped: 2,
                    tx_packets: 20,
                    tx_bytes: 2000,
                    tx_errors: 3,
                    tx_dropped: 4,
                }),
            },
        )
        .unwrap()
    }

    #[test]
    fn names_resolve_to_interfaces_and_bonds() {
        let c = core();
        let s = c.status();
        let ix: Vec<_> = s
            .interfaces
            .iter()
            .map(|i| (&i.interface[..], i.ifindex))
            .collect();
        assert_eq!(ix, [("agg", Some(9)), ("eth1", Some(7))]);
        assert_eq!(c.interface_names(), ["agg", "eth1"]);
        assert_eq!(c.polling_secs(), 5);
        assert_eq!(s.collectors[0].target, "192.0.2.9:6343");
    }

    #[test]
    fn a_sample_becomes_a_flow_sample_and_counts() {
        let mut c = core();
        c.on_sample(&sample(7), 10);
        c.on_sample(&sample(7), 11);
        c.on_sample(&sample(99), 12); // not a sampled device
        let s = c.status();
        let eth1 = s.interfaces.iter().find(|i| i.interface == "eth1").unwrap();
        assert_eq!((eth1.flow_samples, eth1.sample_pool), (2, 200));
        let d = c.drain(1000);
        assert_eq!(d.len(), 1, "both fit one datagram");
        let n = u32::from_be_bytes(d[0][24..28].try_into().unwrap());
        assert_eq!(n, 2, "two samples in the header");
        assert_eq!(c.drain(2000).len(), 0, "drained");
    }

    #[test]
    fn rate_zero_falls_back_to_the_configured_rate_and_drops_are_counted() {
        let mut c = core();
        let mut s = sample(7);
        s.rate = 0;
        s.orig_size = 0;
        c.on_drops(3);
        c.on_sample(&s, 0);
        let st = c.status();
        assert_eq!(st.interfaces[1].sample_pool, 100);
        assert_eq!(st.interfaces[1].drops, 3);
    }

    #[test]
    fn datagrams_split_at_the_mtu_and_sequence_up() {
        let mut c = core();
        for _ in 0..20 {
            c.on_sample(&sample(7), 5);
        }
        let d = c.drain(6);
        assert!(d.len() > 1, "20 samples do not fit 1400 bytes");
        assert!(d.iter().all(|x| x.len() <= MAX_DATAGRAM));
        let seqs: Vec<u32> = d
            .iter()
            .map(|x| u32::from_be_bytes(x[16..20].try_into().unwrap()))
            .collect();
        assert_eq!(seqs, (0..d.len() as u32).collect::<Vec<_>>());
        assert_eq!(c.status().interfaces[1].flow_samples, 20);
    }

    #[test]
    fn counter_samples_follow_the_resolved_ifindex() {
        let mut c = core();
        c.on_counters("eth1", &counters(), 1);
        c.on_counters("agg", &counters(), 1);
        c.on_counters("nope", &counters(), 1);
        let s = c.status();
        assert_eq!(
            s.interfaces.iter().map(|i| i.counter_samples).sum::<u64>(),
            2
        );
        assert_eq!(c.drain(2).len(), 1);
        let mut unresolved = Core::new();
        unresolved.configure(&settings());
        unresolved.on_counters("eth1", &counters(), 1);
        assert_eq!(unresolved.drain(2).len(), 0, "no ifindex yet");
    }

    #[test]
    fn counters_of_maps_fields_and_marks_the_unknown() {
        let c = counters();
        assert_eq!((c.speed_bps, c.status), (1_000_000_000, 3));
        assert_eq!(
            (c.in_octets, c.in_packets, c.in_discards, c.in_errors),
            (1000, 10, 2, 1)
        );
        assert_eq!(
            (c.out_octets, c.out_packets, c.out_discards, c.out_errors),
            (2000, 20, 4, 3)
        );
        let none = LinkOper {
            admin_up: false,
            oper_up: false,
            down_reason: None,
            last_change_secs: None,
            counters: None,
        };
        assert!(counters_of(None, &none).is_none());
        let mut with = none;
        with.counters = Some(LinkCounters {
            rx_packets: 0,
            rx_bytes: 0,
            rx_errors: 0,
            rx_dropped: 0,
            tx_packets: 0,
            tx_bytes: 0,
            tx_errors: 0,
            tx_dropped: 0,
        });
        assert_eq!(counters_of(None, &with).unwrap().speed_bps, NA64);
    }

    #[test]
    fn an_idle_agent_ignores_everything_and_reconfigure_keeps_counts() {
        let mut c = Core::new();
        c.on_sample(&sample(7), 0);
        assert_eq!(c.drain(0).len(), 0);
        assert!(!c.active());

        let mut c = core();
        c.on_sample(&sample(7), 0);
        c.record_send("c1", Ok(()));
        c.record_send("c1", Err("boom".into()));
        c.record_send("gone", Ok(()));
        let mut s = settings();
        s.interfaces = vec!["eth1".into()];
        c.configure(&s);
        let st = c.status();
        assert_eq!(st.interfaces.len(), 1);
        assert_eq!(st.interfaces[0].flow_samples, 1, "kept");
        assert_eq!(
            (st.collectors[0].datagrams, st.collectors[0].errors),
            (1, 1)
        );
        assert_eq!(st.collectors[0].last_error.as_deref(), Some("boom"));
        // A collector at a new address starts from zero.
        s.collectors[0].port = Some(9999);
        c.configure(&s);
        assert_eq!(c.status().collectors[0].datagrams, 0);
        // Without an agent address nothing is sampled, and an open datagram is dropped.
        let mut c = core();
        c.on_sample(&sample(7), 0);
        let mut s = settings();
        s.agent_address = None;
        c.configure(&s);
        assert_eq!(c.drain(1).len(), 0);
    }
}
