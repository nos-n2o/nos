//! The PIM half of `Engine` (RFC 7761, RFC 5059): received messages,
//! upcalls, timers, the kernel entries (`reconcile_flows`) and the upstream
//! Join/Prune state (`reconcile_upstream`).

use ipnet::IpNet;

use super::{
    codec, debug, family_of, hello_interval, igmp, info, is_link_local, jp_holdtime, jp_interval,
    secs, spt_immediate, warn, AnycastRp, BTreeMap, BTreeSet, Bsr, BsrAction, Duration,
    EncodedSource, Engine, Family, Flow, Hello, Instant, IpAddr, JoinPrune, JpGroup, Key,
    Membership, Mfc, MulticastRouting, NeighborEvent, Neighbors, Output, PimMessage, Register,
    RegisterState, RegisterStop, Target, Up, Upcall, UpcallKind, VifId, ANYCAST_WARN,
    COUNTER_PERIOD, FLOW_IDLE, REGISTER_PROBE,
};

/// The joins and prunes of one Join/Prune message.
type JoinsPrunes = (Vec<(Up, Target)>, Vec<(Up, Target)>);

impl Engine {
    /// Timers: queries, Hellos, neighbor/join expiry, periodic Join/Prune,
    /// Register-Stop, BSR, counters.
    pub fn poll(&mut self, now: Instant) -> Vec<Output> {
        let mut out = Vec::new();
        let mut changed = false;
        for i in 0..2 {
            changed |= self.poll_links(now, i, &mut out);
            let f = &mut self.fams[i];
            changed |= f.tree.poll(now);
            changed |= f.rp.expire(now);
            changed |= poll_registers(f, now, &mut out, &self.routing);
            if f.pim_on() && now >= f.next_jp {
                let period = f
                    .links
                    .values()
                    .filter(|l| l.pim.is_some())
                    .map(|l| jp_interval(&l.cfg))
                    .min();
                f.next_jp = now + period.unwrap_or(Duration::from_secs(60));
                self.reconcile_upstream(now, i, true, &mut out);
            }
            let actions = self.fams[i].bsr.as_mut().map_or_default(|b| b.poll(now));
            changed |= self.bsr_actions(now, i, None, actions, &mut out);
        }
        if now >= self.next_counters {
            self.next_counters = now + COUNTER_PERIOD;
            for f in &self.fams {
                for (s, g) in f.flows.keys() {
                    out.push(Output::ReadCounters {
                        source: *s,
                        group: *g,
                    });
                }
            }
        }
        if changed {
            self.recompute(now, &mut out);
        }
        out
    }

    fn poll_links(&mut self, now: Instant, i: usize, out: &mut Vec<Output>) -> bool {
        let mut changed = false;
        let ifs: Vec<u32> = self.fams[i].links.keys().copied().collect();
        for ifindex in ifs {
            let (actions, device) = {
                let l = self.fams[i].links.get_mut(&ifindex).expect("listed");
                (
                    l.membership.as_mut().map_or_default(|m| m.poll(now)),
                    l.device.clone(),
                )
            };
            self.membership_actions(now, i, ifindex, &device, actions, out);
            changed |= self.poll_pim_link(now, i, ifindex, out);
        }
        changed
    }

    fn poll_pim_link(
        &mut self,
        now: Instant,
        i: usize,
        ifindex: u32,
        out: &mut Vec<Output>,
    ) -> bool {
        let v6 = i == 1;
        let table = self.table.clone();
        let l = self.fams[i].links.get_mut(&ifindex).expect("listed");
        let Some(n) = &mut l.pim else {
            return false;
        };
        let mut changed = false;
        for e in n.poll(now) {
            log_neighbor(&table, &l.device, &e);
            changed = true;
        }
        if now >= l.next_hello {
            let iv = hello_interval(&l.cfg);
            l.next_hello = now + iv;
            let hello = PimMessage::Hello(Hello {
                holdtime: Some(crate::pim::neighbor::hello_holdtime(iv)),
                dr_priority: Some(l.cfg.pim.dr_priority.unwrap_or(1)),
                generation_id: Some(l.gen_id),
                lan_prune_delay: Some(codec::LanPruneDelay {
                    t_bit: false,
                    propagation_delay_ms: l.cfg.pim.prune_delay.unwrap_or(500),
                    override_interval_ms: 2500,
                }),
                // IPv6 (4.3.4): our global addresses, so a neighbor whose
                // RIB next hop is one of them finds our link-local primary.
                secondary: l
                    .prefixes
                    .iter()
                    .map(IpNet::addr)
                    .filter(|a| v6 && Some(*a) != l.own)
                    .collect(),
            });
            out.push(Output::SendPim {
                ifindex,
                dst: all_pim(v6),
                data: codec::encode(&hello, v6),
            });
        }
        if changed {
            self.fams[i].tree.poll(now);
        }
        changed
    }

    /// The earliest moment `poll` has work.
    pub fn next_deadline(&self) -> Option<Instant> {
        let mut d = vec![Some(self.next_counters)];
        for f in &self.fams {
            for l in f.links.values() {
                d.push(l.membership.as_ref().and_then(Membership::next_deadline));
                if let Some(n) = &l.pim {
                    d.push(n.next_deadline());
                    d.push(Some(l.next_hello));
                }
            }
            d.push(f.tree.next_deadline());
            d.push(f.rp.next_deadline());
            d.push(f.bsr.as_ref().and_then(Bsr::next_deadline));
            if f.pim_on() {
                d.push(Some(f.next_jp));
            }
            for fl in f.flows.values() {
                d.push(match fl.register {
                    Some(RegisterState::Prune(t) | RegisterState::JoinPending(t)) => Some(t),
                    _ => None,
                });
            }
        }
        d.into_iter().flatten().min()
    }

    pub(super) fn on_pim(
        &mut self,
        now: Instant,
        v6: bool,
        ifindex: u32,
        (source, destination, ttl): (IpAddr, Option<IpAddr>, u8),
        data: &[u8],
        out: &mut Vec<Output>,
    ) {
        let i = usize::from(v6);
        let msg = if v6 {
            data
        } else {
            match igmp::strip_ip_header(data) {
                Some((m, ..)) => m,
                None => return,
            }
        };
        let Ok(m) = codec::decode(msg, v6) else {
            debug!(table = %self.table, ifindex, %source, "undecodable pim message");
            return;
        };
        if self.fams[i].is_ours(source) {
            return;
        }
        let changed = match m {
            PimMessage::Hello(h) => self.on_hello(now, i, ifindex, source, &h),
            PimMessage::JoinPrune(jp) => self.on_join_prune(now, i, ifindex, source, &jp),
            PimMessage::Register(r) => {
                self.on_register(now, i, (source, destination, ttl), &r, out)
            }
            PimMessage::RegisterStop(rs) => self.on_register_stop(now, i, &rs),
            PimMessage::Bootstrap(b) => {
                let unicast = destination.is_some_and(|d| !d.is_multicast());
                let rpf_ok = match self.bsm_rpf(i, ifindex, source, b.bsr, out) {
                    Some(ok) => unicast || ok,
                    // RPF unknown yet: kept until the lookup answers.
                    None if !unicast => {
                        self.fams[i].pending_bsm = Some((ifindex, source, b));
                        return;
                    }
                    None => true,
                };
                let actions = self.fams[i]
                    .bsr
                    .as_mut()
                    .map_or_default(|x| x.on_bootstrap(now, &b, rpf_ok));
                self.bsr_actions(now, i, Some(ifindex), actions, out)
            }
            PimMessage::CandidateRpAdv(c) => {
                let actions = self.fams[i]
                    .bsr
                    .as_mut()
                    .map_or_default(|x| x.on_candidate_rp_adv(now, &c));
                self.bsr_actions(now, i, None, actions, out)
            }
            // ponytail: Assert is unit-tested (`pim::assert`) and not wired
            // to the kernel: a LAN with two forwarders duplicates until the
            // loser's join state times out. Owner decision (#1827 plan).
            PimMessage::Assert(_) => false,
        };
        if changed {
            self.recompute(now, out);
        }
    }

    /// The RPF check of a Bootstrap message (RFC 5059 3.1.3): it came over
    /// the link toward the BSR, from the RPF neighbor (or its link-local
    /// primary). `None` while the RPF is being looked up.
    fn bsm_rpf(
        &mut self,
        i: usize,
        ifindex: u32,
        source: IpAddr,
        bsr: IpAddr,
        out: &mut Vec<Output>,
    ) -> Option<bool> {
        if !self.rpf.contains_key(&bsr) {
            self.rpf_of(bsr, out);
            return None;
        }
        let r = self.rpf.get(&bsr).cloned().flatten();
        let f = &self.fams[i];
        Some(r.is_some_and(|r| {
            f.link_by_device(&r.link) == Some(ifindex)
                && r.neighbor.is_none_or(|n| {
                    n == source
                        || f.links
                            .get(&ifindex)
                            .and_then(|l| l.pim.as_ref())
                            .and_then(|p| p.get(n))
                            .is_some_and(|nb| nb.address == source)
                })
        }))
    }

    /// A Bootstrap message that waited for its RPF, run now.
    pub(super) fn replay_bsm(&mut self, now: Instant, addr: IpAddr, out: &mut Vec<Output>) {
        for i in 0..2 {
            let Some((ifindex, source, b)) = self.fams[i].pending_bsm.take() else {
                continue;
            };
            if b.bsr != addr {
                self.fams[i].pending_bsm = Some((ifindex, source, b));
                continue;
            }
            let ok = self
                .bsm_rpf(i, ifindex, source, b.bsr, out)
                .unwrap_or(false);
            let actions = self.fams[i]
                .bsr
                .as_mut()
                .map_or_default(|x| x.on_bootstrap(now, &b, ok));
            if self.bsr_actions(now, i, Some(ifindex), actions, out) {
                self.recompute(now, out);
            }
        }
    }

    fn on_hello(
        &mut self,
        now: Instant,
        i: usize,
        ifindex: u32,
        source: IpAddr,
        h: &Hello,
    ) -> bool {
        let table = self.table.clone();
        let Some(l) = self.fams[i].links.get_mut(&ifindex) else {
            return false;
        };
        let Some(n) = &mut l.pim else {
            return false;
        };
        let was_dr = n.is_dr();
        let events = n.on_hello(now, source, h);
        for e in &events {
            log_neighbor(&table, &l.device, e);
            if matches!(e, NeighborEvent::Up(_) | NeighborEvent::Restarted(_)) {
                // 4.3.1: a new neighbor gets a Hello at once (Triggered_Hello_Delay 0).
                l.next_hello = now;
            }
        }
        if n.is_dr() != was_dr {
            info!(table = %table, interface = %l.device, dr = %n.dr(), evt = "pim-dr-changed", "pim dr changed");
        }
        !events.is_empty() || n.is_dr() != was_dr
    }

    fn on_join_prune(
        &mut self,
        now: Instant,
        i: usize,
        ifindex: u32,
        source: IpAddr,
        jp: &JoinPrune,
    ) -> bool {
        let f = &mut self.fams[i];
        let Some(l) = f.links.get(&ifindex) else {
            return false;
        };
        let Some(n) = &l.pim else {
            return false;
        };
        if Some(jp.upstream) != l.own && !l.prefixes.iter().any(|p| p.addr() == jp.upstream) {
            // To another router on the LAN: a Prune we disagree with is
            // overridden by our next Join, sent now (4.5.5).
            let ours_upstream = f
                .upstream
                .values()
                .any(|t| t.ifindex == ifindex && t.neighbor == jp.upstream);
            if ours_upstream && jp.groups.iter().any(|g| !g.prunes.is_empty()) {
                f.next_jp = now;
            }
            return false;
        }
        info!(table = %self.table, interface = %l.device, from = %source,
            groups = jp.groups.len(), evt = "pim-join-received", "pim join received"
        );
        let delay = if n.list().len() > 1 {
            n.effective_override_interval() + n.effective_propagation_delay()
        } else {
            Duration::ZERO
        };
        f.tree.apply(now, ifindex, jp, delay)
    }

    pub(super) fn on_upcall(&mut self, now: Instant, u: &Upcall, out: &mut Vec<Output>) {
        let i = family_of(u.group);
        if is_link_local(u.group) {
            return;
        }
        match u.kind {
            UpcallKind::NoCache => {
                info!(table = %self.table, source = %u.source, group = %u.group, vif = u.vif, "mroute upcall nocache");
                let f = &mut self.fams[i];
                f.flows
                    .entry((u.source, u.group))
                    .or_insert_with(|| Flow::new(now))
                    .arrival
                    .get_or_insert(u.vif);
                self.rpf_of(u.source, out);
                self.reconcile_flows(now, i, out);
                self.reconcile_upstream(now, i, false, out);
            }
            UpcallKind::WrongVif => self.on_wrongvif(now, i, u, out),
            UpcallKind::WholePkt => self.on_wholepkt(i, u, out),
            UpcallKind::Other(_) => {}
        }
    }

    /// 4.2.2: data on RPF(S) while the entry still points at the shared
    /// tree (or the register VIF at the RP) is the SPT bit: the iif moves,
    /// in place, and the `(S,G,rpt)` Prune follows from `reconcile_upstream`.
    fn on_wrongvif(&mut self, now: Instant, i: usize, u: &Upcall, out: &mut Vec<Output>) {
        let Some(r) = self.rpf.get(&u.source).cloned().flatten() else {
            return;
        };
        let f = &mut self.fams[i];
        let on_spt = f
            .link_by_device(&r.link)
            .and_then(|k| f.links.get(&k))
            .is_some_and(|l| l.vif == u.vif);
        if let Some(fl) = f.flows.get_mut(&(u.source, u.group))
            && on_spt
            && !fl.spt
        {
            fl.spt = true;
            info!(table = %self.table, source = %u.source, group = %u.group, evt = "mroute-spt-switch", "mroute spt-switch");
            self.reconcile_flows(now, i, out);
            self.reconcile_upstream(now, i, false, out);
        }
    }

    fn on_wholepkt(&mut self, i: usize, u: &Upcall, out: &mut Vec<Output>) {
        let Some(rp) = self.rp_of(u.group) else {
            return;
        };
        let f = &self.fams[i];
        if !matches!(
            f.flows.get(&(u.source, u.group)).and_then(|fl| fl.register),
            Some(RegisterState::Join)
        ) {
            return;
        }
        let reg = PimMessage::Register(Register {
            border: false,
            null: false,
            inner: u.packet.clone(),
        });
        debug!(table = %self.table, source = %u.source, group = %u.group, %rp, "pim register sent");
        send_register(&self.routing, f, rp, &reg, out);
    }

    #[allow(clippy::many_single_char_names, reason = "RFC 7761 names: S, G, I")]
    fn on_register(
        &mut self,
        now: Instant,
        i: usize,
        (from, to, ttl): (IpAddr, Option<IpAddr>, u8),
        r: &Register,
        out: &mut Vec<Output>,
    ) -> bool {
        let Some((s, g)) = inner_sg(&r.inner) else {
            return false;
        };
        let we_are_rp = to.is_some_and(|t| self.fams[i].is_ours(t)) && self.i_am_rp(g);
        let star = self.has_star(g, now);
        let set = self.anycast_set(g).filter(|_| we_are_rp);
        if let (Some(set), Some(to)) = (&set, to) {
            self.on_anycast_register(now, i, set, (from, to, ttl), (s, g), r, out);
        }
        let f = &mut self.fams[i];
        if set.is_some() {
            // RFC 4610 section 3: every RP of the set keeps (S,G) state, also
            // without a receiver, so a later join finds the source. A
            // Null-Register keeps it alive.
            let fl = f.flows.entry((s, g)).or_insert_with(|| Flow::new(now));
            fl.active = now;
        }
        let spt = f.flows.get(&(s, g)).is_some_and(|fl| fl.spt);
        if !we_are_rp || !star || spt {
            info!(table = %self.table, source = %s, group = %g, to = %from, evt = "pim-register-stop-sent", "pim register-stop sent");
            let stop = PimMessage::RegisterStop(RegisterStop {
                group: g,
                source: s,
            });
            // RFC 7761 4.9.4: from the address the Register was sent to.
            let data = codec::encode(&stop, f.v6);
            out.push(match to.filter(|t| f.is_ours(*t)) {
                Some(source) => Output::SendPimFrom {
                    source,
                    ttl: None,
                    dst: from,
                    data,
                },
                None => Output::SendPim {
                    ifindex: 0,
                    dst: from,
                    data,
                },
            });
            let Some(fl) = f.flows.get_mut(&(s, g)).filter(|_| set.is_some()) else {
                return false;
            };
            return !std::mem::replace(&mut fl.registered_at_rp, true);
        }
        info!(table = %self.table, source = %s, group = %g, from = %from, null = r.null, "pim register received");
        let fl = f.flows.entry((s, g)).or_insert_with(|| Flow::new(now));
        let first = !fl.registered_at_rp;
        fl.registered_at_rp = true;
        self.rpf_of(s, out);
        first
    }

    /// RFC 4610 section 3: a DR's Register for the shared address is copied
    /// to every peer from our own address, with its TTL; a peer's is not.
    #[allow(clippy::too_many_arguments, reason = "one Register's fields")]
    #[allow(clippy::many_single_char_names, reason = "RFC 7761 names: S, G, I")]
    fn on_anycast_register(
        &mut self,
        now: Instant,
        i: usize,
        set: &AnycastRp,
        (from, to, ttl): (IpAddr, IpAddr, u8),
        (s, g): (IpAddr, IpAddr),
        r: &Register,
        out: &mut Vec<Output>,
    ) {
        let f = &self.fams[i];
        // One line per new flow and per Null-Register, not per data packet.
        let quiet = !r.null && f.flows.get(&(s, g)).is_some_and(|fl| fl.registered_at_rp);
        if set.peers.contains(&from) {
            if !quiet {
                info!(table = %self.table, source = %s, group = %g, peer = %from, null = r.null, evt = "pim-anycast-register-from-peer", "pim anycast register from peer");
            }
        } else if to == set.address {
            let data = codec::encode(&PimMessage::Register(r.clone()), f.v6);
            out.extend(set.peers.iter().map(|p| Output::SendPimFrom {
                source: set.self_address,
                ttl: Some(ttl.max(1)),
                dst: *p,
                data: data.clone(),
            }));
            if !quiet {
                info!(table = %self.table, source = %s, group = %g, from = %from, peers = set.peers.len(), null = r.null, evt = "pim-anycast-register-copied", "pim anycast register copied");
            }
        } else if now >= self.anycast_warn {
            self.anycast_warn = now + ANYCAST_WARN;
            warn!(table = %self.table, from = %from, to = %to, rp = %set.address, "pim anycast register is neither for the shared address nor from a configured peer: not copied");
        }
    }

    fn on_register_stop(&mut self, now: Instant, i: usize, rs: &RegisterStop) -> bool {
        let suppress = secs(self.routing.register_suppression, 60);
        let table = self.table.clone();
        let mut changed = false;
        for ((s, g), fl) in &mut self.fams[i].flows {
            let matches = *g == rs.group && (rs.source.is_unspecified() || *s == rs.source);
            if matches
                && matches!(
                    fl.register,
                    Some(RegisterState::Join | RegisterState::JoinPending(_))
                )
            {
                // ponytail: no ±50% randomisation of Register_Suppression_Time.
                fl.register = Some(RegisterState::Prune(
                    now + suppress.saturating_sub(REGISTER_PROBE),
                ));
                info!(table = %table, source = %s, group = %g, evt = "pim-register-stop-received", "pim register-stop received");
                changed = true;
            }
        }
        changed
    }

    pub(super) fn on_counters(
        &mut self,
        now: Instant,
        s: IpAddr,
        g: IpAddr,
        counts: Option<(u64, u64, u64)>,
        out: &mut Vec<Output>,
    ) {
        let i = family_of(g);
        // RFC 7761 4.11: the RP_Keepalive_Period, for a source that only its
        // Null-Registers keep alive.
        let rp_keepalive = self
            .anycast_set(g)
            .map(|_| secs(self.routing.register_suppression, 60) * 3 + REGISTER_PROBE);
        let f = &mut self.fams[i];
        let Some(fl) = f.flows.get_mut(&(s, g)) else {
            return;
        };
        let idle = rp_keepalive
            .filter(|_| fl.registered_at_rp)
            .unwrap_or(FLOW_IDLE);
        if let Some((p, b, w)) = counts {
            if p != fl.packets {
                fl.active = now;
            }
            (fl.packets, fl.bytes, fl.wrong) = (p, b, w);
        }
        if now.duration_since(fl.active) >= idle || counts.is_none() {
            if let Some(m) = f.flows.remove(&(s, g)).and_then(|fl| fl.installed) {
                out.push(Output::DelMfc {
                    source: s,
                    group: g,
                    iif: m.iif,
                });
            }
            info!(table = %self.table, source = %s, group = %g, "mroute removed");
            self.reconcile_upstream(now, i, false, out);
        }
    }

    /// The kernel entries: one desired MFC per flow, written when it differs.
    pub(super) fn reconcile_flows(&mut self, now: Instant, i: usize, out: &mut Vec<Output>) {
        let keys: Vec<(IpAddr, IpAddr)> = self.fams[i].flows.keys().copied().collect();
        for (s, g) in keys {
            let want = self.desired(now, i, s, g, out);
            let table = self.table.clone();
            let f = &mut self.fams[i];
            let fl = f.flows.get_mut(&(s, g)).expect("listed");
            if want == fl.installed {
                continue;
            }
            match &want {
                Some(m) => {
                    let names = |v: VifId| {
                        f.links
                            .values()
                            .find(|l| l.vif == v)
                            .map_or_else(|| "pimreg".to_string(), |l| l.device.clone())
                    };
                    let oifs: Vec<String> = m.oifs.iter().map(|(v, _)| names(*v)).collect();
                    info!(
                        table = %table, group = %g, source = %s, iif = %names(m.iif),
                        oifs = %oifs.join(","), "mroute installed"
                    );
                    out.push(Output::AddMfc(m.clone()));
                }
                None => {
                    if let Some(old) = &fl.installed {
                        out.push(Output::DelMfc {
                            source: s,
                            group: g,
                            iif: old.iif,
                        });
                    }
                }
            }
            fl.installed = want;
        }
    }

    /// The MFC entry `(s, g)` should have now (`None`: iif unknown).
    #[allow(clippy::many_single_char_names, reason = "RFC 7761 names: S, G, I")]
    fn desired(
        &mut self,
        now: Instant,
        i: usize,
        s: IpAddr,
        g: IpAddr,
        out: &mut Vec<Output>,
    ) -> Option<Mfc> {
        let ssm = self.routing.is_ssm(g);
        let remote = self.remote_links(i, s, g);
        // OISM PEG (RFC 9625 section 6.1.4): on a domain without PIM only its
        // PEG DR is the first-hop router.
        let peg_dr = |l: &crate::engine::Link| {
            !self.routing.oism.peg
                || l.domain
                    .as_ref()
                    .is_none_or(|d| self.gateway_dr.contains(d))
        };
        let iif_peg_dr = rpf_peg(self, i, s, &peg_dr);
        let rp = self.rp_of(g);
        let i_am_rp = self.i_am_rp(g);
        // An Anycast-RP that is also the source's DR registers to its peers.
        let register_out = !i_am_rp || self.anycast_set(g).is_some();
        let rpf_s = self.rpf_of(s, out);
        let rpf_pending = rpf_s.is_none() && self.pending.contains(&s);
        let rpf_rp = match rp {
            Some(r) if !i_am_rp => self.rpf_of(r, out),
            _ => None,
        };
        let spt_wanted = spt_immediate(&self.routing);
        let f = &mut self.fams[i];
        let s_link = rpf_s.as_ref().and_then(|r| f.link_by_device(&r.link));
        let connected = rpf_s.as_ref().is_some_and(|r| r.neighbor.is_none());
        let fl = f.flows.get(&(s, g))?;
        let spt = fl.spt || connected || ssm || rp.is_none();
        let iif_link = if spt {
            s_link
        } else if i_am_rp {
            None
        } else {
            rpf_rp.as_ref().and_then(|r| f.link_by_device(&r.link))
        };
        let iif = match iif_link {
            Some(k) => f.links.get(&k)?.vif,
            None if !spt && i_am_rp => f.register_vif?,
            None if rpf_pending => fl.arrival?,
            None => return None,
        };
        let mut oifs: BTreeSet<u32> = f.tree.links(Key::Sg(s, g));
        oifs.extend(f.local(s, g));
        if !ssm && rp.is_some() {
            let mut star = f.tree.links(Key::StarG(g));
            star.extend(f.local_star(g, now));
            for p in f.tree.rpt_pruned(s, g) {
                star.remove(&p);
            }
            oifs.extend(star);
        }
        oifs.extend(remote);
        // OISM IPMG (RFC 9625 section 5.2.1): a source behind a non-OISM PE
        // reaches the other OISM PEs through the IPMG-DF's layer-2 relay,
        // never routed into the SBD.
        if self.relayed.values().any(|v| v.contains(&s)) {
            oifs.retain(|k| f.links.get(k).is_none_or(|l| !l.sbd));
        }
        // OISM (RFC 9625 section 6.2): what arrives on the SBD reached the
        // source's own domain at layer 2 already: never route it back there.
        if iif_link
            .and_then(|k| f.links.get(&k))
            .is_some_and(|l| l.sbd)
        {
            oifs.retain(|k| {
                f.links
                    .get(k)
                    .is_none_or(|l| !l.prefixes.iter().any(|p| p.contains(&s)))
            });
        }
        let mut vifs: Vec<(VifId, u8)> = oifs
            .iter()
            .filter_map(|k| f.links.get(k))
            .filter(|l| l.vif != iif)
            .map(|l| (l.vif, l.cfg.ttl_threshold.unwrap_or(1)))
            .collect();
        // First-hop DR: register while there is an RP elsewhere (4.4.1).
        let dr_here = iif_link
            .and_then(|k| f.links.get(&k))
            .is_some_and(|l| l.pim.as_ref().map_or(iif_peg_dr, Neighbors::is_dr));
        let fl = f.flows.get_mut(&(s, g)).expect("checked");
        if let Some(reg) = f.register_vif
            && connected
            && dr_here
            && !ssm
            && rp.is_some()
            && register_out
        {
            let st = fl.register.get_or_insert(RegisterState::Join);
            if *st == RegisterState::Join {
                vifs.push((reg, 1));
            }
        } else {
            fl.register = None;
        }
        let _ = spt_wanted;
        vifs.sort_unstable();
        Some(Mfc {
            source: s,
            group: g,
            iif,
            oifs: vifs,
        })
    }

    /// OISM: the links whose domain has remote interest in `(s, g)`.
    fn remote_links(&self, i: usize, s: IpAddr, g: IpAddr) -> BTreeSet<u32> {
        self.fams[i]
            .links
            .iter()
            .filter(|(_, l)| {
                l.domain
                    .as_ref()
                    .and_then(|d| self.remote.get(d))
                    .is_some_and(|set| {
                        set.iter().any(|e| {
                            // `(*,*)` (RFC 9625 §4.1): the unspecified group.
                            let group = e.group == g
                                || (e.group.is_unspecified() && e.group.is_ipv4() == g.is_ipv4());
                            group && e.source.is_none_or(|x| x == s)
                        })
                    })
            })
            .map(|(k, _)| *k)
            .collect()
    }

    /// The upstream state we want, diffed against what we sent: changes go
    /// out now; `periodic` re-sends everything (4.5.6).
    pub(super) fn reconcile_upstream(
        &mut self,
        now: Instant,
        i: usize,
        periodic: bool,
        out: &mut Vec<Output>,
    ) {
        if !self.fams[i].pim_on() {
            return;
        }
        let want = self.upstream_wanted(now, i, out);
        let f = &mut self.fams[i];
        let mut msgs: BTreeMap<(u32, IpAddr), JoinsPrunes> = BTreeMap::new();
        for (k, t) in &want {
            if periodic || f.upstream.get(k) != Some(t) {
                msgs.entry((t.ifindex, t.neighbor))
                    .or_default()
                    .0
                    .push((*k, *t));
            }
        }
        for (k, t) in &f.upstream {
            let moved = want
                .get(k)
                .is_some_and(|n| n.neighbor != t.neighbor || n.ifindex != t.ifindex);
            if !want.contains_key(k) || moved {
                msgs.entry((t.ifindex, t.neighbor))
                    .or_default()
                    .1
                    .push((*k, *t));
            }
        }
        for ((ifindex, neighbor), (joins, prunes)) in msgs {
            let Some(l) = f.links.get(&ifindex) else {
                continue;
            };
            let jp = encode_jp(neighbor, jp_holdtime(&l.cfg), &joins, &prunes);
            info!(
                table = %self.table, interface = %l.device, upstream = %neighbor,
                joins = joins.len(), prunes = prunes.len(), "pim join sent"
            );
            out.push(Output::SendPim {
                ifindex,
                dst: all_pim(f.v6),
                data: codec::encode(&PimMessage::JoinPrune(jp), f.v6),
            });
        }
        f.upstream = want;
    }

    /// 4.1.5/4.5: `(*,G)` `JoinDesired`, `(S,G)` `JoinDesired` and `(S,G,rpt)`
    /// `PruneDesired`, each with its RPF target.
    fn upstream_wanted(
        &mut self,
        now: Instant,
        i: usize,
        out: &mut Vec<Output>,
    ) -> BTreeMap<Up, Target> {
        let mut want = BTreeMap::new();
        let f = &self.fams[i];
        let mut groups: BTreeSet<IpAddr> = BTreeSet::new();
        let mut sgs: BTreeSet<(IpAddr, IpAddr)> = f.local_sources(now);
        for k in f.tree.keys() {
            match k {
                Key::StarG(g) => {
                    groups.insert(g);
                }
                Key::Sg(s, g) => {
                    sgs.insert((s, g));
                }
            }
        }
        for l in f.links.values() {
            if let Some(m) = &l.membership {
                groups.extend(m.joined_groups());
            }
        }
        let spt_flows: Vec<((IpAddr, IpAddr), bool, bool)> = f
            .flows
            .iter()
            .map(|(k, fl)| (*k, fl.spt, fl.registered_at_rp))
            .collect();
        // OISM (RFC 9625 section 6.1.4): what remote PEs want routed out of
        // a domain is joined upstream like a local member (a source outside
        // the EVPN domains is reached through PIM). `(*,*)` joins nothing.
        let mut remote_star = BTreeSet::new();
        for e in self.remote.values().flatten() {
            if (e.group.is_ipv6() != (i == 1)) || e.group.is_unspecified() {
                continue;
            }
            match e.source {
                Some(s) => {
                    sgs.insert((s, e.group));
                }
                None if !self.routing.is_ssm(e.group) => {
                    remote_star.insert(e.group);
                }
                None => {}
            }
        }
        let star_groups: Vec<IpAddr> = groups
            .into_iter()
            .filter(|g| {
                !f.tree.links(Key::StarG(*g)).is_empty() || !f.local_star(*g, now).is_empty()
            })
            .chain(remote_star)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        for g in star_groups {
            if self.i_am_rp(g) {
                continue;
            }
            let Some(rp) = self.rp_of(g) else { continue };
            if let Some(t) = self.target(i, rp, true, out) {
                want.insert(Up::StarG(g), Target { rp: Some(rp), ..t });
            }
        }
        for ((s, g), spt, at_rp) in spt_flows {
            let star = want.contains_key(&Up::StarG(g));
            // Last hop switching to the SPT, or the RP joining the source.
            // An Anycast-RP also knows sources nobody here wants (RFC 4610).
            let at_rp = at_rp && (self.anycast_set(g).is_none() || self.has_star(g, now));
            if (star && spt_immediate(&self.routing)) || at_rp {
                sgs.insert((s, g));
            }
            let tr = want.get(&Up::StarG(g)).copied();
            if spt
                && let Some(tr) = tr
                && let Some(ts) = self.target(i, s, false, out)
                && ts.neighbor != tr.neighbor
            {
                want.insert(Up::SgRpt(s, g), tr);
            }
        }
        for (s, g) in sgs {
            if let Some(t) = self.target(i, s, false, out) {
                want.insert(Up::Sg(s, g), t);
            }
        }
        want
    }

    /// The upstream neighbor toward `addr`: `None` when `addr` is on a link
    /// (a source) or unresolved. An RP on a link is its own neighbor.
    fn target(
        &mut self,
        i: usize,
        addr: IpAddr,
        rp: bool,
        out: &mut Vec<Output>,
    ) -> Option<Target> {
        let r = self.rpf_of(addr, out)?;
        let f = &self.fams[i];
        let ifindex = f.link_by_device(&r.link)?;
        let pim = f.links.get(&ifindex)?.pim.as_ref()?;
        let neighbor = match r.neighbor {
            Some(n) => n,
            None if rp => addr,
            None => return None,
        };
        // A next hop that is a neighbor's secondary address (IPv6 global)
        // names that neighbor's primary (link-local) address.
        let neighbor = pim.get(neighbor).map_or(neighbor, |n| n.address);
        Some(Target {
            ifindex,
            neighbor,
            rp: None,
        })
    }

    /// Applies BSR actions; true when the RP-Set changed.
    fn bsr_actions(
        &mut self,
        now: Instant,
        i: usize,
        arrival: Option<u32>,
        actions: Vec<BsrAction>,
        out: &mut Vec<Output>,
    ) -> bool {
        let v6 = i == 1;
        let mut changed = false;
        for a in actions {
            match a {
                BsrAction::Originate(frags) => {
                    for b in frags {
                        self.flood(i, None, &PimMessage::Bootstrap(b), out);
                    }
                }
                BsrAction::Forward(b) => self.flood(i, arrival, &PimMessage::Bootstrap(b), out),
                BsrAction::RpSet {
                    hash_mask_len,
                    entries,
                } => {
                    self.fams[i].rp.set_bsr(v6, hash_mask_len, entries);
                    info!(table = %self.table, ipv6 = v6, rps = self.fams[i].rp.entries().len(), "pim rp-set updated");
                    changed = true;
                }
                BsrAction::SendCandidateRpAdv { to, adv } => out.push(Output::SendPim {
                    ifindex: 0,
                    dst: to,
                    data: codec::encode(&PimMessage::CandidateRpAdv(adv), v6),
                }),
            }
        }
        let _ = now;
        changed
    }

    fn flood(&self, i: usize, except: Option<u32>, m: &PimMessage, out: &mut Vec<Output>) {
        let f = &self.fams[i];
        for (k, l) in &f.links {
            if l.pim.is_some() && Some(*k) != except {
                out.push(Output::SendPim {
                    ifindex: *k,
                    dst: all_pim(f.v6),
                    data: codec::encode(m, f.v6),
                });
            }
        }
    }
}

/// Register-Stop timers of a first-hop DR (4.4.1): Prune ends in
/// `JoinPending` with a Null-Register, `JoinPending` ends in Join.
fn poll_registers(
    f: &mut Family,
    now: Instant,
    out: &mut Vec<Output>,
    routing: &MulticastRouting,
) -> bool {
    let mut changed = false;
    let mut probes = Vec::new();
    for ((s, g), fl) in &mut f.flows {
        match fl.register {
            Some(RegisterState::Prune(t)) if now >= t => {
                fl.register = Some(RegisterState::JoinPending(now + REGISTER_PROBE));
                probes.push((*s, *g));
            }
            Some(RegisterState::JoinPending(t)) if now >= t => {
                fl.register = Some(RegisterState::Join);
                changed = true;
            }
            _ => {}
        }
    }
    for (s, g) in probes {
        let rp = f.rp.rp_for(g).map(|r| r.0);
        if let Some(rp) = rp.filter(|_| !routing.is_ssm(g)) {
            let null = PimMessage::Register(Register {
                border: false,
                null: true,
                inner: null_inner(s, g),
            });
            send_register(routing, f, rp, &null, out);
        }
    }
    changed
}

/// Sends our own Register (data or Null): to the RP, from `register-source`
/// when set; an Anycast-RP that is the source's DR sends it to its peers.
fn send_register(
    routing: &MulticastRouting,
    f: &Family,
    rp: IpAddr,
    reg: &PimMessage,
    out: &mut Vec<Output>,
) {
    let data = codec::encode(reg, f.v6);
    let from = |source, dst| Output::SendPimFrom {
        source,
        ttl: None,
        dst,
        data: data.clone(),
    };
    if f.is_ours(rp) {
        if let Some(a) = routing.anycast(rp) {
            out.extend(a.peers.iter().map(|p| from(a.self_address, *p)));
        }
        return;
    }
    out.push(
        match routing.register_source.filter(|s| s.is_ipv6() == f.v6) {
            Some(s) => from(s, rp),
            None => Output::SendPim {
                ifindex: 0,
                dst: rp,
                data,
            },
        },
    );
}

/// The inner header of a Null-Register: an IP header from `s` to `g`.
fn null_inner(s: IpAddr, g: IpAddr) -> Vec<u8> {
    match (s, g) {
        (IpAddr::V4(s), IpAddr::V4(g)) => {
            let mut h = vec![0x45, 0, 0, 20, 0, 0, 0, 0, 1, 103, 0, 0];
            h.extend_from_slice(&s.octets());
            h.extend_from_slice(&g.octets());
            let c = igmp::checksum(&h);
            h[10..12].copy_from_slice(&c.to_be_bytes());
            h
        }
        (s, g) => {
            let mut h = vec![0x60, 0, 0, 0, 0, 0, 103, 1];
            for a in [s, g] {
                if let IpAddr::V6(a) = a {
                    h.extend_from_slice(&a.octets());
                }
            }
            h
        }
    }
}

/// `(S,G)` of a Register's inner packet.
fn inner_sg(p: &[u8]) -> Option<(IpAddr, IpAddr)> {
    match p.first()? >> 4 {
        4 if p.len() >= 20 => Some((
            IpAddr::from(<[u8; 4]>::try_from(&p[12..16]).ok()?),
            IpAddr::from(<[u8; 4]>::try_from(&p[16..20]).ok()?),
        )),
        6 if p.len() >= 40 => Some((
            IpAddr::from(<[u8; 16]>::try_from(&p[8..24]).ok()?),
            IpAddr::from(<[u8; 16]>::try_from(&p[24..40]).ok()?),
        )),
        _ => None,
    }
}

fn all_pim(v6: bool) -> IpAddr {
    if v6 {
        IpAddr::V6(nos_mroute::ALL_PIM_ROUTERS_V6)
    } else {
        IpAddr::V4(nos_mroute::ALL_PIM_ROUTERS_V4)
    }
}

fn log_neighbor(table: &str, device: &str, e: &NeighborEvent) {
    match e {
        NeighborEvent::Up(a) => {
            info!(table = %table, interface = %device, neighbor = %a, "pim neighbor up");
        }
        NeighborEvent::Down(a) => {
            info!(table = %table, interface = %device, neighbor = %a, "pim neighbor down");
        }
        NeighborEvent::Restarted(a) => {
            info!(table = %table, interface = %device, neighbor = %a, "pim neighbor restarted");
        }
    }
}

/// One Join/Prune message to `neighbor` from upstream keys (4.9.5):
/// `(*,G)` is the RP with S, W and R; `(S,G)` the source with S;
/// `(S,G,rpt)` the source with S and R.
#[must_use]
pub fn encode_jp(
    neighbor: IpAddr,
    holdtime: u16,
    joins: &[(Up, Target)],
    prunes: &[(Up, Target)],
) -> JoinPrune {
    let full = |a: IpAddr| if a.is_ipv6() { 128 } else { 32 };
    let enc = |k: &Up, t: &Target| -> (IpAddr, EncodedSource) {
        match *k {
            Up::StarG(g) => {
                let rp = t.rp.unwrap_or(t.neighbor);
                (
                    g,
                    EncodedSource {
                        addr: rp,
                        mask_len: full(rp),
                        sparse: true,
                        wildcard: true,
                        rpt: true,
                    },
                )
            }
            Up::Sg(s, g) => (
                g,
                EncodedSource {
                    addr: s,
                    mask_len: full(s),
                    sparse: true,
                    wildcard: false,
                    rpt: false,
                },
            ),
            Up::SgRpt(s, g) => (
                g,
                EncodedSource {
                    addr: s,
                    mask_len: full(s),
                    sparse: true,
                    wildcard: false,
                    rpt: true,
                },
            ),
        }
    };
    let mut groups: BTreeMap<IpAddr, JpGroup> = BTreeMap::new();
    // `(S,G,rpt)` prune "desired" is a Prune; its withdrawal is a Join.
    let rpt_flip = |k: &Up, is_join: bool| matches!(k, Up::SgRpt(..)) == is_join;
    for (list, is_join) in [(joins, true), (prunes, false)] {
        for (k, t) in list {
            let (g, e) = enc(k, t);
            let grp = groups.entry(g).or_insert_with(|| JpGroup {
                group: g,
                mask_len: full(g),
                joins: Vec::new(),
                prunes: Vec::new(),
            });
            if rpt_flip(k, is_join) {
                grp.prunes.push(e);
            } else {
                grp.joins.push(e);
            }
        }
    }
    JoinPrune {
        upstream: neighbor,
        holdtime,
        groups: groups.into_values().collect(),
    }
}

/// Whether the link RPF(`s`) names (if known) passes `peg_dr`.
fn rpf_peg(
    e: &crate::engine::Engine,
    i: usize,
    s: IpAddr,
    peg_dr: &dyn Fn(&crate::engine::Link) -> bool,
) -> bool {
    let f = &e.fams[i];
    e.rpf
        .get(&s)
        .and_then(Option::as_ref)
        .and_then(|r| f.link_by_device(&r.link))
        .and_then(|k| f.links.get(&k))
        .is_none_or(peg_dr)
}
