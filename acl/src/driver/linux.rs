//! `nos-tc` against the real kernel. Coverage-excluded like every
//! `driver/linux.rs`; the requests themselves are built and tested in
//! `driver/mod.rs`, and `tests/kernel.rs` plus the `acl` e2e phase run this.

use std::collections::BTreeMap;
use std::io;

use nos_tc::{dump, psample, send, FilterStats, Hook, Protocol, Request};

use super::{
    chain_requests, check_log, check_police_space, counters_from, entry_delete, entry_request,
    exit_request, flowspec_counters_from, flowspec_delete, flowspec_prios_from, flowspec_requests,
    live_from, Counter, Direction, Driver, L2Filter, ACL_CHAIN_A, ACL_CHAIN_B,
};
use crate::compile::Compiled;
use crate::flowspec::{Lowered, EXIT_CHAIN};
use crate::l2;

const EEXIST: i32 = 17;
const ENOENT: i32 = 2;
/// `RTM_DELCHAIN` on a chain only a `goto` still names.
const EINVAL: i32 = 22;

#[derive(Debug, Default)]
pub struct LinuxDriver;

impl Driver for LinuxDriver {
    fn live_chain(&mut self, ifindex: u32, dir: Direction) -> io::Result<Option<u32>> {
        Ok(live_from(&dump(ifindex, dir.hook(), 0)?))
    }

    fn install(
        &mut self,
        ifindex: u32,
        dir: Direction,
        chain: u32,
        acl: &Compiled,
    ) -> io::Result<()> {
        check_police_space(ifindex, acl)?;
        send(&Request::Clsact { ifindex }, &[EEXIST])?;
        self.flush(ifindex, dir, chain)?;
        for req in chain_requests(ifindex, dir, chain, acl) {
            send(&req, &[])?;
        }
        // Checked after the install, whose `sample` action loaded psample;
        // the idle chain is not live yet, the engine flushes it on `Err`.
        if acl.logs() {
            check_log(&psample()?)?;
        }
        Ok(())
    }

    fn switch(
        &mut self,
        ifindex: u32,
        dir: Direction,
        chain: u32,
        old: Option<u32>,
    ) -> io::Result<()> {
        // The exit filter first, the entry last: the entry swap is the one
        // commit point, so a failure before it leaves the old chain live.
        send(&exit_request(ifindex, dir, chain), &[])?;
        if let Err(e) = send(&entry_request(ifindex, dir, chain), &[]) {
            if let Some(old) = old {
                let _ = send(&exit_request(ifindex, dir, old), &[]);
            }
            return Err(e);
        }
        Ok(())
    }

    fn flush(&mut self, ifindex: u32, dir: Direction, chain: u32) -> io::Result<()> {
        let req = Request::FlushChain {
            ifindex,
            hook: dir.hook(),
            chain,
        };
        send(&req, &[ENOENT, EINVAL])
    }

    fn detach(&mut self, ifindex: u32, dir: Direction) -> io::Result<()> {
        send(&entry_delete(ifindex, dir), &[ENOENT])?;
        self.flush(ifindex, dir, EXIT_CHAIN)?;
        self.flush(ifindex, dir, ACL_CHAIN_A)?;
        self.flush(ifindex, dir, ACL_CHAIN_B)
    }

    fn counters(&mut self, ifindex: u32, dir: Direction, chain: u32) -> io::Result<Vec<Counter>> {
        Ok(counters_from(&dump(ifindex, dir.hook(), chain)?))
    }

    fn flowspec_set(
        &mut self,
        ifindex: u32,
        prio: u16,
        rule: Option<(u32, &Lowered)>,
    ) -> io::Result<()> {
        let clear = |prio| {
            for p in [Protocol::Ip, Protocol::Ipv6] {
                send(&flowspec_delete(ifindex, prio, p), &[ENOENT, EINVAL])?;
            }
            Ok::<(), io::Error>(())
        };
        send(&Request::Clsact { ifindex }, &[EEXIST])?;
        clear(prio)?;
        let Some((cookie, rule)) = rule else {
            return Ok(());
        };
        for req in flowspec_requests(ifindex, prio, cookie, rule) {
            if let Err(e) = send(&req, &[]) {
                // Never leave half a rule installed.
                let _ = clear(prio);
                return Err(e);
            }
        }
        Ok(())
    }

    fn flowspec_prios(&mut self, ifindex: u32) -> io::Result<Vec<u16>> {
        Ok(flowspec_prios_from(&dump(ifindex, Hook::Ingress, 0)?))
    }

    fn flowspec_counters(&mut self, ifindex: u32) -> io::Result<BTreeMap<u16, (u64, u64)>> {
        Ok(flowspec_counters_from(&dump(ifindex, Hook::Ingress, 0)?))
    }

    fn l2_set(
        &mut self,
        ifindex: u32,
        dir: Direction,
        prio: u16,
        filter: Option<&L2Filter>,
    ) -> io::Result<()> {
        send(&Request::Clsact { ifindex }, &[EEXIST])?;
        send(&l2::delete(ifindex, dir, prio), &[ENOENT, EINVAL])?;
        let Some(filter) = filter else { return Ok(()) };
        for req in l2::requests(ifindex, dir, prio, filter) {
            if let Err(e) = send(&req, &[]) {
                let _ = send(&l2::delete(ifindex, dir, prio), &[ENOENT, EINVAL]);
                return Err(e);
            }
        }
        Ok(())
    }

    fn l2_prios(&mut self, ifindex: u32, dir: Direction) -> io::Result<Vec<u16>> {
        Ok(l2::prios_from(&dump(ifindex, dir.hook(), 0)?))
    }

    fn l2_rows(&mut self, ifindex: u32, dir: Direction) -> io::Result<Vec<FilterStats>> {
        dump(ifindex, dir.hook(), 0)
    }
}

/// The rtnetlink side of policy-based routing (#1790, `crate::pbr`): reads
/// the interface addresses (next-hop egress) and converges the `ip rule`s in
/// the PBR pref band and the default routes of the private tables.
pub struct PbrKernel {
    handle: rtnetlink::Handle,
}

impl PbrKernel {
    pub fn new() -> io::Result<Self> {
        let (conn, handle, _) = rtnetlink::new_connection()?;
        tokio::spawn(conn);
        Ok(Self { handle })
    }

    /// Every interface address as (ifindex, address/prefix).
    pub async fn addresses(&self) -> Result<Vec<(u32, ipnet::IpNet)>, rtnetlink::Error> {
        use futures::TryStreamExt;
        use rtnetlink::packet_route::address::AddressAttribute;
        let mut out = Vec::new();
        let mut s = self.handle.address().get().execute();
        while let Some(m) = s.try_next().await? {
            for a in &m.attributes {
                if let AddressAttribute::Address(ip) = a
                    && let Ok(net) = ipnet::IpNet::new(*ip, m.header.prefix_len)
                {
                    out.push((m.header.index, net));
                }
            }
        }
        Ok(out)
    }

    /// Converges the rules and routes PBR owns to `d`: what is missing is
    /// added, what is in the band and not wanted is deleted.
    pub async fn sync(&self, d: &crate::pbr::Desired) -> Result<(), rtnetlink::Error> {
        use futures::TryStreamExt;
        use rtnetlink::packet_route::rule::{RuleAction, RuleAttribute};
        use rtnetlink::IpVersion;

        use crate::pbr::{KernelRule, RULE_PREF};
        let band = RULE_PREF + 1..=RULE_PREF + 255;
        for v6 in [false, true] {
            let mut have = Vec::new();
            let mut s = self
                .handle
                .rule()
                .get(if v6 { IpVersion::V6 } else { IpVersion::V4 })
                .execute();
            while let Some(m) = s.try_next().await? {
                let (mut pref, mut mark, mut table) = (0, 0, u32::from(m.header.table));
                for a in &m.attributes {
                    match a {
                        RuleAttribute::Priority(p) => pref = *p,
                        RuleAttribute::FwMark(f) => mark = *f,
                        RuleAttribute::Table(t) => table = *t,
                        _ => {}
                    }
                }
                if band.contains(&pref) {
                    have.push((
                        KernelRule {
                            v6,
                            pref,
                            mark,
                            table,
                        },
                        m,
                    ));
                }
            }
            for (k, m) in &have {
                if !d.rules.contains(k) {
                    self.handle.rule().del(m.clone()).execute().await?;
                }
            }
            for k in d.rules.iter().filter(|k| k.v6 == v6) {
                if have.iter().any(|(h, _)| h == k) {
                    continue;
                }
                let mut req = self
                    .handle
                    .rule()
                    .add()
                    .priority(k.pref)
                    .fw_mark(k.mark)
                    .table_id(k.table)
                    .action(RuleAction::ToTable);
                req.message_mut()
                    .attributes
                    .push(RuleAttribute::FwMask(crate::pbr::MARK_MASK));
                let r = if v6 {
                    req.v6().execute().await
                } else {
                    req.v4().execute().await
                };
                match r {
                    Err(rtnetlink::Error::NetlinkError(e)) if e.raw_code() == -EEXIST => {}
                    r => r?,
                }
            }
        }
        self.sync_routes(d).await
    }

    async fn sync_routes(&self, d: &crate::pbr::Desired) -> Result<(), rtnetlink::Error> {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        use futures::TryStreamExt;
        use rtnetlink::packet_route::route::{RouteAttribute, RouteProtocol};
        use rtnetlink::RouteMessageBuilder;

        use crate::pbr::TABLE_BASE;
        let band = TABLE_BASE + 1..=TABLE_BASE + 255;
        for r in &d.routes {
            let msg = match r.gateway {
                IpAddr::V4(gw) => RouteMessageBuilder::<Ipv4Addr>::new()
                    .table_id(r.table)
                    .protocol(RouteProtocol::Static)
                    .gateway(gw)
                    .output_interface(r.oif)
                    .onlink()
                    .build(),
                IpAddr::V6(gw) => RouteMessageBuilder::<Ipv6Addr>::new()
                    .table_id(r.table)
                    .protocol(RouteProtocol::Static)
                    .gateway(gw)
                    .output_interface(r.oif)
                    .onlink()
                    .build(),
            };
            self.handle.route().add(msg).replace().execute().await?;
        }
        for v6 in [false, true] {
            let all = if v6 {
                RouteMessageBuilder::<Ipv6Addr>::new().build()
            } else {
                RouteMessageBuilder::<Ipv4Addr>::new().build()
            };
            let mut s = self.handle.route().get(all).execute();
            let mut stale = Vec::new();
            while let Some(m) = s.try_next().await? {
                let table = m
                    .attributes
                    .iter()
                    .find_map(|a| match a {
                        RouteAttribute::Table(t) => Some(*t),
                        _ => None,
                    })
                    .unwrap_or(u32::from(m.header.table));
                let wanted = d
                    .routes
                    .iter()
                    .any(|r| r.table == table && r.gateway.is_ipv6() == v6);
                if band.contains(&table) && !wanted {
                    stale.push(m);
                }
            }
            for m in stale {
                match self.handle.route().del(m).execute().await {
                    Err(rtnetlink::Error::NetlinkError(e)) if e.raw_code() == -ENOENT => {}
                    r => r?,
                }
            }
        }
        Ok(())
    }
}
