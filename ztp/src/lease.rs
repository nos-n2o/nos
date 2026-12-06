//! Kernel side of ZTP: list candidate links, bring one up, put a lease (an
//! address and a default route) on it and take it off again. rtnetlink only,
//! no external command. Real-kernel code: proven by `nos-e2e ztp`, not by a
//! mock (excluded from coverage like the other drivers).

use std::net::Ipv4Addr;

use futures::TryStreamExt;
use rtnetlink::packet_route::link::{InfoKind, LinkAttribute, LinkFlags, LinkInfo};
use rtnetlink::{Handle, LinkUnspec, RouteMessageBuilder};

use crate::dhcp::Plan;

/// A link ZTP may try.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// Kernel interface name.
    pub name: String,
    /// Kernel interface index.
    pub index: u32,
    /// Hardware address.
    pub mac: [u8; 6],
}

/// Metric of the temporary default route: it must never win over a real one.
const ROUTE_METRIC: u32 = 4000;

/// The kernel connection.
pub struct Kernel {
    handle: Handle,
}

impl Kernel {
    /// Opens the netlink connection (spawns its driver task).
    pub fn new() -> std::io::Result<Self> {
        let (conn, handle, _) = rtnetlink::new_connection()?;
        // Not `spawn_critical`: the connection ends when `Kernel` drops, which is a
        // normal end (ZTP done), not a reason to take the daemon down.
        tokio::spawn(conn);
        Ok(Self { handle })
    }

    /// Ethernet links that are not loopback and not virtual (a `veth` counts
    /// as physical: lab routers and containers have nothing else).
    /// `only` limits the names; empty means all.
    /// ponytail: kind none/veth is the test for "physical"; a NIC with a
    /// driver-specific kind would be skipped.
    pub async fn candidates(&self, only: &[String]) -> Result<Vec<Candidate>, rtnetlink::Error> {
        let mut out = Vec::new();
        let mut links = self.handle.link().get().execute();
        while let Some(l) = links.try_next().await? {
            if l.header.flags.contains(LinkFlags::Loopback) {
                continue;
            }
            let mut name = None;
            let mut mac = None;
            let mut virt = false;
            for a in &l.attributes {
                match a {
                    LinkAttribute::IfName(n) => name = Some(n.clone()),
                    LinkAttribute::Address(m) if m.len() == 6 => {
                        mac = <[u8; 6]>::try_from(m.as_slice()).ok();
                    }
                    LinkAttribute::LinkInfo(infos) => {
                        virt = infos.iter().any(
                            |i| matches!(i, LinkInfo::Kind(k) if !matches!(k, InfoKind::Veth)),
                        );
                    }
                    _ => {}
                }
            }
            let (Some(name), Some(mac)) = (name, mac) else {
                continue;
            };
            if virt || (!only.is_empty() && !only.contains(&name)) {
                continue;
            }
            out.push(Candidate {
                name,
                index: l.header.index,
                mac,
            });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Sets the link administratively up.
    pub async fn up(&self, index: u32) -> Result<(), rtnetlink::Error> {
        self.handle
            .link()
            .set(LinkUnspec::new_with_index(index).up().build())
            .execute()
            .await
    }

    /// Puts the lease on `index`: the address, and a default route through the
    /// router when there is one.
    pub async fn add_lease(&self, index: u32, plan: &Plan) -> Result<(), rtnetlink::Error> {
        self.handle
            .address()
            .add(index, plan.address.into(), plan.prefix_len)
            .execute()
            .await?;
        if let Some(gw) = plan.router {
            self.handle
                .route()
                .add(default_route(index, gw))
                .execute()
                .await?;
        }
        Ok(())
    }

    /// Takes the lease off again; every step is tried, the first error returned.
    pub async fn remove_lease(&self, index: u32, plan: &Plan) -> Result<(), rtnetlink::Error> {
        let mut first = None;
        if let Some(gw) = plan.router
            && let Err(e) = self
                .handle
                .route()
                .del(default_route(index, gw))
                .execute()
                .await
        {
            first = Some(e);
        }
        let msg = self
            .handle
            .address()
            .add(index, plan.address.into(), plan.prefix_len)
            .message_mut()
            .clone();
        if let Err(e) = self.handle.address().del(msg).execute().await {
            first.get_or_insert(e);
        }
        first.map_or(Ok(()), Err)
    }

    /// Whether `ip` is still on the link (the e2e proof lives elsewhere; the
    /// daemon uses this after removal to log a leftover).
    pub async fn has_address(&self, index: u32, ip: Ipv4Addr) -> bool {
        use rtnetlink::packet_route::address::AddressAttribute;
        let mut s = self
            .handle
            .address()
            .get()
            .set_link_index_filter(index)
            .execute();
        while let Ok(Some(m)) = s.try_next().await {
            if m.attributes.iter().any(
                |a| matches!(a, AddressAttribute::Address(a) if *a == std::net::IpAddr::V4(ip)),
            ) {
                return true;
            }
        }
        false
    }
}

fn default_route(index: u32, gw: Ipv4Addr) -> rtnetlink::packet_route::route::RouteMessage {
    RouteMessageBuilder::<Ipv4Addr>::new()
        .destination_prefix(Ipv4Addr::UNSPECIFIED, 0)
        .gateway(gw)
        .output_interface(index)
        .priority(ROUTE_METRIC)
        .build()
}
