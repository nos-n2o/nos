use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use async_trait::async_trait;
use tokio::sync::mpsc;
use tracing::info;

use super::{DriverError, FdbDriver, Group, Mac, PortGroup};

/// Log-only backend (`--driver noop`): no OS effect, no local MAC feed.
pub struct NoopFdbDriver;

#[async_trait]
impl FdbDriver for NoopFdbDriver {
    async fn ensure_vxlan(
        &self,
        vni: u32,
        vtep: IpAddr,
        underlay: &str,
        bridge: &str,
        neigh_suppress: bool,
        vlans: &[u16],
    ) -> Result<(), DriverError> {
        info!(vni, vtep = %vtep, underlay = %underlay, bridge = %bridge, neigh_suppress, ?vlans, "noop driver: ensure vxlan");
        Ok(())
    }
    async fn remove_vxlan(&self, vni: u32) -> Result<(), DriverError> {
        info!(vni, "noop driver: remove vxlan");
        Ok(())
    }
    async fn set_remote_mac(
        &self,
        _: u32,
        _: Mac,
        _: IpAddr,
        _: Option<u16>,
    ) -> Result<(), DriverError> {
        Ok(())
    }
    async fn del_remote_mac(
        &self,
        _: u32,
        _: Mac,
        _: IpAddr,
        _: Option<u16>,
    ) -> Result<(), DriverError> {
        Ok(())
    }
    async fn set_vxlan_mac(&self, _: u32, _: Mac, _: IpAddr) -> Result<(), DriverError> {
        Ok(())
    }
    async fn del_vxlan_mac(&self, _: u32, _: Mac, _: IpAddr) -> Result<(), DriverError> {
        Ok(())
    }
    async fn set_remote_mac_group(&self, _: u32, _: Mac, _: &[IpAddr]) -> Result<(), DriverError> {
        Ok(())
    }
    async fn del_remote_mac_group(&self, _: u32, _: Mac) -> Result<(), DriverError> {
        Ok(())
    }
    async fn set_segment_mac(&self, _: &str, _: Mac, _: bool) -> Result<(), DriverError> {
        Ok(())
    }
    async fn del_segment_mac(&self, _: &str, _: Mac) -> Result<(), DriverError> {
        Ok(())
    }
    async fn add_flood(&self, _: u32, _: IpAddr) -> Result<(), DriverError> {
        Ok(())
    }
    async fn del_flood(&self, _: u32, _: IpAddr) -> Result<(), DriverError> {
        Ok(())
    }
    async fn local_macs(
        &self,
        _: &str,
        _: u32,
    ) -> Result<BTreeMap<(u16, Mac), String>, DriverError> {
        Ok(BTreeMap::new())
    }
    async fn local_mac_ages(&self, _: &str, _: u32) -> Result<BTreeMap<Mac, u32>, DriverError> {
        Ok(BTreeMap::new())
    }
    async fn set_port_flood(
        &self,
        port: &str,
        unicast: bool,
        bum: bool,
    ) -> Result<(), DriverError> {
        info!(port = %port, unicast, bum, "noop driver: set port flood");
        Ok(())
    }
    async fn set_segment_filter(
        &self,
        port: &str,
        bit: u16,
        df_filter: bool,
    ) -> Result<(), DriverError> {
        info!(port = %port, bit, df_filter, "noop driver: set segment filter");
        Ok(())
    }
    async fn clear_segment_filter(&self, _: &str) -> Result<(), DriverError> {
        Ok(())
    }
    async fn set_local_bias(&self, _: u32, _: &BTreeMap<IpAddr, u16>) -> Result<(), DriverError> {
        Ok(())
    }
    async fn set_vxlan_isolated(&self, vni: u32, receive_only: bool) -> Result<(), DriverError> {
        info!(vni, receive_only, "noop driver: set vxlan isolated");
        Ok(())
    }
    async fn set_ipmg_relay(
        &self,
        vni: u32,
        peers: &BTreeSet<IpAddr>,
        target: u32,
    ) -> Result<(), DriverError> {
        info!(
            vni,
            peers = peers.len(),
            target,
            "noop driver: set ipmg relay"
        );
        Ok(())
    }
    async fn set_port_forwarding(&self, port: &str, forwarding: bool) -> Result<(), DriverError> {
        info!(port = %port, forwarding, "noop driver: set port forwarding");
        Ok(())
    }
    async fn port_up(&self, _: &str) -> Result<bool, DriverError> {
        Ok(true)
    }
    async fn local_neighbours(&self, _: &str) -> Result<BTreeSet<(Mac, IpAddr)>, DriverError> {
        Ok(BTreeSet::new())
    }
    async fn bridge_mac(&self, _: &str) -> Result<Mac, DriverError> {
        Ok([0x02, 0, 0, 0, 0, 0xfe])
    }
    async fn set_neigh(&self, _: &str, _: Mac, _: IpAddr) -> Result<(), DriverError> {
        Ok(())
    }
    async fn del_neigh(&self, _: &str, _: Mac, _: IpAddr) -> Result<(), DriverError> {
        Ok(())
    }
    async fn local_mdb(&self, _: &str, _: u32) -> Result<BTreeSet<Group>, DriverError> {
        Ok(BTreeSet::new())
    }
    async fn set_remote_group(
        &self,
        _: u32,
        _: Option<IpAddr>,
        _: IpAddr,
        _: IpAddr,
    ) -> Result<(), DriverError> {
        Ok(())
    }
    async fn del_remote_group(
        &self,
        _: u32,
        _: Option<IpAddr>,
        _: IpAddr,
        _: IpAddr,
    ) -> Result<(), DriverError> {
        Ok(())
    }
    async fn set_vxlan_router_port(&self, vni: u32, router: bool) -> Result<(), DriverError> {
        info!(vni, router, "noop driver: set vxlan router port");
        Ok(())
    }
    async fn set_query_drop(&self, vni: u32, igmp: bool, mld: bool) -> Result<(), DriverError> {
        info!(vni, igmp, mld, "noop driver: set vxlan query drop");
        Ok(())
    }
    async fn es_mdb(&self, _: &str, _: &[String]) -> Result<Vec<PortGroup>, DriverError> {
        Ok(Vec::new())
    }
    async fn lmq_cs(&self, _: &str) -> Result<u32, DriverError> {
        Ok(200)
    }
    async fn set_port_group(
        &self,
        _: &str,
        _: &str,
        _: Option<IpAddr>,
        _: IpAddr,
    ) -> Result<(), DriverError> {
        Ok(())
    }
    async fn del_port_group(
        &self,
        _: &str,
        _: &str,
        _: Option<IpAddr>,
        _: IpAddr,
    ) -> Result<(), DriverError> {
        Ok(())
    }
    fn watch_mdb(&self) -> Option<mpsc::Receiver<()>> {
        None
    }
    fn watch_neigh(&self) -> Option<mpsc::Receiver<()>> {
        None
    }
}
