//! The real `Kernel` of a table: its two MRT sockets and two PIM sockets
//! (`nos-mroute`), and the reader tasks that turn what they read into
//! engine inputs. Thin glue: the rules are in `engine`; its real test is
//! `nos-e2e mroute` and the `pim-*` phases.

use std::net::IpAddr;
use std::sync::Arc;

use nos_mroute::{ifindex, set_master, MrtSocket, PimSocket, Received};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing::{debug, warn};

use crate::engine::{Input, Output};
use crate::table::Kernel;

/// One table's sockets.
pub struct RealKernel {
    table_id: u32,
    vrf: String,
    mrt: [Arc<MrtSocket>; 2],
    pim: [Arc<PimSocket>; 2],
    readers: Vec<JoinHandle<()>>,
}

impl RealKernel {
    /// Opens the sockets of kernel table `table_id` in VRF `vrf` and starts
    /// the readers feeding `inputs`.
    ///
    /// # Errors
    /// A socket could not be opened (no `CAP_NET_ADMIN`, another daemon holds
    /// the table, no multiple-table support).
    pub fn open(table_id: u32, vrf: &str, inputs: &mpsc::Sender<Input>) -> std::io::Result<Self> {
        let mrt = [
            Arc::new(MrtSocket::open(false, table_id, Some(vrf))?),
            Arc::new(MrtSocket::open(true, table_id, Some(vrf))?),
        ];
        let pim = [
            Arc::new(PimSocket::open(false, Some(vrf))?),
            Arc::new(PimSocket::open(true, Some(vrf))?),
        ];
        let mut readers = Vec::new();
        for v6 in [false, true] {
            let (m, tx) = (mrt[usize::from(v6)].clone(), inputs.clone());
            readers.push(tokio::spawn(async move {
                loop {
                    let input = match m.recv().await {
                        Ok(Received::Upcall(u)) => Input::Upcall(u),
                        Ok(Received::Packet(p)) => Input::Membership {
                            v6,
                            ifindex: p.ifindex,
                            source: p.source,
                            data: p.data,
                        },
                        Err(e) => {
                            warn!(error = %e, v6, "mrt socket read failed");
                            return;
                        }
                    };
                    if tx.send(input).await.is_err() {
                        return;
                    }
                }
            }));
            let (s, tx) = (pim[usize::from(v6)].clone(), inputs.clone());
            readers.push(tokio::spawn(async move {
                while let Ok(p) = s.recv().await {
                    let input = Input::Pim {
                        v6,
                        ifindex: p.ifindex,
                        source: p.source,
                        destination: p.destination,
                        ttl: p.ttl,
                        data: p.data,
                    };
                    if tx.send(input).await.is_err() {
                        return;
                    }
                }
            }));
        }
        Ok(Self {
            table_id,
            vrf: vrf.to_string(),
            mrt,
            pim,
            readers,
        })
    }

    fn fam(a: IpAddr) -> usize {
        usize::from(a.is_ipv6())
    }
}

impl Drop for RealKernel {
    fn drop(&mut self) {
        for r in &self.readers {
            r.abort();
        }
    }
}

impl Kernel for RealKernel {
    fn apply(&mut self, o: &Output) -> Option<Input> {
        let r = match o {
            Output::AddVif {
                v6,
                vif,
                ifindex,
                threshold,
            } => self.mrt[usize::from(*v6)].add_vif(*vif, *ifindex, *threshold),
            Output::DelVif { v6, vif, ifindex } => {
                self.mrt[usize::from(*v6)].del_vif(*vif, *ifindex)
            }
            Output::JoinGroup { ifindex, group } => {
                self.mrt[Self::fam(*group)].join(*group, *ifindex)
            }
            Output::JoinPim { v6, ifindex } => self.pim[usize::from(*v6)].join(*ifindex),
            Output::AddMfc(m) => self.mrt[Self::fam(m.group)].add_mfc(m),
            Output::DelMfc { source, group, iif } => {
                self.mrt[Self::fam(*group)].del_mfc(*source, *group, *iif)
            }
            Output::SendMembership { ifindex, dst, data } => {
                self.mrt[Self::fam(*dst)].send(*ifindex, *dst, data)
            }
            Output::SendPim { ifindex, dst, data } => {
                self.pim[Self::fam(*dst)].send(*ifindex, *dst, data)
            }
            Output::SendPimFrom {
                source,
                ttl,
                dst,
                data,
            } => self.pim[Self::fam(*dst)].send_from(*source, *ttl, *dst, data),
            Output::ReadCounters { source, group } => {
                let counts = self.mrt[Self::fam(*group)].sg_count(*source, *group).ok();
                return Some(Input::Counters {
                    source: *source,
                    group: *group,
                    counts,
                });
            }
            Output::EnslaveRegister { v6 } => {
                let name = format!(
                    "{}{}",
                    if *v6 { "pim6reg" } else { "pimreg" },
                    self.table_id
                );
                set_master(ifindex(&name), ifindex(&self.vrf))
            }
            // Answered by the table task itself.
            Output::Lookup(_) => Ok(()),
        };
        if let Err(e) = r {
            // A send on a link going down, a VIF already gone: the engine's
            // next pass retries what still matters.
            debug!(output = ?o, error = %e, "kernel output failed");
        }
        None
    }
}
