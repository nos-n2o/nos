//! EVPN OISM (RFC 9625, #1834): this domain's link to `nos-mrouted`, only
//! while the domain is in an OISM IP-VRF (`Fdb::subscribe_oism`).
//!
//! One connection carries the fire-and-forget pushes (`PushInterest`: the
//! remote interest to route out of our SVI; `SetGatewayDr`: the PEG DR
//! role), re-sent in full on every (re)connect. The SBD also subscribes to
//! the table's IGMP/MLD membership (and, with `peg`, to the PEG `(S,G)`s):
//! together they are the tenant flows it originates SBD-SMETs for.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use futures::{SinkExt, StreamExt};
use nos_proto::mroute::{MroutedEvent, MroutedRequest};
use nos_proto::{IpcCodec, Role, ServiceRef};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::codec::{FramedRead, FramedWrite};
use tracing::{debug, info};

use crate::fdb::Fdb;
use crate::oism::{tenant_groups, OismOut};
use nos_daemon::watchdog::resolve_once;

const RETRY_DELAY: Duration = Duration::from_secs(1);

type Reader = FramedRead<tokio::io::ReadHalf<nos_pki::Stream>, IpcCodec<MroutedEvent>>;
type Writer = FramedWrite<tokio::io::WriteHalf<nos_pki::Stream>, IpcCodec<MroutedRequest>>;

pub fn spawn(
    watchdog_socket: PathBuf,
    domain: String,
    fdb: Arc<Fdb>,
    shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(run(watchdog_socket, domain, fdb, shutdown))
}

async fn run(
    watchdog: PathBuf,
    domain: String,
    fdb: Arc<Fdb>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut rx = fdb.subscribe_oism();
    while !*shutdown.borrow() {
        if rx.borrow_and_update().table.is_none() {
            tokio::select! {
                changed = rx.changed() => if changed.is_err() { return },
                _ = shutdown.changed() => {}
            }
            continue;
        }
        if let Err(e) = session(&watchdog, &domain, &fdb, &mut rx, &mut shutdown).await {
            debug!(domain = %domain, error = %e, "nos-mrouted session ended, retrying");
            tokio::select! {
                () = tokio::time::sleep(RETRY_DELAY) => {}
                _ = shutdown.changed() => {}
            }
        }
    }
}

async fn connect(socket: &Path) -> anyhow::Result<(Reader, Writer)> {
    let s = nos_pki::connect(socket, Role::Mrouted, "").await?;
    let (r, w) = tokio::io::split(s);
    Ok((
        FramedRead::new(r, IpcCodec::default()),
        FramedWrite::new(w, IpcCodec::default()),
    ))
}

/// A subscription's reader, or one that never yields.
async fn next(r: &mut Option<Reader>) -> Option<Result<MroutedEvent, std::io::Error>> {
    match r {
        Some(r) => r.next().await,
        None => std::future::pending().await,
    }
}

/// The requests that bring `nos-mrouted` from `sent` to `now` (`sent`
/// `None`: a fresh connection, everything is sent).
#[must_use]
pub fn pushes(domain: &str, sent: Option<&OismOut>, now: &OismOut) -> Vec<MroutedRequest> {
    let Some(table) = &now.table else {
        return Vec::new();
    };
    let mut v = Vec::new();
    if sent.is_none_or(|s| s.interest != now.interest) {
        v.push(MroutedRequest::PushInterest {
            table: table.clone(),
            domain: domain.to_string(),
            interest: now.interest.clone(),
        });
    }
    if sent.is_none_or(|s| s.relay_sources != now.relay_sources) {
        v.push(MroutedRequest::PushRelaySources {
            table: table.clone(),
            domain: domain.to_string(),
            sources: now.relay_sources.clone(),
        });
    }
    if let Some(dr) = now.gateway_dr
        && sent.is_none_or(|s| s.gateway_dr != now.gateway_dr)
    {
        v.push(MroutedRequest::SetGatewayDr {
            table: table.clone(),
            domain: domain.to_string(),
            dr,
        });
    }
    v
}

async fn session(
    watchdog: &Path,
    domain: &str,
    fdb: &Fdb,
    rx: &mut watch::Receiver<OismOut>,
    shutdown: &mut watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let socket = resolve_once(watchdog, &ServiceRef::Mrouted)
        .await
        .ok_or_else(|| anyhow::anyhow!("nos-mrouted not resolved"))?;
    let first = rx.borrow_and_update().clone();
    let (mut push_r, mut push_w) = connect(&socket).await?;
    let mut members = None;
    let mut sgs = None;
    if first.sbd_bridge.is_some() {
        let (r, mut w) = connect(&socket).await?;
        w.send(MroutedRequest::SubscribeMembership).await?;
        members = Some(r);
        // PEG and section 7 alike: PIM joins for EVPN sources.
        {
            let (r, mut w) = connect(&socket).await?;
            w.send(MroutedRequest::SubscribeSgInterest).await?;
            sgs = Some(r);
        }
    }
    info!(domain = %domain, table = ?first.table, sbd = first.sbd_bridge.is_some(), "oism connected to nos-mrouted");
    let (mut m_last, mut sg_last) = (Vec::new(), Vec::new());
    let mut sent: Option<OismOut> = None;
    loop {
        let now = rx.borrow_and_update().clone();
        if (&now.table, &now.sbd_bridge, now.peg) != (&first.table, &first.sbd_bridge, first.peg) {
            fdb.set_tenant(std::collections::BTreeSet::default()).await;
            return Ok(());
        }
        for req in pushes(domain, sent.as_ref(), &now) {
            push_w.send(req).await?;
        }
        if sent
            .as_ref()
            .is_none_or(|s| s.gateway_dr != now.gateway_dr || s.ipmg_df != now.ipmg_df)
        {
            info!(domain = %domain, peg_dr = ?now.gateway_dr, ipmg_df = ?now.ipmg_df, evt = "oism-roles", "oism roles");
        }
        sent = Some(now.clone());
        let mut tenant_changed = false;
        tokio::select! {
            changed = rx.changed() => if changed.is_err() { return Ok(()) },
            _ = push_r.next() => anyhow::bail!("nos-mrouted closed the push connection"),
            ev = next(&mut members) => match ev {
                Some(Ok(MroutedEvent::Membership(v))) => { m_last = v; tenant_changed = true; }
                _ => anyhow::bail!("membership subscription ended"),
            },
            ev = next(&mut sgs) => match ev {
                Some(Ok(MroutedEvent::SgInterest(v))) => { sg_last = v; tenant_changed = true; }
                _ => anyhow::bail!("sg interest subscription ended"),
            },
            _ = shutdown.changed() => return Ok(()),
        }
        if tenant_changed && let (Some(t), Some(b)) = (&now.table, &now.sbd_bridge) {
            fdb.set_tenant(tenant_groups(t, b, &m_last, &sg_last)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_proto::mroute::InterestEntry;

    #[test]
    fn pushes_send_everything_once_then_only_changes() {
        let mut now = OismOut {
            table: Some("t1".into()),
            interest: vec![InterestEntry {
                source: None,
                group: "239.1.1.1".parse().unwrap(),
            }],
            gateway_dr: Some(true),
            ..OismOut::default()
        };
        assert_eq!(pushes("bd", None, &now).len(), 3);
        assert!(pushes("bd", Some(&now.clone()), &now).is_empty());
        let old = now.clone();
        now.gateway_dr = Some(false);
        assert!(matches!(
            pushes("bd", Some(&old), &now)[..],
            [MroutedRequest::SetGatewayDr { dr: false, .. }]
        ));
        let old = now.clone();
        now.relay_sources = vec!["10.1.0.9".parse().unwrap()];
        assert!(matches!(
            pushes("bd", Some(&old), &now)[..],
            [MroutedRequest::PushRelaySources { ref sources, .. }] if sources.len() == 1
        ));
        let old = now.clone();
        now.interest.clear();
        now.gateway_dr = None;
        assert!(matches!(
            pushes("bd", Some(&old), &now)[..],
            [MroutedRequest::PushInterest { ref interest, .. }] if interest.is_empty()
        ));
        assert!(pushes("bd", None, &OismOut::default()).is_empty());
    }
}
