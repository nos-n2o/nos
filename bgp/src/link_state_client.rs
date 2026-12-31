//! The BGP-LS feed (#2061): one task per `link-state-source` follows the
//! `SubscribeTopology` stream of its IGP daemon, turns the objects into NLRI
//! and attribute bytes (`link_state`) and hands them to the RIB
//! (`BgpRib::link_state_feed`).

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures::{SinkExt, StreamExt};
use nos_proto::topology::{LsAttrs, LsKey, TopologyUpdate};
use nos_proto::{
    BgpInstance, IpcCodec, IsisEvent, IsisRequest, LinkStateProtocol, OspfEvent, OspfRequest,
    Ospfv3Event, Ospfv3Request, Role, ServiceRef,
};
use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::codec::{FramedRead, FramedWrite};
use tracing::{debug, warn};

use crate::link_state::{encode_attribute, encode_nlri, Domain};
use crate::rib::FeedUpdate;
use crate::session::SessionManager;

/// Fixed reconnect delay, like every other reconnect loop here.
const RECONNECT_DELAY: Duration = Duration::from_secs(1);

/// Most bytes of one object, NLRI and attribute: an UPDATE of 4096 less its
/// header and the other path attributes (RFC 9552 section 5.3).
// ponytail: the same on a session with extended messages; a per-peer limit if
// an object of an IGP ever comes near it.
const MAX_OBJECT: usize = 3800;

/// Objects applied per RIB lock hold.
const APPLY_CHUNK: usize = 512;

/// One `link-state-source`, resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Source {
    pub name: String,
    pub protocol: LinkStateProtocol,
    pub igp_instance: String,
    pub domain: Domain,
}

impl Source {
    /// The sources of `own`.
    #[must_use]
    pub fn from_config(own: &BgpInstance) -> Vec<Self> {
        let sources = own.link_state_sources.iter();
        sources
            .map(|s| Self {
                name: s.name.clone(),
                protocol: s.protocol,
                igp_instance: s.igp_instance.clone(),
                domain: Domain {
                    asn: own.link_state_as.unwrap_or(own.asn),
                    instance_id: s.instance_id,
                },
            })
            .collect()
    }
}

/// Runs one task per configured source, following the configuration.
pub fn spawn(
    watchdog_socket: PathBuf,
    sessions: Arc<SessionManager>,
    mut shutdown: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut config = sessions.link_state_config();
        // Dropping the set aborts the tasks.
        let mut running: Vec<(Source, tokio::task::JoinSet<()>)> = Vec::new();
        while !*shutdown.borrow() {
            let want = config.borrow_and_update().clone();
            running.retain(|(s, _)| want.contains(s));
            for s in want {
                if running.iter().any(|(r, _)| *r == s) {
                    continue;
                }
                let mut set = tokio::task::JoinSet::new();
                set.spawn(follow(watchdog_socket.clone(), sessions.clone(), s.clone()));
                running.push((s, set));
            }
            tokio::select! {
                r = config.changed() => if r.is_err() { break },
                _ = shutdown.changed() => {}
            }
        }
    })
}

/// Follows one source for as long as it is configured.
async fn follow(watchdog_socket: PathBuf, sessions: Arc<SessionManager>, source: Source) {
    loop {
        connect(&watchdog_socket, &sessions, &source).await;
        tokio::time::sleep(RECONNECT_DELAY).await;
    }
}

/// One connection's lifetime.
async fn connect(watchdog_socket: &Path, sessions: &SessionManager, source: &Source) {
    let name = source.igp_instance.clone();
    let (service, role) = match source.protocol {
        LinkStateProtocol::Isis => (ServiceRef::IsisInstance(name), Role::Isisd),
        LinkStateProtocol::Ospf => (ServiceRef::OspfInstance(name), Role::Ospfd),
        LinkStateProtocol::Ospfv3 => (ServiceRef::Ospfv3Instance(name), Role::Ospfv3d),
    };
    let Some(socket) = nos_daemon::watchdog::resolve_once(watchdog_socket, &service).await else {
        debug!(source = %source.name, "link-state source: igp instance not resolvable yet");
        return;
    };
    let Ok(conn) = nos_pki::connect(&socket, role, &source.igp_instance).await else {
        return;
    };
    match source.protocol {
        LinkStateProtocol::Isis => {
            let request = IsisRequest::SubscribeTopology;
            stream(conn, sessions, source, request, |e| match e {
                IsisEvent::Topology(t) => Some(t),
                _ => None,
            })
            .await;
        }
        LinkStateProtocol::Ospf => {
            let request = OspfRequest::SubscribeTopology;
            stream(conn, sessions, source, request, |e| match e {
                OspfEvent::Topology(t) => Some(t),
                _ => None,
            })
            .await;
        }
        LinkStateProtocol::Ospfv3 => {
            let request = Ospfv3Request::SubscribeTopology;
            stream(conn, sessions, source, request, |e| match e {
                Ospfv3Event::Topology(t) => Some(t),
                _ => None,
            })
            .await;
        }
    }
}

/// Applies every event until the IGP daemon closes the stream.
async fn stream<Req: Serialize, Ev: DeserializeOwned>(
    conn: nos_pki::Stream,
    sessions: &SessionManager,
    source: &Source,
    request: Req,
    topology: impl Fn(Ev) -> Option<TopologyUpdate>,
) {
    let (r, w) = tokio::io::split(conn);
    let mut reader = FramedRead::new(r, IpcCodec::<Ev>::default());
    let mut writer = FramedWrite::new(w, IpcCodec::<Req>::default());
    if writer.send(request).await.is_err() {
        return;
    }
    while let Some(Ok(event)) = reader.next().await {
        let Some(update) = topology(event) else {
            warn!(source = %source.name, "link-state source: unexpected reply from the igp daemon");
            break;
        };
        for u in encode(source, &update) {
            sessions.link_state_feed(source, u).await;
        }
    }
    sessions.link_state_feed(source, FeedUpdate::Lost).await;
}

/// `update` in wire form, cut so that no step holds the RIB long. A part of a
/// `Full` is applied as it comes.
fn encode(source: &Source, update: &TopologyUpdate) -> Vec<FeedUpdate> {
    let nlri = |k: &LsKey| encode_nlri(k, &source.domain);
    let object = |(k, attrs): &(LsKey, LsAttrs)| {
        let (nlri, attribute) = (nlri(k), encode_attribute(attrs));
        let len = nlri.len() + attribute.len();
        if len > MAX_OBJECT {
            // Its older, smaller form must not stay either.
            warn!(source = %source.name, len, max = MAX_OBJECT, key = ?k, evt = "link-state-object-too-large", "link-state object too large for one update, not originated");
            return Err(nlri);
        }
        Ok((nlri, attribute))
    };
    let set = |objects: &[(LsKey, LsAttrs)]| {
        let mut out = Vec::new();
        for chunk in objects.chunks(APPLY_CHUNK) {
            let (ok, large): (Vec<_>, Vec<_>) = chunk.iter().map(object).partition(Result::is_ok);
            let large: Vec<Bytes> = large.into_iter().filter_map(Result::err).collect();
            if !large.is_empty() {
                out.push(FeedUpdate::Remove(large));
            }
            out.push(FeedUpdate::Set(ok.into_iter().flatten().collect()));
        }
        out
    };
    match update {
        TopologyUpdate::Full(objects) => {
            let mut out = set(objects);
            out.push(FeedUpdate::Full);
            out
        }
        TopologyUpdate::FullPart(objects) | TopologyUpdate::Set(objects) => set(objects),
        TopologyUpdate::Remove(keys) => keys
            .chunks(APPLY_CHUNK)
            .map(|c| FeedUpdate::Remove(c.iter().map(nlri).collect()))
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_proto::topology::{LsAttr, LsNode, LsProtocol};
    use nos_test_support::Reply;

    fn node(n: u8) -> LsKey {
        LsKey::Node {
            protocol: LsProtocol::IsisL2,
            node: LsNode {
                area: None,
                router: vec![0, 0, 0, 0, 0, n],
            },
        }
    }

    fn source(name: &str, protocol: LinkStateProtocol) -> Source {
        Source {
            name: name.into(),
            protocol,
            igp_instance: "x".into(),
            domain: Domain {
                asn: 1,
                instance_id: 0,
            },
        }
    }

    #[test]
    fn a_large_message_is_cut_and_a_large_object_is_left_out() {
        let s = source("s", LinkStateProtocol::Isis);
        let many = vec![(node(1), vec![]); APPLY_CHUNK + 1];
        let out = encode(&s, &TopologyUpdate::Full(many.clone()));
        assert!(
            matches!(&out[..], [FeedUpdate::Set(a), FeedUpdate::Set(b), FeedUpdate::Full]
            if a.len() == APPLY_CHUNK && b.len() == 1)
        );
        assert_eq!(
            encode(&s, &TopologyUpdate::Full(vec![])),
            [FeedUpdate::Full]
        );
        assert_eq!(encode(&s, &TopologyUpdate::FullPart(many)).len(), 2);
        let large = vec![LsAttr::RouteTag(vec![1; 1000])];
        let nlri = |n| encode_nlri(&node(n), &s.domain);
        assert_eq!(
            encode(
                &s,
                &TopologyUpdate::Set(vec![(node(1), large), (node(2), vec![])])
            ),
            [
                FeedUpdate::Remove(vec![nlri(1)]),
                FeedUpdate::Set(vec![(nlri(2), Bytes::new())])
            ]
        );
        assert_eq!(
            encode(&s, &TopologyUpdate::Remove(vec![node(3)])),
            [FeedUpdate::Remove(vec![nlri(3)])]
        );
    }

    /// One source per IGP, each daemon streams one node and stays; then the
    /// daemon goes, comes back, and the source is removed.
    #[tokio::test]
    async fn every_source_follows_its_daemon() {
        fn hold<T: Send + 'static>(e: T) -> Reply<T> {
            Reply::Stream(vec![e], futures::stream::pending().boxed())
        }
        let full = |n| TopologyUpdate::Full(vec![(node(n), vec![])]);
        let dir = tempfile::tempdir().unwrap();
        let path = |n: &str| dir.path().join(n);
        let isis = nos_test_support::serve(&path("i"), "isisd", "x", move |_: &IsisRequest| {
            hold(IsisEvent::Topology(full(1)))
        });
        let ospf = nos_test_support::serve(&path("o"), "ospfd", "x", move |_: &OspfRequest| {
            hold(OspfEvent::Topology(full(2)))
        });
        let v3 = nos_test_support::serve(&path("3"), "ospfv3d", "x", move |_: &Ospfv3Request| {
            hold(Ospfv3Event::Topology(full(3)))
        });
        let wd = nos_test_support::FakeWatchdog::new(&path("wd"));
        wd.set(ServiceRef::IsisInstance("x".into()), isis.path.clone());
        wd.set(ServiceRef::OspfInstance("x".into()), ospf.path.clone());
        wd.set(ServiceRef::Ospfv3Instance("x".into()), v3.path.clone());

        let sessions = SessionManager::new("r1".into());
        let (stop, shutdown) = watch::channel(false);
        let task = spawn(wd.path().to_path_buf(), sessions.clone(), shutdown);
        let sources = [
            source("a", LinkStateProtocol::Isis),
            source("b", LinkStateProtocol::Ospf),
            source("c", LinkStateProtocol::Ospfv3),
        ];
        sessions.set_link_state_sources(sources.to_vec()).await;
        let rib = sessions.rib();
        let until = async |what: &str, ok: &dyn Fn(&[nos_proto::LinkStateSourceStatus]) -> bool| {
            for _ in 0..500 {
                if ok(&rib.lock().await.link_state_sources()) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            panic!("never {what}: {:?}", rib.lock().await.link_state_sources());
        };
        until("connected", &|s| {
            s.len() == 3 && s.iter().all(|s| s.connected && s.objects == 1)
        })
        .await;
        assert_eq!(rib.lock().await.link_state_keys(None).len(), 3);

        wd.remove(&ServiceRef::IsisInstance("x".into()));
        isis.close_connections();
        until("lost", &|s| !s[0].connected && s[0].stale == 1).await;
        wd.set(ServiceRef::IsisInstance("x".into()), isis.path.clone());
        until("back", &|s| s[0].connected && s[0].stale == 0).await;

        sessions.set_link_state_sources(sources[1..].to_vec()).await;
        until("removed", &|s| s.len() == 2).await;
        assert_eq!(rib.lock().await.link_state_keys(None).len(), 2);
        stop.send(true).unwrap();
        task.await.unwrap();
    }
}
