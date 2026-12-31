//! The server side of `SubscribeTopology` (#2061), the same in the three IGP
//! daemons: the daemon publishes a whole [`TopologyMap`] after an SPF run, each
//! subscribed `nos-bgpd` gets it as a `Full` and then only what changed.

use std::sync::Arc;

use futures::StreamExt;
use nos_pki::Stream;
use nos_proto::chunk::send_all;
use nos_proto::topology::{diff_frames, full_frames, TopologyMap, TopologyUpdate};
use nos_proto::IpcCodec;
use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::io::{ReadHalf, WriteHalf};
use tokio::sync::watch;
use tokio_util::codec::{FramedRead, FramedWrite};

/// The last topology published, `None` while nobody listens or before the
/// first SPF run.
#[derive(Debug, Clone)]
pub struct TopologyFeed(watch::Sender<Option<Arc<TopologyMap>>>);

impl Default for TopologyFeed {
    fn default() -> Self {
        Self(watch::channel(None).0)
    }
}

impl TopologyFeed {
    /// Somebody listens: the daemon builds the map after each SPF run. When
    /// nobody does, the old map is forgotten: the next subscriber must not get
    /// it as its `Full`.
    #[must_use]
    pub fn wanted(&self) -> bool {
        if self.0.receiver_count() > 0 {
            return true;
        }
        self.0.send_if_modified(|m| m.take().is_some());
        false
    }

    /// A subscriber waits for its first map: build one now, without waiting
    /// for the next SPF run.
    #[must_use]
    pub fn starved(&self) -> bool {
        self.wanted() && self.0.borrow().is_none()
    }

    /// Hands a map to the subscribers; an equal one wakes nobody.
    pub fn publish(&self, map: TopologyMap) {
        self.0.send_if_modified(|cur| {
            let changed = cur.as_deref() != Some(&map);
            if changed {
                *cur = Some(Arc::new(map));
            }
            changed
        });
    }

    /// A reader of the maps; while it lives the feed is `wanted`.
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<Option<Arc<TopologyMap>>> {
        self.0.subscribe()
    }

    /// The last map published.
    #[must_use]
    pub fn current(&self) -> Option<Arc<TopologyMap>> {
        self.0.borrow().clone()
    }

    /// Serves one subscriber until it hangs up or a write fails. `wrap` makes
    /// the daemon's own event of an update.
    pub async fn serve<Req, Ev>(
        &self,
        reader: &mut FramedRead<ReadHalf<Stream>, IpcCodec<Req>>,
        writer: &mut FramedWrite<WriteHalf<Stream>, IpcCodec<Ev>>,
        wrap: impl Fn(TopologyUpdate) -> Ev,
    ) where
        Req: DeserializeOwned,
        Ev: Serialize,
    {
        let mut rx = self.subscribe();
        let mut sent: Option<Arc<TopologyMap>> = None;
        loop {
            let now = rx.borrow_and_update().clone();
            if let Some(now) = now {
                let frames = match &sent {
                    None => full_frames(&now),
                    Some(old) => diff_frames(old, &now),
                };
                if !send_all(writer, frames.into_iter().map(&wrap)).await {
                    return;
                }
                sent = Some(now);
            }
            tokio::select! {
                r = rx.changed() => if r.is_err() { return },
                // The client never writes again: this is a hang-up.
                _ = reader.next() => return,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use futures::SinkExt;
    use nos_pki::PeerId;
    use nos_proto::topology::{LsAttr, LsKey, LsNode, LsProtocol};

    use super::*;

    fn map(metric: u32) -> TopologyMap {
        let router = vec![1, 1, 1, 1];
        let node = LsNode { area: None, router };
        let protocol = LsProtocol::Ospfv2;
        let key = LsKey::Node { protocol, node };
        [(key, vec![LsAttr::TeMetric(metric)])].into()
    }

    #[tokio::test]
    async fn a_subscriber_gets_a_full_then_the_changes_and_no_stale_map() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("igp.sock");
        let pki = nos_pki::testing::shared();
        let listener = pki.identity("isisd", "i").listen(&path).unwrap();
        let feed = TopologyFeed::default();
        assert!(!feed.wanted() && !feed.starved());
        // Published while nobody listens, then forgotten.
        feed.publish(map(1));
        assert!(!feed.wanted());
        assert_eq!(feed.current(), None);

        let server = tokio::spawn({
            let feed = feed.clone();
            async move {
                let (stream, ..) = listener
                    .accept_resilient()
                    .await
                    .handshake_as(nos_proto::Role::parse)
                    .await
                    .unwrap();
                let (r, w) = tokio::io::split(stream);
                let mut r = FramedRead::new(r, IpcCodec::<u8>::default());
                let mut w = FramedWrite::new(w, IpcCodec::<TopologyUpdate>::default());
                r.next().await.unwrap().unwrap();
                feed.serve(&mut r, &mut w, |u| u).await;
            }
        });
        let id = pki.identity("bgpd", "b");
        let conn = id.connect(&path, &PeerId::new("isisd", "i")).await.unwrap();
        let (r, w) = tokio::io::split(conn);
        let mut r = FramedRead::new(r, IpcCodec::<TopologyUpdate>::default());
        let mut w = FramedWrite::new(w, IpcCodec::<u8>::default());
        w.send(0).await.unwrap();
        while !feed.starved() {
            tokio::task::yield_now().await;
        }
        feed.publish(map(1));
        assert!(!feed.starved());
        let one = map(1).into_iter().collect();
        assert_eq!(r.next().await.unwrap().unwrap(), TopologyUpdate::Full(one));
        feed.publish(map(1)); // equal: silent
        feed.publish(map(2));
        let two = map(2).into_iter().collect();
        assert_eq!(r.next().await.unwrap().unwrap(), TopologyUpdate::Set(two));
        feed.publish(TopologyMap::new());
        let gone = map(2).into_keys().collect();
        assert_eq!(
            r.next().await.unwrap().unwrap(),
            TopologyUpdate::Remove(gone)
        );
        // The hang-up ends the server, and nobody listens any more.
        drop((r, w));
        server.await.unwrap();
        assert!(!feed.wanted());
    }
}
