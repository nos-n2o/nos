use super::*;
use tokio::net::TcpListener;

fn vrp(prefix: &str, max_len: u8, asn: u32) -> Vrp {
    Vrp {
        prefix: prefix.parse().unwrap(),
        max_len,
        asn,
    }
}

fn roundtrip(version: u8, pdu: Pdu) -> Frame {
    let mut codec = RtrCodec { version };
    let mut buf = BytesMut::new();
    codec.encode(pdu, &mut buf).unwrap();
    let frame = codec.decode(&mut buf).unwrap().unwrap();
    assert_eq!(buf.len(), 0);
    frame
}

#[test]
fn pdus_roundtrip() {
    for pdu in [
        Pdu::SerialNotify {
            session: 7,
            serial: 9,
        },
        Pdu::SerialQuery {
            session: 7,
            serial: 9,
        },
        Pdu::ResetQuery,
        Pdu::CacheResponse { session: 7 },
        Pdu::Prefix {
            announce: true,
            vrp: vrp("10.0.0.0/8", 24, 65001),
        },
        Pdu::Prefix {
            announce: false,
            vrp: vrp("2001:db8::/32", 48, 65001),
        },
        Pdu::EndOfData {
            session: 7,
            serial: 9,
            intervals: Some(Intervals::default()),
        },
        Pdu::CacheReset,
        Pdu::ErrorReport {
            code: ERR_NO_DATA,
            pdu: Bytes::from_static(&[1, 2, 0, 0, 0, 0, 0, 8]),
            text: "no data".into(),
        },
    ] {
        assert_eq!(roundtrip(1, pdu.clone()), Frame { version: 1, pdu });
    }
    // Version 0 End of Data carries no intervals.
    assert_eq!(
        roundtrip(
            0,
            Pdu::EndOfData {
                session: 1,
                serial: 2,
                intervals: Some(Intervals::default())
            }
        )
        .pdu,
        Pdu::EndOfData {
            session: 1,
            serial: 2,
            intervals: None
        }
    );
}

fn dec(bytes: &[u8]) -> (io::Result<Option<Frame>>, usize) {
    let mut b = BytesMut::from(bytes);
    let r = RtrCodec { version: 1 }.decode(&mut b);
    (r, b.len())
}

#[test]
fn header_boundary_lengths() {
    // 8 bytes with length 8: a complete Reset Query.
    let rq = [1, RESET_QUERY, 0, 0, 0, 0, 0, 8];
    let (r, left) = dec(&rq);
    assert_eq!(r.unwrap().unwrap().pdu, Pdu::ResetQuery);
    assert_eq!(left, 0);
    // 7 bytes: header incomplete, nothing consumed.
    let (r, left) = dec(&rq[..7]);
    assert!(r.unwrap().is_none());
    assert_eq!(left, 7);
    // Length 7 (below header) and MAX_PDU + 1 are corrupt.
    assert!(dec(&[1, 2, 0, 0, 0, 0, 0, 7]).0.is_err());
    let over = u32::try_from(MAX_PDU + 1).unwrap().to_be_bytes();
    assert!(dec(&[1, 2, 0, 0, over[0], over[1], over[2], over[3]])
        .0
        .is_err());
    // Length MAX_PDU is accepted: it waits for the rest.
    let max = u32::try_from(MAX_PDU).unwrap().to_be_bytes();
    let (r, _) = dec(&[1, 2, 0, 0, max[0], max[1], max[2], max[3]]);
    assert!(r.unwrap().is_none());
}

#[test]
fn one_byte_short_waits_and_exact_decodes() {
    let sn = [1, SERIAL_NOTIFY, 0, 7, 0, 0, 0, 12, 0, 0, 0, 9];
    let (r, left) = dec(&sn[..11]);
    assert!(r.unwrap().is_none());
    assert_eq!(left, 11);
    assert_eq!(
        dec(&sn).0.unwrap().unwrap().pdu,
        Pdu::SerialNotify {
            session: 7,
            serial: 9
        }
    );
    // Declared length 8 but a type needing a body: truncated, not a panic.
    assert!(dec(&[1, SERIAL_NOTIFY, 0, 7, 0, 0, 0, 8]).0.is_err());
}

fn prefix_pdu(ty: u8, plen: u8, max_len: u8) -> Vec<u8> {
    let alen = if ty == IPV4_PREFIX { 4 } else { 16 };
    let mut v = vec![1, ty, 0, 0, 0, 0, 0, u8::try_from(16 + alen).unwrap()];
    v.extend([1, plen, max_len, 0]);
    v.extend(vec![0; alen]);
    v.extend([0, 0, 0xfd, 0xe9]);
    v
}

#[test]
fn prefix_max_len_bounds() {
    for (ty, plen, top) in [(IPV4_PREFIX, 24u8, 32u8), (IPV6_PREFIX, 48, 128)] {
        assert!(dec(&prefix_pdu(ty, plen, plen)).0.unwrap().is_some());
        assert!(dec(&prefix_pdu(ty, plen, top)).0.unwrap().is_some());
        assert!(dec(&prefix_pdu(ty, plen, plen - 1)).0.is_err());
        assert!(dec(&prefix_pdu(ty, plen, top + 1)).0.is_err());
    }
}

#[test]
fn wire_layout_and_bad_input() {
    let mut buf = BytesMut::new();
    RtrCodec { version: 1 }
        .encode(
            Pdu::Prefix {
                announce: true,
                vrp: vrp("192.0.2.0/24", 24, 65010),
            },
            &mut buf,
        )
        .unwrap();
    assert_eq!(
        &buf[..],
        &[1, 4, 0, 0, 0, 0, 0, 20, 1, 24, 24, 0, 192, 0, 2, 0, 0, 0, 0xfd, 0xf2]
    );
    let mut codec = RtrCodec { version: 1 };
    // Partial frame: wait for more.
    let mut partial = BytesMut::from(&buf[..10]);
    assert_eq!(codec.decode(&mut partial).unwrap(), None);
    // max length shorter than the prefix.
    let mut bad = buf.clone();
    bad[10] = 16;
    assert!(codec.decode(&mut bad).is_err());
    let mut bad = BytesMut::from(&[1u8, 4, 0, 0, 0, 0, 0, 4][..]);
    assert!(codec.decode(&mut bad).is_err(), "length below the header");
    let mut bad = BytesMut::from(&[1u8, 99, 0, 0, 0, 0, 0, 8][..]);
    assert!(codec.decode(&mut bad).is_err(), "unknown type");
}

/// A scripted cache: answers one connection with the given PDUs per
/// received query, in order.
async fn fake_cache(
    listener: TcpListener,
    version: u8,
    script: Vec<(Option<Pdu>, Vec<Pdu>)>,
) -> TcpStream {
    let (stream, _) = listener.accept().await.unwrap();
    let (r, w) = stream.into_split();
    let mut reader = FramedRead::new(r, RtrCodec { version });
    let mut writer = FramedWrite::new(w, RtrCodec { version });
    for (expect, replies) in script {
        if let Some(expect) = expect {
            let got = reader.next().await.unwrap().unwrap();
            assert_eq!(got.pdu, expect);
        }
        for p in replies {
            writer.send(p).await.unwrap();
        }
    }
    reader.into_inner().reunite(writer.into_inner()).unwrap()
}

fn cache(addr: SocketAddr, preference: u8) -> RpkiCache {
    RpkiCache {
        address: addr.ip(),
        port: addr.port(),
        preference,
        auth: None,
    }
}

async fn wait_len(rx: &mut watch::Receiver<Arc<VrpTable>>, len: usize) -> Arc<VrpTable> {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let t = rx.borrow_and_update().clone();
            if t.len() == len {
                return t;
            }
            rx.changed().await.unwrap();
        }
    })
    .await
    .expect("vrp table never reached the expected size")
}

#[allow(clippy::unnecessary_wraps)] // reads as the field it fills
fn intervals(expire: u32) -> Option<Intervals> {
    Some(Intervals {
        refresh: 3600,
        retry: 1,
        expire,
    })
}

#[tokio::test]
async fn reset_serial_and_cache_reset() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let a = vrp("10.0.0.0/16", 24, 65001);
    let b = vrp("2001:db8::/32", 48, 65002);
    let server = tokio::spawn(fake_cache(
        listener,
        1,
        vec![
            (
                Some(Pdu::ResetQuery),
                vec![
                    Pdu::CacheResponse { session: 5 },
                    Pdu::Prefix {
                        announce: true,
                        vrp: a,
                    },
                    Pdu::Prefix {
                        announce: true,
                        vrp: b,
                    },
                    Pdu::EndOfData {
                        session: 5,
                        serial: 1,
                        intervals: intervals(7200),
                    },
                    Pdu::SerialNotify {
                        session: 5,
                        serial: 2,
                    },
                ],
            ),
            (
                Some(Pdu::SerialQuery {
                    session: 5,
                    serial: 1,
                }),
                vec![
                    Pdu::CacheResponse { session: 5 },
                    Pdu::Prefix {
                        announce: false,
                        vrp: a,
                    },
                    Pdu::EndOfData {
                        session: 5,
                        serial: 2,
                        intervals: intervals(7200),
                    },
                    Pdu::CacheReset,
                ],
            ),
            (
                Some(Pdu::ResetQuery),
                vec![
                    Pdu::CacheResponse { session: 5 },
                    Pdu::EndOfData {
                        session: 5,
                        serial: 3,
                        intervals: intervals(7200),
                    },
                ],
            ),
        ],
    ));
    let (tx, mut rx) = watch::channel(Arc::new(VrpTable::default()));
    let status = super::super::new_status(&[cache(addr, 0)]);
    let client = tokio::spawn(run(
        vec![cache(addr, 0)],
        HashMap::new(),
        None,
        status.clone(),
        tx,
    ));
    let t = wait_len(&mut rx, 2).await;
    assert_eq!(
        t.validate("10.0.1.0/24".parse().unwrap(), Some(65001)),
        nos_rpl::ValidationState::Valid
    );
    let t = wait_len(&mut rx, 1).await;
    assert_eq!(
        t.validate("10.0.1.0/24".parse().unwrap(), Some(65001)),
        nos_rpl::ValidationState::NotFound,
        "serial update withdrew it"
    );
    wait_len(&mut rx, 0).await;
    let _stream = server.await.unwrap();
    let s = status.lock().unwrap()[0].clone();
    assert_eq!(
        (s.state, s.active, s.serial, s.session_id, s.version),
        (
            RpkiSessionState::Established,
            true,
            Some(3),
            Some(5),
            Some(1)
        )
    );
    client.abort();
}

#[tokio::test]
async fn downgrades_to_version_0() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        // First connection: a v0-only cache refuses v1.
        let (stream, _) = listener.accept().await.unwrap();
        let mut framed = tokio_util::codec::Framed::new(stream, RtrCodec { version: 0 });
        assert_eq!(framed.next().await.unwrap().unwrap().version, 1);
        framed
            .send(Pdu::ErrorReport {
                code: 4,
                pdu: Bytes::new(),
                text: "unsupported version".into(),
            })
            .await
            .unwrap();
        drop(framed);
        fake_cache(
            listener,
            0,
            vec![(
                Some(Pdu::ResetQuery),
                vec![
                    Pdu::CacheResponse { session: 1 },
                    Pdu::Prefix {
                        announce: true,
                        vrp: vrp("10.0.0.0/8", 8, 1),
                    },
                    Pdu::EndOfData {
                        session: 1,
                        serial: 1,
                        intervals: None,
                    },
                ],
            )],
        )
        .await
    });
    let (tx, mut rx) = watch::channel(Arc::new(VrpTable::default()));
    let status = super::super::new_status(&[cache(addr, 0)]);
    let client = tokio::spawn(run(
        vec![cache(addr, 0)],
        HashMap::new(),
        None,
        status.clone(),
        tx,
    ));
    wait_len(&mut rx, 1).await;
    let _stream = server.await.unwrap();
    assert_eq!(status.lock().unwrap()[0].version, Some(0));
    client.abort();
}

#[tokio::test]
async fn fails_over_and_expires() {
    // The preferred cache refuses connections (nothing listens there).
    let dead = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead.local_addr().unwrap();
    drop(dead);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(fake_cache(
        listener,
        1,
        vec![(
            Some(Pdu::ResetQuery),
            vec![
                Pdu::CacheResponse { session: 1 },
                Pdu::Prefix {
                    announce: true,
                    vrp: vrp("10.0.0.0/8", 8, 1),
                },
                Pdu::EndOfData {
                    session: 1,
                    serial: 1,
                    intervals: intervals(1),
                },
            ],
        )],
    ));
    let caches = super::super::sorted(vec![cache(addr, 2), cache(dead_addr, 1)]);
    assert_eq!(caches[0].port, dead_addr.port(), "preference order");
    let (tx, mut rx) = watch::channel(Arc::new(VrpTable::default()));
    let status = super::super::new_status(&caches);
    let client = tokio::spawn(run(caches, HashMap::new(), None, status.clone(), tx));
    wait_len(&mut rx, 1).await;
    assert!(status.lock().unwrap()[1].active);
    // The cache goes silent (the stream is kept open, nothing more is
    // sent): after the 1s expire the VRPs are dropped.
    let _stream = server.await.unwrap();
    wait_len(&mut rx, 0).await;
    assert!(!status.lock().unwrap()[1].active);
    client.abort();
}
