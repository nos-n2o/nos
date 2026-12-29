use super::*;
use tokio::net::TcpListener;
use tokio_util::codec::Framed;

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

fn dec(bytes: &[u8]) -> (Result<Option<Frame>, RtrError>, usize) {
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
    assert!(codec.decode(&mut partial).unwrap().is_none());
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
        port: Some(addr.port()),
        preference,
        auth: None,
        tls: None,
    }
}

async fn wait_len(rx: &mut watch::Receiver<RpkiData>, len: usize) -> Arc<VrpTable> {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let t = rx.borrow_and_update().vrps.clone();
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
        refresh: expire / 2,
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
        2,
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
    let (tx, mut rx) = watch::channel(RpkiData::default());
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
            Some(2)
        )
    );
    client.abort();
}

/// The next connection's stream, and the version of the query on it.
async fn queried(listener: &TcpListener) -> (Framed<TcpStream, RtrCodec>, u8) {
    let (stream, _) = tokio::time::timeout(Duration::from_secs(10), listener.accept())
        .await
        .expect("no connection")
        .unwrap();
    let mut f = Framed::new(stream, RtrCodec { version: 2 });
    let q = f.next().await.unwrap().unwrap();
    assert_eq!(q.pdu, Pdu::ResetQuery);
    f.codec_mut().version = q.version;
    (f, q.version)
}

/// Answers the query with one VRP and, in version 2, one ASPA record.
async fn answer(f: &mut Framed<TcpStream, RtrCodec>) {
    f.feed(Pdu::CacheResponse { session: 1 }).await.unwrap();
    f.feed(Pdu::Prefix {
        announce: true,
        vrp: vrp("10.0.0.0/8", 8, 1),
    })
    .await
    .unwrap();
    if f.codec().version >= 2 {
        f.feed(aspa(true, 65010, &[65001])).await.unwrap();
    }
    f.send(Pdu::EndOfData {
        session: 1,
        serial: 1,
        intervals: intervals(7200),
    })
    .await
    .unwrap();
}

fn aspa(announce: bool, customer: u32, providers: &[u32]) -> Pdu {
    Pdu::Aspa {
        announce,
        customer,
        providers: providers.into(),
    }
}

/// A client of one cache at `addr`; aborted when the guard drops.
struct Running {
    rx: watch::Receiver<RpkiData>,
    status: SharedStatus,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn start(cache: RpkiCache) -> Running {
    let (tx, rx) = watch::channel(RpkiData::default());
    let status = super::super::new_status(std::slice::from_ref(&cache));
    let task = tokio::spawn(run(vec![cache], HashMap::new(), None, status.clone(), tx));
    Running { rx, status, task }
}

async fn local() -> (TcpListener, SocketAddr) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    (l, a)
}

/// `StayRTR` v0.6.4 answers a version 2 query with code 4 in a version 0 header,
/// although it speaks version 1: the next try is 1, not 0.
#[tokio::test]
async fn the_answer_of_stayrtr_ends_at_version_1() {
    let (l, addr) = local().await;
    let mut c = start(cache(addr, 0));
    let (mut f, v) = queried(&l).await;
    assert_eq!(v, 2);
    f.codec_mut().version = 0;
    f.send(Pdu::ErrorReport {
        code: ERR_UNSUPPORTED_VERSION,
        pdu: Bytes::new(),
        text: "unsupported version".into(),
    })
    .await
    .unwrap();
    let (mut f, v) = queried(&l).await;
    assert_eq!(v, 1);
    answer(&mut f).await;
    wait_len(&mut c.rx, 1).await;
    assert_eq!(c.status.lock().unwrap()[0].version, Some(1));
}

/// Older caches close with no report: one version down each time, to 0.
#[tokio::test]
async fn a_close_with_no_answer_goes_down_one_version_at_a_time() {
    let (l, addr) = local().await;
    let mut c = start(cache(addr, 0));
    for want in [2, 1] {
        let (f, v) = queried(&l).await;
        assert_eq!(v, want);
        drop(f);
    }
    let (mut f, v) = queried(&l).await;
    assert_eq!(v, 0);
    answer(&mut f).await;
    wait_len(&mut c.rx, 1).await;
    assert_eq!(c.status.lock().unwrap()[0].version, Some(0));
}

/// A cache that answered version 2 before and now closes only restarted.
#[tokio::test]
async fn no_downgrade_once_the_cache_answered_version_2() {
    let (l, addr) = local().await;
    let mut c = start(cache(addr, 0));
    let (mut f, _) = queried(&l).await;
    answer(&mut f).await;
    wait_len(&mut c.rx, 1).await;
    drop(f);
    for _ in 0..2 {
        // Closed unanswered: again version 2, after the retry interval.
        let (_, v) = queried(&l).await;
        assert_eq!(v, 2);
    }
    assert_eq!(c.rx.borrow().aspas.len(), 1, "the data is still held");
}

/// 8210bis §7: whatever its version, it is not an answer.
#[tokio::test]
async fn a_serial_notify_before_the_answer_is_ignored() {
    let (l, addr) = local().await;
    let mut c = start(cache(addr, 0));
    let (mut f, _) = queried(&l).await;
    f.codec_mut().version = 0;
    f.send(Pdu::SerialNotify {
        session: 9,
        serial: 9,
    })
    .await
    .unwrap();
    f.codec_mut().version = 2;
    answer(&mut f).await;
    wait_len(&mut c.rx, 1).await;
    assert_eq!(c.rx.borrow().aspas.len(), 1);
    assert_eq!(c.status.lock().unwrap()[0].version, Some(2));
}

/// Both tables change in one step, and a refused provider list costs the
/// cache its data in version 2.
#[tokio::test]
async fn aspa_updates_and_a_fatal_error_flushes() {
    let (l, addr) = local().await;
    let mut c = start(cache(addr, 0));
    let (mut f, _) = queried(&l).await;
    answer(&mut f).await;
    wait_len(&mut c.rx, 1).await;
    let summary = super::super::summaries(&c.status).remove(0);
    assert_eq!((summary.aspa_count, summary.transport.as_str()), (1, "tcp"));
    f.send(Pdu::SerialNotify {
        session: 1,
        serial: 2,
    })
    .await
    .unwrap();
    assert_eq!(
        f.next().await.unwrap().unwrap().pdu,
        Pdu::SerialQuery {
            session: 1,
            serial: 1
        }
    );
    f.feed(Pdu::CacheResponse { session: 1 }).await.unwrap();
    f.feed(aspa(true, 65010, &[65001, 65002])).await.unwrap();
    f.feed(aspa(true, 65011, &[65001])).await.unwrap();
    f.feed(aspa(false, 65099, &[])).await.unwrap();
    f.send(Pdu::EndOfData {
        session: 1,
        serial: 2,
        intervals: intervals(7200),
    })
    .await
    .unwrap();
    c.rx.changed().await.unwrap();
    {
        let data = c.rx.borrow_and_update();
        assert_eq!((data.vrps.len(), data.aspas.len()), (1, 2));
    }
    // 65010 lists itself: code 9, and the data goes.
    f.send(aspa(true, 65010, &[65010])).await.unwrap();
    let e = f.next().await.unwrap().unwrap().pdu;
    assert!(
        matches!(e, Pdu::ErrorReport { code: 9, ref pdu, .. } if pdu[1] == ASPA),
        "{e:?}"
    );
    c.rx.changed().await.unwrap();
    assert_eq!(*c.rx.borrow(), RpkiData::default());
}

/// Version 1 keeps what it learned until it expires, as RFC 8210 lets it.
#[tokio::test]
async fn a_fatal_error_in_version_1_keeps_the_data() {
    let (l, addr) = local().await;
    let mut c = start(cache(addr, 0));
    drop(queried(&l).await);
    let (mut f, _) = queried(&l).await;
    answer(&mut f).await;
    wait_len(&mut c.rx, 1).await;
    f.send(Pdu::ResetQuery).await.unwrap();
    let e = f.next().await.unwrap().unwrap().pdu;
    assert!(matches!(e, Pdu::ErrorReport { code: 0, .. }), "{e:?}");
    assert!(f.next().await.is_none(), "the router closes");
    assert_eq!(c.rx.borrow().vrps.len(), 1);
}

/// Protocol violations of version 2, each answered with its code.
#[tokio::test]
async fn violations_in_version_2_are_reported() {
    let cr = |session| Pdu::CacheResponse { session };
    let eod = |session, iv| Pdu::EndOfData {
        session,
        serial: 1,
        intervals: iv,
    };
    let v = vrp("10.0.0.0/8", 8, 1);
    for (pdus, why) in [
        (
            vec![
                cr(1),
                Pdu::Prefix {
                    announce: false,
                    vrp: v,
                },
            ],
            "withdrawal in a full answer",
        ),
        (vec![cr(1), aspa(false, 1, &[])], "aspa withdrawal, same"),
        (vec![cr(1), eod(2, intervals(7200))], "other session"),
        (
            vec![
                cr(1),
                eod(
                    1,
                    Some(Intervals {
                        refresh: 600,
                        retry: 600,
                        expire: 600,
                    }),
                ),
            ],
            "expire not above refresh",
        ),
        (vec![eod(1, intervals(7200))], "end of data alone"),
        (
            vec![Pdu::Prefix {
                announce: true,
                vrp: v,
            }],
            "prefix alone",
        ),
        (vec![aspa(true, 1, &[2])], "aspa alone"),
        (
            vec![
                cr(1),
                eod(1, intervals(7200)),
                Pdu::SerialNotify {
                    session: 2,
                    serial: 2,
                },
            ],
            "notify of another session",
        ),
    ] {
        let (l, addr) = local().await;
        let _c = start(cache(addr, 0));
        let (mut f, _) = queried(&l).await;
        for p in pdus {
            f.send(p).await.unwrap();
        }
        let e = f.next().await.unwrap().unwrap().pdu;
        assert!(
            matches!(e, Pdu::ErrorReport { code: 0, .. }),
            "{why}: {e:?}"
        );
    }
    // A PDU of another version once the version is settled.
    let (l, addr) = local().await;
    let _c = start(cache(addr, 0));
    let (mut f, _) = queried(&l).await;
    answer(&mut f).await;
    f.codec_mut().version = 1;
    f.send(Pdu::CacheReset).await.unwrap();
    let e = f.next().await.unwrap().unwrap().pdu;
    assert!(matches!(e, Pdu::ErrorReport { code: 8, .. }), "{e:?}");
}

/// A cache that stops in the middle of its answer.
#[tokio::test(start_paused = true)]
async fn a_stalled_answer_ends_the_session() {
    let (tx, _rx) = watch::channel(RpkiData::default());
    let c = cache("192.0.2.1:323".parse().unwrap(), 0);
    let status = super::super::new_status(std::slice::from_ref(&c));
    let mut client = Client::new(vec![c], HashMap::new(), None, status, tx);
    let (ours, theirs) = tokio::io::duplex(4096);
    let started = Instant::now();
    let session = tokio::spawn(async move { client.session(0, ours, 2).await });
    let mut f = Framed::new(theirs, RtrCodec { version: 2 });
    f.next().await.unwrap().unwrap();
    f.send(Pdu::CacheResponse { session: 1 }).await.unwrap();
    let e = f.next().await.unwrap().unwrap().pdu;
    assert!(matches!(e, Pdu::ErrorReport { code: 10, .. }), "{e:?}");
    // Three times the default retry interval.
    assert_eq!(started.elapsed().as_secs(), 1800);
    assert_eq!(session.await.unwrap(), End::Closed);
}

/// The session over TLS, and each way the certificate check can fail.
#[tokio::test]
async fn tls_names_the_group_and_refuses_the_wrong_server() {
    use nos_pki::testing::OutboundServer;
    let good = OutboundServer::new("cache.example", true);
    let tls_cache = |addr: SocketAddr, name: &str, pem: &str| RpkiCache {
        tls: Some(RpkiTls {
            trust_anchor: Some(pem.into()),
            fingerprint: None,
            server_name: Some(name.into()),
        }),
        ..cache(addr, 0)
    };
    let (l, addr) = local().await;
    let mut c = start(tls_cache(addr, "cache.example", &good.ca_pem));
    let (tcp, _) = l.accept().await.unwrap();
    let tls = good.acceptor.accept(tcp).await.unwrap();
    let mut f = Framed::new(tls, RtrCodec { version: 2 });
    assert_eq!(f.next().await.unwrap().unwrap().pdu, Pdu::ResetQuery);
    f.send(Pdu::CacheResponse { session: 1 }).await.unwrap();
    f.send(aspa(true, 65010, &[65001])).await.unwrap();
    f.send(Pdu::EndOfData {
        session: 1,
        serial: 1,
        intervals: intervals(7200),
    })
    .await
    .unwrap();
    c.rx.changed().await.unwrap();
    assert_eq!(
        super::super::summaries(&c.status)[0].transport,
        "tls X25519MLKEM768"
    );

    let other = OutboundServer::new("cache.example", true);
    let classical = OutboundServer::new("cache.example", false);
    for (server, name, pem, why) in [
        (&good, "other.example", &good.ca_pem, "wrong name"),
        (&good, "cache.example", &other.ca_pem, "wrong anchor"),
        (
            &classical,
            "cache.example",
            &classical.ca_pem,
            "classical key exchange only",
        ),
    ] {
        let (l, addr) = local().await;
        let c = tls_cache(addr, name, pem);
        let status = super::super::new_status(std::slice::from_ref(&c));
        let (tx, _rx) = watch::channel(RpkiData::default());
        let client = Client::new(vec![c], HashMap::new(), None, status.clone(), tx);
        let accept = async {
            let (tcp, _) = l.accept().await.unwrap();
            let _ = server.acceptor.accept(tcp).await;
        };
        let (r, ()) = tokio::join!(client.connect(0), accept);
        assert!(r.is_err(), "{why}");
        assert_eq!(super::super::summaries(&status)[0].transport, "tls");
    }
}

#[test]
fn error_codes_are_classified() {
    let kept: Vec<u16> = (0..=14).filter(|c| !fatal(*c)).collect();
    assert_eq!(kept, [2, 4, 10, 12]);
    let last = |v| (0..=20).rfind(|c| code_exists(v, *c)).unwrap();
    assert_eq!([last(0), last(1), last(2)], [7, 8, 13]);
}

/// The whole answer of Routinator 0.16.2 to a version 2 Reset Query, with one
/// VRP and one ASPA assertion in its SLURM file.
#[test]
fn the_bytes_routinator_sends() {
    let wire = [
        0x02, 0x03, 0x08, 0x1d, 0x00, 0x00, 0x00, 0x08, 0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x14, 0x01, 0x18, 0x18, 0x00, 0xc0, 0x00, 0x02, 0x00, 0x00, 0x00, 0xfd, 0xea, 0x02, 0x0b,
        0x01, 0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x00, 0xfd, 0xf2, 0x00, 0x00, 0xfd, 0xe9, 0x00,
        0x00, 0xfd, 0xfc, 0x02, 0x07, 0x08, 0x1d, 0x00, 0x00, 0x00, 0x18, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x02, 0x51, 0x00, 0x00, 0x02, 0x58, 0x00, 0x00, 0x1c, 0x20,
    ];
    let mut b = BytesMut::from(&wire[..]);
    let mut codec = RtrCodec { version: 2 };
    let mut got = Vec::new();
    while let Some(f) = codec.decode(&mut b).unwrap() {
        assert_eq!(f.version, 2);
        got.push(f.pdu);
    }
    assert_eq!(
        got,
        [
            Pdu::CacheResponse { session: 0x081d },
            Pdu::Prefix {
                announce: true,
                vrp: vrp("192.0.2.0/24", 24, 65002),
            },
            aspa(true, 65010, &[65001, 65020]),
            Pdu::EndOfData {
                session: 0x081d,
                serial: 0,
                intervals: Some(Intervals {
                    refresh: 593,
                    retry: 600,
                    expire: 7200,
                }),
            },
        ]
    );
    let mut again = BytesMut::new();
    for p in got {
        codec.encode(p, &mut again).unwrap();
    }
    assert_eq!(again[..], wire[..], "the encoder writes the same layout");
}

fn refused(bytes: &[u8]) -> Refused {
    match dec(bytes).0 {
        Err(RtrError::Pdu(r)) => r,
        other => panic!("{other:?}"),
    }
}

#[test]
fn bad_aspa_pdus_are_refused_with_their_code() {
    let pdu = |version: u8, flags: u8, asns: &[u32]| {
        let mut v = vec![version, ASPA, flags, 0, 0, 0, 0];
        v.push(u8::try_from(8 + 4 * asns.len()).unwrap());
        for a in asns {
            v.extend(a.to_be_bytes());
        }
        v
    };
    for (asns, why) in [
        (&[10][..], "no provider"),
        (&[10, 30, 20], "not in order"),
        (&[10, 20, 20], "twice"),
        (&[10, 0, 20], "AS0 with another"),
        (&[10, 9, 10], "the customer itself"),
    ] {
        assert_eq!(refused(&pdu(2, 1, asns)).code, ERR_ASPA_PROVIDERS, "{why}");
    }
    assert_eq!(
        dec(&pdu(2, 1, &[10, 0])).0.unwrap().unwrap().pdu,
        aspa(true, 10, &[0]),
        "AS0 alone"
    );
    // Withdrawal: length 12 and nothing else.
    assert_eq!(
        dec(&pdu(2, 0, &[10])).0.unwrap().unwrap().pdu,
        aspa(false, 10, &[])
    );
    assert_eq!(refused(&pdu(2, 0, &[10, 20])).code, ERR_CORRUPT_DATA);
    let mut odd = pdu(2, 1, &[10, 20]);
    odd[7] += 1;
    odd.push(0);
    assert_eq!(refused(&odd).code, ERR_CORRUPT_DATA);
    // The type does not exist before version 2.
    let r = refused(&pdu(1, 1, &[10, 20]));
    assert_eq!(r.code, ERR_UNSUPPORTED_PDU);
    assert_eq!(r.pdu[..], pdu(1, 1, &[10, 20])[..], "quoted in the report");
}

#[test]
fn an_error_report_is_never_answered() {
    let r = refused(&[2, ERROR_REPORT, 0, 0, 0, 0, 0, 8]);
    assert!(r.is_error_report());
    assert!(!refused(&[2, 99, 0, 0, 0, 0, 0, 8]).is_error_report());
    // Host bits are an error from version 2 on.
    let mut p = prefix_pdu(IPV4_PREFIX, 24, 24);
    p[15] = 1;
    assert!(dec(&p).0.is_ok());
    p[0] = 2;
    assert_eq!(refused(&p).code, ERR_CORRUPT_DATA);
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
        2,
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
                    intervals: intervals(2),
                },
            ],
        )],
    ));
    let caches = super::super::sorted(vec![cache(addr, 2), cache(dead_addr, 1)]);
    assert_eq!(caches[0].port, Some(dead_addr.port()), "preference order");
    let (tx, mut rx) = watch::channel(RpkiData::default());
    let status = super::super::new_status(&caches);
    let client = tokio::spawn(run(caches, HashMap::new(), None, status.clone(), tx));
    wait_len(&mut rx, 1).await;
    assert!(status.lock().unwrap()[1].active);
    // The cache goes silent (the stream is kept open, nothing more is
    // sent): after the 2s expire the VRPs are dropped.
    let _stream = server.await.unwrap();
    wait_len(&mut rx, 0).await;
    assert!(!status.lock().unwrap()[1].active);
    client.abort();
}
