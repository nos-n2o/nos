//! `gnmi` (#1776): `nos-gnmid` against real containers, over the REST client
//! certificate. Capabilities, Get of state and config, a Subscribe that sees
//! the BGP peer leave and come back (the peer is flapped over REST on
//! router-b), Set with a read-back, and the refusals (no certificate, a
//! read-only user, ON_CHANGE with no push source). Every wait is a read of
//! gNMI or REST state or the next message of a gNMI stream; a timeout is only
//! the failure bound.

use std::time::Duration;

use anyhow::{bail, ensure, Context as _};
use nos_gnmi::pb::{self, g_nmi_client::GNmiClient};
use nos_proto::UserRole;
use serde_json::{json, Value};
use tonic::transport::Channel;
use tonic::Code;

use crate::consts::{E2E_PASSWORD, E2E_USER, IP_B};
use crate::gnmi_client::connect;
use crate::poll::until;
use crate::router::{log, Router};
use crate::world::World;

const PORT: u16 = 9339;
const RO_USER: &str = "gnmi-ro";
const RO_PASSWORD: &str = "gnmi-ro-password";
/// Failure bound of one stream message: a daemon tick plus the BGP detection.
const MESSAGE_SECS: u64 = 90;

fn path(origin: &str, elems: &[(&str, &[(&str, &str)])]) -> pb::Path {
    pb::Path {
        origin: origin.into(),
        elem: elems
            .iter()
            .map(|(n, k)| pb::PathElem {
                name: (*n).into(),
                key: k.iter().map(|(a, b)| ((*a).into(), (*b).into())).collect(),
            })
            .collect(),
        ..Default::default()
    }
}

fn json_of(n: &pb::Notification) -> anyhow::Result<Value> {
    use pb::typed_value::Value as V;
    let u = n.update.first().context("notification without an update")?;
    match u.val.as_ref().and_then(|v| v.value.as_ref()) {
        Some(V::JsonVal(b) | V::JsonIetfVal(b)) => Ok(serde_json::from_slice(b)?),
        other => bail!("not a JSON value: {other:?}"),
    }
}

fn value(v: &Value) -> pb::TypedValue {
    pb::TypedValue {
        value: Some(pb::typed_value::Value::JsonIetfVal(
            serde_json::to_vec(v).expect("json"),
        )),
    }
}

async fn get(
    c: &mut GNmiClient<Channel>,
    p: pb::Path,
    kind: pb::get_request::DataType,
) -> Result<Value, tonic::Status> {
    let r = c
        .get(pb::GetRequest {
            path: vec![p],
            r#type: kind as i32,
            encoding: pb::Encoding::JsonIetf as i32,
            ..Default::default()
        })
        .await?
        .into_inner();
    json_of(&r.notification[0]).map_err(|e| tonic::Status::internal(e.to_string()))
}

/// The state of the `peer` neighbour in a `/bgp` notification.
fn peer_state(bgp: &Value, peer: &str) -> Option<String> {
    bgp["instance"]
        .as_array()?
        .iter()
        .flat_map(|i| i["neighbor"].as_array().into_iter().flatten())
        .find(|n| n["remote_address"] == peer)
        .and_then(|n| n["state"].as_str().map(str::to_string))
}

/// The next notification of a stream, or the sync marker as `None`.
async fn next(
    s: &mut tonic::Streaming<pb::SubscribeResponse>,
) -> anyhow::Result<Option<pb::Notification>> {
    use pb::subscribe_response::Response;
    let m = tokio::time::timeout(Duration::from_secs(MESSAGE_SECS), s.message())
        .await
        .context("no gNMI message within the failure bound")??
        .context("the stream ended")?;
    match m.response {
        Some(Response::Update(n)) => Ok(Some(n)),
        Some(Response::SyncResponse(_)) => Ok(None),
        other => bail!("unexpected response {other:?}"),
    }
}

/// Reads notifications of `/bgp` until `peer` is in `want`.
async fn until_state(
    s: &mut tonic::Streaming<pb::SubscribeResponse>,
    peer: &str,
    want: impl Fn(&str) -> bool,
) -> anyhow::Result<()> {
    loop {
        let Some(n) = next(s).await? else { continue };
        if peer_state(&json_of(&n)?, peer).is_some_and(|st| want(&st)) {
            return Ok(());
        }
    }
}

async fn client(
    a: &Router,
    identity: Option<&crate::rest::Identity>,
) -> anyhow::Result<GNmiClient<Channel>> {
    connect(a.id.ip.s(), PORT, a.rest.ca_pem(), identity).await
}

pub async fn gnmi(w: &mut World) -> anyhow::Result<()> {
    let (a, b) = (w.a()?, w.b()?);
    let Ok(identity) = a.rest.login(E2E_USER, E2E_PASSWORD).await? else {
        bail!("{E2E_USER} could not log in over REST");
    };
    let peer = IP_B.s();

    log("pinning nos-gnmid to router-a's address");
    a.provision(&["--gnmi-api-address", a.id.ip.s()]).await?;
    // The listener binds on `nos-gnmid`'s next converge: poll the state "answers".
    let (mut gnmi, caps) = until(60, "nos-gnmid answers Capabilities", || async {
        let Ok(mut gnmi) = client(a, Some(&identity)).await else {
            return Ok(None);
        };
        Ok(gnmi
            .capabilities(pb::CapabilityRequest::default())
            .await
            .ok()
            .map(|r| (gnmi, r.into_inner())))
    })
    .await?;
    let models: Vec<_> = caps
        .supported_models
        .iter()
        .map(|m| m.name.as_str())
        .collect();
    ensure!(
        models.contains(&"nos-config") && models.contains(&"nos-state"),
        "Capabilities lists {models:?}"
    );
    ensure!(
        caps.supported_encodings
            .contains(&(pb::Encoding::JsonIetf as i32)),
        "Capabilities lacks JSON_IETF"
    );

    log("Get of BGP state agrees with REST");
    let bgp = get(
        &mut gnmi,
        path("", &[("bgp", &[])]),
        pb::get_request::DataType::State,
    )
    .await?;
    ensure!(
        peer_state(&bgp, peer).as_deref() == Some("Established"),
        "gNMI says {:?} for {peer}: {bgp}",
        peer_state(&bgp, peer)
    );
    a.established().await?;
    // One leaf, by key.
    let leaf = get(
        &mut gnmi,
        path(
            "",
            &[
                ("bgp", &[]),
                ("instance", &[("name", "r1")]),
                ("neighbor", &[("remote-address", peer)]),
                ("state", &[]),
            ],
        ),
        pb::get_request::DataType::All,
    )
    .await?;
    ensure!(leaf == json!("Established"), "leaf is {leaf}");

    log("Get of the config tree: the gnmi pin is there");
    let pin = get(
        &mut gnmi,
        path(
            "",
            &[("routing-table", &[("name", "rt1")]), ("gnmi-api", &[])],
        ),
        pb::get_request::DataType::Config,
    )
    .await?;
    ensure!(
        pin["port"] == PORT && pin["address"] == a.id.ip.s(),
        "pin is {pin}"
    );
    // The state tree is not config: DataType::Config of a state path finds nothing.
    let none = gnmi
        .get(pb::GetRequest {
            path: vec![path("", &[("bgp", &[])])],
            r#type: pb::get_request::DataType::Config as i32,
            ..Default::default()
        })
        .await?
        .into_inner();
    ensure!(none.notification.is_empty(), "config Get returned state");

    log("Subscribe ON_CHANGE on /bgp sees the peer leave and come back");
    let req = |sub: pb::SubscriptionList| {
        tokio_stream_once(pb::SubscribeRequest {
            request: Some(pb::subscribe_request::Request::Subscribe(sub)),
            ..Default::default()
        })
    };
    let mut stream = gnmi
        .subscribe(req(pb::SubscriptionList {
            subscription: vec![pb::Subscription {
                path: Some(path("", &[("bgp", &[])])),
                mode: pb::SubscriptionMode::OnChange as i32,
                ..Default::default()
            }],
            mode: pb::subscription_list::Mode::Stream as i32,
            encoding: pb::Encoding::JsonIetf as i32,
            ..Default::default()
        }))
        .await?
        .into_inner();
    // The initial state, then the sync marker.
    let first = next(&mut stream).await?.context("no initial update")?;
    ensure!(peer_state(&json_of(&first)?, peer).as_deref() == Some("Established"));
    ensure!(
        next(&mut stream).await?.is_none(),
        "no sync_response after the initial state"
    );
    // Router-b shuts its side: router-a's session leaves Established.
    b.provision(&["--shutdown-peer", "gnmi"]).await?;
    until_state(&mut stream, peer, |st| st != "Established").await?;
    b.provision(&["--unshutdown-peer"]).await?;
    until_state(&mut stream, peer, |st| st == "Established").await?;
    drop(stream);
    a.established().await?;
    b.established().await?;

    log("ONCE on /interfaces answers and syncs");
    let mut stream = gnmi
        .subscribe(req(pb::SubscriptionList {
            subscription: vec![pb::Subscription {
                path: Some(path("", &[("interfaces", &[])])),
                ..Default::default()
            }],
            mode: pb::subscription_list::Mode::Once as i32,
            encoding: pb::Encoding::Json as i32,
            ..Default::default()
        }))
        .await?
        .into_inner();
    let note = next(&mut stream).await?.context("ONCE sent no update")?;
    ensure!(json_of(&note)?["interface"].is_array(), "no interface list");
    ensure!(next(&mut stream).await?.is_none(), "no sync_response");

    log("ON_CHANGE with no push source is refused");
    let err = gnmi
        .subscribe(req(pb::SubscriptionList {
            subscription: vec![pb::Subscription {
                path: Some(path("", &[("qos", &[])])),
                mode: pb::SubscriptionMode::OnChange as i32,
                ..Default::default()
            }],
            mode: pb::subscription_list::Mode::Stream as i32,
            ..Default::default()
        }))
        .await
        .err()
        .context("ON_CHANGE on /qos was accepted")?;
    ensure!(err.code() == Code::InvalidArgument, "got {err:?}");

    log("Set a leaf, read it back through gNMI and REST");
    let host = path("", &[("hostname", &[])]);
    let reply = gnmi
        .set(pb::SetRequest {
            update: vec![pb::Update {
                path: Some(host.clone()),
                val: Some(value(&json!("gnmi-host"))),
                ..Default::default()
            }],
            ..Default::default()
        })
        .await?
        .into_inner();
    ensure!(reply.response.len() == 1, "one result expected: {reply:?}");
    let read = get(&mut gnmi, host, pb::get_request::DataType::Config).await?;
    ensure!(read == json!("gnmi-host"), "read back {read}");
    a.wait_state("/v1/config", 10, |v| v["hostname"] == "gnmi-host")
        .await?;
    // A bad value is refused as a whole, nothing changes.
    let err = gnmi
        .set(pb::SetRequest {
            update: vec![pb::Update {
                path: Some(path("", &[("hostname", &[])])),
                val: Some(value(&json!(42))),
                ..Default::default()
            }],
            ..Default::default()
        })
        .await
        .err()
        .context("a number as hostname was accepted")?;
    ensure!(err.code() == Code::InvalidArgument, "got {err:?}");

    log("no certificate: UNAUTHENTICATED; read-only user: reads, no Set");
    let mut anon = client(a, None).await?;
    let err = anon
        .capabilities(pb::CapabilityRequest::default())
        .await
        .err()
        .context("Capabilities without a certificate")?;
    ensure!(err.code() == Code::Unauthenticated, "got {err:?}");
    a.add_user(RO_USER, RO_PASSWORD, UserRole::ReadOnly).await?;
    let Ok(ro) = a.rest.login(RO_USER, RO_PASSWORD).await? else {
        bail!("{RO_USER} could not log in over REST");
    };
    let mut roc = client(a, Some(&ro)).await?;
    get(
        &mut roc,
        path("", &[("bgp", &[])]),
        pb::get_request::DataType::State,
    )
    .await?;
    let err = roc
        .set(pb::SetRequest {
            update: vec![pb::Update {
                path: Some(path("", &[("hostname", &[])])),
                val: Some(value(&json!("nope"))),
                ..Default::default()
            }],
            ..Default::default()
        })
        .await
        .err()
        .context("a read-only user's Set was accepted")?;
    ensure!(err.code() == Code::PermissionDenied, "got {err:?}");

    log("unpinning stops the listener");
    a.provision(&["--clear-gnmi-api"]).await?;
    until(30, "nos-gnmid stops listening", || async {
        Ok(client(a, Some(&identity)).await.is_err().then_some(()))
    })
    .await?;
    Ok(())
}

/// One request, then the stream stays open (the server reads until we hang up).
fn tokio_stream_once(
    r: pb::SubscribeRequest,
) -> impl tonic::IntoStreamingRequest<Message = pb::SubscribeRequest> {
    futures::stream::once(async move { r }).chain(futures::stream::pending())
}

use futures::StreamExt as _;
