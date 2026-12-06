//! `POST /v1/ping`, `/v1/traceroute`, `/v1/mtr` (#1735): a probe session as a
//! Server-Sent Events stream from `nos-probed`. POST because a probe is not
//! idempotent. A refusal (bad input, a read-only user, a full limit) is a
//! plain error status, decided before the stream starts; a dropped client
//! closes the daemon connection, which ends the session.

use std::convert::Infallible;

use axum::extract::State;
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::Json;
use futures::{Stream, StreamExt};
use nos_proto::{ProbeEvent, ProbeKind, ProbeRequest, ProbeSpec, RefusalKind, ServiceRef};

use crate::auth::PeerActor;
use crate::error::{ApiError, ApiResult, ErrorBody};
use crate::ipc::Daemons;

/// The SSE event name of `e`.
fn name(e: &ProbeEvent) -> &'static str {
    match e {
        ProbeEvent::Started { .. } => "started",
        ProbeEvent::Reply { .. } => "reply",
        ProbeEvent::Timeout { .. } => "timeout",
        ProbeEvent::SendError { .. } => "send_error",
        ProbeEvent::HopStats(_) => "hop",
        ProbeEvent::Done(_) => "done",
        ProbeEvent::Refused { .. } => "error",
    }
}

fn sse(e: &ProbeEvent) -> SseEvent {
    SseEvent::default()
        .event(name(e))
        .json_data(e)
        .unwrap_or_else(|_| SseEvent::default().event("error").data("unencodable event"))
}

/// The status of a refusal.
fn refusal(kind: RefusalKind, reason: String) -> ApiError {
    match kind {
        RefusalKind::Invalid => ApiError::BadRequest(reason),
        RefusalKind::Forbidden => ApiError::Forbidden(reason),
        RefusalKind::Busy => ApiError::TooManyRequests {
            detail: reason,
            retry_after_secs: 1,
        },
        RefusalKind::Unavailable => ApiError::Unavailable(reason),
    }
}

/// The body names the options; the path names the tool.
fn spec_of(kind: ProbeKind, mut body: serde_json::Value) -> ApiResult<ProbeSpec> {
    let obj = body
        .as_object_mut()
        .ok_or_else(|| ApiError::BadRequest("the body must be a JSON object".into()))?;
    obj.insert(
        "kind".into(),
        serde_json::to_value(kind).unwrap_or_default(),
    );
    serde_json::from_value(body).map_err(|e| ApiError::BadRequest(e.to_string()))
}

async fn run(
    d: Daemons,
    actor: Option<nos_proto::Actor>,
    spec: ProbeSpec,
) -> ApiResult<Sse<impl Stream<Item = Result<SseEvent, Infallible>>>> {
    let (mut reader, writer) = d
        .open_stream::<_, ProbeEvent>(ServiceRef::Probe, ProbeRequest::Run { spec, actor })
        .await?;
    let first = match reader.next().await {
        Some(Ok(ProbeEvent::Refused { kind, reason })) => return Err(refusal(kind, reason)),
        Some(Ok(e)) => e,
        Some(Err(e)) => return Err(ApiError::BadGateway(e.to_string())),
        None => {
            return Err(ApiError::Unavailable(
                "nos-probed closed the session".into(),
            ))
        }
    };
    let rest = reader.map(|item| match item {
        Ok(e) => sse(&e),
        Err(e) => SseEvent::default().event("error").data(e.to_string()),
    });
    // Holding the write half until the stream is dropped keeps the session
    // open; dropping it (a gone client) cancels the probe.
    let events = futures::stream::once(async move { sse(&first) })
        .chain(rest)
        .map(move |e| {
            let _keep_open = &writer;
            Ok(e)
        });
    Ok(Sse::new(events).keep_alive(KeepAlive::default()))
}

macro_rules! probe_route {
    ($fn:ident, $path:literal, $kind:expr, $summary:literal) => {
        #[utoipa::path(
            post, path = $path, tag = "probe", summary = $summary,
            request_body(content = ProbeSpec, description = "options; `kind` is set by the path"),
            responses(
                (status = 200, content_type = "text/event-stream", body = String,
                 description = "`event: started|reply|timeout|send_error|hop|done|error`, data = JSON"),
                (status = 400, body = ErrorBody, description = "bad input or over a probe-policy limit"),
                (status = 403, body = ErrorBody, description = "the user is read-only"),
                (status = 429, body = ErrorBody, description = "a session limit is full"),
                (status = 503, body = ErrorBody, description = "nos-probed is not running")
            )
        )]
        pub async fn $fn(
            State(d): State<Daemons>,
            PeerActor(actor): PeerActor,
            Json(body): Json<serde_json::Value>,
        ) -> ApiResult<Sse<impl Stream<Item = Result<SseEvent, Infallible>>>> {
            run(d, actor, spec_of($kind, body)?).await
        }
    };
}

probe_route!(
    ping,
    "/v1/ping",
    ProbeKind::Ping,
    "ICMP echo to a host (Server-Sent Events)"
);
probe_route!(
    traceroute,
    "/v1/traceroute",
    ProbeKind::Traceroute,
    "Path to a host (Server-Sent Events)"
);
probe_route!(
    mtr,
    "/v1/mtr",
    ProbeKind::Mtr,
    "Per-hop loss and delay (Server-Sent Events)"
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_path_sets_the_kind() {
        let s = spec_of(
            ProbeKind::Mtr,
            serde_json::json!({"host": "192.0.2.1", "kind": "ping", "count": 3}),
        )
        .unwrap();
        assert_eq!((s.kind, s.count), (ProbeKind::Mtr, Some(3)));
        assert!(spec_of(ProbeKind::Ping, serde_json::json!([])).is_err());
        assert!(spec_of(ProbeKind::Ping, serde_json::json!({"count": 3})).is_err());
        assert!(spec_of(ProbeKind::Ping, serde_json::json!({"host": "bad host!"})).is_err());
    }

    #[test]
    fn refusals_map_to_statuses() {
        assert!(matches!(
            refusal(RefusalKind::Invalid, "x".into()),
            ApiError::BadRequest(_)
        ));
        assert!(matches!(
            refusal(RefusalKind::Forbidden, "x".into()),
            ApiError::Forbidden(_)
        ));
        assert!(matches!(
            refusal(RefusalKind::Busy, "x".into()),
            ApiError::TooManyRequests { .. }
        ));
        assert!(matches!(
            refusal(RefusalKind::Unavailable, "x".into()),
            ApiError::Unavailable(_)
        ));
    }

    #[test]
    fn events_are_named() {
        assert_eq!(name(&ProbeEvent::Timeout { seq: 1, ttl: 1 }), "timeout");
        assert_eq!(name(&ProbeEvent::HopStats(vec![])), "hop");
    }
}
