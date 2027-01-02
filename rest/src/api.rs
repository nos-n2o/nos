//! The router. Show and transaction-root operations are registered together
//! with their `#[utoipa::path]` docs (`routes!`), so the spec and the router
//! can't disagree; the wildcard config-tree routes are documented by
//! `openapi::document`. Swagger UI is served at `/swagger-ui/`.

use std::sync::Arc;
use std::time::Duration;

use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde_json::Value;
use utoipa::OpenApi;
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;
use utoipa_swagger_ui::{Config, SwaggerUi};

use crate::auth::{client_auth, MutualTlsScheme};
use crate::error::ApiError;
use crate::ipc::Daemons;
use crate::{clear, login, openapi, probe, show, tx};

#[derive(OpenApi)]
#[openapi(
    info(
        title = "NOS REST API",
        description = "Every `show` query and the transaction/config editing surface of the NOS \
            shell. Every request needs a TLS client certificate: `POST /v1/login` (the only route \
            without one) trades the password of a user in the config (`set user <name> password <clear>`) \
            for a certificate, and every later request presents it in the handshake — no credentials are \
            sent again. The connection is TLS 1.3 with post-quantum key exchange (X25519MLKEM768) only, \
            and speaks HTTP/2 so many requests share one connection. The config tree is the URL tree — `/v1/transactions/{tx}` is the whole in-progress \
            config and each path below it a subsection; `diff` and `commit` are reserved.",
        // Spelled out rather than read from `CARGO_PKG_LICENSE`: utoipa reads that at
        // macro expansion without telling cargo, so an incremental build can keep a
        // stale (empty) value and `docs/openapi.json` would depend on the build cache.
        license(name = "GPL-3.0-only", identifier = "GPL-3.0-only")
    ),
    // The generic `InstanceReport<T>` aliases do not register their payload.
    components(schemas(
        nos_proto::InstanceSummary,
        nos_proto::AreaSummary,
        nos_proto::IsisStatus,
        nos_proto::IsisSrSummary
    )),
    modifiers(&MutualTlsScheme),
    security(("mtls" = [])),
    tags(
        (name = "auth", description = "Getting a client certificate"),
        (name = "show", description = "Read-only operational state"),
        (name = "transactions", description = "Named config transactions"),
        (name = "clear", description = "Operator actions on live state (never config)"),
        (name = "probe", description = "ping, traceroute and mtr (Server-Sent Events)")
    )
)]
struct ApiDoc;

fn openapi_routes() -> (Router<Daemons>, utoipa::openapi::OpenApi) {
    OpenApiRouter::with_openapi(ApiDoc::openapi())
        .routes(routes!(show::version))
        .routes(routes!(show::config))
        .routes(routes!(show::routes))
        .routes(routes!(show::route_tables))
        .routes(routes!(show::route_summary))
        .routes(routes!(show::route_lookup))
        .routes(routes!(show::fdb))
        .routes(routes!(show::udld))
        .routes(routes!(show::vrrp))
        .routes(routes!(show::mroute))
        .routes(routes!(show::multicast_membership))
        .routes(routes!(show::multicast_interfaces))
        .routes(routes!(show::pim_neighbors))
        .routes(routes!(show::pim_rp))
        .routes(routes!(show::pim_rp_hash))
        .routes(routes!(show::pim_bsr))
        .routes(routes!(show::ztp))
        .routes(routes!(show::ntp))
        .routes(routes!(show::sflow))
        .routes(routes!(show::qos))
        .routes(routes!(show::sr_policies))
        .routes(routes!(show::macsec))
        .routes(routes!(show::stamp_sessions))
        .routes(routes!(show::stamp_reflector))
        .routes(routes!(show::dhcp_relay))
        .routes(routes!(show::dhcp_client))
        .routes(routes!(show::arp))
        .routes(routes!(show::ipv6_neighbors))
        .routes(routes!(show::interfaces))
        .routes(routes!(show::interface))
        .routes(routes!(show::multicast_snooping))
        .routes(routes!(show::multicast_snooping_domain))
        .routes(routes!(show::port_aggregates))
        .routes(routes!(show::port_aggregate))
        .routes(routes!(show::lacp))
        .routes(routes!(show::lacp_one))
        .routes(routes!(show::acl_list))
        .routes(routes!(show::acl_one))
        .routes(routes!(show::flowspec_rules))
        .routes(routes!(show::storm_control))
        .routes(routes!(show::mirror_sessions))
        .routes(routes!(show::lldp_neighbors))
        .routes(routes!(show::lldp_statistics))
        .routes(routes!(show::radv_advertisements))
        .routes(routes!(show::radv_statistics))
        .routes(routes!(show::spanning_tree))
        .routes(routes!(show::spanning_tree_instance))
        .routes(routes!(show::spanning_tree_mst_config))
        .routes(routes!(show::spanning_tree_counters))
        .routes(routes!(show::spanning_tree_domain))
        .routes(routes!(show::bfd_sessions))
        .routes(routes!(show::bfd_reflector))
        .routes(routes!(show::logs))
        .routes(routes!(show::logs_follow))
        .routes(routes!(show::events_follow))
        .routes(routes!(show::bgp_summary))
        .routes(routes!(show::bgp_evpn))
        .routes(routes!(show::bgp_flowspec))
        .routes(routes!(show::bgp_routes))
        .routes(routes!(show::bgp_vpnv4))
        .routes(routes!(show::bgp_vpnv6))
        .routes(routes!(show::bgp_ipv4_labeled))
        .routes(routes!(show::bgp_ipv6_labeled))
        .routes(routes!(show::bgp_link_state))
        .routes(routes!(show::bgp_rpki))
        .routes(routes!(show::bgp_bmp))
        .routes(routes!(show::ospf_neighbors))
        .routes(routes!(show::ospf_interfaces))
        .routes(routes!(show::ospf_database))
        .routes(routes!(show::ospf_segment_routing))
        .routes(routes!(show::ospf_routes))
        .routes(routes!(show::ospf_instance))
        .routes(routes!(show::ospfv3_neighbors))
        .routes(routes!(show::ospfv3_interfaces))
        .routes(routes!(show::ospfv3_database))
        .routes(routes!(show::ospfv3_routes))
        .routes(routes!(show::ospfv3_instance))
        .routes(routes!(show::ospfv3_segment_routing))
        .routes(routes!(probe::ping))
        .routes(routes!(probe::traceroute))
        .routes(routes!(probe::mtr))
        .routes(routes!(probe::capture))
        .routes(routes!(show::isis_neighbors))
        .routes(routes!(show::isis_interfaces))
        .routes(routes!(show::isis_database))
        .routes(routes!(show::isis_routes))
        .routes(routes!(show::isis_status))
        .routes(routes!(show::isis_segment_routing))
        .routes(routes!(clear::bgp_soft_in))
        .routes(routes!(clear::bgp_clear_peer))
        .routes(routes!(clear::bgp_clear_mac_mobility))
        .routes(routes!(clear::udld_clear))
        .routes(routes!(clear::fdb_clear))
        .routes(routes!(clear::arp_clear))
        .routes(routes!(clear::ipv6_neighbors_clear))
        .routes(routes!(clear::acl_clear_all))
        .routes(routes!(clear::acl_clear_one))
        .routes(routes!(clear::stp_mcheck))
        .routes(routes!(clear::stp_mcheck_port))
        .routes(routes!(clear::stp_clear_err_disabled))
        .routes(routes!(login::login))
        .routes(routes!(login::renew))
        // `diff` and `commit` are static routes, so they win over the
        // `{*path}` wildcard below — which makes them reserved first
        // segments (no config section has those names).
        .routes(routes!(tx::diff))
        .routes(routes!(tx::commit))
        .routes(routes!(tx::save))
        .routes(routes!(tx::status))
        .routes(routes!(tx::history))
        .routes(routes!(tx::history_config))
        .routes(routes!(tx::rollback))
        .routes(routes!(tx::commit_confirm))
        .routes(routes!(tx::commit_cancel))
        .routes(routes!(tx::open, tx::get, tx::put, tx::patch, tx::delete))
        .split_for_parts()
}

/// The full `OpenAPI` document (also what `GET /openapi.json` serves).
pub fn openapi_document() -> Value {
    openapi::document(&openapi_routes().1)
}

/// Bounds a handler until it returns its response (headers), body reads
/// included; a streamed body (the SSE log follow) is not bounded.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

async fn request_timeout(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    match tokio::time::timeout(REQUEST_TIMEOUT, next.run(req)).await {
        Ok(resp) => resp,
        Err(_) => ApiError::RequestTimeout.into_response(),
    }
}

pub fn router(daemons: Daemons) -> Router {
    let (router, base) = openapi_routes();
    let doc = Arc::new(openapi::document(&base));
    router
        // The config tree: every path below a transaction is a subsection.
        // The trailing-slash form of the root is the same resource.
        .route(
            "/v1/transactions/{tx}/",
            get(tx::get)
                .post(tx::open)
                .put(tx::put)
                .patch(tx::patch)
                .delete(tx::delete),
        )
        .route(
            "/v1/transactions/{tx}/{*path}",
            get(tx::get)
                .put(tx::put)
                .patch(tx::patch)
                .delete(tx::delete),
        )
        .route(
            "/openapi.json",
            get(move || async move { Json((*doc).clone()) }),
        )
        // Swagger UI reads the route above (not a `utoipa` struct of its own),
        // so it shows the generated config-tree paths too.
        .merge(SwaggerUi::new("/swagger-ui").config(Config::from("/openapi.json")))
        .merge(crate::restconf::routes())
        .with_state(daemons.clone())
        // Last, so it wraps every route above — the merged Swagger UI, the
        // OpenAPI document and the SSE log stream included.
        .layer(axum::middleware::from_fn_with_state(daemons, client_auth))
        // Inside the problem-document layer so the 408 is one too.
        .layer(axum::middleware::from_fn(request_timeout))
        // Outermost: also covers the framework's own 404/405/rejections.
        .layer(axum::middleware::map_response(
            crate::error::problem_for_framework_errors,
        ))
        .layer(axum::middleware::from_fn(crate::error::security_headers))
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use axum::body::Body;
    use tower::ServiceExt as _;

    use super::*;

    fn app() -> Router {
        Router::new()
            .route(
                "/slow",
                get(|| async {
                    tokio::time::sleep(REQUEST_TIMEOUT * 2).await;
                    "late"
                }),
            )
            // Headers at once, body trickling well past the timeout (the SSE shape).
            .route(
                "/stream",
                get(|| async {
                    Body::from_stream(futures::stream::unfold(0, |n| async move {
                        if n == 3 {
                            return None;
                        }
                        tokio::time::sleep(REQUEST_TIMEOUT).await;
                        Some((Ok::<_, Infallible>(bytes::Bytes::from("x")), n + 1))
                    }))
                }),
            )
            .route("/fast", get(|| async { "ok" }))
            .layer(axum::middleware::from_fn(request_timeout))
            .layer(axum::middleware::map_response(
                crate::error::problem_for_framework_errors,
            ))
    }

    fn get_req(path: &str) -> axum::http::Request<Body> {
        axum::http::Request::get(path).body(Body::empty()).unwrap()
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_handler_gets_a_408_problem_and_a_fast_one_passes() {
        assert_eq!(app().oneshot(get_req("/fast")).await.unwrap().status(), 200);
        let resp = app().oneshot(get_req("/slow")).await.unwrap();
        assert_eq!(resp.status(), 408);
        assert_eq!(
            resp.headers()[axum::http::header::CONTENT_TYPE],
            crate::error::PROBLEM_JSON
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_stream_outliving_the_timeout_is_not_cut() {
        let resp = app().oneshot(get_req("/stream")).await.unwrap();
        assert_eq!(resp.status(), 200);
        let body = axum::body::to_bytes(resp.into_body(), 16).await.unwrap();
        assert_eq!(&body[..], b"xxx"); // 3 * REQUEST_TIMEOUT of body
    }
}
