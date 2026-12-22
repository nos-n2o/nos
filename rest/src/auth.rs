//! Client-certificate authentication for every route (including `/openapi.json`,
//! `/swagger-ui/` and the SSE log stream). The TLS layer has already verified
//! the certificate against the REST CA; `PeerUser` is the user its URI SAN
//! names (`listen.rs` puts it on each connection's requests). Here the user
//! must also *still exist* in `Config.users` — probed per request with the
//! cheap `Request::UserExists` (no config transfer, #755) — so a deleted user is locked out
//! on the very next request rather than when their certificate expires.
//! The watchdog is asked too whether that very certificate is still live
//! (`RestCertCheck`): a password change revokes it. Fails closed: a request with no verified user is 401, and if `nos-configd`
//! can't be reached it is refused (503), never let through.
//!
//! The one exception is `POST /v1/login`, which is how a client with no
//! certificate yet gets one (`login.rs`).
//!
//! ponytail: one pooled `UserExists` round trip per request, no cache (a cache
//! would break "locked out on the very next request").

use axum::extract::{Request, State};
use axum::http::Method;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use nos_proto::Actor;
use utoipa::openapi::security::SecurityScheme;

use crate::error::ApiError;
use crate::ipc::Daemons;

pub const LOGIN_PATH: &str = "/v1/login";

pub use nos_daemon::serve::PeerUser;

/// The `nos_proto::Actor` `nos-configd` is told about: the user, plus the
/// verified RADIUS role claim.
pub struct PeerActor(pub Option<Actor>);

impl<S: Send + Sync> axum::extract::FromRequestParts<S> for PeerActor {
    type Rejection = std::convert::Infallible;

    fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        _: &S,
    ) -> impl std::future::Future<Output = Result<Self, Self::Rejection>> + Send {
        std::future::ready(Ok(Self(
            parts
                .extensions
                .get::<PeerUser>()
                .and_then(|p| p.0.clone().map(|name| Actor { name, claim: p.2 })),
        )))
    }
}

/// Declares the mutual-TLS scheme in the `OpenAPI` document — the global
/// `security` requirement is on `ApiDoc`.
pub struct MutualTlsScheme;

impl utoipa::Modify for MutualTlsScheme {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        openapi
            .components
            .get_or_insert_with(Default::default)
            .add_security_scheme(
                "mtls",
                SecurityScheme::MutualTls {
                    description: Some(
                        "A client certificate issued by POST /v1/login (or /v1/renew)".to_string(),
                    ),
                    deprecated: None,
                    extensions: None,
                },
            );
    }
}

pub async fn client_auth(State(daemons): State<Daemons>, req: Request, next: Next) -> Response {
    if req.method() == Method::POST && req.uri().path() == LOGIN_PATH {
        return next.run(req).await;
    }
    let peer = req.extensions().get::<PeerUser>().cloned();
    let verified = match nos_daemon::serve::verify(&daemons.pool(), peer).await {
        Ok(p) => p,
        Err(nos_daemon::serve::AuthFail::Unauthorized) => return unauthorized(),
        Err(nos_daemon::serve::AuthFail::Call(e)) => return ApiError::from(e).into_response(),
    };
    let mut req = req;
    tracing::info!(user = ?verified.0.as_deref().unwrap_or_default(), method = %req.method(), path = %req.uri().path(), evt = "rest-request", "rest request");
    req.extensions_mut().insert(verified);
    next.run(req).await
}

fn unauthorized() -> Response {
    ApiError::Unauthorized("a client certificate is required (POST /v1/login to get one)".into())
        .into_response()
}
