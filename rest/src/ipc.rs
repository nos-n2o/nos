//! `nos-restd`'s view of the shared daemon pool (`nos_daemon::pool`, moved
//! there for `nos-gnmid`, #1776): the same calls with their errors mapped to
//! HTTP statuses, plus the REST-only login gate.

use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use nos_daemon::pool::CallError;
use nos_proto::{Config, Event, IpcCodec, Request, ServiceRef, WatchdogEvent, WatchdogRequest};
use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::io::{ReadHalf, WriteHalf};
use tokio_util::codec::{FramedRead, FramedWrite};

use crate::error::{ApiError, ApiResult};

type Stream = nos_pki::Stream;

impl From<CallError> for ApiError {
    fn from(e: CallError) -> Self {
        match e {
            CallError::Unavailable(m) => ApiError::Unavailable(m),
            CallError::BadGateway(m) => ApiError::BadGateway(m),
            CallError::GatewayTimeout(m) => ApiError::GatewayTimeout(m),
            CallError::Config(m) => ApiError::from_config(m),
        }
    }
}

/// Shared by every handler: the daemon pool and the login lockout gate.
#[derive(Clone)]
pub struct Daemons {
    inner: nos_daemon::pool::Daemons,
    pub(crate) login_gate: Arc<crate::login::LoginGate>,
}

impl Deref for Daemons {
    type Target = nos_daemon::pool::Daemons;
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl Daemons {
    pub fn new(watchdog_socket: PathBuf, config_socket: PathBuf) -> Self {
        Self {
            inner: nos_daemon::pool::Daemons::new(watchdog_socket, config_socket),
            login_gate: Arc::default(),
        }
    }

    /// The pool `nos-daemon`'s listener and auth use.
    pub fn pool(&self) -> nos_daemon::pool::Daemons {
        self.inner.clone()
    }

    /// The login lockout gate, for `login::follow_policy`.
    pub fn login_gate(&self) -> Arc<crate::login::LoginGate> {
        self.login_gate.clone()
    }

    /// See `nos_daemon::pool::Daemons::call`.
    pub async fn call<Req, Ev>(
        &self,
        socket: &Path,
        role: impl AsRef<str>,
        name: &str,
        req: Req,
    ) -> ApiResult<Ev>
    where
        Req: Serialize,
        Ev: DeserializeOwned,
    {
        Ok(self.inner.call(socket, role, name, req).await?)
    }

    /// Resolves `service` through the watchdog broker, then `call`s it.
    pub async fn service<Req, Ev>(&self, service: ServiceRef, req: Req) -> ApiResult<Ev>
    where
        Req: Serialize,
        Ev: DeserializeOwned,
    {
        Ok(self.inner.service(service, req).await?)
    }

    /// See `nos_daemon::pool::Daemons::open_stream`.
    pub async fn open_stream<Req, Ev>(
        &self,
        service: ServiceRef,
        req: Req,
    ) -> ApiResult<(
        FramedRead<ReadHalf<Stream>, IpcCodec<Ev>>,
        FramedWrite<WriteHalf<Stream>, IpcCodec<Req>>,
    )>
    where
        Req: Serialize,
        Ev: DeserializeOwned,
    {
        Ok(self.inner.open_stream(service, req).await?)
    }

    /// One request to `nos-configd`, with its `Event::Error` mapped to a status.
    pub async fn config(&self, req: Request) -> ApiResult<Event> {
        Ok(self.inner.config(req).await?)
    }

    /// The running config.
    pub async fn running_config(&self) -> ApiResult<Config> {
        Ok(self.inner.running_config().await?)
    }

    /// Whether `name` is a user in the running config (cheap probe, #755).
    pub async fn user_exists(&self, name: &str) -> ApiResult<bool> {
        Ok(self.inner.user_exists(name).await?)
    }

    /// Names of the running config's BGP instances (#759).
    pub async fn bgp_instance_names(&self) -> ApiResult<Vec<String>> {
        Ok(self.inner.names(Request::ListBgpInstances).await?)
    }

    /// Names of the running config's OSPF instances (#759).
    pub async fn ospf_instance_names(&self) -> ApiResult<Vec<String>> {
        Ok(self.inner.names(Request::ListOspfInstances).await?)
    }

    /// Names of the running config's `OSPFv3` instances (#759).
    pub async fn ospfv3_instance_names(&self) -> ApiResult<Vec<String>> {
        Ok(self.inner.names(Request::ListOspfv3Instances).await?)
    }

    /// Names of the running config's IS-IS instances.
    pub async fn isis_instance_names(&self) -> ApiResult<Vec<String>> {
        Ok(self.inner.names(Request::ListIsisInstances).await?)
    }

    /// `rest_api` pinned to routing table `table` (#759, #758).
    pub async fn rest_api(&self, table: &str) -> ApiResult<Option<nos_proto::RestApi>> {
        Ok(self.inner.rest_api(table).await?)
    }

    /// One request to `nos-watchdogd`'s broker.
    pub async fn broker(&self, req: WatchdogRequest) -> ApiResult<WatchdogEvent> {
        Ok(self.inner.broker(req).await?)
    }
}

pub fn unexpected(daemon: &str, ev: &impl std::fmt::Debug) -> ApiError {
    nos_daemon::pool::unexpected(daemon, ev).into()
}
