//! Hand-encoded Linux tc over a plain `NETLINK_ROUTE` socket: the `clsact`
//! qdisc, `flower`/`fw` filters with `gact`/`skbedit` actions, chains and
//! per-action stats dumps. `netlink-packet-route` types `flower` but not
//! `gact`, `skbedit` or `fw`, hence this crate. A leaf with no NOS
//! dependencies, like `nos-l2-socket`, shared by `nos-fdbd`,
//! `nos-interfaced` and `nos-acld`.
//!
//! [`send`] and [`dump`] block: call them from `spawn_blocking`.

mod consts;
mod decode;
mod encode;
mod genl;
mod socket;

pub use decode::{ClassStats, FilterStats, QdiscStats};
pub use encode::{
    encode, handle, Action, ActionKind, Filter, FlowerKeys, Hook, Kind, Pedit, PeditFamily,
    Protocol, Qdisc, QdiscKind, RateUnit, Request, Verdict, FLAG_FRAG_IS_FIRST, FLAG_IS_FRAGMENT,
    QDISC_ROOT,
};
pub use genl::{Psample, Sample};
pub use socket::{dump, dump_classes, dump_qdiscs, psample, send, SampleSocket};
