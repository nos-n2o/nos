//! UDLD (RFC 5171): the PDU codec and the per-port state machine, both pure.
//! `nos-udldd` (the daemon) is the only I/O.

// ponytail: lengths are cast to the wire widths unchecked; every encoded
// string comes from this daemon (interface and host names, bounded by
// `MAX_ID_LEN`) and the echo list is capped at `MAX_ECHO_PAIRS`.
#![allow(clippy::cast_possible_truncation)]

pub mod daemon;
pub mod machine;
pub mod packet;
pub mod server;
