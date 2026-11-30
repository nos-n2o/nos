//! uapi values, read from `linux/rtnetlink.h` and `linux/if_bridge.h`, and
//! checked against a real 7.x kernel dump (`tests/dump.hex`).

pub const RTM_NEWMDB: u16 = 84;
pub const RTM_DELMDB: u16 = 85;
/// The kernel answers a dump with this type, not `RTM_NEWMDB`.
pub const RTM_GETMDB: u16 = 86;

pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;
pub const NLM_F_REQUEST: u16 = 0x1;
pub const NLM_F_ACK: u16 = 0x4;
pub const NLM_F_REPLACE: u16 = 0x100;
pub const NLM_F_CREATE: u16 = 0x400;
pub const NLM_F_DUMP: u16 = 0x300;
pub const NLA_F_NESTED: u16 = 0x8000;
/// `RTNLGRP_MDB`: the multicast group of MDB change notifications.
pub const RTNLGRP_MDB: u32 = 26;

pub const AF_BRIDGE: u8 = 7;

/// `MDBA_SET_ENTRY` / `MDBA_SET_ENTRY_ATTRS`: the add/del request's attributes.
pub const MDBA_SET_ENTRY: u16 = 1;
pub const MDBA_SET_ENTRY_ATTRS: u16 = 2;
/// `MDBE_ATTR_*` of `MDBA_SET_ENTRY_ATTRS` (a VXLAN MDB entry's remote).
pub const MDBE_ATTR_SOURCE: u16 = 1;
pub const MDBE_ATTR_DST: u16 = 5;
pub const MDBE_ATTR_SRC_VNI: u16 = 9;

pub const MDBA_MDB: u16 = 1;
pub const MDBA_ROUTER: u16 = 2;
pub const MDBA_MDB_ENTRY: u16 = 1;
pub const MDBA_MDB_ENTRY_INFO: u16 = 1;
pub const MDBA_ROUTER_PORT: u16 = 1;

pub const MDBA_MDB_EATTR_TIMER: u16 = 1;
pub const MDBA_MDB_EATTR_SRC_LIST: u16 = 2;
pub const MDBA_MDB_EATTR_GROUP_MODE: u16 = 3;
pub const MDBA_MDB_EATTR_SOURCE: u16 = 4;
pub const MDBA_MDB_SRCLIST_ENTRY: u16 = 1;
pub const MDBA_MDB_SRCATTR_ADDRESS: u16 = 1;
pub const MDBA_MDB_SRCATTR_TIMER: u16 = 2;

pub const MDBA_ROUTER_PATTR_TYPE: u16 = 2;
pub const MDB_RTR_TYPE_PERM: u8 = 2;

/// `br_mdb_entry.state`.
pub const MDB_PERMANENT: u8 = 1;
/// `MCAST_INCLUDE` (`MCAST_EXCLUDE` is 0).
pub const MCAST_INCLUDE: u8 = 1;

pub const ETH_P_IP: u16 = 0x0800;
pub const ETH_P_IPV6: u16 = 0x86dd;

/// `struct br_mdb_entry`: ifindex, state, flags, vid, 16-byte address,
/// BE proto, 2 bytes padding.
pub const ENTRY_LEN: usize = 28;
