//! uapi values, read from `linux/rtnetlink.h` and `linux/if_bridge.h`, and
//! checked against a real 7.x kernel dump (`tests/dump.hex`).

pub const RTM_NEWMDB: u16 = 84;
/// The kernel answers a dump with this type, not `RTM_NEWMDB`.
pub const RTM_GETMDB: u16 = 86;

pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;
pub const NLM_F_REQUEST: u16 = 0x1;
pub const NLM_F_DUMP: u16 = 0x300;

pub const AF_BRIDGE: u8 = 7;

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
