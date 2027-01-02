# nos-mroute — Linux multicast routing FFI

The kernel side of `nos-mrouted` (#1827): one `MrtSocket` per table and family (`MRT_TABLE` before `MRT_INIT`), VIFs/MIFs, MFC entries, upcalls, `SIOCGETSGCNT`, the raw PIM socket, and the netlink write that enslaves `pimreg<table>` to the VRF. No NOS dependencies.

- Pure packing (`vifctl`, `mfcctl`, `mf6cctl`, upcall parsing) is in `lib.rs` and unit-tested; every syscall is in `sys.rs`, excluded from coverage like the other socket crates. Its real test is `nos-e2e mroute` and the `pim-*` phases.
- Kernel facts (spike of #1827) are in the crate doc: 32 VIFs per table, the register VIF takes one; an iif change is an `ADD_MFC` overwrite, never DEL+ADD; `WRONGVIF` comes about once per 3 s per entry; IGMPv3 reports reach the socket only once it joins 224.0.0.22 on the VIF; `pimreg<table>` must be in the VRF.
- IPv6: the MLD filter passes 130, 131, 132, 143 only; upcalls bypass it. PIMv6 checksums are the kernel's (`IPV6_CHECKSUM` 2), IPv4 PIM checksums are the caller's.
- `PimSocket::send_from` sets source and TTL with control messages (`source_cmsgs`, pure); any local address of the VRF works, a loopback one too.
