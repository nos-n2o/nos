"""Sends one hand-crafted IGMPv2 / MLDv1 report, leave or general query out of eth1 (#1577).

Usage: python3 -c <this> <igmp|mld> <join|leave|query> <group> [iface]
(`query` ignores the group: a general query to all hosts, as a foreign querier sends, #1753.)

Runs in router-b's netns; the frame crosses the veth to router-a's eth1, a
bridge port with snooping on. A kernel IP_ADD_MEMBERSHIP would send IGMPv3
(MLDv2), which the bridge ignores while its version is the default 2 (1), so
the frames are built by hand, as lldp_flood.py does.
"""
import ipaddress
import socket
import struct
import sys

fam, action, group = sys.argv[1:4]
iface = sys.argv[4] if len(sys.argv) > 4 else "eth1"
g = ipaddress.ip_address(group)
SRC_MAC = bytes.fromhex("0200000000b1")


def csum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f">{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


if fam == "igmp":
    # v2 report 0x16 to the group, leave 0x17 to 224.0.0.2, general query 0x11
    # (max response 10 s) to 224.0.0.1.
    resp = 0
    if action == "query":
        typ, dst, resp = 0x11, ipaddress.ip_address("224.0.0.1"), 100
    else:
        typ, dst = (0x16, g) if action == "join" else (0x17, ipaddress.ip_address("224.0.0.2"))
    igmp = struct.pack(">BBH4s", typ, resp, 0, g.packed)
    igmp = igmp[:2] + struct.pack(">H", csum(igmp)) + igmp[4:]
    # IHL 6: one router-alert option (RFC 2113), TTL 1, protocol 2.
    ip = struct.pack(
        ">BBHHHBBH4s4sI",
        0x46, 0xC0, 24 + len(igmp), 0, 0, 1, 2, 0,
        ipaddress.ip_address("10.99.0.2").packed, dst.packed, 0x94040000,
    )
    ip = ip[:10] + struct.pack(">H", csum(ip)) + ip[12:]
    mac = bytes.fromhex("01005e") + (int(dst) & 0x7FFFFF).to_bytes(3, "big")
    frame = mac + SRC_MAC + struct.pack(">H", 0x0800) + ip + igmp
else:
    # v1 report 131 to the group, done 132 to ff02::2, general query 130
    # (max response 10 s) to ff02::1.
    delay = 0
    if action == "query":
        typ, dst, delay = 130, ipaddress.ip_address("ff02::1"), 10000
    else:
        typ, dst = (131, g) if action == "join" else (132, ipaddress.ip_address("ff02::2"))
    src = ipaddress.ip_address("fe80::b1")
    mld = struct.pack(">BBHHH16s", typ, 0, 0, delay, 0, g.packed)
    pseudo = src.packed + dst.packed + struct.pack(">IBBBB", len(mld), 0, 0, 0, 58)
    mld = mld[:2] + struct.pack(">H", csum(pseudo + mld)) + mld[4:]
    # Hop-by-hop: router alert (MLD) + PadN, then ICMPv6.
    hbh = struct.pack(">BBBBHBB", 58, 0, 5, 2, 0, 1, 0)
    ip = struct.pack(">IHBB16s16s", 0x60000000, len(hbh) + len(mld), 0, 1, src.packed, dst.packed)
    mac = bytes.fromhex("3333") + dst.packed[-4:]
    frame = mac + SRC_MAC + struct.pack(">H", 0x86DD) + ip + hbh + mld

s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind((iface, 0))
s.send(frame)
print(f"sent {fam} {action} {group} on {iface}")
