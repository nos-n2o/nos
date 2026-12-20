"""A multicast host for the `mroute`/`pim-*` phases (#1827): IGMP/MLD
reports and queries, a UDP multicast stream, and a receive counter, all as
hand-built frames on one interface (AF_PACKET), so the router container
needs no address or tool for it.

Usage: python3 -c <this> <command> [args]
  igmp3 <if> <src> <group> [source...]   IGMPv3 report: IS_IN(sources), or IS_EX({}) without sources
  igmp3-leave <if> <src> <group> [source...]  IGMPv3 TO_IN({}) / BLOCK(sources)
  igmp2 <if> <src> <group>               IGMPv2 report
  igmp2-leave <if> <src> <group>         IGMPv2 leave
  igmp-query <if> <src>                  IGMPv3 general query (a foreign querier)
  mld2 <if> <src-ll> <group> [source...] MLDv2 report (IS_IN / IS_EX({}))
  mld2-leave <if> <src-ll> <group> [source...]
  send <if> <src> <group> <count> <ttl> [pps]  UDP stream to port 5000
  count <if> <group> <secs>              prints "got <n> ttl <t>" for UDP to the group
"""
import ipaddress
import socket
import struct
import sys
import time

SRC_MAC = bytes.fromhex("0200000000c1")


def csum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f">{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def mac_of(dst):
    d = ipaddress.ip_address(dst)
    if d.version == 4:
        return bytes.fromhex("01005e") + (int(d) & 0x7FFFFF).to_bytes(3, "big")
    return bytes.fromhex("3333") + d.packed[-4:]


def send_frame(iface, dst, pkt, ethertype):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind((iface, 0))
    s.send(mac_of(dst) + SRC_MAC + struct.pack(">H", ethertype) + pkt)
    s.close()


def ipv4(src, dst, proto, payload, ttl=1, ra=False):
    opt = struct.pack(">I", 0x94040000) if ra else b""
    ihl = 5 + len(opt) // 4
    h = struct.pack(">BBHHHBBH4s4s", 0x40 | ihl, 0xC0 if ra else 0, ihl * 4 + len(payload), 0, 0, ttl, proto, 0,
                    ipaddress.ip_address(src).packed, ipaddress.ip_address(dst).packed) + opt
    h = h[:10] + struct.pack(">H", csum(h)) + h[12:]
    return h + payload


def ipv6(src, dst, nh, payload, hops=1, ra=False):
    s, d = ipaddress.ip_address(src), ipaddress.ip_address(dst)
    if nh in (58, 17):
        ps = s.packed + d.packed + struct.pack(">IBBBB", len(payload), 0, 0, 0, nh)
        off = 2 if nh == 58 else 6
        payload = payload[:off] + struct.pack(">H", csum(ps + payload)) + payload[off + 2:]
    ext, first = b"", nh
    if ra:
        ext, first = struct.pack(">BBBBHBB", nh, 0, 5, 2, 0, 1, 0), 0
    return struct.pack(">IHBB16s16s", 0x60000000, len(ext) + len(payload), first, hops, s.packed, d.packed) + ext + payload


def igmp3(iface, src, group, sources, rtype):
    rec = struct.pack(">BBH4s", rtype, 0, len(sources), ipaddress.ip_address(group).packed)
    rec += b"".join(ipaddress.ip_address(x).packed for x in sources)
    m = struct.pack(">BBHHH", 0x22, 0, 0, 0, 1) + rec
    m = m[:2] + struct.pack(">H", csum(m)) + m[4:]
    send_frame(iface, "224.0.0.22", ipv4(src, "224.0.0.22", 2, m, ra=True), 0x0800)


def igmp2(iface, src, group, leave):
    typ, dst = (0x17, "224.0.0.2") if leave else (0x16, group)
    m = struct.pack(">BBH4s", typ, 0, 0, ipaddress.ip_address(group).packed)
    m = m[:2] + struct.pack(">H", csum(m)) + m[4:]
    send_frame(iface, dst, ipv4(src, dst, 2, m, ra=True), 0x0800)


def igmp_query(iface, src):
    m = struct.pack(">BBH4sBBH", 0x11, 100, 0, b"\0" * 4, 2, 125, 0)
    m = m[:2] + struct.pack(">H", csum(m)) + m[4:]
    send_frame(iface, "224.0.0.1", ipv4(src, "224.0.0.1", 2, m, ra=True), 0x0800)


def mld2(iface, src, group, sources, rtype):
    rec = struct.pack(">BBH16s", rtype, 0, len(sources), ipaddress.ip_address(group).packed)
    rec += b"".join(ipaddress.ip_address(x).packed for x in sources)
    m = struct.pack(">BBHHH", 143, 0, 0, 0, 1) + rec
    send_frame(iface, "ff02::16", ipv6(src, "ff02::16", 58, m, ra=True), 0x86DD)


def send(iface, src, group, count, ttl, pps):
    g = ipaddress.ip_address(group)
    for i in range(count):
        udp = struct.pack(">HHHH", 4000, 5000, 8 + 16, 0) + struct.pack(">I", i) + b"x" * 12
        if g.version == 4:
            pkt = ipv4(src, group, 17, udp, ttl=ttl)
            send_frame(iface, group, pkt, 0x0800)
        else:
            send_frame(iface, group, ipv6(src, group, 17, udp, hops=ttl), 0x86DD)
        time.sleep(1 / pps)  # pace: stream rate (pps) is the stimulus
    print(f"sent {count} to {group} on {iface}")


def count(iface, group, secs):
    g = ipaddress.ip_address(group).packed
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    s.bind((iface, 0))
    s.settimeout(0.2)
    n, ttl, end = 0, None, time.time() + secs
    while time.time() < end:
        try:
            d, a = s.recvfrom(65535)
        except socket.timeout:
            continue
        if a[2] == socket.PACKET_OUTGOING:
            continue
        if d[12:14] == b"\x08\x00" and d[30:34] == g and d[23] == 17:
            n, ttl = n + 1, d[22]
        elif d[12:14] == b"\x86\xdd" and d[38:54] == g and d[20] == 17:
            n, ttl = n + 1, d[21]
    print(f"got {n} ttl {ttl}")


cmd, iface, *rest = sys.argv[1:]
if cmd == "igmp3":
    igmp3(iface, rest[0], rest[1], rest[2:], 1 if rest[2:] else 2)
elif cmd == "igmp3-leave":
    igmp3(iface, rest[0], rest[1], rest[2:], 6 if rest[2:] else 3)
elif cmd == "igmp2":
    igmp2(iface, rest[0], rest[1], False)
elif cmd == "igmp2-leave":
    igmp2(iface, rest[0], rest[1], True)
elif cmd == "igmp-query":
    igmp_query(iface, rest[0])
elif cmd == "mld2":
    mld2(iface, rest[0], rest[1], rest[2:], 1 if rest[2:] else 2)
elif cmd == "mld2-leave":
    mld2(iface, rest[0], rest[1], rest[2:], 6 if rest[2:] else 3)
elif cmd == "send":
    send(iface, rest[0], rest[1], int(rest[2]), int(rest[3]), float(rest[4]) if len(rest) > 4 else 50.0)
elif cmd == "count":
    count(iface, rest[0], float(rest[1]))
else:
    sys.exit(f"unknown command {cmd}")
print(f"{cmd} done on {iface}")
