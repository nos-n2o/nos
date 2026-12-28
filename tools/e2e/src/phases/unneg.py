# `unnegotiated-family` (#622): a scripted BGP speaker that negotiates IPv4
# unicast only, then announces NLRI of families it never negotiated (SAFI 2
# multicast, AFI 2 unicast, EVPN #1858) followed by a control IPv4 unicast prefix. No real
# implementation sends a family the peer did not agree to. Placeholders
# (@IP_A@ ...) are filled in by the phase.
import os, socket, struct, sys, threading, time

IP_A, ASN, RID, NEXT_HOP = "@IP_A@", @ASN@, "@RID@", "@IP_G@"
MCAST, V6, CONTROL = "@MCAST@", "@V6@", "@CONTROL@"
# "disable" (#2063): negotiates IPv6 too, then one malformed MP_REACH (RFC 7606 section 7.11).
MODE, V6_GOOD, V6_LATE, CONTROL2 = "@MODE@", "@V6_GOOD@", "@V6_LATE@", "@CONTROL2@"


def msg(kind, body):
    return b"\xff" * 16 + struct.pack("!HB", 19 + len(body), kind) + body


def read(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise SystemExit("router-a closed the connection")
        buf += chunk
    return buf


def recv(sock):
    head = read(sock, 19)
    length, kind = struct.unpack("!HB", head[16:])
    read(sock, length - 19)
    return kind


def nlri(prefix, family):
    addr, plen = prefix.split("/")
    plen = int(plen)
    raw = socket.inet_pton(family, addr)[: (plen + 7) // 8]
    return bytes([plen]) + raw


BASE = (
    bytes([0x40, 1, 1, 0])
    + bytes([0x40, 2, 6, 2, 1]) + struct.pack("!I", ASN)
    + bytes([0x40, 3, 4]) + socket.inet_aton(NEXT_HOP)
)


def update_legacy(prefix):
    return msg(2, struct.pack("!HH", 0, len(BASE)) + BASE + nlri(prefix, socket.AF_INET))


def update_mp(afi, safi, next_hop, prefix, family):
    value = struct.pack("!HBB", afi, safi, len(next_hop)) + next_hop + b"\x00" + nlri(prefix, family)
    attrs = bytes([0x40, 1, 1, 0]) + bytes([0x40, 2, 6, 2, 1]) + struct.pack("!I", ASN)
    attrs += bytes([0x80, 14, len(value)]) + value
    return msg(2, struct.pack("!HH", 0, len(attrs)) + attrs)


def update_evpn():
    # #1858: a valid Type-2 (RD, MAC, label, RT) on a session that never
    # negotiated EVPN.
    rd = struct.pack("!HHI", 0, ASN & 0xFFFF, 1)
    body = rd + bytes(10) + struct.pack("!I", 0) + bytes([48]) + bytes([0, 0, 0, 0, 0x16, 0x58])
    body += bytes([0]) + bytes([0x00, 0x27, 0x10])
    route = bytes([2, len(body)]) + body
    value = struct.pack("!HBB", 25, 70, 4) + socket.inet_aton(NEXT_HOP) + b"\x00" + route
    rt = struct.pack("!HHI", 0x0002, ASN & 0xFFFF, 10000)
    attrs = bytes([0x40, 1, 1, 0]) + bytes([0x40, 2, 6, 2, 1]) + struct.pack("!I", ASN)
    attrs += bytes([0x80, 14, len(value)]) + value
    attrs += bytes([0xC0, 16, len(rt)]) + rt
    return msg(2, struct.pack("!HH", 0, len(attrs)) + attrs)


def update_bad_mp_reach():
    # AFI 2 / SAFI 1 with a good next hop, then an NLRI whose prefix length (200)
    # no IPv6 prefix has: the attribute cannot decode, its family can be read.
    nh = socket.inet_pton(socket.AF_INET6, "2001:db8::1")
    value = struct.pack("!HBB", 2, 1, 16) + nh + b"\x00" + bytes([200, 1, 2, 3])
    attrs = bytes([0x40, 1, 1, 0]) + bytes([0x40, 2, 6, 2, 1]) + struct.pack("!I", ASN)
    attrs += bytes([0x80, 14, len(value)]) + value
    return msg(2, struct.pack("!HH", 0, len(attrs)) + attrs)


caps = (
    bytes([1, 4, 0, 1, 0, 1])  # multiprotocol ipv4 unicast
    + (bytes([1, 4, 0, 2, 0, 1]) if MODE == "disable" else b"")  # and ipv6 unicast
    + bytes([65, 4]) + struct.pack("!I", ASN)  # four-octet AS
)
params = bytes([2, len(caps)]) + caps
open_body = struct.pack("!BHH", 4, ASN, 90) + socket.inet_aton(RID) + bytes([len(params)]) + params

while True:
    try:
        sock = socket.create_connection((IP_A, 179), timeout=5)
        break
    except OSError:
        time.sleep(1)  # pace: connect retry rate of the scripted peer
sock.settimeout(None)
sock.sendall(msg(1, open_body))
while recv(sock) != 1:
    pass
sock.sendall(msg(4, b""))
print("unneg: session up", flush=True)


def drain():
    try:
        while True:
            recv(sock)
    except BaseException:
        # The session ended (a `clear`): start over, the connect loop below redials.
        os.execv(sys.executable, [sys.executable, "-u"] + sys.argv)


def keepalive():
    while True:
        time.sleep(10)  # pace: BGP keepalive interval of the scripted peer (hold 90 s)
        sock.sendall(msg(4, b""))


threading.Thread(target=drain, daemon=True).start()
threading.Thread(target=keepalive, daemon=True).start()
time.sleep(2)  # pace: send schedule of the scripted peer: the stimulus order the phase asserts on

if MODE == "disable":
    # RFC 4798: an IPv4-mapped next hop, resolvable on this IPv4 session.
    v6nh = socket.inet_pton(socket.AF_INET6, "::ffff:" + NEXT_HOP)
    sock.sendall(update_mp(2, 1, v6nh, V6_GOOD, socket.AF_INET6))
    sock.sendall(update_legacy(CONTROL))
    print("unneg: good routes sent", flush=True)
    time.sleep(12)  # pace: the phase learns both routes before the malformed attribute arrives
    sock.sendall(update_bad_mp_reach())
    sock.sendall(update_mp(2, 1, v6nh, V6_LATE, socket.AF_INET6))
    sock.sendall(update_legacy(CONTROL2))
    print("unneg: malformed MP_REACH sent", flush=True)
    while True:
        time.sleep(60)  # pace: parks the scripted peer, keepalives run in the thread

sock.sendall(update_mp(1, 2, socket.inet_aton(NEXT_HOP), MCAST, socket.AF_INET))
sock.sendall(update_mp(2, 1, socket.inet_pton(socket.AF_INET6, "2001:db8::1"), V6, socket.AF_INET6))
sock.sendall(update_evpn())
sock.sendall(update_legacy(CONTROL))
print("unneg: sent", flush=True)
while True:
    time.sleep(60)  # pace: parks the scripted peer, keepalives run in the thread
