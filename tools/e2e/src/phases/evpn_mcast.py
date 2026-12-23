# `evpn-mcast-nlri` (#1578): a scripted BGP speaker that sends RFC 9251 EVPN
# Type 6/7/8 routes (GoBGP 4.9.0 cannot craft them) plus a Type 3 carrying the
# Multicast Flags community, then malformed ones and an MP_UNREACH with other
# flags. Placeholders (@IP_A@ ...) are filled in by the phase.
import socket, struct, threading, time

IP_A, ASN, RID, NEXT_HOP = "@IP_A@", @ASN@, "@RID@", "@IP_G@"

RD = struct.pack("!HHI", 0, 65010, 1)  # 65010:1
RT = struct.pack("!HHI", 0x0002, 65010, 10000)  # RT:65010:10000
ENCAP = bytes([0x03, 0x0C, 0, 0, 0, 0, 0, 8])  # VXLAN
MCAST_FLAGS = bytes([0x06, 0x09, 0x00, 0x03, 0, 0, 0, 0])  # I | M
ESI = bytes([0x00, 1, 2, 3, 4, 5, 6, 7, 8, 9])
ES_IMPORT = bytes([0x06, 0x02]) + ESI[1:7]
EVI_RT = bytes([0x06, 0x0A]) + RT[2:]  # EVI-RT 65010:10000
ORIG = socket.inet_aton(NEXT_HOP)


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


def attr(flags, kind, value):
    return bytes([flags, kind, len(value)]) + value


def nlri(route_type, body):
    return bytes([route_type, len(body)]) + body


def ip(addr):
    packed = socket.inet_pton(socket.AF_INET6 if ":" in addr else socket.AF_INET, addr)
    return bytes([len(packed) * 8]) + packed


def group(src, grp, orig=NEXT_HOP):
    return (bytes([0]) if src is None else ip(src)) + ip(grp) + ip(orig)


def t3():
    return nlri(3, RD + struct.pack("!I", 0) + ip(NEXT_HOP))


RD2 = struct.pack("!HHI", 0, 65010, 2)  # 65010:2


def t2(mac_len=48):
    # RD ESI tag mac-len mac ip-len label (33 bytes); #1789 uses mac_len 47.
    return nlri(2, RD2 + bytes(10) + struct.pack("!I", 0) + bytes([mac_len])
                + bytes([0, 0, 0, 0, 0x2A, 0x01]) + bytes([0]) + bytes([0x00, 0x27, 0x10]))


def t5_bad():
    # #1789: a Type-5 body of 40 bytes (valid ones are 34 or 58).
    return nlri(5, bytes(40))


def t6(src, grp, flags):
    return nlri(6, RD + struct.pack("!I", 0) + group(src, grp) + bytes([flags]))


def t7(src, grp, flags):
    return nlri(7, RD + ESI + struct.pack("!I", 0) + group(src, grp) + bytes([flags]))


def t8(src, grp, flags, max_resp=30):
    return nlri(
        8,
        RD + ESI + struct.pack("!I", 0) + group(src, grp)
        + struct.pack("!IBB", 0, max_resp, flags),
    )


def reach(nlris, communities):
    nh = socket.inet_aton(NEXT_HOP)
    mp = struct.pack("!HBB", 25, 70, len(nh)) + nh + bytes([0]) + nlris
    attrs = (
        attr(0x40, 1, bytes([0]))
        + attr(0x40, 2, bytes([2, 1]) + struct.pack("!I", ASN))
        + attr(0x80, 14, mp)
        + attr(0xC0, 16, b"".join(communities))
    )
    return msg(2, struct.pack("!HH", 0, len(attrs)) + attrs)


def unreach(nlris):
    attrs = attr(0x80, 15, struct.pack("!HB", 25, 70) + nlris)
    return msg(2, struct.pack("!HH", 0, len(attrs)) + attrs)


caps = (
    bytes([1, 4, 0, 25, 0, 70])  # multiprotocol l2vpn evpn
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
print("evpnmcast: session up", flush=True)


def drain():
    while True:
        recv(sock)


def keepalive():
    while True:
        time.sleep(10)  # pace: BGP keepalive interval of the scripted peer (hold 90 s)
        sock.sendall(msg(4, b""))


threading.Thread(target=drain, daemon=True).start()
threading.Thread(target=keepalive, daemon=True).start()
time.sleep(2)  # pace: send schedule of the scripted peer: the stimulus order the phase asserts on

# Good routes: Type 3 + Multicast Flags EC, Type 6 IPv4 (S,G) (v2 + IE) and
# IPv6 (*,G) (MLDv2), Type 7 and 8 with one ES-Import RT and one EVI-RT.
sock.sendall(reach(t3(), [RT, ENCAP, MCAST_FLAGS]))
sock.sendall(reach(t6("10.0.0.5", "232.1.1.1", 0x0A) + t6(None, "ff0e::1", 0x02), [RT, ENCAP]))
sock.sendall(reach(t7("10.0.0.5", "232.1.1.1", 0x02) + t8(None, "ff0e::1", 0x02), [ES_IMPORT, EVI_RT]))
time.sleep(2)  # pace: send schedule of the scripted peer: the stimulus order the phase asserts on
# Malformed: Type 7 without an EVI-RT, Type 8 with two, Type 6 IPv6 with v3.
sock.sendall(reach(t7("10.0.0.6", "232.2.2.2", 0x02), [ES_IMPORT]))
sock.sendall(reach(t8("10.0.0.6", "232.3.3.3", 0x02), [ES_IMPORT, EVI_RT, EVI_RT]))
sock.sendall(reach(t6(None, "ff0e::9", 0x04), [RT, ENCAP]))
time.sleep(2)  # pace: send schedule of the scripted peer: the stimulus order the phase asserts on
# Withdraw the Type 6 (S,G) carrying flags different from the announced ones.
sock.sendall(unreach(t6("10.0.0.5", "232.1.1.1", 0x04)))
time.sleep(2)  # pace: send schedule of the scripted peer: the stimulus order the phase asserts on
# #1789: bad NLRI between valid ones: a Type 3 (RD 65010:2), a Type 2 with MAC
# length 47, a Type 5 with a 40-byte body, a valid Type 2 (RD 65010:2).
sock.sendall(reach(
    nlri(3, RD2 + struct.pack("!I", 0) + ip(NEXT_HOP)) + t2(47) + t5_bad() + t2(),
    [RT, ENCAP]))
print("evpnmcast: done", flush=True)
while True:
    time.sleep(60)  # pace: parks the scripted peer, keepalives run in the thread
