# `evpn-reflector` (#2057): an iBGP speaker (router-g) that sends the
# reflector what a real PE would not: a Type 7 without an EVI-RT (RFC 9251
# section 9.5 binds an importing PE, not a reflector), a Type 3 whose PMSI
# Tunnel attribute carries flags, an unknown optional transitive attribute and
# an EVPN route of an unknown type. Placeholders (@IP_A@ ...) are filled in by
# the phase.
import socket, struct, threading, time

IP_A, ASN, RID, NEXT_HOP = "@IP_A@", @ASN@, "@RID@", "@IP_G@"

RD = struct.pack("!HHI", 0, 65010, 1)  # 65010:1
RT = struct.pack("!HHI", 0x0002, 65000, @VNI@)  # RT:65000:<vni>, the VTEPs' import RT
ENCAP = bytes([0x03, 0x0C, 0, 0, 0, 0, 0, 8])  # VXLAN
ESI = bytes([0x00, 1, 2, 3, 4, 5, 6, 7, 8, 9])
ES_IMPORT = bytes([0x06, 0x02]) + ESI[1:7]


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
    packed = socket.inet_pton(socket.AF_INET, addr)
    return bytes([len(packed) * 8]) + packed


def reach(nlris, communities, extra=b""):
    nh = socket.inet_aton(NEXT_HOP)
    mp = struct.pack("!HBB", 25, 70, len(nh)) + nh + bytes([0]) + nlris
    attrs = (
        attr(0x40, 1, bytes([0]))
        + attr(0x40, 2, b"")  # iBGP: empty AS_PATH
        + attr(0x40, 5, struct.pack("!I", 100))  # LOCAL_PREF
        + attr(0x80, 14, mp)
        + attr(0xC0, 16, b"".join(communities))
        + extra
    )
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
print("evpnreflect: session up", flush=True)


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

# A Type 7 with an ES-Import RT and no EVI-RT.
t7_body = RD + ESI + struct.pack("!I", 0) + bytes([0]) + ip("232.2.2.2") + ip(NEXT_HOP) + bytes([0x02])
sock.sendall(reach(nlri(7, t7_body), [ES_IMPORT]))
# A Type 3 with a PMSI Tunnel attribute: flags 0x01 (leaf information
# required), ingress replication, label 10500, tunnel endpoint NEXT_HOP, and
# an unknown optional transitive attribute (type 200).
pmsi = bytes([0x01, 6]) + (10500).to_bytes(3, "big") + socket.inet_aton(NEXT_HOP)
t3 = nlri(3, RD + struct.pack("!I", 0) + ip(NEXT_HOP))
sock.sendall(reach(t3, [RT, ENCAP], attr(0xC0, 22, pmsi) + attr(0xC0, 200, b"\x01\x02\x03")))
# An EVPN route of a type nobody defines (12).
sock.sendall(reach(nlri(12, RD + bytes([1, 2, 3])), [RT, ENCAP]))
print("evpnreflect: done", flush=True)
while True:
    time.sleep(60)  # pace: parks the scripted peer, keepalives run in the thread
