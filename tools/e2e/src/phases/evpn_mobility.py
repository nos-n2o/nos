# `evpn-fdb`, MAC mobility across a withdraw (#1785, #1784): a scripted BGP
# speaker (GoBGP cannot choose a next hop and a sequence per route). Step 1
# announces one MAC from PE1 with MAC Mobility sequence 3; on each SIGUSR1 the
# next step runs: 2 withdraws it, 3 announces it from PE2 with no MAC Mobility
# community. Placeholders (@IP_A@ ...) are filled in by the phase.
import signal, socket, struct, threading, time

IP_A, ASN, RID = "@IP_A@", @ASN@, "@RID@"
PE1, PE2, MAC = "@PE1@", "@PE2@", "@MAC@"
VNI, RT_AS, RT_NUM = @VNI@, @RT_AS@, @RT_NUM@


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


def t2(rd_n):
    mac = bytes(int(x, 16) for x in MAC.split(":"))
    rd = struct.pack("!HHI", 0, RT_AS, rd_n)
    body = (rd + bytes(10) + struct.pack("!I", 0) + bytes([48]) + mac + bytes([0])
            + VNI.to_bytes(3, "big"))
    return bytes([2, len(body)]) + body


def reach(pe, rd_n, seq):
    nh = socket.inet_aton(pe)
    mp = struct.pack("!HBB", 25, 70, 4) + nh + bytes([0]) + t2(rd_n)
    ecs = struct.pack("!HHI", 0x0002, RT_AS, RT_NUM) + bytes([0x03, 0x0C, 0, 0, 0, 0, 0, 8])
    if seq is not None:
        ecs += bytes([0x06, 0x00, 0x00, 0x00]) + struct.pack("!I", seq)
    attrs = (
        attr(0x40, 1, bytes([0]))
        + attr(0x40, 2, bytes([2, 1]) + struct.pack("!I", ASN))
        + attr(0x80, 14, mp)
        + attr(0xC0, 16, ecs)
    )
    return msg(2, struct.pack("!HH", 0, len(attrs)) + attrs)


def unreach(rd_n):
    attrs = attr(0x80, 15, struct.pack("!HB", 25, 70) + t2(rd_n))
    return msg(2, struct.pack("!HH", 0, len(attrs)) + attrs)


caps = (
    bytes([1, 4, 0, 25, 0, 70])  # multiprotocol l2vpn evpn
    + bytes([65, 4]) + struct.pack("!I", ASN)  # four-octet AS
)
params = bytes([2, len(caps)]) + caps
open_body = struct.pack("!BHH", 4, ASN, 90) + socket.inet_aton(RID) + bytes([len(params)]) + params

step = threading.Semaphore(0)
signal.signal(signal.SIGUSR1, lambda *_: step.release())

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
print("evpnmobility: session up", flush=True)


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

sock.sendall(reach(PE1, 1, 3))
print("evpnmobility: step 1 sent", flush=True)
step.acquire()
sock.sendall(unreach(1))
print("evpnmobility: step 2 sent", flush=True)
step.acquire()
sock.sendall(reach(PE2, 2, None))
print("evpnmobility: step 3 sent", flush=True)
while True:
    time.sleep(60)  # pace: parks the scripted peer, keepalives run in the thread
