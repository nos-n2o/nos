# A scripted BGP speaker for the opaque families (#2061). It sends the UPDATE
# bodies of one step at a time (the first at session up, the next at each
# SIGUSR1) and prints every UPDATE it gets as `rx <type>/<flags>/<value> ...`,
# in hex, so the phase can check another speaker's output byte for byte.
# Placeholders (@IP_A@ ...) are filled in by the phase.
import signal, socket, struct, threading, time

IP_A, ASN, RID = "@IP_A@", @ASN@, "@RID@"
CAPS = bytes.fromhex("@CAPS@")
STEPS = @STEPS@

go = threading.Semaphore(0)
signal.signal(signal.SIGUSR1, lambda *_: go.release())


def msg(kind, body):
    return b"\xff" * 16 + struct.pack("!HB", 19 + len(body), kind) + body


def read(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            print("speaker: the peer closed the connection", flush=True)
            raise SystemExit(1)
        buf += chunk
    return buf


def recv(sock):
    length, kind = struct.unpack("!HB", read(sock, 19)[16:])
    return kind, read(sock, length - 19)


def show(body):
    skip = 2 + struct.unpack("!H", body[:2])[0]
    left = body[skip + 2 :]
    out = []
    while left:
        flags, kind = left[0], left[1]
        head = 4 if flags & 0x10 else 3
        size = int.from_bytes(left[2:head], "big")
        out.append(f"{kind}/{flags & 0xEF:02x}/{left[head:head + size].hex()}")
        left = left[head + size :]
    print("rx " + " ".join(out), flush=True)


caps = CAPS + bytes([65, 4]) + struct.pack("!I", ASN)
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
while recv(sock)[0] != 1:
    pass
sock.sendall(msg(4, b""))
while recv(sock)[0] != 4:
    pass
print("speaker: session up", flush=True)


def drain():
    while True:
        kind, body = recv(sock)
        if kind == 2:
            show(body)
        elif kind == 3:
            print("speaker: notification " + body.hex(), flush=True)


def keepalive():
    while True:
        time.sleep(10)  # pace: BGP keepalive interval of the scripted peer (hold 90 s)
        sock.sendall(msg(4, b""))


threading.Thread(target=drain, daemon=True).start()
threading.Thread(target=keepalive, daemon=True).start()

for n, step in enumerate(STEPS):
    for body in step:
        sock.sendall(msg(2, bytes.fromhex(body)))
    print(f"speaker: step {n} sent", flush=True)
    while not go.acquire(timeout=1):
        pass
while True:
    time.sleep(60)  # pace: parks the scripted peer, keepalives run in the thread
