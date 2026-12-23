"""Counts the EtherType 0x88b5 frames that arrive on IFACE for SECS seconds.

usage: l2p_count.py IFACE SECS [ETHERTYPE_HEX]
prints: frames=N macs=a,b,c   (distinct source MACs, sorted)
"""
import select
import socket
import sys
import time

iface, secs = sys.argv[1], float(sys.argv[2])
ethertype = int(sys.argv[3], 16) if len(sys.argv) > 3 else 0x88B5
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ethertype))
s.bind((iface, 0))
open("/tmp/ready", "w").close()  # the listener is bound: the caller may send
frames, macs = 0, set()
end = time.time() + secs
while True:
    left = end - time.time()
    if left <= 0:
        break
    if not select.select([s], [], [], left)[0]:
        break
    data, addr = s.recvfrom(2000)
    if addr[2] == socket.PACKET_OUTGOING:
        continue
    frames += 1
    macs.add(data[6:12].hex(":"))
print("frames=%d macs=%s" % (frames, ",".join(sorted(macs))))
