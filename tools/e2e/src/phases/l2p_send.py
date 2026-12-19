"""Sends COUNT raw frames (EtherType 0x88b5) out of IFACE, INTERVAL_MS apart.

usage: l2p_send.py IFACE COUNT INTERVAL_MS SRC5 DST [same|var] [ETHERTYPE_HEX]
SRC5: five hex bytes (02000000aa); the sixth is the frame index, or 0 with `same`.
"""
import socket
import sys
import time

iface, count, interval_ms, src5, dst = sys.argv[1:6]
same = len(sys.argv) > 6 and sys.argv[6] == "same"
ethertype = bytes.fromhex(sys.argv[7] if len(sys.argv) > 7 else "88b5")
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
s.bind((iface, 0))
dstb = bytes.fromhex(dst.replace(":", ""))
for i in range(int(count)):
    src = bytes.fromhex(src5) + bytes([0 if same else i % 256])
    s.send(dstb + src + ethertype + b"x" * 50)
    if int(interval_ms):
        time.sleep(int(interval_ms) / 1000.0)  # pace: sender interval is the stimulus rate
