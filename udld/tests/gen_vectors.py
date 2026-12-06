#!/usr/bin/env python3
"""Writes vectors.txt: UDLD frames built with scapy's 802.3/LLC/SNAP layers.

scapy has no UDLD layer, so the PDU (header, TLVs) is packed here from the
RFC 5171 layout, and the checksum is RFC 5171's (ones complement of the ones
complement sum, an odd trailing byte is the LOW 8 bits of an extra word).
scapy supplies the framing, and the script asserts it dissects back as SNAP
OUI 0x00000c protocol 0x0111. Run with a venv that has scapy:

    python3 gen_vectors.py > vectors.txt

The Echo TLV layout is NOT in the RFC; it is the layout of packet.rs.
"""
import struct

from scapy.layers.l2 import Dot3, LLC, SNAP

SRC = "02:00:00:00:00:a1"


def csum(b):
    s = 0
    for i in range(0, len(b) - 1, 2):
        s += (b[i] << 8) | b[i + 1]
    if len(b) % 2:
        s += b[-1]
    while s > 0xFFFF:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def tlv(t, v):
    return struct.pack(">HH", t, len(v) + 4) + v


def pdu(opcode, flags, dev, port, echo, interval, timeout, name, seq):
    body = tlv(1, dev) + tlv(2, port)
    e = struct.pack(">H", len(echo))
    for d, p in echo:
        e += bytes([len(d)]) + d + bytes([len(p)]) + p
    body += tlv(3, e) + tlv(4, bytes([interval]))
    if timeout is not None:
        body += tlv(5, bytes([timeout]))
    body += tlv(6, name)
    if seq is not None:
        body += tlv(7, struct.pack(">I", seq))
    b = bytes([(1 << 5) | opcode, flags, 0, 0]) + body
    return b[:2] + struct.pack(">H", csum(b)) + b[4:]


def frame(p):
    f = Dot3(dst="01:00:0c:cc:cc:cc", src=SRC) / LLC(dsap=0xAA, ssap=0xAA, ctrl=3) / SNAP(OUI=0x00000C, code=0x0111) / p
    raw = bytes(f)
    d = Dot3(raw)
    assert d[SNAP].code == 0x0111 and d[SNAP].OUI == 0x00000C
    return raw


V = {
    "probe-resync": pdu(1, 2, b"0200000000a1", b"eth1", [], 7, 5, b"router-a", 1),
    "echo-reply": pdu(2, 0, b"0200000000a1", b"eth1", [(b"0200000000b2", b"eth2")], 7, 5, b"router-a", 2),
    "flush-odd-length": pdu(3, 0, b"0200000000a1", b"eth1", [], 7, None, b"router-a", None),
    "probe-short": pdu(1, 0, b"0200000000a1", b"eth1", [], 7, None, b"rtr", None),
}
for name, p in V.items():
    print(name, frame(p).hex())
