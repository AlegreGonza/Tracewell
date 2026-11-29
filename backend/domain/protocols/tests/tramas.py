"""Constructores de tramas mínimas para los tests."""
import socket
import struct

A, B, IN_A, IN_B = "192.0.2.1", "192.0.2.2", "10.0.0.1", "10.0.0.2"
MACS = bytes.fromhex("020000000002020000000001")


def ipv4(payload=b"", proto=17, src=A, dst=B, frag=0):
    head = struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(payload), 1, frag, 64, proto, 0)
    return head + socket.inet_aton(src) + socket.inet_aton(dst) + payload


def ipv6(payload=b"", nxt=17):
    ends = socket.inet_pton(socket.AF_INET6, "2001:db8::1") + socket.inet_pton(socket.AF_INET6, "2001:db8::2")
    return struct.pack(">IHBB", 6 << 28, len(payload), nxt, 64) + ends + payload


def udp(payload=b"", sport=40000, dport=9999):
    return struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload


def inner():
    return ipv4(udp(b"hola"), src=IN_A, dst=IN_B)


def eth(payload, etype=0x0800, macs=MACS):
    return macs + struct.pack(">H", etype) + payload


def vlan(vid, etype, payload):
    return struct.pack(">HH", vid, etype) + payload
