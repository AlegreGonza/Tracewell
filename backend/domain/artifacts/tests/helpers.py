"""Constructores de capturas sintéticas: TCP, FTP y mensajes SMB2."""
import struct

import dpkt

from backend.domain.artifacts.extract import extract_artifacts
from backend.domain.pcap.reader import Packet
from backend.domain.sessions.tests.test_grouper import eth_ip

C, S = "10.0.0.1", "10.0.0.2"
SYN, SYNACK, ACK, PSH, FIN = 0x02, 0x12, 0x10, 0x18, 0x11


def tcp(src, sport, dst, dport, seq, data=b"", flags=ACK, cut=0):
    """Un paquete TCP; `cut` quita esos bytes del final (como un snaplen)."""
    seg = dpkt.tcp.TCP(sport=sport, dport=dport, seq=seq & 0xFFFFFFFF, flags=flags, data=data)
    raw = bytes(eth_ip(seg, dpkt.ip.IP_PROTO_TCP, src, dst))
    return Packet(1.0, raw[:len(raw) - cut], len(raw))


class Conn:
    """Una conexión TCP que lleva sola los números de secuencia."""

    def __init__(self, cport, sport, client=C, server=S):
        self.ends = {"c": (client, cport, server, sport), "s": (server, sport, client, cport)}
        self.seq = {"c": 1000, "s": 5000}

    def raw(self, who, seq, data=b"", flags=PSH, cut=0):
        return tcp(*self.ends[who], seq, data, flags, cut)

    def syn(self):
        out = [self.raw("c", self.seq["c"], flags=SYN), self.raw("s", self.seq["s"], flags=SYNACK)]
        self.seq["c"] += 1
        self.seq["s"] += 1
        return out

    def send(self, who, data, flags=PSH):
        pkt = self.raw(who, self.seq[who], data, flags)
        self.seq[who] += len(data)
        return pkt

    def fin(self, who):
        pkt = self.raw(who, self.seq[who], flags=FIN)
        self.seq[who] += 1
        return pkt


def only(packets):
    result = extract_artifacts(packets)
    assert len(result.artifacts) == 1, result
    return result.artifacts[0]


# ------------------------------------------------------------------ FTP

DATA_PORT = 50000


def comma(ip, port):
    return ",".join(ip.split(".") + [str(port >> 8), str(port & 255)])


def say(ctl, who, *lines):
    return [ctl.send(who, line.encode() + b"\r\n") for line in lines]


def pasv(ctl, port=DATA_PORT, ip=S):
    return say(ctl, "c", "PASV") + say(ctl, "s", f"227 Entering Passive Mode ({comma(ip, port)}).")


def ftp_download(content=b"MZ" + b"x" * 3000, name="tool.exe", binary=True, reply="226 Done", size=None):
    ctl, data = Conn(40000, 21), Conn(41000, DATA_PORT)
    pk = ctl.syn()
    if binary:
        pk += say(ctl, "c", "TYPE I") + say(ctl, "s", "200 ok")
    if size is not None:
        pk += say(ctl, "c", f"SIZE {name}") + say(ctl, "s", f"213 {size}")
    pk += pasv(ctl) + data.syn() + say(ctl, "c", f"RETR {name}") + say(ctl, "s", "150 Opening")
    pk += [data.send("s", content[i:i + 1000]) for i in range(0, len(content), 1000)]
    return pk + [data.fin("s")] + say(ctl, "s", reply)


# ------------------------------------------------- SMB2 (formatos de [MS-SMB2] 2.2)

FID = bytes(range(1, 17))
CREATE, CLOSE, READ, WRITE, TREE, SETINFO = 5, 6, 8, 9, 3, 17


def smb_header(cmd, mid, response, status=0, flags=0, tree=1, session=7):
    return struct.pack("<4sHHIHHIIQIIQ16s", b"\xfeSMB", 64, 1, status, cmd, 1,
                       flags | (1 if response else 0), 0, mid, 0, tree, session, b"\0" * 16)


def nbss(message):
    return struct.pack(">I", len(message)) + message


def create_req(mid, name="docs\\a.bin", tree=1):
    raw = name.encode("utf-16-le")
    body = struct.pack("<HBBIQQIIIIIHHII", 57, 0, 0, 2, 0, 0, 0, 0, 0, 1, 0, 120, len(raw), 0, 0)
    return smb_header(CREATE, mid, False, tree=tree) + body + raw


def create_rsp(mid, eof=0, action=1, attrs=0x80, fid=FID, tree=1):
    body = struct.pack("<HBBIQQQQQQII16sII", 89, 0, 0, action, 0, 0, 0, 0, 0, eof, attrs, 0, fid, 0, 0)
    return smb_header(CREATE, mid, True, tree=tree) + body


def close_req(mid, fid=FID):
    return smb_header(CLOSE, mid, False) + struct.pack("<HHI16s", 24, 0, 0, fid)


def close_rsp(mid, eof=None):
    body = struct.pack("<HHIQQQQQQI", 60, 0 if eof is None else 1, 0, 0, 0, 0, 0, 0, eof or 0, 0)
    return smb_header(CLOSE, mid, True) + body


def read_req(mid, offset, length, fid=FID, tree=1):
    body = struct.pack("<HBBIQ16sIIIHH", 49, 0x50, 0, length, offset, fid, 0, 0, 0, 0, 0) + b"\0"
    return smb_header(READ, mid, False, tree=tree) + body


def read_rsp(mid, data, status=0, tree=1):
    body = struct.pack("<HBBIII", 17, 80, 0, len(data), 0, 0) + data
    return smb_header(READ, mid, True, status, tree=tree) + body


def write_req(mid, offset, data, fid=FID, channel=0):
    body = struct.pack("<HHIQ16sIIHHI", 49, 112, len(data), offset, fid, channel, 0, 0, 0, 0)
    return smb_header(WRITE, mid, False) + body + data


def write_rsp(mid, count, status=0):
    return smb_header(WRITE, mid, True, status) + struct.pack("<HHIIHH", 17, 0, count, 0, 0, 0)


def set_eof_req(mid, eof, fid=FID):
    body = struct.pack("<HBBIHHI16sQ", 33, 1, 20, 8, 96, 0, 0, fid, eof)
    return smb_header(SETINFO, mid, False) + body


def set_eof_rsp(mid):
    return smb_header(SETINFO, mid, True) + struct.pack("<H", 2)


class Smb(Conn):
    def __init__(self, cport=42000):
        super().__init__(cport, 445)

    def c(self, message):
        return self.send("c", nbss(message))

    def s(self, message):
        return self.send("s", nbss(message))

    def open(self, mid=1, name="docs\\a.bin", **kw):
        return [self.c(create_req(mid, name)), self.s(create_rsp(mid, **kw))]

    def read(self, mid, offset, data, fid=FID):
        return [self.c(read_req(mid, offset, len(data), fid)), self.s(read_rsp(mid, data))]

    def write(self, mid, offset, data):
        return [self.c(write_req(mid, offset, data)), self.s(write_rsp(mid, len(data)))]

    def close(self, mid=99, eof=None):
        return [self.c(close_req(mid)), self.s(close_rsp(mid, eof))]
