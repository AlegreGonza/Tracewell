"""DNS sobre TCP en el análisis: tabla de consultas y nombres de las IP."""
import socket
import struct

import dpkt

from backend.domain.analysis.analyzer import analyze
from backend.domain.protocols.tests import tramas

CLIENT, SERVER = "10.0.0.5", "10.0.0.53"


def dns(response):
    msg = dpkt.dns.DNS(id=7, qd=[dpkt.dns.DNS.Q(name="example.com")])
    if response:
        msg.qr, msg.op = dpkt.dns.DNS_R, 0x8180
        msg.an = [dpkt.dns.DNS.RR(name="example.com", type=1, rdata=socket.inet_aton("93.184.216.34"),
                                  ip=socket.inet_aton("93.184.216.34"), ttl=60)]
    raw = bytes(msg)
    return struct.pack(">H", len(raw)) + raw


def frame(data, seq, back=False):
    src, dst, sport, dport = (SERVER, CLIENT, 53, 40000) if back else (CLIENT, SERVER, 40000, 53)
    tcp = struct.pack(">HHIIBBHHH", sport, dport, seq, 0, 0x50, 0x18, 8192, 0, 0) + data
    return tramas.eth(tramas.ipv4(tcp, proto=6, src=src, dst=dst))


def test_analyze_dns_tcp_partido_en_segmentos_anota_consulta_respuesta_y_nombre(tmp_path):
    query, answer = dns(False), dns(True)
    frames = [frame(query, 1), frame(answer[:5], 100, True), frame(answer[5:], 105, True)]
    path = tmp_path / "dns.pcap"
    with open(path, "wb") as fh:
        writer = dpkt.pcap.Writer(fh)
        for n, data in enumerate(frames):
            writer.writepkt(data, ts=1000 + n)

    names = analyze(path, []).names

    row = names.dns_log.rows()[0]
    assert (row["name"], row["queries"], row["responses"]) == ("example.com", 1, 1)
    assert names.dns == {"93.184.216.34": "example.com"}
