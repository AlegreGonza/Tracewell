"""Capturas SLL, SLL2, IP crudo y loopback: mismo resultado que en Ethernet."""
import struct

import dpkt
import pytest

from backend.domain.analysis.analyzer import (
    analyze, packet_detail, packets_of_sessions, session_packets, session_stream,
)
from backend.domain.artifacts.scan import scan_artifacts
from backend.domain.protocols.tests import tramas
from backend.domain.rules.engine import evaluate, load_rules
from backend.domain.sessions.grouper import UnsupportedLinktype, group_packets
from backend.domain.pcap.reader import iter_packets

CLIENT, SERVER = "10.0.0.5", "10.0.0.9"
LINKS = {
    0: lambda ip: struct.pack("<I", 2) + ip,
    12: lambda ip: ip,
    101: lambda ip: ip,
    108: lambda ip: struct.pack(">I", 2) + ip,
    113: lambda ip: struct.pack(">HHH8sH", 0, 1, 6, b"\x02" * 6, 0x0800) + ip,
    228: lambda ip: ip,
    276: lambda ip: struct.pack(">HHIHBB8s", 0x0800, 0, 1, 1, 0, 6, b"\x02" * 6) + ip,
}


def tcp_ip(payload=b"", flags=0x18, seq=1, sport=40000, dport=80, src=CLIENT, dst=SERVER):
    tcp = struct.pack(">HHIIBBHHH", sport, dport, seq, 0, 0x50, flags, 8192, 0, 0) + payload
    return tramas.ipv4(tcp, proto=6, src=src, dst=dst)


def ips():
    scan = [tcp_ip(flags=0x02, dport=port, sport=41000 + port) for port in range(1, 41)]
    return scan + [tcp_ip(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n")]


def write(path, linktype):
    wrap = LINKS.get(linktype, tramas.eth)
    with open(path, "wb") as fh:
        writer = dpkt.pcap.Writer(fh, linktype=linktype)
        for n, ip in enumerate(ips()):
            writer.writepkt(wrap(ip), ts=1000 + n * 0.01)
    return path


@pytest.fixture(scope="module")
def rules():
    return load_rules("rules")


@pytest.mark.parametrize("linktype", sorted(LINKS))
def test_analyze_enlace_no_ethernet_da_las_mismas_sesiones_y_alertas(tmp_path, rules, linktype):
    plain = analyze(write(tmp_path / "eth.pcap", 1), rules)

    other = analyze(write(tmp_path / "otro.pcap", linktype), rules)

    ends = lambda a: [(s.src_ip, s.src_port, s.dst_ip, s.dst_port, s.packets) for s in a.result.sessions]
    assert ends(other) == ends(plain) and other.result.malformed == 0
    assert [a.rule_id for a in other.alerts] == [a.rule_id for a in plain.alerts] != []


@pytest.mark.parametrize("linktype", sorted(LINKS))
def test_analyze_enlace_no_ethernet_cuenta_bytes_originales_y_no_inventa_mac(tmp_path, linktype):
    a = analyze(write(tmp_path / "otro.pcap", linktype), [])

    session = a.result.sessions[-1]
    assert (session.bytes, session.src_mac, session.dst_mac) == (len(LINKS[linktype](ips()[-1])), None, None)


@pytest.mark.parametrize("linktype", [0, 101, 113])
def test_vistas_por_sesion_enlace_no_ethernet_leen_el_contenido(tmp_path, linktype):
    a = analyze(write(tmp_path / "otro.pcap", linktype), [])
    last, raw = len(a.result.sessions) - 1, LINKS[linktype](ips()[-1])

    rows, _ = session_packets(a, last)
    detail = packet_detail(a, rows[0].index)

    assert (rows[0].caplen, rows[0].snaplen_limited, detail.session_id) == (len(raw), False, last)
    assert "a.test" in session_stream(a, last).chunks[0]["text"]
    found = [layer for layer in detail.layers if layer["name"] != "Enlace"]
    assert [layer["name"] for layer in found][:2] == ["IPv4", "TCP"]
    assert found[0]["start"] == len(raw) - len(ips()[-1])


def test_packets_of_sessions_crudo_conserva_los_bytes_para_exportar(tmp_path):
    a = analyze(write(tmp_path / "sll.pcap", 113), [])

    raw = list(packets_of_sessions(a, [a.result.sessions[-1]], raw=True))

    assert [p.data for p in raw] == [LINKS[113](ips()[-1])]


def test_evaluate_artefactos_y_agrupado_aceptan_enlace_sll(tmp_path, rules):
    path = write(tmp_path / "sll.pcap", 113)

    grouped = group_packets(iter_packets(path), 113)

    assert len(grouped.sessions) == 41 and evaluate(rules, iter_packets(path), 113)
    assert scan_artifacts(path) is not None


@pytest.mark.parametrize("linktype", [105, 127])
def test_analyze_enlace_no_soportado_lanza(tmp_path, linktype):
    with pytest.raises(UnsupportedLinktype):
        analyze(write(tmp_path / "wifi.pcap", linktype), [])
