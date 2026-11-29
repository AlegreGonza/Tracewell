"""Mensajes DNS sobre TCP, reensamblados por sentido."""
import struct

import dpkt

from backend.domain.artifacts.tcp import Segment
from backend.domain.protocols import dns_tcp
from backend.domain.protocols.dns_tcp import DnsTcp

SYN, ACK, FIN, RST = 0x02, 0x10, 0x01, 0x04


def message(name="example.com", ident=1):
    return bytes(dpkt.dns.DNS(id=ident, qd=[dpkt.dns.DNS.Q(name=name)]))


def framed(*messages):
    return b"".join(struct.pack(">H", len(m)) + m for m in messages)


def seg(data, seq=1000, flags=ACK, sport=40000, dport=53, length=None):
    return Segment("10.0.0.1", sport, "10.0.0.53", dport, seq, flags, data, len(data) if length is None else length)


def test_add_un_mensaje_en_un_segmento_lo_entrega_sin_prefijo():
    assert DnsTcp().add(seg(framed(message()))) == [message()]


def test_add_dos_mensajes_en_un_segmento_entrega_los_dos():
    first, second = message("a.test"), message("b.test", 2)

    assert DnsTcp().add(seg(framed(first, second))) == [first, second]


def test_add_mensaje_partido_byte_a_byte_se_entrega_una_vez():
    dns, data = DnsTcp(), framed(message())

    out = [m for i in range(len(data)) for m in dns.add(seg(data[i:i + 1], 1000 + i))]

    assert out == [message()]


def test_add_segmentos_desordenados_se_reordenan():
    dns, data = DnsTcp(), framed(message())
    dns.add(seg(b"", 999, SYN))
    late = dns.add(seg(data[10:], 1010))

    assert late == [] and dns.add(seg(data[:10], 1000)) == [message()]


def test_add_retransmision_no_repite_el_mensaje():
    dns, data = DnsTcp(), framed(message())
    dns.add(seg(data))

    assert dns.add(seg(data)) == []


def test_add_otro_puerto_se_ignora():
    dns = DnsTcp()

    assert dns.add(seg(framed(message()), dport=80)) == [] and len(dns) == 0


def test_add_arranque_a_mitad_de_mensaje_no_inventa_mensajes():
    dns, data = DnsTcp(), framed(message())

    first = dns.add(seg(data[7:], 1007))
    after = dns.add(seg(framed(message()), 1000 + len(data)))

    assert first + after == [] and dns.desynced == 1


def test_add_syn_nuevo_recupera_un_sentido_desincronizado():
    dns = DnsTcp()
    dns.add(seg(b"\x00\x01zzzz"))
    dns.add(seg(b"", 5000, SYN))

    assert dns.add(seg(framed(message()), 5001)) == [message()]


def test_add_segmento_recortado_deja_de_leer_ese_sentido():
    dns, data = DnsTcp(), framed(message())
    dns.add(seg(data[:8], length=len(data)))

    assert dns.add(seg(framed(message()), 1000 + len(data))) == [] and dns.desynced == 1


def test_add_mas_conexiones_que_el_tope_olvida_las_viejas(monkeypatch):
    monkeypatch.setattr(dns_tcp, "MAX_STREAMS", 3)
    dns = DnsTcp()

    for port in range(50):
        dns.add(seg(b"\x04\x00partial", sport=1000 + port))

    assert len(dns) == 3


def test_add_olvidar_conexiones_devuelve_su_memoria(monkeypatch):
    monkeypatch.setattr(dns_tcp, "MAX_STREAMS", 1)
    dns = DnsTcp()
    for port in range(20):
        dns.add(seg(b"\x04\x00partial", sport=1000 + port))
        dns.add(seg(b"later", 5000, sport=1000 + port))

    dns.add(seg(b"", flags=RST, sport=1019))

    assert len(dns) == 0 and dns.buffered == 0


def test_add_memoria_agotada_no_pasa_del_tope(monkeypatch):
    monkeypatch.setattr(dns_tcp, "MAX_BUFFERED", 1000)
    dns = DnsTcp()

    for port in range(20):
        dns.add(seg(b"\xff\xff" + b"\0" * 400, sport=1000 + port))

    assert 0 < dns.buffered <= 1000


def test_add_fin_cierra_la_conexion():
    dns = DnsTcp()

    out = dns.add(seg(framed(message()), flags=ACK | FIN))

    assert out == [message()] and len(dns) == 0 and dns.buffered == 0
