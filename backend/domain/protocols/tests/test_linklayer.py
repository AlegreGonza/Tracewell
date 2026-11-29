"""Tipos de enlace: dónde empieza la capa de red y la vista Ethernet equivalente."""
import struct

import pytest

from backend.domain.pcap.reader import Packet
from backend.domain.protocols import linklayer as ll
from backend.domain.protocols.tests.tramas import eth, inner, ipv6, udp, vlan
from backend.domain.sessions.grouper import packet_endpoints

IP4, IP6 = inner(), ipv6(udp(b"x"))


def view_of(data, linktype):
    return ll.link_view(Packet(1.0, data, len(data)), linktype).data


def sll(payload, proto=0x0800):
    return struct.pack(">HHH8sH", 0, 1, 6, b"\x02" * 8, proto) + payload


def sll2(payload, proto=0x0800):
    return struct.pack(">HHIHBB8s", proto, 0, 3, 1, 0, 6, b"\x02" * 8) + payload


@pytest.mark.parametrize("linktype, frame, etype, offset", [
    (ll.ETHERNET, eth(IP4), 0x0800, 14),
    (ll.SLL, sll(IP4), 0x0800, 16),
    (ll.SLL2, sll2(IP6, 0x86DD), 0x86DD, 20),
    (ll.SLL, sll(vlan(7, 0x0800, IP4), 0x8100), 0x0800, 20),
    (ll.RAW, IP4, 0x0800, 0),
    (ll.RAW, IP6, 0x86DD, 0),
    (12, IP4, 0x0800, 0),
    (ll.IPV4, IP4, 0x0800, 0),
    (ll.IPV6, IP6, 0x86DD, 0),
    (ll.NULL, struct.pack("<I", 2) + IP4, 0x0800, 4),
    (ll.NULL, struct.pack(">I", 2) + IP4, 0x0800, 4),
    (ll.NULL, struct.pack("<I", 23) + IP6, 0x86DD, 4),
    (ll.NULL, struct.pack("<I", 30) + IP6, 0x86DD, 4),
    (ll.LOOP, struct.pack(">I", 24) + IP6, 0x86DD, 4),
])
def test_network_layer_enlace_soportado_devuelve_tipo_y_posicion(linktype, frame, etype, offset):
    found = ll.network_layer(frame, linktype)

    assert (found.ethertype, found.offset) == (etype, offset)


@pytest.mark.parametrize("linktype", sorted(ll.SUPPORTED))
def test_network_layer_cortado_en_cualquier_largo_no_lanza(linktype):
    frame = sll2(vlan(1, 0x0800, IP4), 0x8100)

    for size in range(len(frame)):
        ll.network_layer(frame[:size], linktype)


def test_network_layer_enlace_desconocido_devuelve_none():
    assert ll.network_layer(eth(IP4), 147) is None


@pytest.mark.parametrize("linktype, frame", [
    (ll.RAW, b"\x00" * 30),
    (ll.IPV4, IP6),
    (ll.NULL, struct.pack("<I", 7) + IP4),
    (ll.NULL, struct.pack("<I", 2) + IP6),
])
def test_network_layer_version_o_familia_incoherente_devuelve_none(linktype, frame):
    assert ll.network_layer(frame, linktype) is None


def test_network_layer_miles_de_etiquetas_vlan_se_corta_en_el_tope():
    frame = eth(vlan(1, 0x8100, b"") * 5000, 0x8100)

    found = ll.network_layer(frame, ll.ETHERNET)

    assert len(found.vlans) == ll.MAX_VLAN_TAGS and found.ethertype == 0x8100


def test_network_layer_qinq_informa_las_dos_vlan():
    frame = eth(vlan(100, 0x8100, vlan(200, 0x0800, IP4)), 0x88A8)

    assert ll.network_layer(frame, ll.ETHERNET).vlans == (100, 200)


@pytest.mark.parametrize("linktype, frame", [
    (ll.SLL, sll(IP4)), (ll.SLL2, sll2(IP4)), (ll.RAW, IP4), (ll.NULL, struct.pack("<I", 2) + IP4),
])
def test_link_view_otro_enlace_lo_entiende_el_agrupador(linktype, frame):
    view = view_of(frame, linktype)

    assert packet_endpoints(view) == ("10.0.0.1", 40000, "10.0.0.2", 9999, 17)


def test_link_view_enlace_sin_mac_usa_difusion_que_hosts_descarta():
    assert view_of(IP4, ll.RAW)[:12] == b"\xff" * 12


def test_link_view_encabezado_ilegible_cuenta_como_danado():
    assert view_of(b"\x00\x01", ll.SLL) == b""


def test_link_view_protocolo_que_no_es_ethertype_queda_como_no_ip():
    view = view_of(sll(b"\x42\x42\x03" + b"\x00" * 30, 0x0004), ll.SLL)

    assert packet_endpoints(view) is None and view[12:14] == b"\x88\xb5"


def test_link_view_cambia_el_encabezado_y_conserva_cuanto_falto():
    original = Packet(1.0, sll(IP4)[:-2], len(sll(IP4)))

    view = ll.link_view(original, ll.SLL)

    assert view.origlen - len(view.data) == 2 and view.snaplen_limited


def test_link_view_ethernet_devuelve_el_mismo_paquete():
    original = Packet(1.0, eth(IP4), len(eth(IP4)))

    assert ll.link_view(original, ll.ETHERNET) is original
