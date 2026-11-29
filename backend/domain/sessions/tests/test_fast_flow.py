"""`fast_flow` (struct) contra dpkt: lo que acepta tiene que salir idéntico."""
import socket
import struct

from hypothesis import given, settings
from hypothesis import strategies as st

from backend.domain.analysis.names import _layer_l4
from backend.domain.pcap.reader import Packet
from backend.domain.rules.engine import decode_layer
from backend.domain.sessions.grouper import (
    Flow,
    _layer_endpoints_flags,
    fast_flow,
    ip_layer,
    packet_endpoints,
)

# sin base de ejemplos ni azar entre corridas: el test es determinista
FIJO = settings(max_examples=600, derandomize=True, database=None, deadline=None)


def trama(proto=6, version_ihl=0x45, total=None, frag=0, opciones=b"", offset=5, flags=0x18,
          datos=b"hola", ethertype=0x0800, resto_tcp=b"", relleno=b""):
    if proto == 6:
        l4 = struct.pack(">HHIIBBHHH", 1234, 80, 1, 2, offset << 4 | flags >> 8, flags & 0xFF, 1000, 0, 0)
        l4 += resto_tcp + datos
    else:
        l4 = struct.pack(">HHHH", 5353, 53, 8 + len(datos), 0) + datos
    if total is None:
        total = 20 + len(opciones) + len(l4)
    ip = struct.pack(">BBHHHBBH4s4s", version_ihl, 0, total, 1, frag, 64, proto, 0,
                     socket.inet_aton("10.0.0.1"), socket.inet_aton("93.184.216.34"))
    return b"\xaa" * 6 + b"\xbb" * 6 + struct.pack(">H", ethertype) + ip + opciones + l4 + relleno


def comprobar(data):
    """Si `fast_flow` decide, los tres consumidores ven lo mismo que con dpkt."""
    flow = fast_flow(data)
    if flow is None:
        return
    capa = ip_layer(data)  # dpkt no puede lanzar ni decir «no es IP» donde struct aceptó
    paquete = Packet(1.5, data, len(data))
    assert _layer_endpoints_flags(flow) == _layer_endpoints_flags(capa)
    assert decode_layer(paquete, flow) == decode_layer(paquete, capa)
    assert _layer_l4(flow) == _layer_l4(capa)
    assert packet_endpoints(data) == _layer_endpoints_flags(capa)[0]


ROTOS = {
    "proto": st.integers(0, 255),
    "version_ihl": st.integers(0, 255),
    "total": st.integers(0, 120) | st.integers(0, 0xFFFF),
    "frag": st.sampled_from([1, 0x1FFF, 0x2001]) | st.integers(0, 0xFFFF),
    "offset": st.integers(0, 15),
    "ethertype": st.sampled_from([0x86DD, 0x8100, 0x88A8, 0x8847, 0x0806, 46, 0, 1500]),
    "opciones": st.binary(max_size=44),
    "resto_tcp": st.binary(max_size=44),
}


@st.composite
def _tramas(draw):
    """Una trama válida (con opciones IP y TCP coherentes) con hasta dos campos rotos."""
    ip, tcp = (draw(st.sampled_from([0, 0, 1, 10])) for _ in range(2))  # palabras de opciones
    campos = {
        "proto": draw(st.sampled_from([6, 17])),
        "version_ihl": 0x45 + ip, "opciones": draw(st.binary(min_size=ip * 4, max_size=ip * 4)),
        "offset": 5 + tcp, "resto_tcp": draw(st.binary(min_size=tcp * 4, max_size=tcp * 4)),
        "frag": draw(st.sampled_from([0, 0x4000, 0x2000, 0x8000])),
        "total": draw(st.sampled_from([None, 0])),
        "flags": draw(st.sampled_from([0x18, 0x100, 0x1FF]) | st.integers(0, 0x1FF)),
        "datos": draw(st.binary(max_size=60)), "relleno": draw(st.binary(max_size=20)),
    }
    for roto in draw(st.lists(st.sampled_from(sorted(ROTOS)), max_size=2, unique=True)):
        campos[roto] = draw(ROTOS[roto])
    return trama(**campos)


tramas = _tramas()


@FIJO
@given(tramas, st.integers(0, 200))
def test_fast_flow_trama_malformada_o_truncada_coincide_con_dpkt(data, corte):
    comprobar(data)
    comprobar(data[:corte])


@FIJO
@given(tramas, st.data())
def test_fast_flow_cabeceras_con_bytes_alterados_coincide_con_dpkt(data, azar):
    mutada = bytearray(data)
    for _ in range(azar.draw(st.integers(1, 4))):
        mutada[azar.draw(st.integers(0, len(mutada) - 1))] = azar.draw(st.integers(0, 255))

    comprobar(bytes(mutada))


@FIJO
@given(st.binary(max_size=120), st.binary(max_size=80))
def test_fast_flow_bytes_al_azar_coincide_con_dpkt(ruido, cola):
    comprobar(ruido)
    comprobar(b"\x00" * 12 + b"\x08\x00\x45" + cola)


def test_fast_flow_trama_comun_la_decide_struct():
    """Sin esto el diferencial podría pasar porque el camino rápido no acepta nada."""
    for data in (trama(), trama(proto=17), trama(total=0), trama(relleno=b"\0" * 6),
                 trama(version_ihl=0x46, opciones=b"\x01" * 4), trama(offset=6, resto_tcp=b"\x01" * 4),
                 trama(frag=0x2000), trama(flags=0x1FF)):
        assert isinstance(fast_flow(data), Flow)
        comprobar(data)


def test_fast_flow_lo_que_no_es_comun_queda_para_dpkt():
    for data in (b"", trama()[:53], trama(proto=1), trama(frag=1), trama(ethertype=0x8100),
                 trama(ethertype=0x86DD), trama(version_ihl=0x44), trama(offset=4)):
        assert fast_flow(data) is None
