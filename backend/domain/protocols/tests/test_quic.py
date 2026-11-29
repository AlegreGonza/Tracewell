"""QUIC Initial: cabeceras, claves, frames CRYPTO y ClientHello, contra los vectores de los RFC."""
import random
import struct

import pytest

from backend.domain.protocols import quic
from backend.domain.protocols.tests import vectores_quic as v

FLOW = ("192.0.2.1", 50000, "192.0.2.2", 443)
VERSIONS = [("V1", quic.V1), ("V2", quic.V2)]
DCID = bytes.fromhex("8394c8f03e515708")


def vector(tag, name):
    return getattr(v, f"{tag}_{name}")


def plaintext(tag):
    return vector(tag, "CRYPTO_FRAME").ljust(1162, b"\0")


class Grabado:
    """Doble de la primitiva AES: solo contesta las entradas exactas que publica el RFC."""

    def __init__(self, tag):
        self.tag = tag

    def aes_ecb(self, key, block):
        if (key, block) != (vector(self.tag, "HP"), vector(self.tag, "SAMPLE")):
            return bytes(16)
        return vector(self.tag, "MASK") + bytes(11)

    def aead_open(self, key, nonce, data, aad):
        header = vector(self.tag, "HEADER")
        nonce_rfc = bytearray(vector(self.tag, "IV"))
        nonce_rfc[-1] ^= 2  # número de paquete del vector
        expected = (vector(self.tag, "KEY"), bytes(nonce_rfc), vector(self.tag, "PACKET")[len(header):], header)
        return plaintext(self.tag) if (key, nonce, data, aad) == expected else None


class Claro:
    """Doble sin cifrado: máscara nula y el «cifrado» es el texto más 16 bytes."""

    def __init__(self, valid_key=None):
        self.opened = 0
        self.valid_key = valid_key

    def aes_ecb(self, key, block):
        return bytes(16)

    def aead_open(self, key, nonce, data, aad):
        self.opened += 1
        return data[:-16] if self.valid_key in (None, key) else None


def varint(n):
    return struct.pack(">H", 0x4000 | n)


def clear_initial(frames, dcid=DCID):
    """Initial v1 para el doble `Claro` (número de paquete de 1 byte)."""
    body = b"\x00" + frames.ljust(64, b"\0") + bytes(16)
    return b"\xc0" + struct.pack(">I", 1) + bytes([len(dcid)]) + dcid + b"\x00\x00" + varint(len(body)) + body


def crypto_frame(offset, data):
    return b"\x06" + varint(offset) + varint(len(data)) + data


def hello_bytes():
    return v.V1_CRYPTO_FRAME[4:]  # tras tipo (1 B), offset (1 B) y largo (2 B)


@pytest.mark.parametrize("tag, version", VERSIONS)
def test_client_keys_vector_del_rfc_da_clave_iv_y_mascara(tag, version):
    keys = quic.client_keys(version, DCID)

    assert keys == (vector(tag, "KEY"), vector(tag, "IV"), vector(tag, "HP"))


@pytest.mark.parametrize("tag, version", VERSIONS)
def test_parse_initial_vector_del_rfc_lee_la_cabecera_publica(tag, version):
    found = quic.parse_initial(vector(tag, "PACKET"))

    assert (found.version, found.dcid, found.scid, found.pn_offset, found.end) == (version, DCID, b"", 18, 1200)


@pytest.mark.parametrize("tag, version", VERSIONS)
def test_open_initial_vector_del_rfc_quita_la_proteccion(tag, version):
    packet = vector(tag, "PACKET")

    opened = quic.open_initial(packet, quic.parse_initial(packet), quic.client_keys(version, DCID), Grabado(tag))

    assert opened == plaintext(tag)


@pytest.mark.parametrize("tag, version", VERSIONS)
def test_add_vector_del_rfc_entrega_sni_alpn_y_ja4_de_quic(tag, version):
    collector = quic.QuicCollector(Grabado(tag))

    found = collector.add(*FLOW, vector(tag, "PACKET"))

    assert (found.status, found.version, found.sni, found.alpn, found.ja4[:4]) == \
        (quic.OK, version, "example.com", "alpn", "q13d")


@pytest.mark.parametrize("tag, version", VERSIONS)
def test_add_con_cryptography_instalada_descifra_el_vector(tag, version):
    pytest.importorskip("cryptography")

    found = quic.QuicCollector().add(*FLOW, vector(tag, "PACKET"))

    assert found.sni == "example.com"


def test_add_sin_criptografia_informa_quic_sin_inventar_el_nombre():
    collector = quic.QuicCollector(None)

    first = collector.add(*FLOW, v.V1_PACKET)
    again = collector.add(*FLOW, v.V1_PACKET)

    assert (first.status, first.sni, first.ja4, again) == (quic.NO_CRYPTO, None, None, None)


def test_add_mismo_flujo_ya_resuelto_no_repite():
    collector = quic.QuicCollector(Grabado("V1"))
    collector.add(*FLOW, v.V1_PACKET)

    assert collector.add(*FLOW, v.V1_PACKET) is None


def test_add_hello_repartido_y_desordenado_en_dos_paquetes_se_arma():
    data, collector = hello_bytes(), quic.QuicCollector(Claro())

    first = collector.add(*FLOW, clear_initial(b"\x01" + crypto_frame(100, data[100:])))
    second = collector.add(*FLOW, clear_initial(crypto_frame(0, data[:100])))

    assert first is None and second.sni == "example.com"


def test_add_paquetes_coalescidos_en_un_datagrama_se_leen_todos():
    data = hello_bytes()
    datagram = clear_initial(crypto_frame(0, data[:50])) + clear_initial(crypto_frame(50, data[50:]))

    assert quic.QuicCollector(Claro()).add(*FLOW, datagram).sni == "example.com"


def test_add_tras_retry_deriva_con_el_nuevo_dcid():
    crypto = Claro(quic.client_keys(quic.V1, b"A" * 8).key)
    collector = quic.QuicCollector(crypto)
    collector.add(*FLOW, clear_initial(crypto_frame(0, hello_bytes()[:20]), b"A" * 8))
    crypto.valid_key = quic.client_keys(quic.V1, b"B" * 8).key

    found = collector.add(*FLOW, clear_initial(crypto_frame(0, hello_bytes()), b"B" * 8))

    assert found.sni == "example.com"


def test_add_frame_ack_antes_del_crypto_se_salta():
    ack = bytes([0x03, 5, 0, 1, 0, 1, 1, 0, 0, 0])

    found = quic.QuicCollector(Claro()).add(*FLOW, clear_initial(ack + crypto_frame(0, hello_bytes())))

    assert found.sni == "example.com"


@pytest.mark.parametrize("frames", [
    b"\x06" + b"\xff" * 16,                       # offset enorme
    crypto_frame(0, b"x" * 200)[:70],             # largo mayor que lo que hay
    b"\x02\x00\x00\x7f\xff" + b"\x00" * 10,       # ACK con miles de rangos
    b"\x1c\x00\x00\x00",                          # cierre de conexión
    b"\x40",                                      # entero cortado
    crypto_frame(0, b"\x02\x00\x00\x01x"),        # el mensaje no es un ClientHello
    crypto_frame(0, b"\x01\x00\x00\x03abc"),      # ClientHello ilegible
])
def test_add_frames_hostiles_no_lanzan_ni_dan_resultado(frames):
    assert quic.QuicCollector(Claro()).add(*FLOW, clear_initial(frames)) is None


def test_crypto_frames_muchos_ceros_sueltos_no_es_cuadratico():
    frames = b"\x00\x01" * 200_000

    assert quic.crypto_frames(frames) == []


def test_add_demasiados_paquetes_de_un_flujo_dejan_de_descifrarse():
    crypto = Claro()
    collector = quic.QuicCollector(crypto)

    for _ in range(quic.MAX_ATTEMPTS * 3):
        collector.add(*FLOW, clear_initial(crypto_frame(1000, b"x")))

    assert crypto.opened == quic.MAX_ATTEMPTS


def test_add_demasiado_crypto_no_se_acumula():
    collector = quic.QuicCollector(Claro())

    for i in range(quic.MAX_ATTEMPTS - 2):  # solapados: lo que crece es lo retenido
        collector.add(*FLOW, clear_initial(crypto_frame(1 + i, b"x" * 4000)))
    collector.add(*FLOW, clear_initial(crypto_frame(quic.MAX_CRYPTO - 1, b"yy")))

    assert 0 < collector.buffered(*FLOW) <= quic.MAX_CRYPTO


def test_add_mas_flujos_que_el_tope_olvida_los_viejos(monkeypatch):
    monkeypatch.setattr(quic, "MAX_FLOWS", 5)
    collector = quic.QuicCollector(Claro())

    for port in range(40):
        collector.add("10.0.0.1", port, "10.0.0.2", 443, clear_initial(crypto_frame(5, b"x")))

    assert len(collector) == 5


def test_add_datagrama_que_no_es_quic_no_ocupa_memoria():
    collector = quic.QuicCollector(Claro())

    assert collector.add(*FLOW, b"\x12\x34 consulta cualquiera") is None and len(collector) == 0


@pytest.mark.parametrize("payload", [
    b"", b"\xc0", b"\x40" + b"\0" * 40,           # cabecera corta
    b"\xc0\x00\x00\x00\x00" + b"\0" * 40,         # negociación de versión
    b"\xc0\xff\x00\x00\x1d" + b"\0" * 40,         # borrador
    b"\xf0\x00\x00\x00\x01" + b"\0" * 40,         # Retry en v1
    b"\xc0\x00\x00\x00\x01\x15" + b"\0" * 40,     # DCID de 21 bytes
    b"\xc0\x00\x00\x00\x01\x00\x00\x7f\xff" + b"\0" * 40,  # token más largo que el datagrama
    b"\xc0\x00\x00\x00\x01\x00\x00\x00\x05" + b"\0" * 40,  # largo menor que el mínimo
])
def test_parse_initial_lo_que_no_es_un_initial_devuelve_none(payload):
    assert quic.parse_initial(payload) is None


def test_add_cortes_y_mutaciones_no_lanzan():
    rng = random.Random(7)
    base = clear_initial(crypto_frame(0, hello_bytes()))

    for size in range(0, len(v.V1_PACKET) + 1, 7):
        quic.QuicCollector(Claro()).add(*FLOW, v.V1_PACKET[:size])
    for _ in range(3000):
        mutated = bytearray(base)
        for _ in range(rng.randint(1, 6)):
            mutated[rng.randrange(len(mutated))] = rng.randrange(256)
        quic.QuicCollector(Claro()).add(*FLOW, bytes(mutated[:rng.randint(0, len(mutated))]))
        quic.QuicCollector(Claro()).add(*FLOW, bytes(mutated))
