"""JA4 de cliente (BSD-3, FoxIO) contra el ejemplo completo de `technical_details/JA4.md`."""
import struct


from backend.domain.analysis.tls import ClientHello, ja4

CIPHERS = "1301,1302,1303,c02b,c02f,c02c,c030,cca9,cca8,c013,c014,009c,009d,002f,0035"
EXTENSIONS = "001b,0000,0033,0010,4469,0017,002d,000d,0005,0023,0012,002b,ff01,000b,000a,0015"
SIGALGS = "0403,0804,0401,0503,0805,0501,0806,0601"
EXPECTED = "t13d1516h2_8daaf6152771_e5627efa2ab1"


def hexes(text):
    return [int(x, 16) for x in text.split(",")]


def example(sigalgs):
    packed = b"".join(struct.pack(">H", a) for a in sigalgs)
    data = {0x000D: struct.pack(">H", len(packed)) + packed, 0x0010: b"\x00\x03\x02h2", 0x002B: b"\x02\x03\x04"}
    return ClientHello(0x0303, hexes(CIPHERS), [(k, data.get(k, b"")) for k in hexes(EXTENSIONS)], True)


def test_ja4_ejemplo_de_la_especificacion_coincide_en_las_tres_partes():
    assert ja4(example(hexes(SIGALGS))) == EXPECTED


def test_ja4_grease_en_los_algoritmos_de_firma_se_ignora():
    assert ja4(example([0x0A0A] + hexes(SIGALGS))) == EXPECTED
