"""Un pcapng puede traer tiempos que no entran en un pcap clásico: exportar no debe dar 500."""
import struct

from fastapi.testclient import TestClient

from backend.api.app import create_app
from backend.api.security import TOKEN_HEADER


def _bloque(tipo, cuerpo):
    cuerpo += b"\0" * (-len(cuerpo) % 4)
    largo = struct.pack("<I", 12 + len(cuerpo))
    return struct.pack("<I", tipo) + largo + cuerpo + largo


def _pcapng(marca):
    """Una trama TCP mínima con la marca de tiempo cruda `marca` (microsegundos, 64 bits)."""
    tcp = struct.pack(">HHIIBBHHH", 40000, 445, 1, 0, 0x50, 0x02, 1024, 0, 0)
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 40, 1, 0, 64, 6, 0, bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]))
    trama = b"\x02" * 12 + b"\x08\x00" + ip + tcp
    paquete = struct.pack("<IIIII", 0, marca >> 32, marca & 0xFFFFFFFF, len(trama), len(trama)) + trama
    return (_bloque(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
            + _bloque(1, struct.pack("<HHI", 1, 0, 0)) + _bloque(6, paquete))


def test_descarga_pcap_con_tiempo_fuera_de_32_bits_no_es_500(tmp_path):
    captura = tmp_path / "tiempo.pcapng"
    captura.write_bytes(_pcapng(2**64 - 1))
    app = create_app(sampler_factory=None, allowed_dirs=[tmp_path], frontend_dir=tmp_path / "no")
    client = TestClient(app, base_url="http://127.0.0.1", raise_server_exceptions=False)
    client.headers[TOKEN_HEADER] = app.state.api_token
    assert client.post("/api/analyze", json={"path": str(captura)}).status_code == 200

    respuesta = client.get("/api/pcap")

    assert respuesta.status_code < 500
