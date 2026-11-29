"""QUIC y DoH en la API, sobre capturas sintéticas."""
import random

import pytest
from fastapi.testclient import TestClient

from backend.api.app import create_app
from backend.domain.protocols import quic
from backend.domain.protocols.tests import vectores_quic as v
from samples.generate_demo import dns_answer, dns_query, tcp, udp
from validacion.benchmark import _client_hello
from validacion.generar_corpus import ACK, PSH, escribir_pcap

CLIENTE, SERVIDOR = "10.0.0.5", "93.184.216.34"


@pytest.fixture
def analizar(tmp_path):
    client = TestClient(create_app(sampler_factory=None, allowed_dirs=[tmp_path]))

    def _analizar(*tramas):
        ruta = tmp_path / "caso.pcap"
        escribir_pcap(ruta, [(1_700_000_000.0 + i, t) for i, t in enumerate(tramas)])
        assert client.post("/api/analyze", json={"path": str(ruta)}).status_code == 200
        return client

    return _analizar


def sesion(client, port):
    return next(s for s in client.get("/api/sessions").json()["items"] if port in (s["src_port"], s["dst_port"]))


def quic_initial(paquete=v.V1_PACKET):
    return udp(CLIENTE, SERVIDOR, 50000, 443, paquete)


def saludo_tls(nombre, dport=443):
    return tcp(CLIENTE, SERVIDOR, 50001, dport, PSH | ACK, _client_hello(nombre, random.Random(1)))


def peticion(cabeceras):
    datos = f"GET /dns-q?dns=AAAB HTTP/1.1\r\nHost: r.example\r\n{cabeceras}\r\n".encode()
    return tcp(CLIENTE, SERVIDOR, 50002, 80, PSH | ACK, datos)


@pytest.mark.parametrize("paquete, version", [(v.V1_PACKET, "1"), (v.V2_PACKET, "2")])
def test_sessions_initial_quic_trae_sni_alpn_ja4_y_host(analizar, paquete, version):
    pytest.importorskip("cryptography")

    found = sesion(analizar(quic_initial(paquete)), 443)

    assert found["host"] == "example.com"
    assert (found["quic"]["version"], found["quic"]["status"], found["quic"]["sni"], found["quic"]["alpn"]) == \
        (version, "ok", "example.com", "alpn")
    assert found["quic"]["ja4"].startswith("q13d")


def test_sessions_quic_sin_criptografia_lo_dice_y_no_inventa_el_nombre(analizar, monkeypatch):
    monkeypatch.setattr(quic, "default_crypto", lambda: None)

    found = sesion(analizar(quic_initial()), 443)

    assert found["quic"] == {"version": "1", "status": "sin_criptografia", "sni": None, "alpn": None, "ja4": None}
    assert "host" not in found


def test_sessions_udp_que_no_es_quic_no_trae_quic(analizar):
    found = sesion(analizar(udp(CLIENTE, SERVIDOR, 50000, 443, b"\xc0" + bytes(1300))), 443)

    assert "quic" not in found


def test_sessions_saludo_tls_a_resolutor_conocido_es_doh_posible(analizar):
    found = sesion(analizar(saludo_tls("dns.google")), 443)

    assert found["doh"]["level"] == "posible" and "cifrad" in found["doh"]["reason"]


@pytest.mark.parametrize("nombre, puerto", [("www.example.com", 443), ("dns.google", 853)])
def test_sessions_otro_nombre_o_puerto_no_trae_doh(analizar, nombre, puerto):
    assert "doh" not in sesion(analizar(saludo_tls(nombre, puerto)), puerto)


def test_sessions_resolutor_solo_por_dns_no_trae_doh(analizar):
    client = analizar(udp(CLIENTE, "10.0.0.1", 40000, 53, dns_query("dns.google")),
                      udp("10.0.0.1", CLIENTE, 53, 40000, dns_answer("dns.google", SERVIDOR)),
                      tcp(CLIENTE, SERVIDOR, 50001, 443, PSH | ACK, b"\x17\x03\x03\x00\x01x"))

    assert "doh" not in sesion(client, 443)


@pytest.mark.parametrize("por_sesion", [False, True])
def test_http_peticion_dns_message_en_claro_es_doh_observado(analizar, por_sesion):
    client = analizar(peticion("Accept: application/dns-message\r\n"))
    url = f"/api/sessions/{sesion(client, 80)['id']}/http" if por_sesion else "/api/http"

    found = client.get(url).json()["exchanges" if por_sesion else "items"][0]

    assert found["doh"]["level"] == "observado"


def test_http_peticion_comun_no_trae_doh(analizar):
    client = analizar(peticion("Accept: text/html\r\n"))

    assert "doh" not in client.get("/api/http").json()["items"][0]
