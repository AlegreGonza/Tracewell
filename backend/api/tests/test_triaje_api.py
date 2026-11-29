"""API: filtro por tiempo, GET /api/triage y GET /api/lateral."""
import dpkt
import pytest
from fastapi.testclient import TestClient

from backend.api.app import create_app
from backend.controllers.state import set_analysis
from backend.domain.analysis.analyzer import analyze
from backend.domain.rules.tests.test_engine import tcp, udp

PUB = "45.33.32.156"


@pytest.fixture
def client():
    return TestClient(create_app(sampler_factory=None))


@pytest.fixture
def cargado(client, tmp_path):
    """Tres conversaciones a mano: RDP desde externo (t=100), SMB interno (t=200) y DNS (t=300)."""
    packets = [
        tcp(100.0, src=PUB, dst="10.0.0.2", sport=50000, dport=3389),
        tcp(200.0, src="10.0.0.1", dst="10.0.0.2", sport=50001, dport=445),
        udp(300.0, src="10.0.0.1", dst="10.0.0.2", sport=50002, dport=53, payload=b"x"),
    ]
    path = tmp_path / "triaje.pcap"
    with open(path, "wb") as f:
        writer = dpkt.pcap.Writer(f)
        for p in packets:
            writer.writepkt(p.data, ts=p.ts)
    set_analysis(client.app.state.ctx, analyze(path, []))
    return client


@pytest.mark.parametrize("url", ["/api/triage", "/api/lateral"])
def test_triaje_sin_captura_409(client, url):
    r = client.get(url)

    assert r.status_code == 409


@pytest.mark.parametrize("url", ["/api/triage", "/api/lateral"])
def test_triaje_sin_token_401(url):
    sin_token = TestClient(create_app(sampler_factory=None, api_token="otro"), headers={"X-Tracewell-Token": ""})

    r = sin_token.get(url)

    assert r.status_code == 401


def test_sessions_filtra_por_from_inclusivo_y_to_exclusivo(cargado):
    j = cargado.get("/api/sessions", params={"from": 100, "to": 300}).json()

    assert (j["total"], [i["id"] for i in j["items"]]) == (2, [0, 1])


def test_stats_export_y_pcap_comparten_el_filtro_de_tiempo(cargado):
    window = {"from": 200, "to": 200.5}

    stats = cargado.get("/api/stats", params=window).json()
    report = cargado.get("/api/export", params=window).json()
    vacio = cargado.get("/api/pcap", params={"from": 400})

    assert stats["sessions"] == 1
    assert [s["id"] for s in report["sessions"]] == [1]
    assert (report["schema_version"], report["filters"]) == (1, {"from": 200.0, "to": 200.5})
    assert vacio.status_code == 404  # sin sesiones en el tramo no hay nada que exportar


@pytest.mark.parametrize("params", [
    {"from": "nan"}, {"to": "inf"}, {"from": "-inf"}, {"from": 5, "to": 5}, {"from": 6, "to": 5}, {"from": "abc"},
])
@pytest.mark.parametrize("url", ["/api/sessions", "/api/stats", "/api/export", "/api/pcap"])
def test_tiempo_invalido_422(cargado, url, params):
    r = cargado.get(url, params=params)

    assert r.status_code == 422


def test_triage_contrato_y_puntaje_de_rdp_externo(cargado):
    j = cargado.get("/api/triage").json()

    assert set(j) == {"items", "scored", "truncated", "weights"}
    assert (j["scored"], j["truncated"]) == (1, False)
    item = j["items"][0]
    assert set(item) == {"session_id", "score", "parts", "protocol", "src_ip", "src_port", "dst_ip",
                         "dst_port", "first_ts", "last_ts", "bytes"}
    assert (item["session_id"], item["score"]) == (0, 15)
    assert set(item["parts"][0]) == {"key", "label", "points", "detail"}
    assert set(j["weights"][0]) == {"key", "label", "points"}


def test_triage_incluye_los_indicadores_cargados(cargado, tmp_path):
    iocs = tmp_path / "iocs.txt"
    iocs.write_text("10.0.0.1\n", encoding="utf-8")
    assert cargado.post("/api/iocs", json={"path": str(iocs)}).status_code == 200

    j = cargado.get("/api/triage", params={"limit": 2}).json()

    assert [(i["session_id"], i["score"]) for i in j["items"]] == [(1, 40), (2, 40)]
    assert (j["scored"], j["truncated"]) == (3, True)


@pytest.mark.parametrize("limit,code", [(1, 200), (200, 200), (0, 422), (201, 422), ("x", 422)])
def test_triage_limites_de_limit(cargado, limit, code):
    r = cargado.get("/api/triage", params={"limit": limit})

    assert r.status_code == code


def test_lateral_solo_la_conversacion_smb_interna(cargado):
    j = cargado.get("/api/lateral").json()

    assert j == {
        "nodes": [{"ip": "10.0.0.1"}, {"ip": "10.0.0.2"}],
        "edges": [{"src": "10.0.0.1", "dst": "10.0.0.2", "service": "SMB", "port": 445, "sessions": 1,
                   "first_ts": 200.0, "first_session_id": 1}],
        "truncated": False,
    }
