"""API: identificador de cada alerta y GET /api/alerts/{id}/beacon."""
import dpkt
import pytest
from fastapi.testclient import TestClient

from backend.api.app import create_app
from backend.domain.rules.tests.test_engine import SYN, tcp

A, B = "10.0.0.1", "45.33.32.156"


@pytest.fixture
def client():
    return TestClient(create_app(sampler_factory=None))


@pytest.fixture
def demo(client):
    assert client.post("/api/demo").status_code == 200
    return client


@pytest.fixture
def con_beacon(client, tmp_path):
    path = tmp_path / "beacon.pcap"
    with open(path, "wb") as f:
        writer = dpkt.pcap.Writer(f)
        for i in range(12):
            p = tcp(1000.0 + i * 30, src=A, dst=B, sport=40000 + i, dport=8443, flags=SYN)
            writer.writepkt(p.data, ts=p.ts)
    assert client.post("/api/analyze", json={"path": str(path)}).status_code == 200
    return client


def _alerta_beacon(client):
    return next(a for a in client.get("/api/alerts").json() if a["rule_id"] == "beaconing")


def _evidencia_cargada(client, alert_id):
    """Evidencia de la alerta en el análisis cargado, para simular datos que no sirven."""
    return client.app.state.ctx.state.analysis.alerts[alert_id].evidence


# ------------------------------------------------------------------ ids de alerta

def test_alertas_traen_id_unico_desde_cero(demo):
    ids = [a["id"] for a in demo.get("/api/alerts").json()]

    assert ids == [0, 1, 2]


def test_alertas_filtradas_conservan_su_id(demo):
    todas = demo.get("/api/alerts").json()

    for severidad in {a["severity"] for a in todas}:
        filtradas = demo.get("/api/alerts", params={"severity": severidad}).json()
        assert filtradas == [a for a in todas if a["severity"] == severidad]
    assert all("id" in a for a in todas)


@pytest.mark.parametrize("filtrar_por_equipo", [False, True])
def test_cronologia_usa_los_mismos_ids_que_la_lista(demo, filtrar_por_equipo):
    alertas = demo.get("/api/alerts").json()
    params = {"host": alertas[-1]["src_ip"]} if filtrar_por_equipo else {}

    items = demo.get("/api/case-timeline", params=params).json()["items"]

    eventos = [e for e in items if e["kind"] == "alerta"]
    assert eventos
    for e in eventos:
        original = next(a for a in alertas if a["id"] == e["id"])
        assert (original["rule_id"], original["first_ts"]) == (e["rule_id"], e["ts"])


def test_el_json_exportado_no_lleva_id_de_alerta(demo):
    j = demo.get("/api/export").json()

    assert j["schema_version"] == 1 and all("id" not in a for a in j["alerts"])


# ------------------------------------------------------------------ beacon

def test_beacon_de_una_alerta_devuelve_el_contrato_completo(con_beacon):
    r = con_beacon.get(f"/api/alerts/{_alerta_beacon(con_beacon)['id']}/beacon")

    assert r.status_code == 200
    j = r.json()
    assert set(j) == {
        "src", "dst", "port", "protocol", "events", "truncated", "times", "intervals", "median", "mad", "ratio",
        "mean", "histogram", "at_alert", "thresholds", "regular", "session_ids", "wireshark_filter",
    }
    assert (j["src"], j["dst"], j["port"], j["protocol"], j["events"]) == (A, B, 8443, "TCP", 12)
    assert j["at_alert"] == {"events": 10, "median": 30.0, "mad": 0.0, "ratio": 0.0}
    assert j["regular"] is True and j["histogram"] == [{"from": 30.0, "to": 30.0, "count": 11}]


def test_beacon_sin_captura_409(client):
    assert client.get("/api/alerts/0/beacon").status_code == 409


@pytest.mark.parametrize("alert_id", [-1, 999])
def test_beacon_alerta_inexistente_404(demo, alert_id):
    r = demo.get(f"/api/alerts/{alert_id}/beacon")

    assert r.status_code == 404 and "alerta" in r.json()["detail"]


def test_beacon_sin_conversaciones_404(con_beacon):
    alert_id = _alerta_beacon(con_beacon)["id"]
    _evidencia_cargada(con_beacon, alert_id)["destination_port"] = 1234

    r = con_beacon.get(f"/api/alerts/{alert_id}/beacon")

    assert r.status_code == 404 and "conversaci" in r.json()["detail"]


def test_beacon_de_una_alerta_de_otro_tipo_422(demo):
    scan = next(a for a in demo.get("/api/alerts").json() if a["rule_id"] == "port_scan")

    assert demo.get(f"/api/alerts/{scan['id']}/beacon").status_code == 422


def test_beacon_con_evidencia_inservible_422(con_beacon):
    alert_id = _alerta_beacon(con_beacon)["id"]
    _evidencia_cargada(con_beacon, alert_id).pop("protocol")

    assert con_beacon.get(f"/api/alerts/{alert_id}/beacon").status_code == 422


def test_beacon_id_no_numerico_422(demo):
    assert demo.get("/api/alerts/abc/beacon").status_code == 422
