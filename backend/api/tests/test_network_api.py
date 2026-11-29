"""API: GET /api/network."""
import pytest
from fastapi.testclient import TestClient

from backend.api.app import create_app


@pytest.fixture
def client():
    return TestClient(create_app(sampler_factory=None))


def test_network_sin_captura_409(client):
    assert client.get("/api/network").status_code == 409


def test_network_sin_token_401():
    sin_token = TestClient(create_app(sampler_factory=None, api_token="otro"), headers={"X-Tracewell-Token": ""})

    assert sin_token.get("/api/network").status_code == 401


def test_network_de_la_demo_devuelve_el_contrato_con_los_ids_de_sesiones(client):
    assert client.post("/api/demo").status_code == 200

    r = client.get("/api/network")

    assert r.status_code == 200
    j = r.json()
    assert set(j) == {"sessions_total", "truncated", "flows", "others", "series", "points"}
    assert set(j["series"]) == {"start", "bin_seconds", "services", "bytes", "outbound", "inbound"}
    assert j["sessions_total"] > 0 and any(f["alerts"] for f in j["flows"])
    sessions = {s["id"]: s for s in client.get("/api/sessions?limit=1000").json()["items"]}
    point = j["points"][0]
    assert sessions[point["session_id"]]["bytes"] == point["bytes"]
