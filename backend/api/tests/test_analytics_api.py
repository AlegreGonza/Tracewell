"""API: GET /api/analytics."""
import pytest
from fastapi.testclient import TestClient

from backend.api.app import create_app


@pytest.fixture
def client():
    return TestClient(create_app(sampler_factory=None))


def test_analytics_sin_captura_409(client):
    assert client.get("/api/analytics").status_code == 409


def test_analytics_sin_token_401():
    sin_token = TestClient(create_app(sampler_factory=None, api_token="otro"), headers={"X-Tracewell-Token": ""})

    assert sin_token.get("/api/analytics").status_code == 401


def test_analytics_de_la_demo_devuelve_el_contrato(client):
    assert client.post("/api/demo").status_code == 200

    r = client.get("/api/analytics")

    assert r.status_code == 200
    j = r.json()
    assert set(j) == {
        "sessions_total", "truncated", "destinations", "ports", "heatmap", "durations", "sizes", "dns_domains",
        "alerts",
    }
    assert set(j["heatmap"]) == {"start", "bin_seconds", "bins", "hosts"}
    assert set(j["alerts"]) == {"start", "bin_seconds", "items"}
    assert j["sessions_total"] > 0 and j["truncated"] is False
    assert sum(sum(x["counts"].values()) for x in j["alerts"]["items"]) == len(client.get("/api/alerts").json())
