"""GET /api/artifacts y la descarga de un archivo transferido."""
import gc
import hashlib

import pytest
from fastapi.testclient import TestClient

from backend.api.app import create_app
from backend.api.security import TOKEN_HEADER
from backend.controllers import artifacts as controller
from backend.domain.artifacts.tests import helpers as h
from backend.domain.artifacts.tests.test_scan import write_pcap

TOKEN = "t0ken-de-prueba-artefactos"
BODY = b"MZ" + b"x" * 3000
KEYS = {"id", "protocol", "direction", "name", "safe_name", "kind", "client_ip", "server_ip", "client_port",
        "server_port", "size", "expected_size", "first_packet", "sha256", "complete", "risky", "issues"}
SIN_TOKEN = {TOKEN_HEADER: ""}


@pytest.fixture
def client():
    app = create_app(sampler_factory=None, api_token=TOKEN)
    with TestClient(app, headers={TOKEN_HEADER: TOKEN}) as c:
        yield c


@pytest.fixture
def scans(monkeypatch):
    """Cuenta las pasadas reales sobre el pcap."""
    done = []
    real = controller.scan_artifacts

    def counting(path, cancelled):
        done.append(path)
        return real(path, cancelled)

    monkeypatch.setattr(controller, "scan_artifacts", counting)
    return done


def load(client, tmp_path, packets, name="a.pcap"):
    path = write_pcap(tmp_path / name, packets)
    assert client.post("/api/analyze", json={"path": str(path)}).status_code == 200
    return path


def items(client):
    r = client.get("/api/artifacts")
    assert r.status_code == 200, r.text
    return r.json()["artifacts"]


def test_lista_de_artefactos_respeta_el_contrato(client, tmp_path):
    load(client, tmp_path, h.ftp_download(BODY))

    data = client.get("/api/artifacts").json()

    assert set(data) == {"artifacts", "capped", "unsupported"}
    assert (data["capped"], data["unsupported"]) == (False, {})
    (a,) = data["artifacts"]
    assert set(a) == KEYS
    assert (a["id"], a["protocol"], a["direction"], a["name"], a["complete"], a["risky"], a["issues"]) == \
        (0, "FTP", "descarga", "tool.exe", True, True, [])
    assert (a["size"], a["sha256"]) == (len(BODY), hashlib.sha256(BODY).hexdigest())


def test_descarga_de_artefacto_completo_entrega_los_bytes_como_adjunto(client, tmp_path):
    load(client, tmp_path, h.ftp_download(BODY))

    r = client.get("/api/artifacts/0/body")

    assert (r.status_code, r.content) == (200, BODY)
    assert r.headers["content-type"] == "application/octet-stream"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["content-disposition"] == 'attachment; filename="tool.exe.bin"'


@pytest.mark.parametrize("bad", ["1", "-1", "99999999999999999999"])
def test_descarga_de_id_inexistente_es_404(client, tmp_path, bad):
    load(client, tmp_path, h.ftp_download(BODY))

    assert client.get(f"/api/artifacts/{bad}/body").status_code == 404


def test_descarga_de_artefacto_incompleto_es_404(client, tmp_path):
    load(client, tmp_path, h.ftp_download(BODY, binary=False))

    assert items(client)[0]["complete"] is False
    r = client.get("/api/artifacts/0/body")

    assert r.status_code == 404 and BODY not in r.content


@pytest.mark.parametrize("hostile", [
    'x";filename="evil.exe', "a\r\nSet-Cookie: s=1", "..\\..\\Windows\\evil.exe", "%0d%0aX-Mal:%201",
    "foto‮gpj.exe", "ñandú €.exe", "..",
])
def test_nombre_hostil_nunca_llega_a_las_cabeceras(client, tmp_path, hostile):
    k = h.Smb()
    load(client, tmp_path, k.syn() + k.open(1, name=hostile, eof=4) + k.read(2, 0, b"data") + k.close())
    (a,) = items(client)

    r = client.get("/api/artifacts/0/body")

    assert r.status_code == 200
    assert r.headers["content-disposition"] == f'attachment; filename="{a["safe_name"]}.bin"'
    assert set(a["safe_name"]) <= set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")
    assert "set-cookie" not in r.headers and "x-mal" not in r.headers


@pytest.mark.parametrize("path", ["/api/artifacts", "/api/artifacts/0/body"])
def test_artefactos_sin_token_es_401_y_no_escanea(client, tmp_path, scans, path):
    load(client, tmp_path, h.ftp_download(BODY))

    r = client.get(path, headers=SIN_TOKEN)

    assert r.status_code == 401 and "token" in r.json()["detail"] and not scans


@pytest.mark.parametrize("path", ["/api/artifacts", "/api/artifacts/0/body"])
def test_artefactos_con_origen_o_host_ajeno_se_rechazan(client, tmp_path, path):
    load(client, tmp_path, h.ftp_download(BODY))

    assert client.get(path, headers={"Origin": "http://evil.example"}).status_code == 403
    assert client.get(path, headers={"Host": "evil.example"}).status_code == 400


def test_ticket_descarga_un_artefacto_una_sola_vez_y_solo_esa_ruta(client, tmp_path):
    load(client, tmp_path, h.ftp_download(BODY))
    asked = client.post("/api/download-ticket", json={"path": "/api/artifacts/0/body"})
    assert asked.status_code == 200, asked.text
    ticket = {"ticket": asked.json()["ticket"]}

    first = client.get("/api/artifacts/0/body", params=ticket, headers=SIN_TOKEN)
    again = client.get("/api/artifacts/0/body", params=ticket, headers=SIN_TOKEN)

    assert (first.status_code, first.content, again.status_code) == (200, BODY, 401)
    other = client.post("/api/download-ticket", json={"path": "/api/artifacts/0/body"}).json()["ticket"]
    assert client.get("/api/artifacts/1/body", params={"ticket": other}, headers=SIN_TOKEN).status_code == 401


@pytest.mark.parametrize("path", ["/api/artifacts", "/api/artifacts/-1/body"])
def test_ticket_no_se_emite_para_la_lista_ni_para_ids_negativos(client, path):
    assert client.post("/api/download-ticket", json={"path": path}).status_code == 422


@pytest.mark.parametrize("path", ["/api/artifacts", "/api/artifacts/0/body"])
def test_artefactos_sin_captura_es_409_como_http(client, path):
    r = client.get(path)

    assert r.status_code == 409
    assert r.json() == client.get("/api/http").json()


def test_dos_pedidos_de_la_misma_captura_escanean_una_vez(client, tmp_path, scans):
    load(client, tmp_path, h.ftp_download(BODY))

    items(client)
    client.get("/api/artifacts/0/body")
    items(client)

    assert len(scans) == 1


def test_cerrar_la_captura_da_409_y_suelta_el_contenido(client, tmp_path):
    load(client, tmp_path, h.ftp_download(BODY))
    items(client)

    gc.disable()  # que la suelte el conteo de referencias, no una recolección oportuna
    try:
        client.delete("/api/capture")
    finally:
        gc.enable()

    assert controller._cached is None  # sin pedir nada más: no quedan bytes retenidos
    assert client.get("/api/artifacts/0/body").status_code == 409


def test_cambiar_de_captura_no_entrega_lo_de_la_anterior(client, tmp_path):
    load(client, tmp_path, h.ftp_download(BODY))
    items(client)

    load(client, tmp_path, h.ftp_download(b"otro contenido", name="b.txt"), "b.pcap")

    assert [a["name"] for a in items(client)] == ["b.txt"]
    assert client.get("/api/artifacts/0/body").content == b"otro contenido"


def test_archivo_cambiado_en_disco_descarta_la_cache(client, tmp_path, scans):
    path = load(client, tmp_path, h.ftp_download(BODY))
    items(client)

    write_pcap(path, h.ftp_download(b"nuevo", name="n.txt"))

    assert [a["name"] for a in items(client)] == ["n.txt"] and len(scans) == 2


def test_archivo_borrado_es_404_y_suelta_la_cache(client, tmp_path):
    path = load(client, tmp_path, h.ftp_download(BODY))
    items(client)

    path.unlink()

    assert client.get("/api/artifacts/0/body").status_code == 404
    assert controller._cached is None


@pytest.mark.parametrize("path", ["/api/artifacts", "/api/artifacts/0/body"])
def test_captura_cerrada_durante_el_escaneo_es_409_y_no_se_guarda(client, tmp_path, monkeypatch, path):
    load(client, tmp_path, h.ftp_download(BODY))
    real = controller.scan_artifacts

    def closing(capture, cancelled):
        client.app.state.ctx.state.analysis = None  # el usuario cierra mientras se lee
        return real(capture, cancelled)

    monkeypatch.setattr(controller, "scan_artifacts", closing)

    assert client.get(path).status_code == 409
    assert controller._cached is None


def test_captura_reemplazada_al_final_del_escaneo_es_409(client, tmp_path, monkeypatch):
    load(client, tmp_path, h.ftp_download(BODY))
    state = client.app.state.ctx.state
    real = controller.scan_artifacts

    def replacing(capture, cancelled):
        result = real(capture, cancelled)
        state.analysis = client.app.state.ctx.analyze(capture, [])
        return result

    monkeypatch.setattr(controller, "scan_artifacts", replacing)

    r = client.get("/api/artifacts/0/body")

    assert r.status_code == 409 and "cambió" in r.json()["detail"]
    assert controller._cached is None
