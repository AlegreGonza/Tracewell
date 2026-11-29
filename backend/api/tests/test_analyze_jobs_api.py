"""POST/GET/DELETE /api/analyze/jobs: progreso, cancelación y reemplazo atómico."""
import logging
import shutil
import threading
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.api.app import create_app
from backend.api.security import TOKEN_HEADER
from backend.api.tests.test_live_api import FakeSource
from backend.controllers import jobs
from backend.domain.analysis import analyzer
from backend.domain.pcap.reader import count_packets

ROOT = Path(__file__).resolve().parents[3]
DEMO = ROOT / "samples" / "demo.pcap"
TOTAL = count_packets(DEMO)
CAMPOS = {"job_id", "state", "packets", "bytes_read", "total_bytes", "error", "summary"}
ESPERA = 10  # tope de cualquier espera; en verde ninguna lo alcanza


class Freno:
    """Detiene el análisis en segundo plano al llegar a `en` paquetes, hasta `seguir`."""

    def __init__(self, app, en=8):
        self.en, self.vistos = en, []
        self.llego, self.seguir = threading.Event(), threading.Event()
        self._real = app.state.ctx.analyze
        app.state.ctx.analyze = self

    def __call__(self, path, rules, progress=None):
        if progress is None:  # los análisis sincrónicos no se frenan
            return self._real(path, rules)

        def avisar(paquetes, leidos):
            progress(paquetes, leidos)
            self.vistos.append(paquetes)
            if paquetes >= self.en and not self.llego.is_set():
                self.llego.set()
                assert self.seguir.wait(ESPERA)

        return self._real(path, rules, avisar)


@pytest.fixture(autouse=True)
def _avisos_seguidos(monkeypatch):
    monkeypatch.setattr(analyzer, "PROGRESS_EVERY", 4)


@pytest.fixture
def app(tmp_path):
    fuente = FakeSource()
    app = create_app(source_factory=lambda _i: fuente, live_dir=tmp_path / "vivo", sampler_factory=None)
    app.state.fuente = fuente
    return app


@pytest.fixture
def client(app):
    return TestClient(app)


@pytest.fixture
def otra(tmp_path):
    """Copia del demo con otro nombre: así se distingue qué captura quedó cargada."""
    return Path(shutil.copy(DEMO, tmp_path / "otra.pcap"))


def iniciar(client, path):
    return client.post("/api/analyze/jobs", json={"path": str(path)})


def terminar(app):
    hilo = app.state.ctx.state.job.thread
    hilo.join(ESPERA)
    assert not hilo.is_alive()


def ver(client, job_id):
    return client.get(f"/api/analyze/jobs/{job_id}").json()


def cargada(client):
    return client.get("/api/capture").json().get("source")


def en_pausa(app, client, path):
    """Trabajo corriendo y detenido a mitad: (freno, job_id)."""
    freno = Freno(app)
    r = iniciar(client, path)
    assert r.status_code == 202
    assert freno.llego.wait(ESPERA)
    return freno, r.json()["job_id"]


# ------------------------------------------------------------ progreso y fin

def test_job_corriendo_informa_avance_con_los_siete_campos(app, client, otra):
    freno, job_id = en_pausa(app, client, otra)

    cuerpo = ver(client, job_id)

    freno.seguir.set()
    terminar(app)
    assert set(cuerpo) == CAMPOS
    assert cuerpo["job_id"] == job_id and cuerpo["state"] == "running"
    assert cuerpo["packets"] == 8 and 0 < cuerpo["bytes_read"] < cuerpo["total_bytes"] == DEMO.stat().st_size
    assert cuerpo["error"] is None and cuerpo["summary"] is None


def test_job_terminado_trae_el_mismo_summary_que_analyze_y_queda_cargado(app, client, otra):
    esperado = client.post("/api/analyze", json={"path": str(otra)}).json()
    client.delete("/api/capture")

    job_id = iniciar(client, otra).json()["job_id"]
    terminar(app)
    cuerpo = ver(client, job_id)

    assert cuerpo["state"] == "done" and cuerpo["error"] is None
    assert cuerpo["summary"] == esperado == client.get("/api/capture").json()
    assert cuerpo["packets"] == TOTAL and cuerpo["bytes_read"] == cuerpo["total_bytes"]


def test_dos_trabajos_seguidos_solo_el_ultimo_se_consulta(app, client, otra):
    primero = iniciar(client, DEMO).json()["job_id"]
    terminar(app)

    segundo = iniciar(client, otra).json()["job_id"]
    terminar(app)

    assert primero != segundo
    assert ver(client, segundo)["state"] == "done" and cargada(client) == "otra.pcap"
    assert client.get(f"/api/analyze/jobs/{primero}").status_code == 404


def test_segundo_trabajo_con_uno_en_curso_409_y_el_primero_sigue(app, client, otra):
    freno, job_id = en_pausa(app, client, otra)

    r = iniciar(client, DEMO)

    assert r.status_code == 409 and "en curso" in r.json()["detail"]
    freno.seguir.set()
    terminar(app)
    assert ver(client, job_id)["state"] == "done"


# ------------------------------------------------------ cancelar y conservar

def test_cancelar_a_mitad_corta_la_lectura_y_es_idempotente(app, client, otra):
    freno, job_id = en_pausa(app, client, otra)

    primera = client.delete(f"/api/analyze/jobs/{job_id}")
    freno.seguir.set()
    terminar(app)
    segunda = client.delete(f"/api/analyze/jobs/{job_id}")

    assert primera.status_code == segunda.status_code == 200
    assert set(primera.json()) == CAMPOS and primera.json()["state"] == "cancelled"
    assert primera.json() == segunda.json() == ver(client, job_id)
    assert freno.vistos == [0, 4, 8]  # el aviso siguiente cortó: no llegó al final
    assert cargada(client) is None


def test_cancelar_trabajo_terminado_devuelve_done(app, client, otra):
    job_id = iniciar(client, otra).json()["job_id"]
    terminar(app)

    r = client.delete(f"/api/analyze/jobs/{job_id}")

    assert r.json()["state"] == "done" and cargada(client) == "otra.pcap"


def test_cancelar_en_el_ultimo_aviso_no_reemplaza(app, client, otra):
    freno = Freno(app, en=TOTAL)
    job_id = iniciar(client, otra).json()["job_id"]
    assert freno.llego.wait(ESPERA)

    client.delete(f"/api/analyze/jobs/{job_id}")
    freno.seguir.set()
    terminar(app)

    assert ver(client, job_id)["state"] == "cancelled" and cargada(client) is None


@pytest.mark.parametrize("final", ["cancelado", "error", "terminado"])
def test_anterior_intacto_hasta_que_el_nuevo_termina_bien(app, client, otra, tmp_path, final):
    temporal = tmp_path / "temporal"
    temporal.mkdir()
    previo = shutil.copy(DEMO, temporal / "previo.pcap")
    client.post("/api/analyze", json={"path": str(previo)})
    app.state.ctx.state.owned_dir = temporal  # como tras una captura en vivo
    if final == "error":  # roto desde antes: la cabecera pasa y falla a mitad del hilo
        otra.write_bytes(otra.read_bytes()[:-5])
    assert client.put("/api/sessions/0/note", json={"reviewed": True, "note": "mía"}).status_code == 200
    freno, job_id = en_pausa(app, client, otra)

    durante = (cargada(client), temporal.exists(), client.get("/api/sessions/0/packets").status_code,
               client.get("/api/sessions").json()["items"][0].get("note"))
    if final == "cancelado":
        client.delete(f"/api/analyze/jobs/{job_id}")
    freno.seguir.set()
    terminar(app)

    assert durante == ("previo.pcap", True, 200, "mía")
    reemplazado = final == "terminado"
    assert cargada(client) == ("otra.pcap" if reemplazado else "previo.pcap")
    assert temporal.exists() is not reemplazado
    assert client.get("/api/sessions").json()["items"][0].get("note") == (None if reemplazado else "mía")


# ------------------------------------------------------------------- errores

def test_archivo_roto_a_mitad_state_error_con_el_detail_de_analyze(app, client, tmp_path):
    roto = tmp_path / "roto.pcap"
    roto.write_bytes(DEMO.read_bytes()[:-5])
    detalle = client.post("/api/analyze", json={"path": str(roto)}).json()["detail"]

    job_id = iniciar(client, roto).json()["job_id"]
    terminar(app)
    cuerpo = ver(client, job_id)

    assert cuerpo["state"] == "error" and cuerpo["error"] == detalle and cuerpo["summary"] is None
    assert iniciar(client, DEMO).status_code == 202  # un error no deja el 409 trabado
    terminar(app)


@pytest.mark.parametrize("fallo, mensaje", [
    (RuntimeError(r"C:\secreto\clave.txt"), "error interno"),
    (PermissionError(13, "Permission denied", r"C:\secreto\x.pcap"), "no se pudo leer el archivo: Permission denied"),
])
def test_fallo_en_el_hilo_state_error_sin_rutas_y_traceback_al_log(app, client, caplog, fallo, mensaje):
    def explota(path, rules, progress=None):
        raise fallo

    app.state.ctx.analyze = explota

    with caplog.at_level(logging.WARNING, logger="tracewell"):
        job_id = iniciar(client, DEMO).json()["job_id"]
        terminar(app)

    cuerpo = ver(client, job_id)
    assert cuerpo["state"] == "error" and cuerpo["error"] == mensaje
    assert any(r.exc_info and r.exc_info[1] is fallo for r in caplog.records)


def _casos_de_ruta(tmp_path):
    (tmp_path / "texto.pcap").write_bytes(b"esto no es una captura")
    (tmp_path / "vacio.pcap").write_bytes(b"")
    (tmp_path / "nota.txt").write_text("x")
    (tmp_path / "carpeta.pcap").mkdir()
    # cabecera pcap válida con linktype 105 (802.11, no soportado)
    (tmp_path / "raw.pcap").write_bytes(DEMO.read_bytes()[:20] + (105).to_bytes(4, "little"))
    return {
        "no_existe": tmp_path / "no.pcap", "no_es_pcap": tmp_path / "texto.pcap", "vacio": tmp_path / "vacio.pcap",
        "extension": tmp_path / "nota.txt", "carpeta": tmp_path / "carpeta.pcap",
        "fuera": ROOT / "pyproject.toml", "linktype": tmp_path / "raw.pcap",
    }


@pytest.mark.parametrize("caso", ["no_existe", "no_es_pcap", "vacio", "extension", "carpeta", "fuera", "linktype"])
def test_post_job_con_archivo_invalido_responde_igual_que_analyze(app, client, tmp_path, caso):
    ruta = str(_casos_de_ruta(tmp_path)[caso])
    sincrono = client.post("/api/analyze", json={"path": ruta})

    r = iniciar(client, ruta)

    assert sincrono.status_code >= 400
    assert (r.status_code, r.json()) == (sincrono.status_code, sincrono.json())
    assert app.state.ctx.state.job is None


@pytest.mark.parametrize("metodo", ["GET", "DELETE"])
def test_job_desconocido_404(client, metodo):
    r = client.request(metodo, "/api/analyze/jobs/no-existe")

    assert r.status_code == 404 and r.json()["detail"] == "el trabajo de análisis no existe"


@pytest.mark.parametrize("metodo, url", [
    ("POST", "/api/analyze/jobs"), ("GET", "/api/analyze/jobs/x"), ("DELETE", "/api/analyze/jobs/x"),
])
def test_jobs_sin_token_401(client, metodo, url):
    r = client.request(metodo, url, headers={TOKEN_HEADER: ""})

    assert r.status_code == 401


# --------------------------------------------------------- última acción gana

def _detener_vivo(app, client):
    client.post("/api/live/start", json={"interface": "eth0"})
    app.state.fuente.feed_demo()
    assert client.post("/api/live/stop").status_code == 200


ACCIONES = {
    "demo": lambda app, client: client.post("/api/demo"),
    "analyze": lambda app, client: client.post("/api/analyze", json={"path": str(DEMO)}),
    "vivo": _detener_vivo,
    "descargar": lambda app, client: client.delete("/api/capture"),
}


@pytest.mark.parametrize("accion", list(ACCIONES))
def test_otra_carga_durante_el_trabajo_lo_descarta(app, client, otra, accion):
    freno, job_id = en_pausa(app, client, otra)

    ACCIONES[accion](app, client)
    quedo = cargada(client)
    estado = ver(client, job_id)["state"]
    freno.seguir.set()
    terminar(app)

    assert estado == "cancelled" == ver(client, job_id)["state"]
    assert cargada(client) == quedo != "otra.pcap"


def test_analisis_anterior_que_termina_despues_no_cancela_el_trabajo_nuevo(app, client, otra):
    freno = Freno(app)
    con_freno, entro, soltar = app.state.ctx.analyze, threading.Event(), threading.Event()

    def lento(path, rules, progress=None):
        if progress is None:
            entro.set()
            assert soltar.wait(ESPERA)
        return con_freno(path, rules, progress)

    app.state.ctx.analyze = lento
    viejo = threading.Thread(target=client.post, args=("/api/analyze",), kwargs={"json": {"path": str(DEMO)}})
    viejo.start()
    assert entro.wait(ESPERA)
    job_id = iniciar(client, otra).json()["job_id"]
    assert freno.llego.wait(ESPERA)

    soltar.set()
    viejo.join(ESPERA)
    estado = ver(client, job_id)["state"]
    freno.seguir.set()
    terminar(app)

    assert estado == "running" and cargada(client) == "otra.pcap"


# --------------------------------------------------------------------- cierre

def test_cerrar_la_app_cancela_y_no_deja_hilos(app, otra):
    entro = threading.Event()

    def sin_fin(path, rules, progress=None):
        while True:  # solo la cancelación lo saca
            progress(1, 1)
            entro.set()
            threading.Event().wait(0.001)

    app.state.ctx.analyze = sin_fin
    with TestClient(app) as client:
        iniciar(client, otra)
        assert entro.wait(ESPERA)
        trabajo = app.state.ctx.state.job

    assert trabajo.state == "cancelled" and not trabajo.thread.is_alive()
    assert app.state.ctx.state.analysis is None


def test_cancelar_en_la_fase_final_no_arma_el_resumen(app, client, otra, monkeypatch):
    real, armados = app.state.ctx.analyze, []

    def cancelado_al_volver(path, rules, progress=None):
        analisis = real(path, rules, progress)
        client.delete(f"/api/analyze/jobs/{app.state.ctx.state.job.id}")  # ya no queda ningún aviso
        return analisis

    app.state.ctx.analyze = cancelado_al_volver
    monkeypatch.setattr(jobs, "summary", lambda a: armados.append(a))

    job_id = iniciar(client, otra).json()["job_id"]
    terminar(app)

    assert armados == []
    assert ver(client, job_id)["state"] == "cancelled" and cargada(client) is None


def test_analisis_anterior_que_termina_despues_no_pisa_al_trabajo_ya_terminado(app, client, otra):
    real, entro, soltar = app.state.ctx.analyze, threading.Event(), threading.Event()

    def lento(path, rules, progress=None):
        if progress is None:
            entro.set()
            assert soltar.wait(ESPERA)
            return real(path, rules)
        return real(path, rules, progress)

    app.state.ctx.analyze = lento
    viejo = threading.Thread(target=client.post, args=("/api/analyze",), kwargs={"json": {"path": str(DEMO)}})
    viejo.start()
    assert entro.wait(ESPERA)
    job_id = iniciar(client, otra).json()["job_id"]  # pedido después: debe ganar
    terminar(app)
    estado = ver(client, job_id)["state"]

    soltar.set()
    viejo.join(ESPERA)

    assert estado == "done" and cargada(client) == "otra.pcap"
