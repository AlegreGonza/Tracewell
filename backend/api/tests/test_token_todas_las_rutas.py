"""Toda ruta de la API exige el token: la lista sale de la app real, no a mano."""
import re

from fastapi import routing
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

from backend.api.app import create_app

TOKEN = "t0ken-de-prueba-para-todas-las-rutas"
# Lo que no es API a propósito: la interfaz estática carga sin token (ver test_token.py).
RUTAS_PUBLICAS = {"frontend"}  # nombre del mount de la interfaz en create_app
MINIMO_RUTAS = 60  # hoy hay 66; un recorrido vacío o truncado no debe pasar


def _ninguna_captura(*_args, **_kwargs):
    raise AssertionError("un test de token no debe capturar ni listar interfaces")


def _app(frontend_dir):
    """App real con token explícito; la captura y la lista de interfaces quedan bloqueadas."""
    return create_app(
        sampler_factory=None, api_token=TOKEN, frontend_dir=frontend_dir,
        source_factory=_ninguna_captura, interface_lister=_ninguna_captura,
    )


def _interfaz(tmp_path):
    """Carpeta con index.html: la app monta la interfaz en "/", que es la pieza pública."""
    (tmp_path / "index.html").write_text("<html>ui</html>", encoding="utf-8")
    return tmp_path


def _fallas_sin_token(app):
    """Rutas con método que no responden 401 sin token, y piezas sin método que no son públicas."""
    fallas = []
    # Sin cabecera de token. Si una ruta no tuviera la exigencia, el handler corre con un valor
    # no numérico ("x"): los parámetros enteros fallan antes de tocar nada.
    # base_url explícita: el Host por defecto ("testserver") lo rechazaría con 400, no con 401.
    cliente = TestClient(app, base_url="http://127.0.0.1", raise_server_exceptions=False)
    for ctx in routing.iter_route_contexts(app.routes):
        if ctx.methods is None:
            if ctx.original_route.name not in RUTAS_PUBLICAS:
                fallas.append(f"pieza sin método no pública: {ctx.original_route.name}")
            continue
        url = re.sub(r"\{[^}]*\}", "x", ctx.path)
        for metodo in sorted(ctx.methods):
            r = cliente.request(metodo, url)
            if r.status_code != 401 or "token" not in r.text:
                fallas.append(f"{metodo} {ctx.path} -> {r.status_code}")
    return fallas


def test_toda_ruta_de_la_api_responde_401_sin_token(tmp_path):
    app = _app(_interfaz(tmp_path))

    fallas = _fallas_sin_token(app)

    assert fallas == []


def test_recorrido_cubre_las_rutas_conocidas_y_todos_sus_metodos(tmp_path):
    app = _app(_interfaz(tmp_path))

    pares = {(ctx.path, m) for ctx in routing.iter_route_contexts(app.routes) for m in ctx.methods or ()}

    assert len(pares) >= MINIMO_RUTAS
    assert {("/api/health", "GET"), ("/api/analyze", "POST"), ("/api/capture", "DELETE")} <= pares
    assert {m for _, m in pares} >= {"GET", "POST", "DELETE", "PUT"}


def test_recorrido_detecta_una_ruta_sin_token_agregada_a_mano(tmp_path):
    # sin interfaz montada: la ruta nueva va al final y no la tapa el mount de "/"
    app = _app(tmp_path / "sin_interfaz")
    app.add_route("/api/falsa", lambda request: JSONResponse({"ok": True}), methods=["GET"])

    fallas = _fallas_sin_token(app)

    assert "GET /api/falsa -> 200" in fallas  # el handler responde sin token: el recorrido lo ve
