"""Gana la carga pedida más tarde: un resultado que llega atrasado se descarta."""
import pytest
from fastapi import HTTPException

from backend.api.app import create_app
from backend.controllers.analysis import _analyze_path
from backend.controllers.live import _stop_and_analyze
from backend.controllers.state import clear_analysis, set_analysis
from backend.domain.analysis.analyzer import analyze

from .test_api import DEMO


@pytest.fixture
def ctx(tmp_path):
    return create_app(sampler_factory=None, frontend_dir=tmp_path / "no").state.ctx


def adelantada(ctx, otra):
    """Analizador que, mientras trabaja, deja aplicar una carga pedida después."""
    def lento(path, rules, progress=None):
        done = analyze(path, rules)
        otra()
        return done
    ctx.analyze = lento


def test_analyze_path_atrasado_responde_409_y_conserva_el_nuevo_y_sus_notas(ctx):
    newer = analyze(DEMO, [])

    def cargar_otra():
        set_analysis(ctx, newer, turn=next(ctx.state.turns))
        ctx.state.notes[0] = {"reviewed": True, "note": "mía"}

    adelantada(ctx, cargar_otra)

    with pytest.raises(HTTPException) as error:
        _analyze_path(ctx, DEMO)

    assert error.value.status_code == 409
    assert ctx.state.analysis is newer and ctx.state.notes[0]["note"] == "mía"


def test_analyze_path_pedido_antes_de_cerrar_la_captura_no_la_reabre(ctx):
    adelantada(ctx, lambda: clear_analysis(ctx))

    with pytest.raises(HTTPException) as error:
        _analyze_path(ctx, DEMO)

    assert error.value.status_code == 409 and ctx.state.analysis is None


class _Capture:
    """Doble de `LiveCapture` ya iniciada: al detenerla entrega la demo."""
    def __init__(self, folder):
        self.temp_dir = folder

    def stop(self):
        return type("Done", (), {"path": DEMO, "packets": 1, "bytes": 1, "seconds": 1.0,
                                 "reason": "manual", "warning": None})()


def test_stop_and_analyze_atrasado_responde_409_sin_pisar_ni_guardar_resultado(ctx, tmp_path):
    newer = analyze(DEMO, [])
    adelantada(ctx, lambda: set_analysis(ctx, newer, turn=next(ctx.state.turns)))

    with pytest.raises(HTTPException) as error:
        _stop_and_analyze(ctx, _Capture(tmp_path))

    assert error.value.status_code == 409
    assert (ctx.state.analysis, ctx.state.owned_dir, ctx.state.live_result) == (newer, None, None)

def test_stop_and_analyze_reintento_tras_el_descarte_no_pisa_el_analisis_nuevo(ctx, tmp_path):
    newer = analyze(DEMO, [])
    capture = _Capture(tmp_path)
    adelantada(ctx, lambda: set_analysis(ctx, newer, turn=next(ctx.state.turns)))
    with pytest.raises(HTTPException):
        _stop_and_analyze(ctx, capture)
    ctx.analyze = lambda path, rules: analyze(path, rules)

    with pytest.raises(HTTPException) as error:
        _stop_and_analyze(ctx, capture)

    assert error.value.status_code == 409 and ctx.state.analysis is newer
