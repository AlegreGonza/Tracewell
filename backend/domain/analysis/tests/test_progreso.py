"""`analyze` informa su avance y se deja interrumpir desde ese aviso."""
from pathlib import Path

import pytest

from backend.domain.analysis import analyzer
from backend.domain.pcap.reader import count_packets

DEMO = Path(__file__).resolve().parents[4] / "samples" / "demo.pcap"


def test_analyze_progreso_cada_n_paquetes_y_cierra_con_el_total(monkeypatch):
    monkeypatch.setattr(analyzer, "PROGRESS_EVERY", 4)
    avisos = []

    analyzer.analyze(DEMO, [], lambda paquetes, leidos: avisos.append((paquetes, leidos)))

    total = count_packets(DEMO)
    assert [p for p, _ in avisos] == [*range(0, total, 4), total]
    assert [b for _, b in avisos] == sorted(b for _, b in avisos)
    assert avisos[-1][1] == DEMO.stat().st_size


def test_analyze_progreso_que_lanza_corta_la_lectura(monkeypatch):
    monkeypatch.setattr(analyzer, "PROGRESS_EVERY", 4)
    avisos = []

    class Corte(Exception):
        pass

    def cortar(paquetes, _leidos):
        avisos.append(paquetes)
        if paquetes >= 8:
            raise Corte

    with pytest.raises(Corte):
        analyzer.analyze(DEMO, [], cortar)

    assert avisos == [0, 4, 8]


@pytest.mark.parametrize("etapa", ["SessionGrouper.result", "RuleRunner.alerts"])
def test_analyze_cancelado_durante_la_fase_final_no_entrega_el_analisis(monkeypatch, etapa):
    clase, metodo = etapa.split(".")
    cancelado = []
    real = getattr(getattr(analyzer, clase), metodo)

    def y_cancela(self):
        cancelado.append(True)  # el usuario cancela mientras corre esta etapa
        return real(self)

    monkeypatch.setattr(getattr(analyzer, clase), metodo, y_cancela)

    class Corte(Exception):
        pass

    def aviso(_paquetes, _leidos):
        if cancelado:
            raise Corte

    with pytest.raises(Corte):
        analyzer.analyze(DEMO, [], aviso)
