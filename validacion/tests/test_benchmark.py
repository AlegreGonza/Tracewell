"""Tests del benchmark: tráfico determinista y huella estable."""
from validacion.benchmark import generar_trafico, medir_en_hijo
from validacion.generar_corpus import escribir_pcap

PAQUETES = 2000


def test_generar_trafico_misma_semilla_repite_tramas_en_orden():
    primera = list(generar_trafico(PAQUETES, 50))

    segunda = list(generar_trafico(PAQUETES, 50))

    assert primera == segunda
    assert len(primera) == PAQUETES
    assert [t for t, _ in primera] == sorted(t for t, _ in primera)


def test_huella_otro_proceso_y_otra_ruta_no_cambia(tmp_path, monkeypatch):
    paquetes = list(generar_trafico(PAQUETES, 50))
    for nombre in ("a.pcap", "b.pcap"):
        escribir_pcap(tmp_path / nombre, paquetes)

    monkeypatch.setenv("PYTHONHASHSEED", "1")
    a = medir_en_hijo(tmp_path / "a.pcap", True)
    monkeypatch.setenv("PYTHONHASHSEED", "2")
    b = medir_en_hijo(tmp_path / "b.pcap", True)

    assert a["huella"] == b["huella"]
    assert a["alertas"] > 0 and a["pico_mb"] >= a["base_mb"] > 0


def test_huella_otro_trafico_cambia(tmp_path):
    for nombre, semilla in (("a.pcap", 1), ("b.pcap", 2)):
        escribir_pcap(tmp_path / nombre, generar_trafico(PAQUETES, 50, semilla))

    a = medir_en_hijo(tmp_path / "a.pcap", False)
    b = medir_en_hijo(tmp_path / "b.pcap", False)

    assert a["huella"] != b["huella"]
