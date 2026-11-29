"""Rutas de red (UNC/dispositivo): se rechazan sin tocar el sistema de archivos. Todo con dobles."""
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.api.app import create_app
from backend.domain.files import FileGrants, OutsideAllowedDirs, require_allowed_file

HOST = "servidor-doble.invalid"  # nunca se contacta: el doble corta antes
RUTAS_DE_RED = [
    rf"\\{HOST}\x\a.pcap",
    f"//{HOST}/x/a.pcap",
    rf"\/{HOST}\x/a.pcap",
    rf"/\{HOST}/x\a.pcap",
    rf"\\?\UNC\{HOST}\x\a.pcap",
    f"//?/UNC/{HOST}/x/a.pcap",
    rf"\\.\UNC\{HOST}\x\a.pcap",
    rf"\??\UNC\{HOST}\x\a.pcap",
]
ACCESOS = ("resolve", "exists", "is_dir", "is_file", "stat", "lstat", "open")


@pytest.fixture
def accesos(monkeypatch):
    """Devuelve una función que, desde que se llama, registra y corta todo acceso por Path."""
    seen = []

    def activar():
        for name in ACCESOS:
            def doble(self, *a, _name=name, _real=getattr(Path, name), **k):
                if HOST not in str(self):  # pytest también usa Path
                    return _real(self, *a, **k)
                seen.append((_name, str(self)))
                raise AssertionError(f"acceso al sistema de archivos: {_name}")
            monkeypatch.setattr(Path, name, doble)
        return seen

    return activar


@pytest.fixture
def red_falsa(monkeypatch):
    """Simula que cualquier ruta existe y es un archivo, sin tocar el disco ni la red."""
    def activar():
        monkeypatch.setattr(Path, "resolve", lambda self, *a, **k: self)
        monkeypatch.setattr(Path, "exists", lambda self, *a, **k: True)
        monkeypatch.setattr(Path, "is_dir", lambda self, *a, **k: False)
        monkeypatch.setattr(Path, "is_file", lambda self, *a, **k: True)

    return activar


@pytest.mark.parametrize("ruta", RUTAS_DE_RED)
def test_require_allowed_file_ruta_de_red_no_toca_el_disco(tmp_path, accesos, ruta):
    allowed = (tmp_path.resolve(),)
    seen = accesos()
    with pytest.raises(OutsideAllowedDirs):
        require_allowed_file(ruta, allowed, grants=FileGrants())
    assert seen == []


@pytest.mark.parametrize("endpoint", ["/api/analyze", "/api/analyze/jobs", "/api/iocs"])
def test_api_ruta_de_red_es_403_sin_acceso(tmp_path, accesos, endpoint):
    client = TestClient(create_app(sampler_factory=None, allowed_dirs=[tmp_path], frontend_dir=tmp_path / "no"))
    client.headers["X-Tracewell-Token"] = client.app.state.api_token
    seen = accesos()
    response = client.post(endpoint, json={"path": RUTAS_DE_RED[0]})
    assert (response.status_code, seen) == (403, [])


def test_archivo_de_red_elegido_en_el_dialogo_se_admite(red_falsa):
    red_falsa()
    grants = FileGrants()
    grants.grant(rf"\\{HOST}\x\a.pcap")
    assert require_allowed_file(rf"\\{HOST}\x\a.pcap", (), grants=grants).name.endswith("a.pcap")


def test_elegir_un_archivo_de_red_no_autoriza_a_sus_vecinos(red_falsa):
    red_falsa()
    grants = FileGrants()
    grants.grant(rf"\\{HOST}\x\a.pcap")
    with pytest.raises(OutsideAllowedDirs):
        require_allowed_file(rf"\\{HOST}\x\b.pcap", (), grants=grants)


def test_carpeta_de_red_configurada_admite_lo_de_adentro(red_falsa):
    red_falsa()
    allowed = (Path(rf"\\{HOST}\caps"),)
    # Con Path real de Windows `resolve` devolvería esto mismo; el doble no normaliza
    with pytest.raises(OutsideAllowedDirs):
        require_allowed_file(rf"\\{HOST}\caps\..\otra\a.pcap", (Path(rf"\\{HOST}\caps\sub"),))
    if Path(rf"\\{HOST}\caps\a.pcap").is_relative_to(allowed[0]):  # solo Windows entiende "\"
        assert require_allowed_file(rf"\\{HOST}\caps\a.pcap", allowed)


# `..` borra el primer tramo y al normalizar aparece `\??\`, que Windows abre como ruta NT
RUTAS_QUE_NORMALIZAN_A_NT = [
    rf"\x\..\??\UNC\{HOST}\x\a.pcap",
    f"/x/../??/UNC/{HOST}/x/a.pcap",
    rf"\x\y\..\..\??\UNC\{HOST}\x\a.pcap",
]


@pytest.mark.parametrize("ruta", RUTAS_QUE_NORMALIZAN_A_NT)
def test_require_allowed_file_ruta_que_normaliza_a_nt_no_toca_el_disco(tmp_path, accesos, ruta):
    allowed = (tmp_path.resolve(),)
    seen = accesos()
    try:
        require_allowed_file(ruta, allowed, grants=FileGrants())
    except (OutsideAllowedDirs, AssertionError):
        pass  # el doble corta con AssertionError: lo que importa es que nada lo haya llamado
    assert seen == []
