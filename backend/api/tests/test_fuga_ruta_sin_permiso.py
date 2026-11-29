"""Un archivo que no se puede abrir (bloqueado o sin permiso) no devuelve su ruta en el error."""
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.api.app import create_app


@pytest.mark.parametrize("endpoint, nombre", [
    ("/api/analyze", "a.pcap"),
    ("/api/analyze/jobs", "a.pcap"),
    ("/api/iocs", "a.txt"),
    ("/api/ip-database", "a.csv"),
])
def test_ruta_enviada_relativa_archivo_sin_permiso_no_revela_la_carpeta(
    tmp_path, monkeypatch, endpoint, nombre
):
    (tmp_path / nombre).write_bytes(b"x" * 100)
    monkeypatch.chdir(tmp_path)
    client = TestClient(create_app(sampler_factory=None, allowed_dirs=[tmp_path], frontend_dir=tmp_path / "no"))

    def denegado(file, *args, **kwargs):
        raise PermissionError(13, "Permission denied", str(Path(file).resolve()))

    # los tres lectores abren por `open` (capturas), `Path.read_text` (IOC) o `Path.open` (base de IP)
    monkeypatch.setattr("builtins.open", denegado)
    monkeypatch.setattr(Path, "read_text", lambda self, *a, **k: denegado(self))
    monkeypatch.setattr(Path, "open", lambda self, *a, **k: denegado(self))

    response = client.post(endpoint, json={"path": nombre})

    assert response.status_code == 403
    assert tmp_path.name not in response.text
