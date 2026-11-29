"""Segunda pasada sobre un pcap en disco."""
import dpkt
import pytest

from backend.domain.artifacts import scan
from backend.domain.artifacts.tests.helpers import ftp_download


def write_pcap(path, packets):
    with open(path, "wb") as f:
        writer = dpkt.pcap.Writer(f)
        for pkt in packets:
            writer.writepkt(pkt.data, ts=pkt.ts)
    return path


def test_escaneo_de_archivo_extrae_con_el_indice_del_paquete(tmp_path):
    path = write_pcap(tmp_path / "a.pcap", ftp_download(b"MZabc"))

    result = scan.scan_artifacts(path)

    assert [(a.name, a.complete, a.content) for a in result.artifacts] == [("tool.exe", True, b"MZabc")]
    assert result.artifacts[0].first_packet > 0


def test_escaneo_cancelado_a_mitad_corta_sin_resultado(tmp_path, monkeypatch):
    monkeypatch.setattr(scan, "PROGRESS_EVERY", 4)
    path = write_pcap(tmp_path / "a.pcap", ftp_download())
    asked = []

    def cancelled():
        asked.append(1)
        return len(asked) == 2

    with pytest.raises(scan.ScanCancelled):
        scan.scan_artifacts(path, cancelled)
    assert len(asked) == 2
