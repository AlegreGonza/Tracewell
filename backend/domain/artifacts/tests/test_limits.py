"""Topes ante capturas hostiles y entradas malformadas."""
import random

import pytest

from backend.domain.artifacts import model
from backend.domain.artifacts.extract import ArtifactCollector, extract_artifacts
from backend.domain.artifacts.model import Budget, SparseBuffer
from backend.domain.artifacts.tests.helpers import Smb, ftp_download, read_req
from backend.domain.artifacts.tests.test_smb import BODY, download, upload
from backend.domain.pcap.reader import Packet


def test_buffer_disperso_en_el_borde_solo_cuenta_lo_recibido():
    budget = Budget(10_000)
    buf = SparseBuffer(budget)
    buf.write(model.MAX_FILE_BYTES - 5, b"abcdefghij")
    assert buf.capped and buf.stored == 5 and budget.used == 5 + model.CHUNK_COST
    buf.release()
    assert budget.used == 0


def test_buffer_disperso_llena_huecos_y_detecta_solapes_distintos():
    buf = SparseBuffer(Budget(10_000))
    for off, data in [(6, b"ghi"), (0, b"abc"), (2, b"cdefgh")]:
        buf.write(off, data)
    assert (buf.contiguous(), buf.stored, buf.conflict, buf.content()) == (9, 9, False, b"abcdefghi")
    buf.write(4, b"X")
    assert buf.conflict and buf.content() == b"abcdefghi"


def test_buffer_disperso_con_muchos_fragmentos_respeta_el_tope(monkeypatch):
    monkeypatch.setattr(model, "MAX_CHUNKS", 3)
    buf = SparseBuffer(Budget(100_000))
    for off in range(0, 20, 2):
        buf.write(off, b"x")
    assert buf.capped and buf.stored == 3


def test_tope_por_archivo_deja_incompleto(monkeypatch):
    monkeypatch.setattr(model, "MAX_FILE_BYTES", 100)
    a = extract_artifacts(ftp_download(b"z" * 500)).artifacts[0]
    assert (a.complete, a.sha256, a.size) == (False, None, 100) and "tope_de_bytes" in a.issues


def test_tope_total_de_bytes_marca_parcial(monkeypatch):
    monkeypatch.setattr(model, "MAX_TOTAL_BYTES", len(BODY) + 1000)
    r = extract_artifacts(download(Smb(42000)) + download(Smb(42001)))
    assert [a.complete for a in r.artifacts] == [True, False] and r.capped


def test_tope_de_archivos_marca_parcial(monkeypatch):
    monkeypatch.setattr(model, "MAX_FILES", 2)
    r = extract_artifacts([p for port in range(42000, 42004) for p in download(Smb(port))])
    assert len(r.artifacts) == 2 and r.capped


@pytest.mark.parametrize("limit", ["MAX_CONNECTIONS", "MAX_HANDLES"])
def test_tope_de_estados_abiertos_expulsa_y_marca_parcial(monkeypatch, limit):
    monkeypatch.setattr(model, limit, 2)
    collector = ArtifactCollector()
    for i, port in enumerate(range(42000, 42006)):
        k, fid = Smb(port), bytes([i + 1]) * 16
        for p in k.syn() + k.open(1, eof=10, fid=fid) + k.read(2, 0, b"12345", fid=fid):
            collector.add(p)
    assert len(collector.smb.conns if limit == "MAX_CONNECTIONS" else collector.smb.handles) <= 2
    assert collector.result().capped


def test_peticiones_sin_respuesta_estan_acotadas(monkeypatch):
    monkeypatch.setattr(model, "MAX_PENDING", 4)
    k = Smb()
    pk = k.syn() + [k.c(read_req(mid, 0, 5)) for mid in range(50)]
    collector = ArtifactCollector()
    for p in pk:
        collector.add(p)
    assert max(len(c.pending) for c in collector.smb.conns.values()) <= 4
    assert collector.result().capped


def test_memoria_de_transito_acotada(monkeypatch):
    monkeypatch.setattr(model, "MAX_TRANSIT_BYTES", 5_000)
    k = Smb()
    collector = ArtifactCollector()
    for p in k.syn() + [k.raw("c", k.seq["c"] + 10 + i * 1000, b"q" * 900) for i in range(50)]:
        collector.add(p)
        assert collector.sink.transit.used <= 5_000
    assert collector.result().capped


def test_resultado_pedido_dos_veces_es_el_mismo():
    collector = ArtifactCollector()
    for p in download():
        collector.add(p)
    assert collector.result() == collector.result()


def _samples():
    return ftp_download(b"abc" * 500, size=1500) + download() + upload(Smb(42001), [(0, BODY)])


def test_paquetes_truncados_en_cualquier_punto_no_lanzan():
    for p in _samples():
        extract_artifacts([Packet(1.0, p.data[:n], None) for n in range(0, len(p.data), 7)])


@pytest.mark.parametrize("seed", [1, 2, 3])
def test_mutaciones_con_semilla_no_lanzan_ni_inventan_hash(seed):
    rng = random.Random(seed)
    base = _samples()
    for _ in range(300):
        packets = list(base)
        for _ in range(rng.randint(1, 8)):
            i = rng.randrange(len(packets))
            data = bytearray(packets[i].data)
            for _ in range(rng.randint(1, 6)):
                data[rng.randrange(34, len(data))] = rng.choice((0, 0xFF, 0x7F, 0x80, rng.randrange(256)))
            packets[i] = Packet(1.0, bytes(data), None)
        if rng.random() < 0.5:
            packets.pop(rng.randrange(len(packets)))
        result = extract_artifacts(packets)
        assert all(a.complete == (a.sha256 is not None) for a in result.artifacts)
