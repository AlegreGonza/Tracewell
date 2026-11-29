"""Fallos encontrados al revisar la primera versión."""
import json
import struct
import time

from backend.domain.artifacts import model, smb
from backend.domain.artifacts.extract import extract_artifacts
from backend.domain.artifacts.tests import helpers as h
from backend.domain.artifacts.tests.helpers import Conn, Smb, pasv, say
from backend.domain.artifacts.tests.test_smb import BODY, download


def _get(ctl, cport, port, name, body, binary=True):
    """Una descarga pasiva completa sobre un control ya abierto."""
    data = Conn(cport, port)
    pk = say(ctl, "c", "TYPE I") if binary else []
    pk += pasv(ctl, port) + data.syn() + say(ctl, "c", f"RETR {name}")
    return pk + [data.send("s", body), data.fin("s")] + say(ctl, "s", "226 ok")


def test_mas_transferencias_que_el_tope_no_degradan_las_terminadas(monkeypatch):
    monkeypatch.setattr(model, "MAX_TRANSFERS", 2)
    ctl = Conn(40000, 21)
    pk = ctl.syn()
    for i in range(5):
        pk += _get(ctl, 41000 + i, 50000 + i, f"f{i}", b"dato%d" % i)
    r = extract_artifacts(pk)
    assert [a.complete for a in r.artifacts] == [True] * 5 and not r.capped


def test_expulsar_conexiones_ociosas_no_marca_parcial(monkeypatch):
    monkeypatch.setattr(model, "MAX_CONNECTIONS", 1)
    ftp = [Conn(40000 + i, 21) for i in range(3)]
    r = extract_artifacts([p for c in ftp for p in c.syn()]
                          + download(Smb(42000)) + download(Smb(42001)))
    assert [a.complete for a in r.artifacts] == [True, True] and not r.capped


def test_ftp_puerto_de_control_reutilizado_no_hereda_el_modo_binario():
    first, second = Conn(40000, 21), Conn(40000, 21)
    second.seq = {"c": 900_000, "s": 800_000}
    pk = first.syn() + say(first, "c", "TYPE I") + second.syn()
    a = extract_artifacts(pk + _get(second, 41000, 50000, "a", b"x\r\n", binary=False)).artifacts[0]
    assert a.sha256 is None and "modo_no_binario" in a.issues


def test_ftp_perdida_en_el_control_no_oculta_las_transferencias_siguientes():
    ctl = Conn(40000, 21)
    pk = ctl.syn()
    say(ctl, "s", "200 se pierde")
    a = extract_artifacts(pk + _get(ctl, 41000, 50000, "a", BODY)).artifacts[0]
    assert (a.complete, a.size) == (True, len(BODY))


def test_compuesto_smb_enorme_se_procesa_en_tiempo_lineal():
    part = h.smb_header(13, 1, False)  # ECHO
    part = part[:20] + struct.pack("<I", 72) + part[24:] + bytes(8)
    k = Smb()
    blob = h.nbss(part * 110_000)  # ~7,9 MB
    pk = k.syn() + [k.send("c", blob[i:i + 60_000]) for i in range(0, len(blob), 60_000)]
    start = time.perf_counter()
    extract_artifacts(pk)
    assert time.perf_counter() - start < 5


def test_smb_dos_handles_escribiendo_el_mismo_archivo_no_dan_hash():
    k, other = Smb(), bytes([9]) * 16
    pk = k.syn() + k.open(1, action=2) + k.open(2, action=1, fid=other, eof=10)
    pk += k.write(3, 0, b"a" * 10)
    pk += [k.c(h.write_req(4, 10, b"b" * 10, fid=other)), k.s(h.write_rsp(4, 10))] + k.close()
    found = extract_artifacts(pk).artifacts
    assert [a.sha256 for a in found] == [None, None]
    assert all("otro_handle" in a.issues for a in found)


def test_as_dict_no_incluye_el_contenido_y_es_serializable():
    data = extract_artifacts(download()).artifacts[0].as_dict()
    assert "content" not in data and json.loads(json.dumps(data)) == data


def test_aviso_smb_repetido_con_un_handle_abierto_despues_tambien_lo_marca():
    ex = smb.SmbExtractor(sink=None)
    conn = smb._Connection(("10.0.0.1", 50000, "10.0.0.2"), transit=None)
    ex._add_handle(conn, b"a" * 16, smb._Handle("a", 1, 0, 0))
    ex._mark(conn, "hueco_en_la_captura")
    ex._add_handle(conn, b"b" * 16, smb._Handle("b", 1, 0, 0))

    ex._mark(conn, "hueco_en_la_captura")

    assert all("hueco_en_la_captura" in h.issues for h in ex.handles.values())

