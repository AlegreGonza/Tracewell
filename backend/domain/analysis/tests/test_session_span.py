"""Tests de la relectura acotada: de primer a último paquete de la sesión, no todo el archivo."""
import builtins
from dataclasses import replace
from functools import partial

import dpkt
import pytest

from backend.domain.analysis import analyzer, session_scan
from backend.domain.analysis.analyzer import analyze, packets_of_sessions, session_packets, session_stream
from backend.domain.analysis.http_scan import scan_http
from backend.domain.analysis.stream import follow_stream
from backend.domain.pcap import reader
from backend.domain.pcap.reader import INDEX_STEP, iter_packets
from backend.domain.sessions.grouper import SessionGrouper, group_packets, packet_session_key
from backend.domain.sessions.tests.test_grouper import tcp_eth

TOTAL = 3 * INDEX_STEP + 200
ARP = b"\xff" * 6 + b"\x02" * 6 + b"\x08\x06" + b"\x00" * 46
# puerto de origen de cada sesión corta -> (puerto destino, índices de sus paquetes)
CORTAS = {
    1001: (443, [1, 2, 4]),  # al principio
    1002: (443, [INDEX_STEP, INDEX_STEP + 1]),  # empieza justo en un punto de reanudación
    1003: (8080, [2 * INDEX_STEP - 2, 2 * INDEX_STEP - 1, 2 * INDEX_STEP, 2 * INDEX_STEP + 3]),
    1004: (443, [10, 11, 2 * INDEX_STEP + 500]),  # la misma 5-tupla reutilizada mucho después
    1005: (80, [TOTAL - 4, TOTAL - 3, TOTAL - 1]),  # al final
}
LARGA = 1000  # relleno repartido por todo el archivo


def _frames():
    relleno = [bytes(tcp_eth("10.0.0.3", port, "10.0.0.2", 443, b"r" * 40)) for port in (LARGA, 2000)]
    frames = [ARP if i % 7 == 3 else relleno[i % 2] for i in range(TOTAL)]
    for sport, (dport, indices) in CORTAS.items():
        for n, i in enumerate(indices):
            payload = f"GET /{sport}/{n} HTTP/1.1\r\nHost: a\r\n\r\n".encode()
            frames[i] = bytes(tcp_eth("10.0.0.1", sport, "10.0.0.2", dport, payload))
    return frames


def _write(path, frames, fmt="pcap", nano=False):
    with open(path, "wb") as f:
        if fmt == "pcapng":
            writer = dpkt.pcapng.Writer(f)
        else:
            writer = dpkt.pcap.Writer(f, nano=nano)
        for i, frame in enumerate(frames):
            writer.writepkt(frame, ts=100.0 + i / 1000)
    return path


@pytest.fixture(scope="module", params=["pcap", "pcap-nano", "pcapng"])
def captura(request, tmp_path_factory):
    path = tmp_path_factory.mktemp("span") / f"c.{request.param}"
    return _write(path, _frames(), request.param.split("-")[0], request.param.endswith("nano"))


@pytest.fixture(autouse=True)
def _sin_indices_previos():
    reader._INDEXES.clear()
    yield
    reader._INDEXES.clear()


@pytest.fixture
def leidos(monkeypatch):
    """Bytes que `reader` lee del archivo: se observa en el borde de lectura."""
    total = [0]

    class Contado:
        def __init__(self, fh):
            self._fh = fh

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self._fh.close()

        def read(self, *args):
            data = self._fh.read(*args)
            total[0] += len(data)
            return data

        def __getattr__(self, name):
            return getattr(self._fh, name)

    monkeypatch.setattr(reader, "open", lambda *a: Contado(builtins.open(*a)), raising=False)
    return total


def _sid(a, sport):
    return next(i for i, s in enumerate(a.result.sessions) if s.src_port == sport)


def _filtrado(path):
    """Referencia: {clave: [(índice, Packet)]} filtrando el archivo completo."""
    out = {}
    for i, pkt in enumerate(iter_packets(path)):
        out.setdefault(packet_session_key(pkt), []).append((i, pkt))
    return out


def _filas(rows):
    return [(r.index, r.ts, r.caplen, r.origlen) for r in rows]


def _filas_de(pares):
    return [(i, p.ts, len(p.data), p.origlen) for i, p in pares]


# ---- cuánto se lee

def _paginas(a, sid):
    return session_packets(a, sid, 0, 100)


def _pagina_tras_el_tope(a, sid):
    return session_packets(a, sid, 1, 100)


CAMINOS = {
    "packets_of_sessions": lambda a, sid: list(packets_of_sessions(a, [a.result.sessions[sid]])),
    "session_packets": _paginas,
    "stream_page": _pagina_tras_el_tope,
    "session_stream": session_stream,
}


def _tope_de_bytes(path, first, last):
    """Bytes de ir del punto de reanudación anterior a `first` hasta `last`, con holgura."""
    paquetes = last - first // INDEX_STEP * INDEX_STEP + 1
    return path.stat().st_size * (paquetes + 50) // TOTAL + 2048


@pytest.mark.parametrize("camino", CAMINOS)
@pytest.mark.parametrize("sport", [1001, 1002, 1003, 1005])
def test_releer_una_sesion_corta_no_recorre_toda_la_captura(captura, leidos, monkeypatch, camino, sport):
    if camino == "stream_page":
        monkeypatch.setattr(session_scan, "MAX_SCAN_PACKETS", 1)
    a = analyze(captura, [])
    indices = CORTAS[sport][1]
    leidos[0] = 0

    CAMINOS[camino](a, _sid(a, sport))

    veces = 2 if camino == "stream_page" else 1  # ese camino escanea hasta el tope y relee
    assert 0 < leidos[0] <= veces * _tope_de_bytes(captura, indices[0], indices[-1])


def test_buscar_http_lee_del_primero_al_ultimo_de_las_candidatas(tmp_path, leidos):
    frames = _frames()
    for i in CORTAS[1003][1]:  # sin la candidata del medio, solo queda la del final
        frames[i] = ARP
    path = _write(tmp_path / "h.pcap", frames)
    a = analyze(path, [])
    leidos[0] = 0

    out = scan_http(a)

    assert [i["target"] for i in out["items"]] == ["/1005/0"]  # mismo seq: una por sesión
    assert leidos[0] <= _tope_de_bytes(path, TOTAL - 4, TOTAL - 1)


def test_pedir_mas_paginas_tras_el_ultimo_paquete_no_sigue_leyendo(captura, leidos):
    a = analyze(captura, [])
    sid = _sid(a, 1001)
    session_packets(a, sid, 0, 2)  # el escaneo queda justo en el último paquete de la sesión
    leidos[0] = 0

    rows, more = session_packets(a, sid, 2, 100)

    assert ([r.index for r in rows], more) == ([4], False)
    assert leidos[0] <= _tope_de_bytes(captura, 1, 4)


# ---- mismo resultado que filtrando todo el archivo

@pytest.mark.parametrize("desalojado", [False, True], ids=["con_indice", "indice_desalojado"])
def test_cada_sesion_da_lo_mismo_que_filtrar_el_archivo_completo(captura, desalojado):
    a = analyze(captura, [])
    referencia = _filtrado(captura)

    for sid, s in enumerate(a.result.sessions):
        pares = referencia[s.key]
        paquetes = [p for _, p in pares]
        if desalojado:
            reader._INDEXES.clear()
        assert list(packets_of_sessions(a, [s])) == paquetes
        if desalojado:
            reader._INDEXES.clear()
        assert session_stream(a, sid) == follow_stream(s, paquetes)
        if desalojado:
            reader._INDEXES.clear()
        rows, more = session_packets(a, sid, 0, 1000)
        assert (_filas(rows), more) == (_filas_de(pares[:1000]), len(pares) > 1000)
    assert len(a.result.sessions) == len(CORTAS) + 2


@pytest.mark.parametrize("sports", [(1005, 1001), (1002, 1004, 1003)])
def test_varias_sesiones_dan_lo_mismo_que_filtrar_el_archivo_completo(captura, sports):
    a = analyze(captura, [])
    sesiones = [a.result.sessions[_sid(a, p)] for p in sports]
    claves = {s.key for s in sesiones}

    got = list(packets_of_sessions(a, sesiones))

    assert got == [p for p in iter_packets(captura) if packet_session_key(p) in claves]


@pytest.mark.parametrize("tope", [session_scan.MAX_SCAN_PACKETS, 1], ids=["con_escaneo", "tras_el_tope"])
def test_paginas_de_a_una_conservan_los_indices_absolutos(captura, monkeypatch, tope):
    monkeypatch.setattr(session_scan, "MAX_SCAN_PACKETS", tope)
    a = analyze(captura, [])
    sid = _sid(a, 1003)

    paginas = [session_packets(a, sid, off, 1) for off in range(4)]

    assert [r.index for rows, _ in paginas for r in rows] == CORTAS[1003][1]
    assert [more for _, more in paginas] == [True, True, True, False]


def test_buscar_http_da_lo_mismo_que_sin_indices(captura):
    a = analyze(captura, [])
    acotado = scan_http(a)
    a.result.sessions[:] = [replace(s, first_index=None, last_index=None) for s in a.result.sessions]

    completo = scan_http(a)

    assert acotado == completo
    assert [i["target"] for i in acotado["items"]] == ["/1003/0", "/1005/0"]


def test_con_tope_de_sesiones_las_registradas_salen_completas(captura, monkeypatch):
    monkeypatch.setattr(analyzer, "SessionGrouper", partial(SessionGrouper, max_sessions=3))
    a = analyze(captura, [])
    referencia = _filtrado(captura)

    got = [list(packets_of_sessions(a, [s])) for s in a.result.sessions]

    assert a.result.truncated and len(got) == 3
    assert got == [[p for _, p in referencia[s.key]] for s in a.result.sessions]


# ---- el índice de primer y último paquete

def test_analyze_guarda_el_primer_y_ultimo_indice_de_cada_sesion(captura):
    a = analyze(captura, [])

    s = a.result.sessions[_sid(a, 1004)]

    assert (s.first_index, s.last_index) == (10, 2 * INDEX_STEP + 500)


def test_los_indices_no_cambian_la_igualdad_ni_se_muestran(captura):
    s = analyze(captura, []).result.sessions[0]

    sin = replace(s, first_index=None, last_index=None)

    assert sin == s
    assert "_index" not in repr(s)


def test_group_packets_sin_posiciones_no_guarda_indices():
    paquetes = [reader.Packet(1.0, bytes(tcp_eth("10.0.0.1", 1, "10.0.0.2", 2)), None)]

    sesiones = group_packets(paquetes).sessions

    assert [(s.first_index, s.last_index) for s in sesiones] == [(None, None)]


def test_una_sesion_sin_indice_se_busca_en_todo_el_archivo(captura):
    a = analyze(captura, [])
    s = a.result.sessions[_sid(a, 1005)]
    sueltas = [replace(s, first_index=None, last_index=None), a.result.sessions[_sid(a, 1001)]]

    got = list(packets_of_sessions(a, sueltas))

    assert len(got) == 6


def test_si_el_archivo_cambia_se_vuelve_a_leer_entero(tmp_path):
    corta = bytes(tcp_eth("10.0.0.1", 1111, "10.0.0.2", 80, b"x"))
    otra = bytes(tcp_eth("10.0.0.1", 2222, "10.0.0.2", 80, b"y"))
    path = _write(tmp_path / "v.pcap", [corta, otra, otra])
    a = analyze(path, [])
    _write(path, [otra, otra, otra, corta, corta])

    got = list(packets_of_sessions(a, [a.result.sessions[0]]))

    assert [p.data for p in got] == [corta, corta]
    assert [r.index for r in session_packets(a, 0)[0]] == [3, 4]
