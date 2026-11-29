"""Conexiones cliente -> servidor para las pantallas gráficas, sin releer el pcap."""
from __future__ import annotations

import heapq
import math
from collections import Counter
from typing import Any, Dict, List, Optional, Sequence, Tuple

from backend.domain.analysis.analytics import _external, _grid, _is_local, _slot
from backend.domain.analysis.analyzer import Analysis
from backend.domain.analysis.hosts import _server_is_src
from backend.domain.analysis.triage import _alert_signals, _index_alerts
from backend.domain.pcap.layers import SERVICES
from backend.domain.rules.engine import SEVERITIES, Alert
from backend.domain.sessions.grouper import Session

MAX_FLOWS = 150
MAX_POINTS = 500
MAX_SERIES = 5
MAX_ALERT_TITLES = 3
OTHER_SERVICES = "Otros"
# puertos que por convención van cifrados; no se comprueba el contenido
_ENCRYPTED = {
    "TCP": frozenset({22, 443, 465, 636, 853, 989, 990, 993, 995, 3389, 5986, 8443}),
    "UDP": frozenset({443, 853}),
}
_RANK = {severity: i for i, severity in enumerate(SEVERITIES)}

# (cliente, servidor, puerto, servicio, bytes cliente->servidor, bytes servidor->cliente)
_Way = Tuple[str, str, Optional[int], str, int, int]


def _oriented(s: Session) -> _Way:
    from_dst = s.bytes - s.src_bytes
    if _server_is_src(s):
        client, server, port, sent, received = s.dst_ip, s.src_ip, s.src_port, from_dst, s.src_bytes
    else:
        client, server, port, sent, received = s.src_ip, s.dst_ip, s.dst_port, s.src_bytes, from_dst
    service = s.protocol if port is None else SERVICES.get(port) or f"{s.protocol}/{port}"
    return client, server, port, service, sent, received


def _span(s: Session) -> Optional[Tuple[float, float]]:
    """(inicio, fin) con los instantes finitos de la sesión, o None si no tiene."""
    times = [t for t in (s.first_ts, s.last_ts) if math.isfinite(t)]
    return (min(times), max(times)) if times else None


def _linked(sessions: Sequence[Session], analysis: Analysis) -> Dict[int, List[Alert]]:
    """{posición de la sesión: alertas ligadas}, con el mismo criterio que el puntaje."""
    index = _index_alerts(analysis.alerts, analysis.rules)
    if not index:
        return {}
    found = ((i, _alert_signals(s, index)) for i, s in enumerate(sessions))
    return {i: [data[0] for _key, data, _count in signals] for i, signals in found if signals}


def _flow_totals(sessions: Sequence[Session], ways: List[_Way], linked: Dict[int, List[Alert]]) -> Dict[tuple, list]:
    """{(cliente, servidor, protocolo, puerto): [servicio, ida, vuelta, sesiones, inicio, fin, alertas]}."""
    flows: Dict[tuple, list] = {}
    for i, (s, (client, server, port, service, sent, received)) in enumerate(zip(sessions, ways)):
        key = (client, server, s.protocol, port)
        row = flows.get(key)
        if row is None:
            row = flows[key] = [service, 0, 0, 0, math.inf, -math.inf, None]
        row[1] += sent
        row[2] += received
        row[3] += 1
        span = _span(s)
        if span is not None:
            row[4], row[5] = min(row[4], span[0]), max(row[5], span[1])
        if i in linked:
            row[6] = row[6] or set()  # sin repetir: no crece con las sesiones alertadas
            row[6].update((-_RANK[a.severity], a.name) for a in linked[i])
    return flows


def _flow(key: tuple, row: list) -> Dict[str, Any]:
    client, server, protocol, port = key
    service, sent, received, count, first, last, alerts = row
    ordered = sorted(alerts or ())  # (-rango, título): de más a menos severa
    return {
        "client": client, "server": server, "protocol": protocol, "port": port, "service": service,
        "sent": sent, "received": received, "sessions": count,
        "first_ts": first if math.isfinite(first) else None, "last_ts": last if math.isfinite(last) else None,
        "client_internal": _is_local(client), "server_internal": _is_local(server),
        "encrypted_by_port": port in _ENCRYPTED.get(protocol, ()),
        "severity": SEVERITIES[-ordered[0][0]] if ordered else None,
        "alerts": list(dict.fromkeys(name for _rank, name in ordered))[:MAX_ALERT_TITLES],
    }


def _flows(totals: Dict[tuple, list]) -> Tuple[List[Dict[str, Any]], Dict[str, int]]:
    """Los MAX_FLOWS principales (alertados primero, después por bytes) y la suma del resto."""
    top = heapq.nsmallest(MAX_FLOWS, totals.items(), key=lambda kv: (not kv[1][6], -kv[1][1] - kv[1][2]))
    others = {"flows": len(totals) - len(top)}
    for name, column in (("sessions", 3), ("sent", 1), ("received", 2)):
        others[name] = sum(r[column] for r in totals.values()) - sum(r[column] for _key, r in top)
    return [_flow(key, row) for key, row in top], others


# serie en construcción: (aportes sueltos, diferencias de los tramos cubiertos enteros)
_Row = Tuple[List[float], List[float]]


def _spread(parts: Sequence[Tuple[_Row, int]], lo: float, hi: float, start: float, width: float, bins: int) -> None:
    """Suma cada total en partes iguales por segundo de [lo, hi], sin recorrer sus tramos."""
    first = _slot(lo, start, width, bins)
    last = _slot(hi, start, width, bins)
    for (loose, steps), total in parts:
        if first == last:
            loose[first] += total
            continue
        rate = total / (hi - lo)
        loose[first] += rate * (start + (first + 1) * width - lo)
        loose[last] += rate * (hi - (start + last * width))
        if last - first > 1:
            steps[first + 1] += rate * width
            steps[last] -= rate * width


def _integers(row: _Row) -> List[int]:
    """Bytes enteros por tramo: se redondea el acumulado, así la suma se conserva."""
    out: List[int] = []
    covered = total = 0.0
    done = 0
    for loose, step in zip(*row):
        covered += step
        total += max(loose + covered, 0.0)  # el residuo de coma flotante no da negativos
        out.append(round(total) - done)
        done += out[-1]
    return out


def _series(sessions: Sequence[Session], ways: List[_Way]) -> Dict[str, Any]:
    """Bytes por tramo y servicio, y lo que sale y entra de la red interna."""
    spans = [_span(s) for s in sessions]
    sizes: Counter = Counter()
    for s, way, span in zip(sessions, ways, spans):
        if span is not None:
            sizes[way[3]] += s.bytes
    if not sizes:
        return {"start": None, "bin_seconds": 0.0, "services": [], "bytes": [], "outbound": [], "inbound": []}
    known = [span for span in spans if span is not None]
    start, width, bins = _grid([min(lo for lo, _hi in known), max(hi for _lo, hi in known)])
    names = sorted(sizes, key=lambda n: (-sizes[n], n))[:MAX_SERIES]
    rows: Dict[str, _Row] = {name: ([0.0] * bins, [0.0] * bins) for name in names}
    if len(sizes) > MAX_SERIES:
        names.append(OTHER_SERVICES)
    other, outbound, inbound = (([0.0] * bins, [0.0] * bins) for _ in range(3))
    for s, (client, server, _port, service, sent, received), span in zip(sessions, ways, spans):
        if span is None:
            continue
        parts = [(rows.get(service, other), s.bytes)]
        client_out = _external(client)
        if client_out != _external(server):
            leaving, entering = (received, sent) if client_out else (sent, received)
            parts += [(outbound, leaving), (inbound, entering)]
        _spread(parts, *span, start, width, bins)
    return {"start": start, "bin_seconds": width, "services": names,
            "bytes": [_integers(rows.get(n, other)) for n in names],
            "outbound": _integers(outbound), "inbound": _integers(inbound)}


def _points(sessions: Sequence[Session], ways: List[_Way], linked: Dict[int, List[Alert]]) -> List[Dict[str, Any]]:
    """Las MAX_POINTS sesiones principales: con alerta primero, después por bytes."""
    top = heapq.nsmallest(MAX_POINTS, range(len(sessions)), key=lambda i: (i not in linked, -sessions[i].bytes))
    return [{
        "session_id": i, "client": ways[i][0], "server": ways[i][1], "port": ways[i][2], "service": ways[i][3],
        "duration": max(sessions[i].duration, 0.0) if math.isfinite(sessions[i].duration) else 0.0,
        "bytes": sessions[i].bytes, "alert": i in linked,
    } for i in top]


def build_network(analysis: Analysis) -> Dict[str, Any]:
    """Flujos, serie temporal y puntos, sobre lo que el análisis ya tiene en memoria."""
    sessions = analysis.result.sessions
    ways = [_oriented(s) for s in sessions]
    linked = _linked(sessions, analysis)
    flows, others = _flows(_flow_totals(sessions, ways, linked))
    return {
        "sessions_total": len(sessions), "truncated": analysis.result.truncated,
        "flows": flows, "others": others,
        "series": _series(sessions, ways), "points": _points(sessions, ways, linked),
    }
