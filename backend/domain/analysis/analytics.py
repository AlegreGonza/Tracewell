"""Agregados de la captura para la pantalla «Análisis de datos», sin releer el pcap."""
from __future__ import annotations

import math
from bisect import bisect_right
from collections import Counter, defaultdict
from functools import lru_cache
from typing import Any, Dict, Iterable, List, Tuple

from backend.domain.analysis.analyzer import Analysis
from backend.domain.analysis.hosts import classify
from backend.domain.pcap.layers import SERVICES
from backend.domain.rules.engine import SEVERITIES, Alert
from backend.domain.rules.extra_detectors import _is_external
from backend.domain.sessions.grouper import Session

TOP = 15  # destinos, puertos y dominios
TOP_HOSTS = 12
MAX_BINS = 48
_PORT_PROTOCOLS = ("TCP", "UDP")
# (límites, etiquetas): un valor igual a un límite cae en el tramo de arriba
_DURATIONS = ((1, 10, 60, 600), ("< 1 s", "1–10 s", "10–60 s", "1–10 min", "> 10 min"))
_KB, _MB = 1024, 1024 * 1024
_SIZES = ((_KB, 10 * _KB, 100 * _KB, _MB, 10 * _MB),
          ("< 1 KB", "1–10 KB", "10–100 KB", "100 KB–1 MB", "1–10 MB", "> 10 MB"))

_external = lru_cache(maxsize=65_536)(_is_external)  # acotada: las IP se repiten mucho


def _destinations(sessions: Iterable[Session]) -> List[Dict[str, Any]]:
    """Destinos externos con más bytes; solo sesiones con exactamente un extremo externo."""
    totals: Dict[str, List[int]] = defaultdict(lambda: [0, 0, 0])  # enviado, recibido, sesiones
    for s in sessions:
        outbound = _external(s.dst_ip)
        if outbound == _external(s.src_ip):
            continue
        from_dst = s.bytes - s.src_bytes
        sent, received = (s.src_bytes, from_dst) if outbound else (from_dst, s.src_bytes)
        row = totals[s.dst_ip if outbound else s.src_ip]
        row[0] += sent
        row[1] += received
        row[2] += 1
    top = sorted(totals.items(), key=lambda kv: (-(kv[1][0] + kv[1][1]), kv[0]))[:TOP]
    return [{"ip": ip, "sent": sent, "received": received, "sessions": n} for ip, (sent, received, n) in top]


def _ports(sessions: Iterable[Session]) -> List[Dict[str, Any]]:
    """Puertos de destino TCP/UDP con más sesiones."""
    counts, sizes = Counter(), Counter()
    for s in sessions:
        if s.protocol in _PORT_PROTOCOLS:
            counts[s.protocol, s.dst_port] += 1
            sizes[s.protocol, s.dst_port] += s.bytes
    top = sorted(counts, key=lambda k: (-counts[k], -sizes[k], k))[:TOP]
    return [{"protocol": proto, "port": port, "sessions": counts[proto, port], "bytes": sizes[proto, port],
             "service": SERVICES.get(port)} for proto, port in top]


def _grid(times: List[float]) -> Tuple[float, float, int]:
    """(inicio, ancho, cantidad) de hasta MAX_BINS tramos iguales, de 1 s o más."""
    start = min(times)
    span = max(times) - start
    width = max(span / MAX_BINS, 1.0)
    return start, width, min(int(span // width) + 1, MAX_BINS)


def _slot(ts: float, start: float, width: float, bins: int) -> int:
    return min(int((ts - start) / width), bins - 1)  # el instante final entra en el último


def _ends(s: Session) -> Tuple[str, ...]:
    """Las IP de la sesión, sin repetir."""
    return (s.src_ip,) if s.src_ip == s.dst_ip else (s.src_ip, s.dst_ip)


def _is_local(ip: str) -> bool:
    """Ni global ni multicast."""
    return not _external(ip) and classify(ip) != "multicast"


def _heatmap(sessions: Iterable[Session]) -> Dict[str, Any]:
    """Sesiones iniciadas por tramo en los equipos locales con más sesiones."""
    timed = [s for s in sessions if math.isfinite(s.first_ts)]
    totals: Counter = Counter()
    for s in timed:
        totals.update(ip for ip in _ends(s) if _is_local(ip))
    if not totals:
        return {"start": None, "bin_seconds": 0.0, "bins": 0, "hosts": []}
    start, width, bins = _grid([s.first_ts for s in timed])
    hosts = sorted(totals, key=lambda ip: (-totals[ip], ip))[:TOP_HOSTS]
    values = {ip: [0] * bins for ip in hosts}
    for s in timed:
        slot = _slot(s.first_ts, start, width, bins)
        for ip in _ends(s):
            if ip in values:
                values[ip][slot] += 1
    return {"start": start, "bin_seconds": width, "bins": bins,
            "hosts": [{"ip": ip, "values": row} for ip, row in values.items()]}


def _distribution(values: Iterable[float], edges, labels) -> List[Dict[str, Any]]:
    """Cuántos valores caen en cada tramo fijo (salen todos, aunque estén en cero)."""
    counts = [0] * len(labels)
    for value in values:
        if math.isfinite(value):
            counts[bisect_right(edges, value)] += 1
    return [{"label": label, "count": n} for label, n in zip(labels, counts)]


def _dns_domains(analysis: Analysis) -> List[Dict[str, Any]]:
    """Nombres más consultados, sumando todos los tipos de consulta."""
    queries: Counter = Counter()
    for entry in analysis.names.dns_log.entries.values():
        queries[entry.name] += entry.queries
    asked = ((name, n) for name, n in queries.items() if n)
    return [{"name": name, "queries": n} for name, n in sorted(asked, key=lambda kv: (-kv[1], kv[0]))[:TOP]]


def _alert_timeline(alerts: Iterable[Alert]) -> Dict[str, Any]:
    """Alertas por tramo y severidad, con los tramos vacíos intermedios."""
    timed = [a for a in alerts if math.isfinite(a.first_ts)]
    if not timed:
        return {"start": None, "bin_seconds": 0.0, "items": []}
    start, width, bins = _grid([a.first_ts for a in timed])
    counts = [dict.fromkeys(SEVERITIES, 0) for _ in range(bins)]
    for a in timed:
        counts[_slot(a.first_ts, start, width, bins)][a.severity] += 1
    return {"start": start, "bin_seconds": width,
            "items": [{"t": start + i * width, "counts": c} for i, c in enumerate(counts)]}


def build_analytics(analysis: Analysis) -> Dict[str, Any]:
    """Todos los agregados, calculados sobre lo que el análisis ya tiene en memoria."""
    result = analysis.result
    sessions = result.sessions
    return {
        "sessions_total": len(sessions),
        "truncated": result.truncated or analysis.names.dns_log.dropped > 0,
        "destinations": _destinations(sessions),
        "ports": _ports(sessions),
        "heatmap": _heatmap(sessions),
        "durations": _distribution((s.duration for s in sessions), *_DURATIONS),
        "sizes": _distribution((s.bytes for s in sessions), *_SIZES),
        "dns_domains": _dns_domains(analysis),
        "alerts": _alert_timeline(analysis.alerts),
    }
