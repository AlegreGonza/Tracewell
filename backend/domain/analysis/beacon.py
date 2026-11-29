"""Ritmo de las conversaciones de una alerta de beaconing, calculado solo a pedido."""
from __future__ import annotations

import math
from typing import Any, Dict, Iterable, List, NamedTuple, Optional

from backend.domain.analysis.analyzer import Analysis, packets_of_sessions
from backend.domain.analysis.case_timeline import normalize_host
from backend.domain.analysis.wireshark_filter import alert_filter
from backend.domain.pcap.reader import Packet
from backend.domain.rules.engine import Alert, Decoded, Rule, decode_layer
from backend.domain.rules.extra_detectors import BeaconingDetector
from backend.domain.sessions.grouper import parse_ip

MAX_EVENTS = 1000  # eventos que entran en las estadísticas y en la respuesta
MAX_PACKETS = 500_000  # paquetes de las conversaciones que se llegan a mirar
MAX_SESSIONS = 200  # ids de sesión que se devuelven
MAX_BINS = 20
_PROTOCOLS = {"TCP": 6, "UDP": 17}


class NoConversations(LookupError):
    """Ninguna sesión de la captura corresponde a la alerta."""


class UnusableAlert(ValueError):
    """La alerta no es de beaconing o le faltan datos para buscar sus conversaciones."""


class Target(NamedTuple):
    src: str
    dst: str
    port: int
    protocol: str


class Replay(NamedTuple):
    times: List[float]
    at_alert: Optional[Dict[str, Any]]
    truncated: bool


def _rule_of(alert: Alert, rules: List[Rule]) -> Rule:
    """Regla de beaconing que generó la alerta."""
    for rule in rules:
        if rule.id == alert.rule_id and rule.detector == "beaconing":
            return rule
    raise UnusableAlert("la alerta no es de beaconing")


def _address(ip: Any) -> str:
    """IP normalizada de la alerta."""
    try:
        found = normalize_host(ip)
    except ValueError:
        found = None
    if found is None:
        raise UnusableAlert("la alerta no tiene direcciones IP válidas")
    return found


def _target(alert: Alert) -> Target:
    """Qué conversaciones buscar, según la alerta y su evidencia."""
    port, protocol = alert.evidence.get("destination_port"), alert.evidence.get("protocol")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise UnusableAlert("la evidencia de la alerta no tiene un puerto válido")
    if protocol not in tuple(_PROTOCOLS):  # tupla: un valor no hasheable tampoco rompe
        raise UnusableAlert("la evidencia de la alerta no dice si es TCP o UDP")
    return Target(_address(alert.src_ip), _address(alert.dst_ip), port, protocol)


def _same_ends(src: str, dst: str, t: Target) -> bool:
    return normalize_host(src) == t.src and normalize_host(dst) == t.dst


def _may_reach(s, t: Target) -> bool:
    """True si la sesión puede llevar paquetes de `src` a `dst:port` (la inició cualquiera)."""
    if s.protocol != t.protocol:
        return False
    if s.dst_port == t.port and _same_ends(s.src_ip, s.dst_ip, t):
        return True
    return s.src_port == t.port and _same_ends(s.dst_ip, s.src_ip, t)


def _is_event(det: BeaconingDetector, d: Optional[Decoded], t: Target) -> bool:
    """El mismo evento que cuenta el detector, y solo de `src` hacia `dst:port`."""
    if d is None or d.proto != _PROTOCOLS[t.protocol] or d.dport != t.port:
        return False
    return not det.allow.allows(d) and det.is_event(d) and _same_ends(d.src, d.dst, t)


def _alert_moment(det: BeaconingDetector, t: Target, ts: float) -> Optional[Dict[str, Any]]:
    """Suma el evento a la ventana del detector; valores si con él habría alertado."""
    window = det.record(t, ts)
    if len(window) < det.p["min_events"]:
        return None
    median, mad = det.median_mad(window)
    ratio = det.jitter(median, mad)
    if not det.is_regular(median, ratio):
        return None
    return {"events": len(window), "median": median, "mad": mad, "ratio": ratio}


def _replay(det: BeaconingDetector, packets: Iterable[Packet], t: Target) -> Replay:
    """Recorre los paquetes en orden de captura, con memoria y paquetes acotados."""
    times: List[float] = []
    at_alert, truncated = None, False
    for count, pkt in enumerate(packets):
        if count >= MAX_PACKETS:
            return Replay(times, at_alert, True)
        d = decode_layer(pkt, parse_ip(pkt.data)[0])
        if not _is_event(det, d, t):
            continue
        at_alert = at_alert or _alert_moment(det, t, d.ts)
        if len(times) < MAX_EVENTS:
            times.append(d.ts)
            continue
        truncated = True
        if at_alert:  # sin ella se sigue leyendo: la alerta puede haber saltado más tarde
            break
    return Replay(times, at_alert, truncated)


def _histogram(gaps: List[float]) -> List[Dict[str, Any]]:
    """Tramos de igual ancho entre el menor y el mayor intervalo (el último los incluye)."""
    if not gaps:
        return []
    low, high = min(gaps), max(gaps)
    bins = min(MAX_BINS, len(gaps)) if high > low else 1
    width = (high - low) / bins
    counts = [0] * bins
    for gap in gaps:
        counts[min(int((gap - low) / width), bins - 1) if width else 0] += 1
    edges = [low + i * width for i in range(bins)] + [high]
    return [{"from": edges[i], "to": edges[i + 1], "count": n} for i, n in enumerate(counts)]


def _statistics(det: BeaconingDetector, times: List[float]) -> Dict[str, Any]:
    """Estadísticas de todos los eventos analizados; sin Infinity ni NaN."""
    gaps = [b - a for a, b in zip(times, times[1:])]
    out = {"intervals": gaps, "median": None, "mad": None, "ratio": None, "mean": None,
           "histogram": _histogram(gaps), "regular": None}
    if not gaps:
        return out
    median, mad = det.median_mad(times)
    ratio = det.jitter(median, mad)
    out.update(median=median, mad=mad, ratio=ratio if math.isfinite(ratio) else None,
               mean=(times[-1] - times[0]) / len(gaps))
    if len(times) >= det.p["min_events"]:
        out["regular"] = det.is_regular(median, ratio)
    return out


def analyze_beacon(analysis: Analysis, alert: Alert) -> Dict[str, Any]:
    """Ritmo de los eventos de `src` a `dst:port` de una alerta de beaconing."""
    det = BeaconingDetector(_rule_of(alert, analysis.rules))
    target = _target(alert)
    matched = [(i, s) for i, s in enumerate(analysis.result.sessions) if _may_reach(s, target)]
    if not matched:
        raise NoConversations("no hay conversaciones que coincidan con la alerta")
    replay = _replay(det, packets_of_sessions(analysis, [s for _, s in matched]), target)
    return {
        **target._asdict(),
        "events": len(replay.times),
        # con el tope de sesiones alcanzado pueden faltar conversaciones y sus eventos
        "truncated": replay.truncated or len(matched) > MAX_SESSIONS or analysis.result.truncated,
        "times": replay.times,
        **_statistics(det, replay.times),
        "at_alert": replay.at_alert,
        "thresholds": {k: det.p[k] for k in ("min_events", "min_interval_seconds", "max_jitter")},
        "session_ids": [i for i, _ in matched[:MAX_SESSIONS]],
        "wireshark_filter": alert_filter(
            target.src, target.dst, {"destination_port": target.port, "protocol": target.protocol}),
    }
