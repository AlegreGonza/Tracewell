"""Puntaje explicable por conversación para ordenar qué revisar; no es probabilidad de ataque."""
from __future__ import annotations

import heapq
import math
from bisect import bisect_left, bisect_right
from functools import lru_cache
from typing import Any, Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, Set, Tuple

from backend.domain.analysis.lateral import internal_host, oriented
from backend.domain.analysis.remote_access import REMOTE_PORTS
from backend.domain.analysis.wireshark_filter import _valid_port
from backend.domain.rules.engine import Alert, Rule
from backend.domain.rules.extra_detectors import _is_external
from backend.domain.sessions.grouper import Session

DEFAULT_LIMIT = 50
MAX_LIMIT = 200
UPLOAD_MIN_BYTES = 10_000_000  # mismos umbrales que la regla large_upload
UPLOAD_MIN_RATIO = 5
WEIGHTS: List[Dict[str, Any]] = [
    {"key": key, "label": label, "points": points} for key, label, points in (
        ("alert_critical", "Alerta crítica", 40),
        ("alert_high", "Alerta alta", 30),
        ("alert_medium", "Alerta media", 15),
        ("alert_low", "Alerta baja", 5),
        ("ioc", "Coincide con un indicador cargado", 40),
        ("external_upload", "Envío grande hacia un equipo externo", 20),
        ("remote_access_external", "Acceso remoto desde un equipo externo", 15),
    )
]
_WEIGHT = {w["key"]: w for w in WEIGHTS}
_ORDER = {w["key"]: i for i, w in enumerate(WEIGHTS)}

_TCP, _UDP, _ICMP = frozenset({"TCP"}), frozenset({"UDP"}), frozenset({"ICMP", "ICMPv6"})
_ANY = _TCP | _UDP
_BY_DETECTOR = {
    **dict.fromkeys(("port_scan", "ftp_cleartext", "syn_flood", "suspicious_ports", "host_sweep",
                     "brute_force", "smb_rpc_lateral", "ja4_blocklist", "tls_certificate", "user_agent"), _TCP),
    **dict.fromkeys(("dns_suspicious", "dns_unusual_resolver", "dga_nxdomain"), _UDP),
    "icmp_tunnel": _ICMP,
}
_DNS = ("dns_suspicious", "dns_unusual_resolver", "dga_nxdomain")
# Las dispara UN paquete: solo le corresponde la conversación que contiene ese instante.
_ONE_PACKET = ("ftp_cleartext", "dns_suspicious", "dns_unusual_resolver", "ja4_blocklist",
               "tls_certificate", "user_agent")
# Su muestra de puertos o equipos es de una ventana: no se atribuye lo que empezó después.
_WINDOWED = ("port_scan", "host_sweep", "smb_rpc_lateral", "dga_nxdomain")

_external = lru_cache(maxsize=65_536)(_is_external)  # acotada: las IP se repiten mucho

# (origen, destino, puerto del destino) -> {(regla, protocolos): [alerta, inicios, fines]}
_Index = Dict[Tuple[str, str, Optional[int]], Dict[Tuple[str, frozenset], list]]


def _items(value: Any) -> list:
    return value if isinstance(value, list) else []


def _ports_of(detector: str, evidence: Mapping[str, Any]) -> Set[Optional[int]]:
    """Puertos del servidor según la evidencia; vacío = no hay cómo atribuir la alerta."""
    if detector == "icmp_tunnel":
        return {None}  # las sesiones ICMP no tienen puertos
    if detector in _DNS:
        return {53}
    found = [evidence.get(k) for k in ("destination_port", "port", "server_port")]
    found += _items(evidence.get("sample_ports")) + _items(evidence.get("ports"))
    return {p for p in found if _valid_port(p)}


def _protocols_of(detector: str, evidence: Mapping[str, Any]) -> frozenset:
    if detector in _BY_DETECTOR:
        return _BY_DETECTOR[detector]
    # beaconing y reglas del usuario lo dicen en la evidencia; large_upload puede ser cualquiera
    named = str(evidence.get("protocol", "")).upper()
    return frozenset({named}) if named in _ANY else _ANY


def _servers_of(alert: Alert) -> Set[str]:
    """El destino de la alerta y los otros equipos que nombra su evidencia."""
    named = _items(alert.evidence.get("sample_hosts")) + [alert.evidence.get("first_destination")]
    return {alert.dst_ip, *(ip for ip in named if isinstance(ip, str))}


def _span_of(detector: str, alert: Alert) -> Tuple[float, float]:
    """[desde, hasta] que la conversación debe tocar para corresponder a la alerta."""
    if detector in _ONE_PACKET:
        return alert.first_ts, alert.first_ts
    window = alert.evidence.get("window_seconds")
    if detector in _WINDOWED and isinstance(window, (int, float)):
        return alert.first_ts, alert.first_ts + window
    return alert.first_ts, math.inf


def _index_alerts(alerts: Iterable[Alert], rules: Iterable[Rule]) -> _Index:
    detectors = {r.id: r.detector for r in rules}
    index: _Index = {}
    for alert in alerts:
        detector = detectors.get(alert.rule_id, "")
        protocols = _protocols_of(detector, alert.evidence)
        start, end = _span_of(detector, alert)
        for port in _ports_of(detector, alert.evidence):
            for server in _servers_of(alert):
                slot = index.setdefault((alert.src_ip, server, port), {})
                entry = slot.setdefault((alert.rule_id, protocols), [alert, [], []])
                entry[1].append(start)
                entry[2].append(end)
    for slot in index.values():
        for entry in slot.values():
            entry[1].sort()
            entry[2].sort()
    return index


def _alert_signals(s: Session, index: _Index) -> List[tuple]:
    """Una señal por regla que corresponde a la conversación, con cuántas alertas suyas son."""
    found: Dict[str, tuple] = {}
    for key in ((s.src_ip, s.dst_ip, s.dst_port), (s.dst_ip, s.src_ip, s.src_port)):
        for (rule_id, protocols), (alert, starts, ends) in index.get(key, {}).items():
            if s.protocol not in protocols:
                continue
            # intervalos que tocan la sesión: empiezan antes de su fin y no terminan antes de su inicio
            count = bisect_right(starts, s.last_ts) - bisect_left(ends, s.first_ts)
            if count > 0 and count > found.get(rule_id, (None, None, 0))[2]:
                found[rule_id] = (f"alert_{alert.severity}", (alert, key), count)
    return list(found.values())


def _upload_signal(s: Session) -> Optional[tuple]:
    if s.bytes < UPLOAD_MIN_BYTES:
        return None
    outbound = _external(s.dst_ip)
    if outbound == _external(s.src_ip):
        return None
    sent = s.src_bytes if outbound else s.bytes - s.src_bytes
    received = s.bytes - sent
    if sent < UPLOAD_MIN_BYTES or sent < UPLOAD_MIN_RATIO * max(received, 1):
        return None
    return "external_upload", (sent, received), 1


def _remote_signal(s: Session) -> Optional[tuple]:
    way = oriented(s, REMOTE_PORTS)
    if way is None or not (_external(way[0]) and internal_host(way[1])):
        return None
    return "remote_access_external", way, 1


def _signals(s: Session, index: _Index, ioc: Optional[List[str]]) -> List[tuple]:
    """(clave de peso, datos, cantidad) de cada señal; el texto se arma solo para lo que se devuelve."""
    found = _alert_signals(s, index) if index else []
    if ioc:
        found.append(("ioc", ioc, 1))
    found += [x for x in (_upload_signal(s), _remote_signal(s)) if x is not None]
    return found


def _text(key: str, data: Any, count: int) -> Tuple[str, str]:
    """(etiqueta, detalle) de una señal."""
    label = _WEIGHT[key]["label"]
    if key == "ioc":
        return label, "Indicadores: " + ", ".join(data)
    if key == "external_upload":
        return label, (f"El equipo interno envió {data[0]} bytes y recibió {data[1]} (con cabeceras): "
                       f"al menos {UPLOAD_MIN_BYTES} y {UPLOAD_MIN_RATIO} veces lo recibido")
    if key == "remote_access_external":
        client, server, port = data
        return label, (f"{client} (externo) → {server}:{port} ({REMOTE_PORTS[port]}); "
                       "no indica que haya podido iniciar sesión")
    alert, (client, server, port) = data
    where = f"{client} → {server}" + (f", puerto {port}" if port is not None else "")
    times = f"; {count} alertas de esta regla, suma una sola vez" if count > 1 else ""
    return f"{label}: {alert.name}", f"Coincide por equipos, protocolo, puerto y momento ({where}){times}"


def _part(signal: tuple) -> Dict[str, Any]:
    key = signal[0]
    label, detail = _text(*signal)
    return {"key": key, "label": label, "points": _WEIGHT[key]["points"], "detail": detail}


def _item(score: int, index: int, s: Session, signals: List[tuple]) -> Dict[str, Any]:
    signals = sorted(signals, key=lambda x: _ORDER[x[0]])
    return {
        "session_id": index, "score": score, "parts": [_part(x) for x in signals],
        "protocol": s.protocol, "src_ip": s.src_ip, "src_port": s.src_port,
        "dst_ip": s.dst_ip, "dst_port": s.dst_port,
        "first_ts": s.first_ts, "last_ts": s.last_ts, "bytes": s.bytes,
    }


def rank_conversations(
    sessions: Sequence[Session],
    alerts: Iterable[Alert],
    rules: Iterable[Rule],
    ioc_hits: Mapping[int, List[str]],
    limit: int = DEFAULT_LIMIT,
    truncated: bool = False,
) -> Dict[str, Any]:
    """Las `limit` conversaciones con más puntaje (> 0); a igual puntaje, por id."""
    index = _index_alerts(alerts, rules)
    scored = 0

    def candidates() -> Iterator[tuple]:
        nonlocal scored
        for sid, s in enumerate(sessions):
            signals = _signals(s, index, ioc_hits.get(sid))
            if not signals:
                continue
            scored += 1
            yield -sum(_WEIGHT[x[0]]["points"] for x in signals), sid, signals

    # nsmallest retiene solo `limit` candidatas; (puntaje, id) es único y no compara las señales
    best = heapq.nsmallest(limit, candidates())
    items = [_item(-negative, sid, sessions[sid], signals) for negative, sid, signals in best]
    return {"items": items, "scored": scored, "truncated": truncated or scored > len(items),
            "weights": [dict(w) for w in WEIGHTS]}
