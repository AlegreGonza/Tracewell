"""Grafo de conexiones de administración entre equipos internos (SMB, RDP, WinRM, SSH, LDAP)."""
from __future__ import annotations

from functools import lru_cache
from typing import Any, Collection, Dict, Iterable, List, Optional, Tuple

from backend.domain.analysis.hosts import _server_is_src
from backend.domain.rules.threat_detectors import _is_internal
from backend.domain.sessions.grouper import Session

LATERAL_PORTS = {445: "SMB", 139: "SMB", 3389: "RDP", 5985: "WinRM", 5986: "WinRM", 22: "SSH",
                 389: "LDAP", 636: "LDAP"}
MAX_NODES = 200
MAX_EDGES = 500


@lru_cache(maxsize=65_536)  # acotada: las IP se repiten mucho
def internal_host(ip: str) -> bool:
    """Equipo interno: privado y que no sea broadcast, multicast, loopback ni 0.0.0.0."""
    return ip != "255.255.255.255" and _is_internal(ip)


def oriented(s: Session, ports: Collection[int]) -> Optional[Tuple[str, str, int]]:
    """(cliente, servidor, puerto) de una sesión TCP hacia uno de `ports`, o None."""
    if s.protocol != "TCP":
        return None
    # el puerto de origen solo cuenta si el origen es el servidor (no un puerto efímero igual)
    if s.src_port in ports and _server_is_src(s):
        return s.dst_ip, s.src_ip, s.src_port
    if s.dst_port in ports:
        return s.src_ip, s.dst_ip, s.dst_port
    return None


def _edges(sessions: Iterable[Session]) -> Dict[Tuple[str, str, int], list]:
    """{(origen, destino, puerto): [primera observada, su id, cantidad]}."""
    found: Dict[Tuple[str, str, int], list] = {}
    for index, s in enumerate(sessions):
        way = oriented(s, LATERAL_PORTS)
        if way is None:
            continue
        src, dst, _port = way
        if src == dst or not (internal_host(src) and internal_host(dst)):
            continue
        edge = found.get(way)
        if edge is None:
            found[way] = [s.first_ts, index, 1]
            continue
        edge[2] += 1
        if s.first_ts < edge[0]:
            edge[0], edge[1] = s.first_ts, index
    return found


def lateral_graph(sessions: Iterable[Session], truncated: bool = False) -> Dict[str, Any]:
    """Nodos y aristas en orden de primera observación, con topes."""
    nodes: Dict[str, None] = {}  # conjunto que conserva el orden de aparición
    kept: List[Dict[str, Any]] = []
    found = _edges(sessions)
    # el valor ordena por (primera observada, id); el id no se repite
    for way in sorted(found, key=found.__getitem__):
        src, dst, port = way
        new = [ip for ip in (src, dst) if ip not in nodes]
        if len(kept) >= MAX_EDGES or len(nodes) + len(new) > MAX_NODES:
            truncated = True
            continue
        nodes.update(dict.fromkeys(new))
        first_ts, first_id, count = found[way]
        kept.append({"src": src, "dst": dst, "service": LATERAL_PORTS[port], "port": port,
                     "sessions": count, "first_ts": first_ts, "first_session_id": first_id})
    return {"nodes": [{"ip": ip} for ip in nodes], "edges": kept, "truncated": truncated}
