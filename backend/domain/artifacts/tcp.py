"""Segmentos TCP y reensamblado en orden, con huecos explícitos."""
from __future__ import annotations

import socket
from typing import Dict, List, NamedTuple, Optional, Tuple

import dpkt

from backend.domain.artifacts import model
from backend.domain.pcap.reader import Packet
from backend.domain.sessions.grouper import ip_layer

FIN, SYN, ACK = 0x01, 0x02, 0x10
_VLAN = (b"\x81\x00", b"\x88\xa8")


class Segment(NamedTuple):
    src: str
    sport: int
    dst: str
    dport: int
    seq: int
    flags: int
    data: bytes
    length: int  # largo que declara la cabecera IP: mayor que `data` si está recortado


def _missing(frame: bytes, ip, family: int) -> int:
    """Bytes que la cabecera IP declara y no se capturaron."""
    l2 = 14
    while frame[l2 - 2:l2] in _VLAN:
        l2 += 4
    if family == socket.AF_INET:
        if ip.mf:  # primer fragmento: el segmento TCP real es más largo
            return 1
        declared = ip.len
    else:
        declared = 40 + ip.plen if ip.plen else 0
    return max(declared - (len(frame) - l2), 0)


def segment(pkt: Packet) -> Optional[Segment]:
    """El segmento TCP del paquete, o None si no lo es o está dañado."""
    try:
        layer = ip_layer(pkt.data)
        if layer is None or not isinstance(layer[0].data, dpkt.tcp.TCP):
            return None
        ip, family = layer
        tcp, data = ip.data, bytes(ip.data.data)
        return Segment(socket.inet_ntop(family, ip.src), tcp.sport, socket.inet_ntop(family, ip.dst), tcp.dport,
                       tcp.seq, tcp.flags, data, len(data) + _missing(pkt.data, ip, family))
    except (dpkt.UnpackError, ValueError, IndexError, AttributeError):
        return None


def distance(seq: int, base: int) -> int:
    """seq - base con signo, tolerando la vuelta de 32 bits."""
    return ((seq - base + 0x80000000) & 0xFFFFFFFF) - 0x80000000


class TcpStream:
    """Un sentido de una conexión: entrega en orden; `None` en la salida significa «faltan bytes»."""

    def __init__(self, transit: model.Budget, max_held: Optional[int] = None, history: int = 0):
        self._transit = transit
        self._max_held = max_held  # None = model.MAX_HELD
        self._next: Optional[int] = None
        self.held: Dict[int, bytes] = {}  # llegaron antes de tiempo
        self._held_bytes = 0
        # Con `history` > 0 se compara lo repetido contra lo ya entregado
        self._history = history
        self._past = bytearray()
        self._trimmed = False  # ya se olvidó el principio del tramo contiguo
        self.delivered = 0  # bytes entregados: posición en el flujo
        self.conflicts: List[Tuple[int, str]] = []  # (posición, problema); las vacía quien llama

    def feed(self, seg: Segment) -> List[Optional[bytes]]:
        seq, data = seg.seq, seg.data
        if seg.flags & SYN:
            seq = (seq + 1) & 0xFFFFFFFF
            if seq != self._next:
                self._forget()
            self._next = seq
        if not data:
            return []
        if self._next is None:  # captura empezada a mitad
            self._next = seq
        ahead = distance(seq, self._next)
        if ahead <= 0:
            self._compare(data, -ahead)
            return self._deliver(data[-ahead:]) + self._drain()
        old = self.held.get(seq, b"")
        common = min(len(old), len(data))
        if self._history and old[:common] != data[:common]:
            self.conflicts.append((self.delivered + ahead, "solape_distinto"))
        if len(data) <= len(old):
            return []
        self._drop(seq)
        if not self._transit.take(len(data)):  # sin memoria: se da por perdido lo anterior
            self.close()
            self._forget()
            self._next = seq
            return [None] + self._deliver(data)
        self.held[seq] = data
        self._held_bytes += len(data)
        limit = model.MAX_HELD if self._max_held is None else self._max_held
        if len(self.held) > limit or self._held_bytes > model.MAX_HELD_BYTES:
            return self._skip()
        return []

    def _deliver(self, data: bytes) -> List[Optional[bytes]]:
        self._next = (self._next + len(data)) & 0xFFFFFFFF
        self.delivered += len(data)
        if self._history:
            self._past += data
            excess = len(self._past) - self._history
            if excess > 0:
                del self._past[:excess]
                self._trimmed = True
        return [data] if data else []

    def _compare(self, data: bytes, back: int) -> None:
        """`data` empieza `back` bytes antes de lo que sigue: lo repetido debe ser igual."""
        # Un byte nulo justo detrás es un keepalive (Windows), no una retransmisión
        if not self._history or not back or (back == 1 and data == b"\0"):
            return
        known, overlap = len(self._past), min(back, len(data))
        skip = max(back - known, 0)  # bytes repetidos anteriores al historial
        if skip and self._trimmed:
            self.conflicts.append((self.delivered - back, "retransmision_sin_verificar"))
        if skip < overlap:
            at = known - back + skip
            if self._past[at:at + overlap - skip] != data[skip:overlap]:
                self.conflicts.append((self.delivered - back + skip, "solape_distinto"))

    def _forget(self) -> None:
        """Se corta la continuidad: lo anterior deja de ser comparable."""
        self._past.clear()
        self._trimmed = False

    def _drop(self, seq: int) -> bytes:
        data = self.held.pop(seq, b"")
        self._held_bytes -= len(data)
        self._transit.give(len(data))
        return data

    def _drain(self) -> List[Optional[bytes]]:
        out: List[Optional[bytes]] = []
        while self.held:
            # El caso común (el que sigue) no recorre todo lo retenido
            seq = self._next if self._next in self.held else min(self.held, key=lambda s: distance(s, self._next))
            behind = -distance(seq, self._next)
            if behind < 0:
                break
            data = self._drop(seq)
            self._compare(data, behind)
            out += self._deliver(data[behind:])
        return out

    def _skip(self) -> List[Optional[bytes]]:
        """Da por perdido el hueco y sigue desde lo primero retenido."""
        self._next = min(self.held, key=lambda s: distance(s, self._next))
        self._forget()
        return [None] + self._drain()

    def flush(self) -> List[Optional[bytes]]:
        out: List[Optional[bytes]] = []
        while self.held:
            out += self._skip()
        return out

    def close(self) -> None:
        for seq in list(self.held):
            self._drop(seq)
