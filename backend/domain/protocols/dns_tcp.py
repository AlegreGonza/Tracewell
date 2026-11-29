"""Mensajes DNS sobre TCP (RFC 1035 §4.2.2: 2 bytes de largo y el mensaje), con topes."""
from __future__ import annotations

from collections import OrderedDict
from typing import List, Optional, Tuple

from backend.domain.artifacts import model
from backend.domain.artifacts.tcp import FIN, SYN, Segment, TcpStream

DNS_PORT = 53
MAX_STREAMS = 4_096  # sentidos de conexión seguidos a la vez
MAX_HELD = 32  # segmentos fuera de orden por sentido
MAX_BUFFERED = 8_000_000  # mensajes a medias, entre todos; igual tope aparte para los desordenados
_RST = 0x04


def _plausible(message: bytes) -> bool:
    """¿Parece una cabecera DNS? Si no, el flujo está desalineado."""
    return (len(message) >= 12 and (message[2] >> 3) & 0x0F <= 5 and not message[3] & 0x40
            and int.from_bytes(message[4:6], "big") <= 1)


class _Direction:
    def __init__(self, transit: model.Budget):
        self.tcp = TcpStream(transit, max_held=MAX_HELD)
        self.buffer = bytearray()
        self.lost = False  # hasta un SYN nuevo no se sabe dónde empieza un mensaje


class DnsTcp:
    """Reensambla por sentido los segmentos del puerto 53 y entrega mensajes DNS completos."""

    def __init__(self) -> None:
        self._streams: "OrderedDict[Tuple, _Direction]" = OrderedDict()
        self._transit = model.Budget(MAX_BUFFERED)
        self._buffers = model.Budget(MAX_BUFFERED)
        self.desynced = 0  # sentidos abandonados por huecos, recortes, basura o falta de memoria

    def __len__(self) -> int:
        return len(self._streams)

    @property
    def buffered(self) -> int:
        return self._transit.used + self._buffers.used

    def add(self, seg: Segment) -> List[bytes]:
        """Los mensajes que se completan con este segmento (el sentido es el del segmento)."""
        if DNS_PORT not in (seg.sport, seg.dport):
            return []
        key = (seg.src, seg.sport, seg.dst, seg.dport)
        stream = self._streams.get(key)
        if stream is not None and seg.flags & SYN:
            self._close(key)
            stream = None
        if seg.flags & _RST:
            self._close(key)
            return []
        if stream is None:
            if not (seg.data or seg.flags & SYN):
                return []
            while len(self._streams) >= MAX_STREAMS:
                self._close(next(iter(self._streams)))
            stream = self._streams[key] = _Direction(self._transit)
        self._streams.move_to_end(key)
        out = [] if stream.lost else self._feed(stream, seg)
        if seg.flags & FIN and not stream.tcp.held:
            self._close(key)
        return out

    def _feed(self, stream: _Direction, seg: Segment) -> List[bytes]:
        out: List[bytes] = []
        for chunk in stream.tcp.feed(seg):
            if chunk is None or not self._buffers.take(len(chunk)):
                self._abandon(stream)
                return out
            stream.buffer += chunk
            if not self._drain(stream, out):
                self._abandon(stream)
                return out
        if seg.length > len(seg.data):  # recortado por el snaplen: lo que sigue no se puede alinear
            self._abandon(stream)
        return out

    def _drain(self, stream: _Direction, out: List[bytes]) -> bool:
        """Saca los mensajes completos del buffer; False si el flujo no parece DNS."""
        buffer, pos = stream.buffer, 0
        while len(buffer) - pos >= 2:
            size = int.from_bytes(buffer[pos:pos + 2], "big")
            if size < 12:
                return False
            # la cabecera se revisa apenas llega: no esperar un largo que salió de basura
            if len(buffer) - pos >= 14 and not _plausible(buffer[pos + 2:pos + 14]):
                return False
            if len(buffer) - pos - 2 < size:
                break
            out.append(bytes(buffer[pos + 2:pos + 2 + size]))
            pos += 2 + size
        del buffer[:pos]
        self._buffers.give(pos)
        return True

    def _release(self, stream: _Direction) -> None:
        self._buffers.give(len(stream.buffer))
        stream.buffer = bytearray()
        stream.tcp.close()

    def _abandon(self, stream: _Direction) -> None:
        self._release(stream)
        stream.lost = True
        self.desynced += 1

    def _close(self, key: Tuple) -> None:
        stream: Optional[_Direction] = self._streams.pop(key, None)
        if stream is not None:
            self._release(stream)
