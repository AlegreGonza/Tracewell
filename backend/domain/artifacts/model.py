"""Topes, buffer disperso por offset y resultado de la extracción."""
from __future__ import annotations

import hashlib
from bisect import bisect_right
from collections import Counter
from dataclasses import asdict, dataclass, field, replace
from typing import Any, Dict, List, Optional, Tuple

from backend.domain.analysis.http import _safe_name, file_kind

MAX_FILES = 200  # artefactos que se informan
MAX_FILE_BYTES = 50_000_000  # bytes por archivo (como http.MAX_BODY)
MAX_TOTAL_BYTES = 100_000_000  # contenido retenido, sumando todos los archivos
MAX_CHUNKS = 16_384  # fragmentos sueltos por archivo
CHUNK_COST = 128  # costo por fragmento: miles de pedacitos también consumen el total
MAX_TRANSIT_BYTES = 64_000_000  # segmentos y mensajes a medio armar, entre todas las conexiones
MAX_CONNECTIONS = 64  # conexiones SMB y, aparte, controles FTP abiertos
MAX_HANDLES = 256  # archivos SMB abiertos a la vez
MAX_TRANSFERS = 128  # canales de datos FTP esperados a la vez
MAX_PENDING = 512  # peticiones SMB sin respuesta por conexión
MAX_HELD = 512  # segmentos fuera de orden por sentido
MAX_HELD_BYTES = 4_000_000
MAX_HISTORY_BYTES = 512 * 1024  # entregado que se vuelve a comparar, por sentido SMB
MAX_NAME = 255


class Budget:
    """Contador de bytes con tope."""

    def __init__(self, limit: int):
        self.limit, self.used, self.exhausted = limit, 0, False

    def take(self, n: int) -> bool:
        if self.used + n > self.limit:
            self.exhausted = True
            return False
        self.used += n
        return True

    def give(self, n: int) -> None:
        self.used -= n


class SparseBuffer:
    """Archivo armado por offsets: solo ocupa lo recibido, nunca reserva los huecos."""

    def __init__(self, budget: Budget):
        self._budget = budget
        self._starts: List[int] = []
        self._chunks: List[bytearray] = []
        self._charged = 0
        self.stored = 0
        self.end = 0  # mayor offset ocupado
        self.conflict = False  # el mismo offset llegó con bytes distintos
        self.capped = False  # algo no entró por un tope

    def write(self, offset: int, data: bytes) -> None:
        if offset + len(data) > MAX_FILE_BYTES:
            self.capped = True
            data = data[:max(MAX_FILE_BYTES - offset, 0)]
        i = bisect_right(self._starts, offset) - 1
        done = 0
        while done < len(data):
            pos = offset + done
            if i >= 0 and self._starts[i] + len(self._chunks[i]) > pos:  # solape: se conserva lo primero
                at = pos - self._starts[i]
                have = self._chunks[i][at:at + len(data) - done]
                if have != data[done:done + len(have)]:
                    self.conflict = True
                done += len(have)
                continue
            following = self._starts[i + 1] if i + 1 < len(self._starts) else None
            if following == pos:
                i += 1
                continue
            piece = data[done:] if following is None else data[done:done + following - pos]
            # Solo se pega al fragmento anterior: unir con el siguiente sería cuadrático
            append = i >= 0 and self._starts[i] + len(self._chunks[i]) == pos
            cost = len(piece) + (0 if append else CHUNK_COST)
            if (not append and len(self._chunks) >= MAX_CHUNKS) or not self._budget.take(cost):
                self.capped = True
                return
            if append:
                self._chunks[i] += piece
            else:
                i += 1
                self._starts.insert(i, pos)
                self._chunks.insert(i, bytearray(piece))
            self._charged += cost
            self.stored += len(piece)
            done += len(piece)
            self.end = max(self.end, pos + len(piece))

    def contiguous(self) -> int:
        """Bytes sin huecos desde el offset 0."""
        end = 0
        for start, chunk in zip(self._starts, self._chunks):
            if start != end:
                break
            end += len(chunk)
        return end

    def head(self) -> bytes:
        return bytes(self._chunks[0][:512]) if self._starts[:1] == [0] else b""

    def content(self) -> bytes:
        """Los fragmentos en orden; es el archivo solo si no hay huecos."""
        return b"".join(self._chunks)

    def release(self) -> None:
        self._budget.give(self._charged)
        self._charged = self.stored = self.end = 0
        self._starts, self._chunks = [], []


@dataclass(frozen=True)
class Artifact:
    protocol: str  # "FTP" o "SMB2"
    direction: str  # "descarga" o "subida", vista desde el cliente
    name: str  # texto saneado tal como viajó; NUNCA usarlo como ruta
    safe_name: str  # apto para sugerir en una descarga
    size: int  # bytes obtenidos
    expected_size: Optional[int]
    sha256: Optional[str]  # solo si `complete`
    complete: bool
    issues: Tuple[str, ...]
    kind: str
    risky: bool
    client_ip: str
    client_port: Optional[int]
    server_ip: str
    server_port: Optional[int]
    first_packet: int
    content: Optional[bytes] = field(default=None, repr=False)  # solo si `complete`

    def as_dict(self) -> Dict[str, Any]:
        """Sin el contenido, listo para JSON."""
        data = asdict(self)
        del data["content"]
        data["issues"] = list(self.issues)
        return data


@dataclass
class ArtifactResult:
    artifacts: List[Artifact]
    capped: bool  # se llegó a algún tope: puede faltar algo
    unsupported: Dict[str, int]  # lo visto y no interpretado (cifrado, SMB1, FTPS...)


def clean_text(raw: str) -> str:
    """Nombre solo para mostrar: sin controles ni marcas de dirección (U+202E)."""
    return "".join(c if c.isprintable() else "�" for c in raw[:MAX_NAME])


class Sink:
    """Estado compartido: presupuestos, artefactos terminados y avisos."""

    def __init__(self) -> None:
        self.total = Budget(MAX_TOTAL_BYTES)
        self.transit = Budget(MAX_TRANSIT_BYTES)
        self.artifacts: List[Artifact] = []
        self.unsupported: Counter = Counter()
        self.capped = False

    def emit(self, buf: SparseBuffer, issues: set, name: str, expected: Optional[int], **meta) -> Optional[int]:
        """Informa un artefacto y devuelve su posición, o None si no entró."""
        if len(self.artifacts) >= MAX_FILES:
            self.capped = True
            buf.release()
            return None
        if buf.conflict:
            issues.add("solape_distinto")
        if buf.capped:
            issues.add("tope_de_bytes")
            self.capped = True
        complete = not issues
        kind, risky = file_kind(buf.head())
        content = buf.content() if complete else None
        name = clean_text(name)
        self.artifacts.append(Artifact(
            name=name, safe_name=_safe_name(name), size=buf.stored, expected_size=expected,
            sha256=hashlib.sha256(content).hexdigest() if complete else None, complete=complete,
            issues=tuple(sorted(issues)), kind=kind, risky=risky, content=content, **meta))
        if not complete:
            buf.release()  # solo el contenido fiel sigue contando contra el total
        return len(self.artifacts) - 1

    def retract(self, position: int, issue: str) -> None:
        """Quita hash y contenido a un artefacto ya informado."""
        old = self.artifacts[position]
        self.artifacts[position] = replace(
            old, complete=False, sha256=None, content=None, issues=tuple(sorted({*old.issues, issue})))

    def result(self) -> ArtifactResult:
        return ArtifactResult(
            sorted(self.artifacts, key=lambda a: a.first_packet),
            self.capped or self.total.exhausted or self.transit.exhausted, dict(self.unsupported))
