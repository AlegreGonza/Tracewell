"""Segunda pasada bajo demanda sobre el pcap analizado: extrae los archivos transferidos."""
from __future__ import annotations

from typing import Callable

from backend.domain.analysis.analyzer import PROGRESS_EVERY
from backend.domain.artifacts.extract import ArtifactCollector
from backend.domain.artifacts.model import ArtifactResult
from backend.domain.pcap.reader import capture_info, iter_indexed
from backend.domain.protocols.linklayer import link_view


class ScanCancelled(Exception):
    """Quien pidió el escaneo ya no lo quiere."""


def scan_artifacts(path, cancelled: Callable[[], bool] = lambda: False) -> ArtifactResult:
    """Recorre la captura en streaming; `cancelled` se consulta cada `PROGRESS_EVERY` paquetes."""
    collector = ArtifactCollector()
    linktype = capture_info(path).linktype
    for index, _, pkt in iter_indexed(path):
        if not index % PROGRESS_EVERY and cancelled():
            raise ScanCancelled
        collector.add(link_view(pkt, linktype), index)
    return collector.result()
