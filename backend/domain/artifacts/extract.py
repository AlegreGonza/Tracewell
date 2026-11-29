"""Entrada del paquete: extrae archivos de FTP y SMB2 en una sola pasada. No escribe ni ejecuta nada."""
from __future__ import annotations

from typing import Iterable, Optional

import dpkt

from backend.domain.artifacts import ftp, model, smb
from backend.domain.artifacts.tcp import segment
from backend.domain.pcap.reader import Packet
from backend.domain.sessions.grouper import packet_endpoints


class ArtifactCollector:
    """Recibe los paquetes de a uno (Ethernet), en orden de captura."""

    def __init__(self) -> None:
        self.sink = model.Sink()
        self.ftp = ftp.FtpExtractor(self.sink)
        self.smb = smb.SmbExtractor(self.sink)
        self._count = 0
        self._done = False

    def add(self, pkt: Packet, index: Optional[int] = None) -> None:
        if self._done:
            raise RuntimeError("el resultado ya se pidió")
        index = self._count if index is None else index
        self._count += 1
        try:
            ends = packet_endpoints(pkt.data)  # filtro barato: lo demás no se decodifica entero
        except (dpkt.UnpackError, ValueError, IndexError, AttributeError):
            return
        if ends is None or ends[4] != 6:
            return
        src, sport, dst, dport, _ = ends
        ports = (sport, dport)
        known = ftp.CONTROL_PORT in ports or smb.PORT in ports
        if not known and (dst, dport, src) not in self.ftp.by_key and (src, sport, dst) not in self.ftp.by_key:
            return
        seg = segment(pkt)
        if seg is None:
            return
        if ftp.CONTROL_PORT in ports:
            self.ftp.control_segment(seg, index)
        elif smb.PORT in ports:
            self.smb.segment(seg, index)
        else:
            found = self.ftp.data_segment(seg)
            if found is not None:
                found[0].add(seg, found[1])

    def result(self) -> model.ArtifactResult:
        """Cierra lo que quedó abierto; después ya no se admiten paquetes."""
        if not self._done:
            self._done = True
            self.ftp.finish()
            self.smb.finish()
        return self.sink.result()


def extract_artifacts(packets: Iterable[Packet]) -> model.ArtifactResult:
    collector = ArtifactCollector()
    for pkt in packets:
        collector.add(pkt)
    return collector.result()
