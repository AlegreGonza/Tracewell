"""Guarda un subconjunto de paquetes (una sesión, o lo que coincide con un filtro) como un .pcap nuevo."""
from __future__ import annotations

import io
from dataclasses import dataclass
from typing import Iterable

import dpkt

from backend.domain.pcap.reader import Packet

MAX_PACKETS = 500_000
MAX_BYTES = 100_000_000
ETHERNET = 1
_SNAPLEN = 262_144  # dpkt no recorta con este valor


@dataclass(frozen=True)
class PcapFile:
    data: bytes
    packets: int
    truncated: bool  # se alcanzó un tope: faltan paquetes


def build_pcap(packets: Iterable[Packet], linktype: int = ETHERNET) -> PcapFile:
    """Arma un .pcap en memoria con `packets` (en el orden recibido)."""
    buf = io.BytesIO()
    writer = dpkt.pcap.Writer(buf, snaplen=_SNAPLEN, linktype=linktype)
    count, truncated = 0, False
    for pkt in packets:
        if count >= MAX_PACKETS or buf.tell() + len(pkt.data) > MAX_BYTES:
            truncated = True
            break
        # pcap clásico: segundos en 32 bits; un tiempo que no entra (pcapng dañado) va como 0
        writer.writepkt(pkt.data, ts=pkt.ts if 0 <= pkt.ts < 2**32 else 0)
        count += 1
    return PcapFile(buf.getvalue(), count, truncated)
