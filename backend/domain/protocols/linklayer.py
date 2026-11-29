"""Tipo de enlace de la captura -> dónde empieza la capa de red."""
from __future__ import annotations

from typing import TYPE_CHECKING, NamedTuple, Optional, Tuple

if TYPE_CHECKING:
    from backend.domain.pcap.reader import Packet

# https://www.tcpdump.org/linktypes.html
NULL, ETHERNET, RAW, LOOP, SLL, IPV4, IPV6, SLL2 = 0, 1, 101, 108, 113, 228, 229, 276
_RAW_TYPES = (RAW, 12, 14)  # 12 y 14: DLT_RAW según el sistema
SUPPORTED = frozenset((NULL, ETHERNET, LOOP, SLL, IPV4, IPV6, SLL2, *_RAW_TYPES))

ETH_IP4, ETH_IP6 = 0x0800, 0x86DD
_VLAN_TYPES = (0x8100, 0x88A8, 0x9100)
MAX_VLAN_TAGS = 8
NO_MACS = b"\xff" * 12  # sin MAC real: difusión, que la vista de equipos descarta
LOCAL_ETHERTYPE = 0x88B5  # de uso local: marca «no es IP» sin que se lea como un largo 802.3

# Familia de direcciones de loopback: AF_INET6 cambia según el sistema que capturó
_FAMILIES = {2: ETH_IP4, 10: ETH_IP6, 23: ETH_IP6, 24: ETH_IP6, 28: ETH_IP6, 30: ETH_IP6}


class NetworkLayer(NamedTuple):
    ethertype: int  # con más de MAX_VLAN_TAGS etiquetas queda en un tipo VLAN
    offset: int
    vlans: Tuple[int, ...] = ()


def ip_ethertype(data: bytes, offset: int) -> Optional[int]:
    """Ethertype según el nibble de versión IP en `offset`, o None."""
    if offset >= len(data):
        return None
    return {4: ETH_IP4, 6: ETH_IP6}.get(data[offset] >> 4)


def u16(data: bytes, pos: int) -> int:
    return int.from_bytes(data[pos:pos + 2], "big")


def _tagged(data: bytes, ethertype: int, offset: int) -> NetworkLayer:
    """Salta las etiquetas VLAN/QinQ (con tope)."""
    vlans = []
    while ethertype in _VLAN_TYPES and len(vlans) < MAX_VLAN_TAGS and offset + 4 <= len(data):
        vlans.append(u16(data, offset) & 0x0FFF)
        ethertype = u16(data, offset + 2)
        offset += 4
    return NetworkLayer(ethertype, offset, tuple(vlans))


def ethernet_layer(data: bytes, start: int = 0) -> Optional[NetworkLayer]:
    """Capa de red de una trama Ethernet que empieza en `start`, o None si está cortada."""
    if len(data) < start + 14:
        return None
    return _tagged(data, u16(data, start + 12), start + 14)


def _loopback(data: bytes, linktype: int) -> Optional[NetworkLayer]:
    if len(data) < 4:
        return None
    # NULL usa el orden de bytes del equipo que capturó; LOOP, el de red
    family = _FAMILIES.get(int.from_bytes(data[:4], "big"))
    if family is None and linktype == NULL:
        family = _FAMILIES.get(int.from_bytes(data[:4], "little"))
    if family is None or ip_ethertype(data, 4) != family:
        return None
    return NetworkLayer(family, 4)


def network_layer(data: bytes, linktype: int) -> Optional[NetworkLayer]:
    """Dónde empieza la capa de red; None si el encabezado no se puede leer."""
    if linktype == ETHERNET:
        return ethernet_layer(data)
    if linktype == SLL:
        return _tagged(data, u16(data, 14), 16) if len(data) >= 16 else None
    if linktype == SLL2:
        return _tagged(data, u16(data, 0), 20) if len(data) >= 20 else None
    if linktype in (NULL, LOOP):
        return _loopback(data, linktype)
    if linktype not in SUPPORTED:
        return None
    ethertype = ip_ethertype(data, 0)
    wanted = {IPV4: ETH_IP4, IPV6: ETH_IP6}.get(linktype, ethertype)
    return NetworkLayer(ethertype, 0) if ethertype is not None and ethertype == wanted else None


def ethernet_frame(data: bytes, layer: NetworkLayer) -> bytes:
    """Trama Ethernet armada con la capa de red que describe `layer` (ethertype y offset)."""
    ethertype = layer.ethertype if layer.ethertype >= 0x600 else LOCAL_ETHERTYPE
    return NO_MACS + ethertype.to_bytes(2, "big") + data[layer.offset:]


def link_view(pkt: "Packet", linktype: int) -> "Packet":
    """`pkt` como Ethernet para los parsers; en Ethernet, el mismo objeto."""
    if linktype == ETHERNET:
        return pkt
    layer = network_layer(pkt.data, linktype)
    view = b"" if layer is None else ethernet_frame(pkt.data, layer)  # vacío = dañado
    # conserva cuántos bytes le faltaban a la captura
    origlen = None if pkt.origlen is None else len(view) + max(pkt.origlen - len(pkt.data), 0)
    return pkt._replace(data=view, origlen=origlen)
