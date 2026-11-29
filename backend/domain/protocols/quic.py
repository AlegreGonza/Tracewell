"""QUIC Initial (RFC 9000/9001 y 9369): SNI, ALPN y JA4 del ClientHello, sin criptografía propia."""
from __future__ import annotations

import hashlib
import hmac
import re
from collections import OrderedDict
from typing import Dict, List, NamedTuple, Optional, Tuple

from backend.domain.analysis.names import _clean_name
from backend.domain.analysis.tls import alpn_of, ja4, parse_client_hello, sni_of

V1, V2 = 0x00000001, 0x6B3343CF
# versión -> (sal inicial, prefijo de las etiquetas, bits de tipo «Initial»)
_VERSIONS = {
    V1: (bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"), "quic", 0b00),
    V2: (bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9"), "quicv2", 0b01),
}
OK, NO_CRYPTO = "ok", "sin_criptografia"

MAX_CID = 20
MAX_FLOWS = 4_096
MAX_ATTEMPTS = 16  # paquetes que se intentan descifrar por flujo
MAX_COALESCED = 4  # paquetes QUIC por datagrama
MAX_CRYPTO = 32_768  # bytes del ClientHello que se arman
MAX_FRAGMENTS = 128
MAX_BUFFERED = 8_000_000  # ClientHello a medias, entre todos los flujos
_PADDING = re.compile(rb"\x00+")
_DEFAULT = object()


class Initial(NamedTuple):
    version: int
    dcid: bytes
    scid: bytes
    start: int
    pn_offset: int
    end: int


class Keys(NamedTuple):
    key: bytes
    iv: bytes
    hp: bytes


class QuicHello(NamedTuple):
    version: int
    status: str  # OK o NO_CRYPTO (se ve que es QUIC, no su contenido)
    sni: Optional[str] = None
    alpn: Optional[str] = None  # el primero que ofrece el cliente
    ja4: Optional[str] = None


# ------------------------------------------------------------------ criptografía

class _Cryptography:
    """Adaptador de la librería `cryptography`: todo el AES lo hace ella."""

    def __init__(self) -> None:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        self._invalid, self._gcm = InvalidTag, AESGCM
        self._cipher, self._aes, self._ecb = Cipher, algorithms.AES, modes.ECB

    def aes_ecb(self, key: bytes, block: bytes) -> bytes:
        # ECB de un solo bloque: es la máscara de cabecera que define RFC 9001 §5.4.3
        return self._cipher(self._aes(key), self._ecb()).encryptor().update(block)  # nosec B305

    def aead_open(self, key: bytes, nonce: bytes, data: bytes, aad: bytes) -> Optional[bytes]:
        try:
            return self._gcm(key).decrypt(nonce, data, aad)
        except self._invalid:
            return None


def default_crypto() -> Optional[_Cryptography]:
    """El adaptador, o None si `cryptography` no está instalada."""
    try:
        return _Cryptography()
    except ImportError:
        return None


def _expand_label(secret: bytes, label: str, size: int) -> bytes:
    """HKDF-Expand-Label (RFC 8446 §7.1) para hasta 32 bytes: un solo bloque de HMAC-SHA256."""
    name = b"tls13 " + label.encode()
    info = size.to_bytes(2, "big") + bytes([len(name)]) + name + b"\x00"
    return hmac.new(secret, info + b"\x01", hashlib.sha256).digest()[:size]


def client_keys(version: int, dcid: bytes) -> Keys:
    """Claves Initial del CLIENTE; son públicas: salen del DCID que viaja en claro."""
    salt, prefix, _ = _VERSIONS[version]
    initial = hmac.new(salt, dcid, hashlib.sha256).digest()  # HKDF-Extract
    secret = _expand_label(initial, "client in", 32)
    return Keys(_expand_label(secret, prefix + " key", 16), _expand_label(secret, prefix + " iv", 12),
                _expand_label(secret, prefix + " hp", 16))


# ---------------------------------------------------------------------- paquetes

def _varint(data: bytes, pos: int) -> Tuple[int, int]:
    """(valor, posición siguiente) de un entero variable; IndexError si está cortado."""
    size = 1 << (data[pos] >> 6)
    if pos + size > len(data):
        raise IndexError("entero cortado")
    return int.from_bytes(data[pos:pos + size], "big") & ((1 << (size * 8 - 2)) - 1), pos + size


def parse_initial(datagram: bytes, start: int = 0) -> Optional[Initial]:
    """Cabecera pública de un paquete Initial v1/v2 en `start`, o None si no es uno."""
    try:
        first = datagram[start]
        if first & 0xC0 != 0xC0:  # cabecera larga con el bit fijo
            return None
        version = int.from_bytes(datagram[start + 1:start + 5], "big")
        if version not in _VERSIONS or (first >> 4) & 0b11 != _VERSIONS[version][2]:
            return None
        pos = start + 5
        cids = []
        for _ in range(2):
            size = datagram[pos]
            if size > MAX_CID or pos + 1 + size > len(datagram):
                return None
            cids.append(datagram[pos + 1:pos + 1 + size])
            pos += 1 + size
        token, pos = _varint(datagram, pos)
        length, pos = _varint(datagram, pos + token)
    except IndexError:
        return None
    # 20 = lo mínimo para tomar la muestra de la protección de cabecera
    if length < 20 or pos + length > len(datagram):
        return None
    return Initial(version, cids[0], cids[1], start, pos, pos + length)


def open_initial(datagram: bytes, header: Initial, keys: Keys, crypto) -> Optional[bytes]:
    """Frames en claro de un Initial, o None si las claves no corresponden."""
    sample = datagram[header.pn_offset + 4:header.pn_offset + 20]
    mask = crypto.aes_ecb(keys.hp, sample)
    clear = bytearray(datagram[header.start:header.pn_offset + 4])
    clear[0] ^= mask[0] & 0x0F
    size = (clear[0] & 0x03) + 1
    at = header.pn_offset - header.start
    for i in range(size):
        clear[at + i] ^= mask[1 + i]
    aad = bytes(clear[:at + size])
    # shortcut: sin reconstruir el número de paquete; en los Initial del cliente es chico
    number = int.from_bytes(aad[at:], "big")
    nonce = (int.from_bytes(keys.iv, "big") ^ number).to_bytes(12, "big")
    return crypto.aead_open(keys.key, nonce, datagram[header.pn_offset + size:header.end], aad)


def _skip_ack(data: bytes, pos: int, kind: int) -> int:
    _, pos = _varint(data, pos)  # mayor confirmado
    _, pos = _varint(data, pos)  # demora
    ranges, pos = _varint(data, pos)
    # primer rango, 2 por rango y 3 de ECN; un número falso se corta al acabarse los datos
    for _ in range(1 + 2 * min(ranges, len(data)) + (3 if kind == 3 else 0)):
        _, pos = _varint(data, pos)
    return pos


def crypto_frames(plaintext: bytes) -> List[Tuple[int, bytes]]:
    """(offset, datos) de los frames CRYPTO; se corta en lo que no puede ir en un Initial."""
    out: List[Tuple[int, bytes]] = []
    pos = 0
    try:
        while pos < len(plaintext) and len(out) < MAX_FRAGMENTS:
            kind = plaintext[pos]
            if kind == 0x00:
                pos = _PADDING.match(plaintext, pos).end()
            elif kind == 0x01:
                pos += 1
            elif kind in (0x02, 0x03):
                pos = _skip_ack(plaintext, pos + 1, kind)
            elif kind == 0x06:
                offset, pos = _varint(plaintext, pos + 1)
                size, pos = _varint(plaintext, pos)
                if pos + size > len(plaintext):
                    break
                out.append((offset, plaintext[pos:pos + size]))
                pos += size
            else:
                break
    except IndexError:
        pass
    return out


# ------------------------------------------------------------------- ClientHello

def _contiguous(fragments: Dict[int, bytes]) -> bytes:
    """Lo que hay sin huecos desde el offset 0."""
    out = bytearray()
    for offset in sorted(fragments):
        if offset > len(out):
            break
        out += fragments[offset][len(out) - offset:]
    return bytes(out)


def _hello_result(version: int, handshake: bytes) -> Optional[QuicHello]:
    # `parse_client_hello` lee registros TLS: QUIC trae el mensaje sin ellos
    records = b"".join(b"\x16\x03\x01" + len(part).to_bytes(2, "big") + part
                       for part in (handshake[i:i + 16_384] for i in range(0, len(handshake), 16_384)))
    hello = parse_client_hello(records)
    if hello is None or not hello.complete:
        return None
    sni, alpn = sni_of(hello), alpn_of(hello)
    return QuicHello(version, OK, _clean_name(sni) if sni else None,
                     alpn if alpn and alpn.isprintable() else None,
                     "q" + ja4(hello)[1:])  # JA4: solo cambia la letra del transporte


def describe(hello: QuicHello) -> dict:
    """El resultado como se publica: la versión pasa a "1" o "2"."""
    return {**hello._asdict(), "version": "2" if hello.version == V2 else "1"}


class _Flow:
    def __init__(self) -> None:
        self.dcid: Optional[bytes] = None
        self.keys: Optional[Keys] = None
        self.fragments: Dict[int, bytes] = {}
        self.size = 0
        self.attempts = 0
        self.done = False


class QuicCollector:
    """Un resultado por flujo: el ClientHello cuando se completa (o que no se puede descifrar)."""

    def __init__(self, crypto=_DEFAULT) -> None:
        self.crypto = default_crypto() if crypto is _DEFAULT else crypto
        self._flows: "OrderedDict[Tuple, _Flow]" = OrderedDict()
        self._buffered = 0

    def __len__(self) -> int:
        return len(self._flows)

    def buffered(self, src: str, sport: int, dst: str, dport: int) -> int:
        flow = self._flows.get((src, sport, dst, dport))
        return 0 if flow is None else flow.size

    def add(self, src: str, sport: int, dst: str, dport: int, payload: bytes) -> Optional[QuicHello]:
        """`payload` = datos de un datagrama UDP, en el sentido en que viajó."""
        header = parse_initial(payload)
        if header is None:
            return None
        flow = self._flow((src, sport, dst, dport))
        if flow.done:
            return None
        if self.crypto is None:
            flow.done = True
            return QuicHello(header.version, NO_CRYPTO)
        for _ in range(MAX_COALESCED):
            found = self._packet(flow, payload, header)
            if found is not None:
                return found
            header = parse_initial(payload, header.end)
            if header is None or flow.done:
                break
        return None

    def _flow(self, key: Tuple) -> _Flow:
        flow = self._flows.get(key)
        if flow is None:
            while len(self._flows) >= MAX_FLOWS:
                self._clear(self._flows.popitem(last=False)[1])
            flow = self._flows[key] = _Flow()
        self._flows.move_to_end(key)
        return flow

    def _clear(self, flow: _Flow) -> None:
        self._buffered -= flow.size
        flow.fragments, flow.size = {}, 0

    def _decrypt(self, flow: _Flow, payload: bytes, header: Initial) -> Optional[bytes]:
        """Con las claves del primer DCID; si fallan y el DCID cambió (Retry), con las nuevas."""
        if flow.keys is not None:
            clear = open_initial(payload, header, flow.keys, self.crypto)
            if clear is not None or header.dcid == flow.dcid:
                return clear
        keys = client_keys(header.version, header.dcid)
        clear = open_initial(payload, header, keys, self.crypto)
        if clear is not None:
            self._clear(flow)  # tras un Retry el cliente reenvía desde el principio
            flow.dcid, flow.keys = header.dcid, keys
        return clear

    def _packet(self, flow: _Flow, payload: bytes, header: Initial) -> Optional[QuicHello]:
        if flow.attempts >= MAX_ATTEMPTS:
            flow.done = True
            self._clear(flow)
            return None
        flow.attempts += 1
        clear = self._decrypt(flow, payload, header)
        if clear is None:
            return None
        for offset, data in crypto_frames(clear):
            self._store(flow, offset, data)
        stream = _contiguous(flow.fragments)
        if len(stream) < 4 or len(stream) < 4 + int.from_bytes(stream[1:4], "big"):
            return None
        flow.done = True
        self._clear(flow)
        if stream[0] != 1:  # no es un ClientHello
            return None
        return _hello_result(header.version, stream[:4 + int.from_bytes(stream[1:4], "big")])

    def _store(self, flow: _Flow, offset: int, data: bytes) -> None:
        extra = len(data) - len(flow.fragments.get(offset, b""))
        if (extra <= 0 or offset + len(data) > MAX_CRYPTO or flow.size + extra > MAX_CRYPTO
                or len(flow.fragments) >= MAX_FRAGMENTS or self._buffered + extra > MAX_BUFFERED):
            return
        flow.fragments[offset] = data
        flow.size += extra
        self._buffered += extra
