"""ASN y país por IP desde un archivo local que aporta el usuario; sin red."""
from __future__ import annotations

import csv
import ipaddress
import unicodedata
from array import array
from bisect import bisect_right
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from backend.domain.files import is_network_path, require_regular_file

MAX_FILE_BYTES = 200_000_000
MAX_ROWS = 2_000_000
MAX_LINE_BYTES = 1_000
MAX_RECORDS = 300_000  # combinaciones distintas de (ASN, país, organización)
MAX_ORG_CHARS = 120
# La exige la licencia CC BY 4.0 de DB-IP donde se muestren sus datos
DBIP_ATTRIBUTION = {"text": "IP Geolocation by DB-IP", "url": "https://db-ip.com"}
_FIELDS = {3: ("country",), 4: ("asn", "org"), 5: ("asn", "country", "org")}

_NO_COUNTRY = ("", "None", "ZZ")
# Listas propias: `is_global` cambia según la versión de Python y deja pasar especiales
_SPECIAL_V4 = tuple(ipaddress.ip_network(n) for n in (
    "192.0.0.0/24", "192.88.99.0/24", "192.31.196.0/24", "192.52.193.0/24", "192.175.48.0/24"))
_UNICAST_V6 = ipaddress.ip_network("2000::/3")  # fuera de aquí no hay IPv6 con país ni ASN
_SPECIAL_V6 = tuple(ipaddress.ip_network(n) for n in (
    "2001::/23", "2001:db8::/32", "2002::/16", "2620:4f:8000::/48", "3fff::/20"))


class IpDatabaseError(ValueError):
    """El archivo no se puede usar; el mensaje nunca repite su contenido."""


@dataclass(frozen=True)
class IpInfo:
    asn: Optional[int]
    country: Optional[str]
    org: Optional[str]


class _Ranges:
    """Rangos ordenados y sin solapes de una familia; IPv4 va compacto en arreglos."""

    def __init__(self, compact: bool) -> None:
        self.starts = array("I") if compact else []
        self.ends = array("I") if compact else []
        self.records = array("I")
        self.last_end = -1

    def find(self, value: int) -> Optional[int]:
        i = bisect_right(self.starts, value) - 1
        return self.records[i] if i >= 0 and value <= self.ends[i] else None


class IpDatabase:
    """Tabla ya validada; se consulta con `lookup`."""

    def __init__(self) -> None:
        self.families = {4: _Ranges(True), 6: _Ranges(False)}
        self.records: list[IpInfo] = []
        self.delimiter, self.width = "", 0

    @property
    def ranges(self) -> int:
        return sum(len(family.starts) for family in self.families.values())

    @property
    def fields(self) -> list[str]:
        return list(_FIELDS[self.width])


def attribution(db: IpDatabase, filename: str) -> Optional[dict]:
    """Atribución a DB-IP si el nombre o el formato (CSV de 3 o 4 columnas) pueden ser suyos."""
    # shortcut: ante la duda atribuye; si atribuye de más, que el usuario elija el proveedor
    named = "dbip" in filename.lower().replace("-", "").replace("_", "")
    if named or (db.delimiter == "," and db.width in (3, 4)):
        return dict(DBIP_ATTRIBUTION)
    return None


def _parse_public(ip) -> Optional[ipaddress._BaseAddress]:
    """La dirección si es unicast pública (la IPv4 mapeada se evalúa como IPv4); si no, None."""
    try:
        addr = ipaddress.ip_address(str(ip).split("%", 1)[0])
    except ValueError:
        return None
    addr = getattr(addr, "ipv4_mapped", None) or addr
    if addr.version == 4:
        special = addr.is_multicast or addr.is_reserved or any(addr in n for n in _SPECIAL_V4)
    else:
        special = addr not in _UNICAST_V6 or any(addr in n for n in _SPECIAL_V6)
    return addr if addr.is_global and not special else None


def is_public(ip) -> bool:
    """True solo para direcciones que pueden tener país o ASN."""
    return _parse_public(ip) is not None


def lookup(db: Optional[IpDatabase], ip) -> Optional[IpInfo]:
    """Datos de una IP pública, o None (también si no hay base cargada)."""
    addr = None if db is None else _parse_public(ip)
    if addr is None:
        return None
    index = db.families[addr.version].find(int(addr))
    return None if index is None else db.records[index]


def _fields(line: str, delimiter: str) -> list[str]:
    if delimiter == "\t":
        return line.split("\t")
    try:
        return next(csv.reader([line], strict=True))
    except csv.Error:
        raise ValueError("CSV mal formado") from None


def _address(text: str):
    try:
        return ipaddress.ip_address(text)
    except ValueError:
        raise ValueError("dirección IP no válida") from None


def _country(text: str) -> Optional[str]:
    if text in _NO_COUNTRY:
        return None
    if len(text) == 2 and text.isascii() and text.isalpha() and text.isupper():
        return text
    raise ValueError("código de país no válido (se esperan dos letras)")


def _asn(text: str) -> Optional[int]:
    if not (text.isascii() and text.isdigit() and len(text) <= 10 and int(text) < 2**32):
        raise ValueError("ASN no válido")
    return int(text) or None  # 0 = sin enrutar


def _clean(org: str) -> Optional[str]:
    if not org.isprintable():
        org = "".join(c for c in org if not unicodedata.category(c).startswith("C"))
    return org[:MAX_ORG_CHARS].strip() or None


def _info(cols: list[str]) -> IpInfo:
    """3 columnas: país; 4: ASN y organización (DB-IP); 5: ASN, país y organización (IPtoASN)."""
    if len(cols) == 3:
        return IpInfo(None, _country(cols[2]), None)
    asn = _asn(cols[2])
    country = _country(cols[3]) if len(cols) == 5 else None
    return IpInfo(asn, country, _clean(cols[-1]) if asn else None)


def _add(db: IpDatabase, cols: list[str], seen: dict) -> None:
    first, last = _address(cols[0]), _address(cols[1])
    if first.version != last.version:
        raise ValueError("el rango mezcla familias IPv4 e IPv6")
    start, end = int(first), int(last)
    if start > end:
        raise ValueError("rango invertido")
    ranges = db.families[first.version]
    if start <= ranges.last_end:
        raise ValueError("rangos fuera de orden o solapados")
    ranges.last_end = end
    info = _info(cols)
    if info.asn is None and info.country is None:
        return
    index = seen.get(info)
    if index is None:
        if len(db.records) >= MAX_RECORDS:
            raise ValueError(f"demasiadas combinaciones distintas (máximo {MAX_RECORDS})")
        index = seen[info] = len(db.records)
        db.records.append(info)
    ranges.starts.append(start)
    ranges.ends.append(end)
    ranges.records.append(index)


def _lines(handle):
    """(número, texto) de cada línea con contenido, con topes por línea y por archivo."""
    total = number = 0
    while raw := handle.readline(MAX_LINE_BYTES + 1):
        number += 1
        total += len(raw)
        if total > MAX_FILE_BYTES:
            raise IpDatabaseError("el archivo es demasiado grande")
        if len(raw) > MAX_LINE_BYTES:
            raise IpDatabaseError(f"línea {number}: demasiado larga")
        try:
            text = raw.decode("utf-8-sig" if number == 1 else "utf-8").rstrip("\r\n")
        except UnicodeDecodeError:
            raise IpDatabaseError(f"línea {number}: no es texto UTF-8 (¿falta descomprimirlo?)") from None
        if text.strip():
            yield number, text


def _size(path: Path) -> int:
    return path.stat().st_size


def load_database(path) -> Optional[IpDatabase]:
    """Lee y valida el archivo completo; sin ruta devuelve None (función apagada)."""
    if path is None or str(path) == "":
        return None
    # Antes de tocar el disco: en Windows, mirar una ruta UNC ya conecta y envía credenciales
    if is_network_path(Path(path).expanduser()):
        raise IpDatabaseError("no se admiten rutas de red: copiá el archivo a este equipo")
    p = require_regular_file(path, "archivo CSV o TSV")
    if _size(p) > MAX_FILE_BYTES:
        raise IpDatabaseError("el archivo es demasiado grande")
    db, seen = IpDatabase(), {}
    delimiter, width, rows = "", 0, 0
    with p.open("rb") as handle:
        for number, line in _lines(handle):
            if not rows:
                delimiter = "\t" if "\t" in line else ","
            rows += 1
            if rows > MAX_ROWS:
                raise IpDatabaseError(f"demasiadas filas (máximo {MAX_ROWS})")
            try:
                cols = _fields(line, delimiter)
                width = width or len(cols)
                if len(cols) != width or width not in (3, 4, 5):
                    raise ValueError("columnas inesperadas (se admiten 3, 4 o 5, iguales en todo el archivo)")
                _add(db, cols, seen)
            except ValueError as error:
                raise IpDatabaseError(f"línea {number}: {error}") from None
    if not rows:
        raise IpDatabaseError("el archivo no tiene rangos")
    db.delimiter, db.width = delimiter, width
    return db
