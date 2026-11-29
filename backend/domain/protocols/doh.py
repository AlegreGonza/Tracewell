"""Indicios de DNS sobre HTTPS: con TLS nunca se puede probar, solo señalar como posible."""
from __future__ import annotations

from typing import NamedTuple, Optional

OBSERVED, POSSIBLE = "observado", "posible"

# Resolutores DoH conocidos por nombre; lista corta y sin garantía (fuentes en el README)
KNOWN_HOSTS = frozenset((
    "cloudflare-dns.com", "mozilla.cloudflare-dns.com", "chrome.cloudflare-dns.com",
    "security.cloudflare-dns.com", "family.cloudflare-dns.com", "one.one.one.one",
    "dns.google", "dns.quad9.net", "dns10.quad9.net", "dns11.quad9.net", "dns12.quad9.net",
    "doh.opendns.com", "doh.familyshield.opendns.com", "dns.adguard-dns.com",
    "family.adguard-dns.com", "unfiltered.adguard-dns.com", "dns.nextdns.io", "doh.cleanbrowsing.org",
))
_PERSONAL_SUFFIXES = (".dns.nextdns.io",)  # un subnombre por usuario
_MEDIA_TYPE = "application/dns-message"


class DohHint(NamedTuple):
    level: str  # OBSERVED (se leyó en claro) o POSSIBLE
    reason: str


def doh_from_sni(sni: Optional[str], dst_port: Optional[int]) -> Optional[DohHint]:
    """Saludo TLS o QUIC hacia el 443 de un resolutor conocido."""
    name = (sni or "").lower().rstrip(".")
    if dst_port != 443 or not (name in KNOWN_HOSTS or name.endswith(_PERSONAL_SUFFIXES)):
        return None
    return DohHint(POSSIBLE, f"Conexión a {name}, un servidor que ofrece DNS sobre HTTPS. El contenido va "
                             "cifrado: no se puede saber si se usó para consultas DNS ni cuáles.")


def doh_from_http(path: str, content_type: str = "", accept: str = "") -> Optional[DohHint]:
    """Petición HTTP legible (en claro o ya descifrada)."""
    declared = (content_type or "").split(";", 1)[0].strip().lower()
    accepted = (accept or "").lower()
    if declared == _MEDIA_TYPE or _MEDIA_TYPE in accepted:
        return DohHint(OBSERVED, "La petición HTTP declara mensajes DNS (application/dns-message, RFC 8484).")
    if (path or "").split("?", 1)[0] == "/dns-query" or "application/dns-json" in accepted:
        return DohHint(POSSIBLE, "La petición usa la ruta o el formato habituales de DNS sobre HTTPS, "
                                 "sin declarar un mensaje DNS.")
    return None
