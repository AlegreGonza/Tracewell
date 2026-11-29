"""DoH: solo lo observado se afirma; lo demás queda como posible."""
import pytest

from backend.domain.protocols import doh


def test_doh_from_http_tipo_dns_message_en_claro_es_observado():
    found = doh.doh_from_http("/q", content_type="Application/DNS-Message; charset=x")

    assert found.level == doh.OBSERVED


def test_doh_from_http_accept_dns_message_es_observado():
    found = doh.doh_from_http("/x?dns=AAAB", accept="text/html, application/dns-message")

    assert found.level == doh.OBSERVED


@pytest.mark.parametrize("path, accept", [("/dns-query?name=a.test", ""), ("/dns-query", "application/dns-json")])
def test_doh_from_http_solo_indicios_es_posible(path, accept):
    assert doh.doh_from_http(path, accept=accept).level == doh.POSSIBLE


def test_doh_from_http_pagina_comun_no_dice_nada():
    assert doh.doh_from_http("/index.html?dns=1", "text/html", "*/*") is None


@pytest.mark.parametrize("sni", ["cloudflare-dns.com", "DNS.Google.", "abc123.dns.nextdns.io",
    "dns10.quad9.net", "dns12.quad9.net", "family.adguard-dns.com", "unfiltered.adguard-dns.com",
    "doh.familyshield.opendns.com"])
def test_doh_from_sni_resolutor_conocido_por_443_es_solo_posible(sni):
    found = doh.doh_from_sni(sni, 443)

    assert found.level == doh.POSSIBLE and "cifrad" in found.reason


@pytest.mark.parametrize("sni, port", [
    ("dns.google", 853), ("google.com", 443), ("dns.google.evil.test", 443), ("evil-cloudflare-dns.com", 443),
    (None, 443), ("", 443),
])
def test_doh_from_sni_otro_nombre_o_puerto_no_dice_nada(sni, port):
    assert doh.doh_from_sni(sni, port) is None
