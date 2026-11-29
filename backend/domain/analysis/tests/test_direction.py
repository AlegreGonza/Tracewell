from types import SimpleNamespace

import pytest

from backend.domain.analysis.direction import (
    EXTERNAL_TO_EXTERNAL, EXTERNAL_TO_INTERNAL, INTERNAL_TO_EXTERNAL, LATERAL, MULTICAST,
    direction_of_ips, session_direction,
)
from backend.domain.analysis.hosts import build_hosts
from backend.domain.analysis.remote_access import remote_access
from backend.domain.sessions.grouper import Session


def sess(src, sport, dst, dport, proto="TCP"):
    return SimpleNamespace(protocol=proto, src_ip=src, src_port=sport, dst_ip=dst, dst_port=dport)


def test_interno_a_externo():
    assert session_direction(sess("192.168.1.10", 50000, "93.184.216.34", 443)) == INTERNAL_TO_EXTERNAL


def test_externo_a_interno():
    assert session_direction(sess("8.8.4.4", 40000, "10.0.0.5", 22)) == EXTERNAL_TO_INTERNAL


def test_lateral_entre_equipos_internos():
    assert session_direction(sess("10.0.0.5", 51000, "10.0.0.9", 445)) == LATERAL


def test_los_rangos_de_documentacion_no_cuentan_como_internos():
    assert session_direction(sess("203.0.113.9", 40000, "10.0.0.5", 22)) == EXTERNAL_TO_INTERNAL


def test_externo_a_externo():
    assert session_direction(sess("1.1.1.1", 40000, "8.8.8.8", 443)) == EXTERNAL_TO_EXTERNAL


def test_ipv6_interno_y_publico():
    assert session_direction(sess("fd00::5", 50000, "2606:4700::1111", 443)) == INTERNAL_TO_EXTERNAL
    assert session_direction(sess("fe80::1", 50000, "fe80::2", 22)) == LATERAL


def test_multicast_se_etiqueta_aparte():
    assert session_direction(sess("192.168.1.10", 5353, "224.0.0.251", 5353, "UDP")) == MULTICAST
    assert session_direction(sess("fe80::1", 546, "ff02::1:2", 547, "UDP")) == MULTICAST


def test_origen_invertido_por_captura_a_mitad_de_conversacion():
    # el primer paquete visto es la RESPUESTA del servidor
    assert session_direction(sess("93.184.216.34", 443, "192.168.1.10", 50000)) == INTERNAL_TO_EXTERNAL
    assert session_direction(sess("10.0.0.5", 22, "8.8.4.4", 40000)) == EXTERNAL_TO_INTERNAL


def test_sin_puertos_usa_la_red_para_decidir():
    # ICMP: el de afuera se toma como servidor; el que escribió primero es el interno
    assert session_direction(sess("192.168.1.10", None, "8.8.8.8", None, "ICMP")) == INTERNAL_TO_EXTERNAL
    assert session_direction(sess("8.8.8.8", None, "192.168.1.10", None, "ICMP")) == INTERNAL_TO_EXTERNAL


def test_ip_ilegible_cuenta_como_publica():
    assert direction_of_ips("10.0.0.1", "no-es-ip") == INTERNAL_TO_EXTERNAL


def test_loopback_y_link_local_son_internos():
    assert session_direction(sess("127.0.0.1", 50000, "127.0.0.1", 8000)) == LATERAL
    assert session_direction(sess("169.254.1.1", 50000, "10.0.0.1", 80)) == LATERAL


@pytest.mark.parametrize("c,s_,expected", [
    ("10.0.0.1", "8.8.8.8", INTERNAL_TO_EXTERNAL),
    ("8.8.8.8", "10.0.0.1", EXTERNAL_TO_INTERNAL),
    ("10.0.0.1", "10.0.0.2", LATERAL),
    ("8.8.8.8", "1.1.1.1", EXTERNAL_TO_EXTERNAL),
    ("10.0.0.1", "239.255.255.250", MULTICAST),
])
def test_direction_of_ips(c, s_, expected):
    assert direction_of_ips(c, s_) == expected


# ------------------------------------------------ quién es el servidor (puertos altos y SYN)

PARES = {
    "externo-interno": ("45.33.32.156", "10.0.0.2"),
    "interno-externo": ("10.0.0.2", "45.33.32.156"),
    "interno-interno": ("10.0.0.5", "10.0.0.9"),
    "externo-externo": ("1.1.1.1", "8.8.8.8"),
    "ipv6-externo-interno": ("2606:4700::1111", "fd00::5"),
    "ipv6-interno-interno": ("fe80::1", "fe80::2"),
}


def _servidor(a, sport, b, dport, proto="TCP", syn=0):
    """(ip, puerto) que la vista de equipos toma como servicio de la sesión a:sport -> b:dport."""
    hosts = build_hosts([Session(proto, a, sport, b, dport, packets=2, bytes=100, syn_packets=syn)])
    [found] = [(h.ip, s["port"]) for h in hosts for s in h.services]
    return found


@pytest.mark.parametrize("par", PARES)
@pytest.mark.parametrize("puerto", [3389, 5900, 5985, 5986, 8080, 8443])
@pytest.mark.parametrize("proto,syn", [("TCP", 1), ("TCP", 0), ("UDP", 0)])
def test_servidor_puerto_conocido_alto_en_destino_es_el_destino(par, puerto, proto, syn):
    a, b = PARES[par]

    assert _servidor(a, 50000, b, puerto, proto, syn) == (b, puerto)


@pytest.mark.parametrize("par", PARES)
@pytest.mark.parametrize("puerto", [3389, 5900, 5985, 5986, 8080, 8443])
@pytest.mark.parametrize("proto", ["TCP", "UDP"])
def test_servidor_captura_a_mitad_con_puerto_conocido_alto_es_el_origen(par, puerto, proto):
    a, b = PARES[par]

    assert _servidor(a, puerto, b, 50000, proto) == (a, puerto)


@pytest.mark.parametrize("par", PARES)
@pytest.mark.parametrize("sport,dport", [(50000, 40000), (3389, 5900), (50000, 3389), (3389, 50000)])
def test_servidor_con_syn_puro_es_el_destino_sean_cuales_sean_los_puertos_altos(par, sport, dport):
    a, b = PARES[par]

    assert _servidor(a, sport, b, dport, syn=1) == (b, dport)


@pytest.mark.parametrize("par,origen_es_servidor", [
    ("externo-interno", True),  # captura a mitad: habló primero el de afuera
    ("interno-externo", False),
    ("interno-interno", False),
    ("externo-externo", False),
    ("ipv6-externo-interno", True),
    ("ipv6-interno-interno", False),
])
@pytest.mark.parametrize("sport,dport", [(40000, 50000), (3389, 5900)])  # ninguno / ambos conocidos
@pytest.mark.parametrize("proto", ["TCP", "UDP"])
def test_servidor_sin_syn_y_puertos_que_no_deciden_usa_la_red(par, origen_es_servidor, sport, dport, proto):
    a, b = PARES[par]

    expected = (a, sport) if origen_es_servidor else (b, dport)

    assert _servidor(a, sport, b, dport, proto) == expected


@pytest.mark.parametrize("syn", [0, 1])
def test_servidor_puerto_menor_a_1024_manda_sobre_conocido_alto_y_syn(syn):
    assert _servidor("10.0.0.5", 22, "10.0.0.9", 3389, syn=syn) == ("10.0.0.5", 22)


@pytest.mark.parametrize("puerto", [3389, 5985, 5986, 5900])
@pytest.mark.parametrize("al_reves", [False, True])
def test_acceso_remoto_entrante_se_etiqueta_externo_a_interno(puerto, al_reves):
    ends = ("45.33.32.156", 50000), ("10.0.0.2", puerto)
    (a, sport), (b, dport) = ends[::-1] if al_reves else ends

    [group] = remote_access([Session("TCP", a, sport, b, dport)])["services"]
    item = group["items"][0]

    assert (item["client_ip"], item["server_ip"], item["direction"]) == (
        "45.33.32.156", "10.0.0.2", EXTERNAL_TO_INTERNAL)


@pytest.mark.parametrize("sport,dport,syn", [(3389, 40000, 1), (5900, 443, 0), (5900, 443, 1)])
def test_acceso_remoto_cliente_con_puerto_origen_de_servicio_no_se_lista(sport, dport, syn):
    s = Session("TCP", "45.33.32.156", sport, "10.0.0.2", dport, syn_packets=syn)

    assert remote_access([s])["total"] == 0


@pytest.mark.parametrize("sport", [53, 80, 8080, 1900])
def test_acceso_remoto_fila_con_puertos_ambiguos_no_se_contradice(sport):
    s = Session("TCP", "45.33.32.156", sport, "10.0.0.2", 3389)

    [group] = remote_access([s])["services"]
    item = group["items"][0]

    assert (item["port"], item["client_ip"], item["server_ip"], item["direction"]) == (
        3389, "45.33.32.156", "10.0.0.2", EXTERNAL_TO_INTERNAL)
