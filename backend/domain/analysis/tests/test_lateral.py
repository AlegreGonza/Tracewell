"""Tests de backend/domain/analysis/lateral.py: conexiones internas de administración (valores a mano)."""
import pytest

from backend.domain.analysis import lateral
from backend.domain.analysis.lateral import lateral_graph
from backend.domain.sessions.grouper import Session

A, B, C = "10.0.0.1", "10.0.0.2", "192.168.1.3"
PUB = "45.33.32.156"


def sesion(src=A, dst=B, dport=445, sport=50000, protocol="TCP", first=100.0):
    return Session(protocol, src, sport, dst, dport, first_ts=first, last_ts=first + 1)


@pytest.mark.parametrize("port,service", [
    (445, "SMB"), (139, "SMB"), (3389, "RDP"), (5985, "WinRM"), (5986, "WinRM"), (22, "SSH"),
    (389, "LDAP"), (636, "LDAP"),
])
def test_conexion_interna_a_puerto_de_administracion_forma_una_arista(port, service):
    out = lateral_graph([sesion(dport=port)])

    assert out == {
        "nodes": [{"ip": A}, {"ip": B}],
        "edges": [{"src": A, "dst": B, "service": service, "port": port, "sessions": 1,
                   "first_ts": 100.0, "first_session_id": 0}],
        "truncated": False,
    }


@pytest.mark.parametrize("kw", [
    dict(dport=443), dict(protocol="UDP"), dict(dst=PUB), dict(src=PUB), dict(dst="224.0.0.1"),
    dict(dst="255.255.255.255"), dict(src="0.0.0.0"), dict(dst="127.0.0.1"), dict(dst=A),
    dict(sport=445, dport=80),  # 445 como puerto efímero: el servidor es el 80
])
def test_conversacion_que_no_corresponde_queda_afuera(kw):
    out = lateral_graph([sesion(**kw)])

    assert out == {"nodes": [], "edges": [], "truncated": False}


def test_agrupa_por_origen_destino_y_puerto_con_la_primera_observada():
    ss = [sesion(first=300.0), sesion(first=200.0, sport=50001), sesion(dport=22, first=250.0), sesion(first=400.0)]

    edges = lateral_graph(ss)["edges"]

    assert [(e["port"], e["sessions"], e["first_ts"], e["first_session_id"]) for e in edges] == [
        (445, 3, 200.0, 1), (22, 1, 250.0, 2)]


def test_ordena_por_primera_observada_y_nodos_en_ese_orden():
    ss = [sesion(src=B, dst=C, first=500.0), sesion(first=100.0)]

    out = lateral_graph(ss)

    assert [(e["src"], e["dst"]) for e in out["edges"]] == [(A, B), (B, C)]
    assert out["nodes"] == [{"ip": A}, {"ip": B}, {"ip": C}]


def test_captura_a_mitad_si_habla_primero_el_servidor_el_origen_es_el_cliente():
    edge = lateral_graph([sesion(src=B, dst=A, sport=3389, dport=50000)])["edges"][0]

    assert (edge["src"], edge["dst"], edge["port"], edge["service"]) == (A, B, 3389, "RDP")


def test_ipv6_local_unica_entra():
    out = lateral_graph([sesion(src="fd00::1", dst="fd00::2")])

    assert out["nodes"] == [{"ip": "fd00::1"}, {"ip": "fd00::2"}]


def test_tope_de_aristas_conserva_las_primeras(monkeypatch):
    monkeypatch.setattr(lateral, "MAX_EDGES", 2)
    ss = [sesion(dst=f"10.0.1.{i}", first=100.0 - i) for i in range(1, 5)]

    out = lateral_graph(ss)

    assert [e["dst"] for e in out["edges"]] == ["10.0.1.4", "10.0.1.3"]
    assert out["truncated"] is True and len(out["nodes"]) == 3


def test_tope_de_nodos_omite_la_arista_que_no_entra_y_sigue_con_las_conocidas(monkeypatch):
    monkeypatch.setattr(lateral, "MAX_NODES", 2)
    ss = [sesion(first=1.0), sesion(dst=C, first=2.0), sesion(src=B, dst=A, dport=22, first=3.0)]

    out = lateral_graph(ss)

    assert [(e["src"], e["dst"]) for e in out["edges"]] == [(A, B), (B, A)]
    assert out["truncated"] is True and out["nodes"] == [{"ip": A}, {"ip": B}]


def test_analisis_parcial_marca_truncated():
    out = lateral_graph([], truncated=True)

    assert out["truncated"] is True


@pytest.mark.parametrize("sport", [3389, 5985, 5986])
def test_cliente_con_puerto_de_origen_de_administracion_y_syn_no_se_invierte(sport):
    s = sesion(sport=sport, dport=50000)
    s.syn_packets = 1  # el SYN puro lo manda quien abre: el origen es el cliente

    out = lateral_graph([s])

    assert out["edges"] == []


def test_captura_a_mitad_si_responde_un_puerto_bajo_el_cliente_efimero_3389_no_es_el_servidor():
    edge = lateral_graph([sesion(src=B, dst=A, sport=445, dport=3389)])["edges"][0]

    assert (edge["src"], edge["dst"], edge["port"]) == (A, B, 445)
