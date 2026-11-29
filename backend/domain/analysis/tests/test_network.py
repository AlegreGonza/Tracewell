"""Tests de backend/domain/analysis/network.py: conexiones para las pantallas gráficas."""
import json
import math
import random

import pytest

from backend.domain.analysis.network import MAX_FLOWS, MAX_POINTS, build_network
from backend.domain.analysis.tests.test_analytics import analisis
from backend.domain.analysis.tests.test_triage import REGLAS, alerta
from backend.domain.sessions.grouper import Session

CLI, SRV = "10.0.0.5", "10.0.0.9"
PUB = "45.33.32.156"
T0 = 1000.0


def sesion(src=CLI, dst=PUB, dport=443, sport=40000, protocol="TCP", total=100, sent=60, first=T0, last=None):
    return Session(protocol, src, sport, dst, dport, packets=2, bytes=total, first_ts=first,
                   last_ts=first if last is None else last, src_bytes=sent)


def red(sessions=(), alerts=(), **result):
    a = analisis(sessions, alerts, **result)
    a.rules = REGLAS
    return build_network(a)


def test_network_sin_sesiones_devuelve_el_contrato_vacio():
    assert red() == {
        "sessions_total": 0, "truncated": False, "flows": [],
        "others": {"flows": 0, "sessions": 0, "sent": 0, "received": 0},
        "series": {"start": None, "bin_seconds": 0.0, "services": [], "bytes": [], "outbound": [], "inbound": []},
        "points": [],
    }


def test_network_analisis_parcial_queda_truncated():
    assert red(truncated=True)["truncated"] is True


def test_network_flujo_agrega_sesiones_y_trae_los_campos_del_contrato():
    out = red([sesion(first=T0 + 5, last=T0 + 9), sesion(sport=40001, total=50, sent=10, first=T0, last=T0 + 1)])

    assert out["flows"] == [{
        "client": CLI, "server": PUB, "protocol": "TCP", "port": 443, "service": "HTTPS", "sent": 70,
        "received": 80, "sessions": 2, "first_ts": T0, "last_ts": T0 + 9, "client_internal": True,
        "server_internal": False, "encrypted_by_port": True, "severity": None, "alerts": [],
    }]


def test_network_captura_a_mitad_corrige_cliente_servidor_y_sentido_de_los_bytes():
    out = red([sesion(src=PUB, sport=443, dst=CLI, dport=40000, total=100, sent=70)])

    flow = out["flows"][0]
    assert (flow["client"], flow["server"], flow["port"], flow["sent"], flow["received"]) == (CLI, PUB, 443, 30, 70)
    assert (sum(out["series"]["outbound"]), sum(out["series"]["inbound"])) == (30, 70)


@pytest.mark.parametrize("protocol,port,service,encrypted", [
    ("TCP", 80, "HTTP", False), ("TCP", 4444, "TCP/4444", False), ("TCP", 22, "SSH", True),
    ("UDP", 443, "HTTPS", True), ("UDP", 22, "SSH", False), ("ICMP", None, "ICMP", False),
])
def test_network_servicio_y_cifrado_segun_puerto(protocol, port, service, encrypted):
    sport = None if port is None else 40000

    flow = red([sesion(protocol=protocol, sport=sport, dport=port)])["flows"][0]

    assert (flow["port"], flow["service"], flow["encrypted_by_port"]) == (port, service, encrypted)


def test_network_alerta_ligada_marca_flujo_y_punto_con_severidad_maxima_y_tres_titulos():
    alerts = [alerta(rule, {"destination_port": 443}, severity, dst=PUB) for rule, severity in (
        ("brute_force", "low"), ("port_scan", "critical"), ("threshold", "medium"), ("beaconing", "high"))]

    out = red([sesion()], alerts)

    flow = out["flows"][0]
    assert flow["severity"] == "critical"
    assert flow["alerts"] == ["nombre port_scan", "nombre beaconing", "nombre threshold"]
    assert out["points"][0]["alert"] is True


def test_network_alerta_sin_puerto_en_la_evidencia_no_se_liga():
    out = red([sesion()], [alerta("brute_force", {}, dst=PUB)])

    assert (out["flows"][0]["severity"], out["flows"][0]["alerts"], out["points"][0]["alert"]) == (None, [], False)


def test_network_punto_trae_los_campos_del_contrato_con_el_id_de_la_sesion():
    out = red([sesion(total=10), sesion(sport=40001, total=500, last=T0 + 3)])

    assert out["points"][0] == {
        "session_id": 1, "client": CLI, "server": PUB, "port": 443, "service": "HTTPS", "duration": 3.0,
        "bytes": 500, "alert": False,
    }


def test_network_topes_ponen_primero_lo_alertado_y_suman_el_resto_en_others():
    sessions = [sesion(sport=40000 + i, dport=1000 + i, total=1000 + i, sent=1) for i in range(MAX_POINTS + 10)]

    out = red(sessions, [alerta("brute_force", {"destination_port": 1000}, dst=PUB)])

    assert (len(out["flows"]), len(out["points"])) == (MAX_FLOWS, MAX_POINTS)
    assert [f["port"] for f in out["flows"][:2]] == [1000, 1000 + MAX_POINTS + 9]
    assert [p["session_id"] for p in out["points"][:2]] == [0, MAX_POINTS + 9]
    shown = sum(f["sent"] + f["received"] for f in out["flows"])
    assert out["others"]["flows"] == out["others"]["sessions"] == len(sessions) - MAX_FLOWS
    assert shown + out["others"]["sent"] + out["others"]["received"] == sum(s.bytes for s in sessions)


def test_network_serie_reparte_los_bytes_de_forma_uniforme_en_la_duracion():
    out = red([sesion(total=100, sent=100, last=T0 + 4), sesion(sport=40001, total=7, sent=0, first=T0 + 2)])

    series = out["series"]
    assert (series["start"], series["bin_seconds"]) == (T0, 1.0)
    # 100 B en 4 s y 7 B instantáneos; el tramo que empieza en el instante final queda en cero
    assert series["bytes"] == [[25, 25, 32, 25, 0]]
    assert sum(series["outbound"]) == 100 and sum(series["inbound"]) == 7


def test_network_serie_larga_usa_48_tramos_sin_perder_bytes():
    series = red([sesion(total=1001, sent=1001, last=T0 + 960)])["series"]

    assert series["bin_seconds"] == 20.0
    assert len(series["bytes"][0]) == len(series["outbound"]) == 48
    assert sum(series["bytes"][0]) == 1001 and max(series["bytes"][0]) <= 22


def test_network_serie_deja_cinco_servicios_y_agrupa_el_resto_en_otros():
    series = red([sesion(sport=40000 + i, dport=2000 + i, total=100 - i) for i in range(7)])["series"]

    assert series["services"] == [f"TCP/{2000 + i}" for i in range(5)] + ["Otros"]
    assert [sum(row) for row in series["bytes"]] == [100, 99, 98, 97, 96, 95 + 94]


def test_network_serie_con_duraciones_variadas_conserva_los_bytes_y_nunca_da_negativos():
    rng = random.Random(7)
    sessions = []
    for i in range(2000):
        first = T0 + rng.random() * 3600
        last = first + rng.choice((0.0, 1e-6, 5.0, 900.0, 3000.0))
        sessions.append(sesion(sport=1024 + i, total=rng.randrange(1, 10**9), sent=0, first=first, last=last))

    series = red(sessions)["series"]

    assert sum(series["bytes"][0]) == sum(series["inbound"]) == sum(s.bytes for s in sessions)
    assert min(series["bytes"][0] + series["inbound"] + series["outbound"]) == 0 == sum(series["outbound"])


@pytest.mark.parametrize("src,dst", [(CLI, SRV), (PUB, "8.8.8.8")])
def test_network_entrada_y_salida_solo_con_exactamente_un_extremo_externo(src, dst):
    series = red([sesion(src=src, dst=dst)])["series"]

    assert (sum(series["outbound"]), sum(series["inbound"])) == (0, 0)


def test_network_externo_que_entra_se_ve_desde_la_red_interna():
    series = red([sesion(src=PUB, dst=CLI, total=100, sent=60)])["series"]

    assert (sum(series["outbound"]), sum(series["inbound"])) == (40, 60)


@pytest.mark.parametrize("first,last", [(math.nan, math.nan), (math.inf, T0), (T0, -math.inf), (math.nan, T0)])
def test_network_instantes_no_finitos_nunca_salen_en_el_json(first, last):
    out = red([sesion(first=first, last=last), sesion(sport=40001, first=T0, last=T0 + 2)])

    json.dumps(out, allow_nan=False)
    assert all(math.isfinite(p["duration"]) for p in out["points"])


def test_network_todo_sin_instantes_deja_nulos_y_la_serie_vacia():
    out = red([sesion(first=math.nan, last=math.nan)])

    json.dumps(out, allow_nan=False)
    assert (out["flows"][0]["first_ts"], out["flows"][0]["last_ts"], out["series"]["start"]) == (None, None, None)
    assert out["points"][0]["duration"] == 0.0
