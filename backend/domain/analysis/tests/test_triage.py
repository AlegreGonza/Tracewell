"""Tests de backend/domain/analysis/triage.py: puntaje explicable por conversación (valores a mano)."""
from types import SimpleNamespace

import pytest

from backend.domain.analysis.triage import WEIGHTS, rank_conversations
from backend.domain.rules.engine import Alert
from backend.domain.sessions.grouper import Session

CLI, SRV, OTRO = "10.0.0.5", "10.0.0.9", "10.0.0.7"
PUB = "45.33.32.156"
T0 = 1000.0
DETECTORES = (
    "brute_force", "port_scan", "dns_suspicious", "icmp_tunnel", "beaconing", "host_sweep", "threshold",
)
REGLAS = [SimpleNamespace(id=d, detector=d) for d in DETECTORES]


def sesion(src=CLI, dst=SRV, dport=22, sport=40000, protocol="TCP", first=T0, last=None, total=100, sent=60):
    return Session(protocol, src, sport, dst, dport, packets=2, bytes=total, first_ts=first,
                   last_ts=first if last is None else last, src_bytes=sent)


def alerta(rule, evidence, severity="high", src=CLI, dst=SRV, ts=T0):
    return Alert(rule, f"nombre {rule}", severity, "T1", "n", "t", "d", src, dst, ts, evidence)


def ranking(sessions, alerts=(), ioc=None, **kw):
    return rank_conversations(sessions, list(alerts), REGLAS, ioc or {}, **kw)


def puntajes(result):
    return {i["session_id"]: i["score"] for i in result["items"]}


def test_pesos_son_los_documentados():
    assert {w["key"]: w["points"] for w in WEIGHTS} == {
        "alert_critical": 40, "alert_high": 30, "alert_medium": 15, "alert_low": 5,
        "ioc": 40, "external_upload": 20, "remote_access_external": 15,
    }


def test_sin_senales_no_aparece_ninguna():
    out = ranking([sesion(dport=443)])

    assert (out["items"], out["scored"], out["truncated"]) == ([], 0, False)
    assert out["weights"] == WEIGHTS


@pytest.mark.parametrize("severity,points", [("critical", 40), ("high", 30), ("medium", 15), ("low", 5)])
def test_alerta_suma_segun_severidad_y_trae_los_campos_del_contrato(severity, points):
    out = ranking([sesion(last=T0 + 3)], [alerta("brute_force", {"destination_port": 22}, severity)])

    item = out["items"][0]
    part = item["parts"][0]
    assert (item["score"], part["key"], part["points"]) == (points, f"alert_{severity}", points)
    assert "nombre brute_force" in part["label"] and "22" in part["detail"]
    assert {k: item[k] for k in item if k not in ("parts", "score")} == {
        "session_id": 0, "protocol": "TCP", "src_ip": CLI, "src_port": 40000, "dst_ip": SRV, "dst_port": 22,
        "first_ts": T0, "last_ts": T0 + 3, "bytes": 100,
    }


@pytest.mark.parametrize("otra", [
    sesion(dport=3389),                                  # otro puerto
    sesion(dst=OTRO),                                    # otro destino
    sesion(src=OTRO),                                    # otro origen
    sesion(protocol="UDP"),                              # otro protocolo
    sesion(src=SRV, dst=CLI),                            # mismos equipos, servidor al revés
    sesion(first=T0 - 100, last=T0 - 50),                # terminó antes del primer evento
])
def test_alerta_no_se_atribuye_a_otra_conversacion(otra):
    out = ranking([otra], [alerta("brute_force", {"destination_port": 22})])

    assert out["items"] == []


def test_alerta_de_patron_alcanza_a_las_conversaciones_posteriores_y_a_la_vista_al_reves():
    invertida = sesion(src=SRV, dst=CLI, sport=22, dport=40001, first=T0 + 1)
    posterior = sesion(sport=40002, first=T0 + 500)

    out = ranking([invertida, posterior], [alerta("brute_force", {"destination_port": 22})])

    assert puntajes(out) == {0: 30, 1: 30}


def test_alerta_de_escaneo_solo_los_puertos_de_la_muestra():
    ss = [sesion(dport=p) for p in (1000, 1001, 2000)]

    out = ranking(ss, [alerta("port_scan", {"sample_ports": [1000, 1001], "distinct_ports": 50})])

    assert puntajes(out) == {0: 30, 1: 30}


def test_alerta_de_barrido_alcanza_a_los_equipos_de_la_evidencia():
    ss = [sesion(dst=OTRO, dport=445), sesion(dst=SRV, dport=445), sesion(dst="10.0.0.200", dport=445)]
    ev = {"destination_port": 445, "sample_hosts": [OTRO]}

    out = ranking(ss, [alerta("host_sweep", ev)])

    assert puntajes(out) == {0: 30, 1: 30}


def test_alerta_dns_solo_la_conversacion_udp_53_que_contiene_el_instante():
    contiene = sesion(dport=53, protocol="UDP", first=T0 - 1, last=T0 + 1)
    despues = sesion(dport=53, protocol="UDP", sport=40001, first=T0 + 5)
    tcp = sesion(dport=53, first=T0)
    otro_puerto = sesion(dport=5353, protocol="UDP", first=T0)

    out = ranking([contiene, despues, tcp, otro_puerto], [alerta("dns_suspicious", {"query": "x.test"}, "medium")])

    assert puntajes(out) == {0: 15}


def test_alertas_repetidas_de_una_regla_suman_una_vez_y_dicen_cuantas():
    s = sesion(dport=53, protocol="UDP", first=T0, last=T0 + 10)
    alertas = [alerta("dns_suspicious", {"query": f"{i}.test"}, "medium", ts=T0 + i) for i in range(3)]

    item = ranking([s], alertas)["items"][0]

    assert (item["score"], len(item["parts"])) == (15, 1)
    assert "3 alertas" in item["parts"][0]["detail"]


def test_dos_reglas_distintas_suman_las_dos():
    alertas = [alerta("brute_force", {"destination_port": 22}),
               alerta("beaconing", {"destination_port": 22, "protocol": "TCP"}, "medium")]

    item = ranking([sesion()], alertas)["items"][0]

    assert item["score"] == 45 == sum(p["points"] for p in item["parts"])


def test_alerta_icmp_solo_el_icmp_entre_esos_equipos():
    icmp = sesion(protocol="ICMP", sport=None, dport=None)
    tcp = sesion()

    out = ranking([icmp, tcp], [alerta("icmp_tunnel", {"echo_packets": 20})])

    assert puntajes(out) == {0: 30}


def test_alerta_beaconing_udp_no_toca_la_tcp_al_mismo_puerto():
    ss = [sesion(dport=8000), sesion(dport=8000, protocol="UDP")]

    out = ranking(ss, [alerta("beaconing", {"destination_port": 8000, "protocol": "UDP"}, "medium")])

    assert puntajes(out) == {1: 15}


def test_alerta_sin_puerto_en_la_evidencia_no_se_atribuye():
    out = ranking([sesion()], [alerta("brute_force", {})])

    assert out["items"] == []


@pytest.mark.parametrize("evidence", [
    {"destination_port": [22]}, {"sample_ports": "22"}, {"destination_port": 22, "sample_hosts": 5},
    {"destination_port": 22, "protocol": ["x"]},
])
def test_evidencia_con_tipos_raros_no_rompe(evidence):
    out = ranking([sesion()], [alerta("threshold", evidence)])

    assert out["scored"] in (0, 1)


def test_ioc_suma_40_y_lista_los_indicadores():
    out = ranking([sesion(dport=443), sesion(dport=443)], ioc={1: ["ip:10.0.0.9"]})

    item = out["items"][0]
    assert (item["session_id"], item["score"], item["parts"][0]["key"]) == (1, 40, "ioc")
    assert "ip:10.0.0.9" in item["parts"][0]["detail"]


@pytest.mark.parametrize("kw,suma", [
    (dict(total=12_000_000, sent=10_000_000), 20),                      # interno envía 10 MB y recibe 2 (5x)
    (dict(total=12_000_001, sent=9_999_999), 0),                        # por debajo de 10 MB
    (dict(total=13_000_000, sent=10_000_000), 0),                       # menos de 5x
    (dict(src=PUB, dst=CLI, total=12_000_000, sent=2_000_000), 20),     # la abrió el externo
    (dict(src=PUB, dst=CLI, total=12_000_000, sent=10_000_000), 0),     # el que envía es el externo
    (dict(dst=SRV, total=12_000_000, sent=12_000_000), 0),              # entre internos
])
def test_envio_grande_hacia_externo(kw, suma):
    s = sesion(**{"dst": PUB, "dport": 443, **kw})

    out = ranking([s])

    assert puntajes(out).get(0, 0) == suma


@pytest.mark.parametrize("kw,suma", [
    (dict(src=PUB, dst=SRV, dport=3389), 15),                # externo -> interno
    (dict(src=SRV, dst=PUB, sport=22, dport=50000), 15),     # captura empezada a mitad: habló el servidor
    (dict(src=CLI, dst=PUB, dport=22), 0),                   # saliente
    (dict(src=CLI, dst=SRV, dport=22), 0),                   # entre internos
    (dict(src=PUB, dst=SRV, dport=443), 0),                  # no es acceso remoto
    (dict(src=PUB, dst=SRV, dport=22, protocol="UDP"), 0),
    (dict(src=SRV, dst=PUB, sport=5900, dport=443), 0),      # 5900 efímero: el servidor es el 443
])
def test_acceso_remoto_desde_externo(kw, suma):
    out = ranking([sesion(**kw)])

    assert puntajes(out).get(0, 0) == suma


def test_orden_por_puntaje_y_empate_por_id_con_limite():
    ss = [sesion(src=PUB, dport=22, sport=40000 + i) for i in range(4)]

    out = ranking(ss, ioc={2: ["ip:x"]}, limit=3)

    assert [(i["session_id"], i["score"]) for i in out["items"]] == [(2, 55), (0, 15), (1, 15)]
    assert (out["scored"], out["truncated"]) == (4, True)


def test_analisis_parcial_marca_truncated():
    out = ranking([], truncated=True)

    assert out["truncated"] is True


@pytest.mark.parametrize("sport", [3389, 5985, 5900])
def test_acceso_remoto_con_syn_desde_adentro_y_puerto_de_origen_de_administracion_no_suma(sport):
    s = sesion(src=SRV, dst=PUB, sport=sport, dport=50000)
    s.syn_packets = 1  # abrió el equipo interno: no es un acceso desde afuera

    out = ranking([s])

    assert puntajes(out) == {}
