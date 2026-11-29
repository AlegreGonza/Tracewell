"""Tests de backend/domain/analysis/beacon.py: ritmo de las conversaciones de una alerta."""
import json
from pathlib import Path

import dpkt
import pytest

from backend.domain.analysis import beacon
from backend.domain.analysis.analyzer import analyze
from backend.domain.analysis.beacon import NoConversations, UnusableAlert, analyze_beacon
from backend.domain.rules.engine import Alert, load_rules
from backend.domain.rules.tests.test_engine import ACK, SYN, SYNACK, tcp, udp
from backend.domain.rules.tests.test_extra_detectors import udp6

ROOT = Path(__file__).resolve().parents[4]
A, B = "10.0.0.1", "45.33.32.156"
T0 = 1000.0


def regla():
    return load_rules(ROOT / "rules" / "beaconing.yaml")


def analisis(tmp_path, packets, rules=None):
    path = tmp_path / "beacon.pcap"
    with open(path, "wb") as f:
        writer = dpkt.pcap.Writer(f)
        for p in packets:
            writer.writepkt(p.data, ts=p.ts)
    return analyze(path, regla() if rules is None else rules)


def alerta(src=A, dst=B, port=8443, protocol="TCP", rule="beaconing"):
    evidence = {"destination_port": port, "protocol": protocol}
    return Alert(rule, "n", "medium", "T1071", "n", "Command and Control", "d", src, dst, T0, evidence)


def syns(offsets, dport=8443, src=A, dst=B, first_sport=40000):
    return [tcp(T0 + t, src=src, dst=dst, sport=first_sport + i, dport=dport, flags=SYN) for i, t in enumerate(offsets)]


def datagramas(offsets, dport=9999, src=A, dst=B, sport=40000):
    return [udp(T0 + t, src=src, dst=dst, sport=sport, dport=dport, payload=b"x") for t in offsets]


# ------------------------------------------------------------------ valores a mano

def test_beacon_pocos_datos_estadisticas_calculadas_a_mano(tmp_path):
    a = analisis(tmp_path, syns([0, 10, 22, 30, 41]))

    r = analyze_beacon(a, alerta())

    # intervalos 10, 12, 8, 11: mediana 10.5; desvíos .5, 1.5, 2.5, .5: MAD 1; promedio 41/4
    assert (r["src"], r["dst"], r["port"], r["protocol"]) == (A, B, 8443, "TCP")
    assert r["events"] == 5 and r["truncated"] is False
    assert r["times"] == [T0, T0 + 10, T0 + 22, T0 + 30, T0 + 41]
    assert r["intervals"] == [10.0, 12.0, 8.0, 11.0]
    assert (r["median"], r["mad"], r["mean"]) == (10.5, 1.0, 10.25)
    assert r["ratio"] == pytest.approx(1 / 10.5)
    assert r["regular"] is None and r["at_alert"] is None
    assert r["thresholds"] == {"min_events": 10, "min_interval_seconds": 5.0, "max_jitter": 0.2}
    assert r["session_ids"] == [0, 1, 2, 3, 4]
    assert r["wireshark_filter"] == f"ip.addr=={A} && ip.addr=={B} && tcp.port==8443"


def test_beacon_histograma_reparte_los_intervalos_en_tramos_iguales(tmp_path):
    a = analisis(tmp_path, syns([0, 10, 22, 30, 41]))

    histogram = analyze_beacon(a, alerta())["histogram"]

    assert histogram == [
        {"from": 8.0, "to": 9.0, "count": 1}, {"from": 9.0, "to": 10.0, "count": 0},
        {"from": 10.0, "to": 11.0, "count": 1}, {"from": 11.0, "to": 12.0, "count": 2},
    ]


def test_beacon_intervalos_iguales_un_solo_tramo(tmp_path):
    a = analisis(tmp_path, syns([0, 30, 60, 90]))

    r = analyze_beacon(a, alerta())

    assert r["histogram"] == [{"from": 30.0, "to": 30.0, "count": 3}]


def test_beacon_muchos_intervalos_distintos_maximo_20_tramos(tmp_path):
    a = analisis(tmp_path, syns([i * (i + 1) / 2 for i in range(60)]))  # intervalos 1..59

    histogram = analyze_beacon(a, alerta())["histogram"]

    assert len(histogram) == 20 and sum(h["count"] for h in histogram) == 59
    assert histogram[0]["from"] == 1.0 and histogram[-1]["to"] == 59.0


@pytest.mark.parametrize("offsets", [[], [0]])
def test_beacon_sin_intervalos_devuelve_nulos(tmp_path, offsets):
    relleno = [tcp(T0 + 100, src=A, dst=B, sport=1, dport=8443, flags=ACK)]  # sesión sin eventos
    a = analisis(tmp_path, syns(offsets) + relleno)

    r = analyze_beacon(a, alerta())

    assert r["events"] == len(offsets) and r["intervals"] == [] and r["histogram"] == []
    assert [r[k] for k in ("median", "mad", "ratio", "mean", "regular")] == [None] * 5


def test_beacon_mediana_cero_ratio_nulo_y_json_valido(tmp_path):
    a = analisis(tmp_path, syns([0] * 12))

    r = analyze_beacon(a, alerta())

    assert (r["median"], r["mad"], r["ratio"], r["regular"], r["at_alert"]) == (0.0, 0.0, None, False, None)
    json.dumps(r, allow_nan=False)


# ------------------------------------------------------------------ alerta y ritmo

def test_beacon_at_alert_son_los_valores_del_momento_de_la_alerta(tmp_path):
    a = analisis(tmp_path, syns([i * 10 for i in range(10)] + [190, 195]))

    r = analyze_beacon(a, a.alerts[0])

    assert r["at_alert"] == {"events": 10, "median": 10.0, "mad": 0.0, "ratio": 0.0}
    assert r["at_alert"]["events"] == a.alerts[0].evidence["events"]
    assert r["events"] == 12 and r["mean"] == pytest.approx(195 / 11)
    assert r["regular"] is True


def test_beacon_regular_se_refiere_a_todos_los_eventos(tmp_path):
    caos = [90 + sum([1, 70, 2, 200, 3, 300, 4, 90, 1, 500, 2, 400][:n]) for n in range(1, 13)]
    a = analisis(tmp_path, syns([i * 10 for i in range(10)] + caos))

    r = analyze_beacon(a, a.alerts[0])

    assert r["at_alert"]["events"] == 10 and r["regular"] is False


def test_beacon_at_alert_usa_la_ventana_de_200_eventos_del_detector(tmp_path):
    ruido = [sum(1 + (i * 37) % 101 for i in range(n)) for n in range(150)]  # irregular
    ritmo = [ruido[-1] + 600 * (i + 1) for i in range(150)]
    a = analisis(tmp_path, syns(ruido + ritmo))

    r = analyze_beacon(a, a.alerts[0])

    assert r["at_alert"]["events"] == a.alerts[0].evidence["events"] == 200
    assert round(r["at_alert"]["ratio"], 3) == a.alerts[0].evidence["jitter"]


def test_beacon_thresholds_salen_de_la_regla_de_la_alerta(tmp_path):
    path = tmp_path / "mia.yaml"
    text = (ROOT / "rules" / "beaconing.yaml").read_text(encoding="utf-8")
    path.write_text(text.replace("id: beaconing", "id: mia").replace("min_events: 10", "min_events: 4"), encoding="utf-8")
    a = analisis(tmp_path, syns([0, 10, 20, 30]), rules=load_rules(path))

    r = analyze_beacon(a, alerta(rule="mia"))

    assert r["thresholds"]["min_events"] == 4 and r["regular"] is True and r["at_alert"]["events"] == 4


# ------------------------------------------------------------------ qué es un evento

def test_beacon_tcp_ignora_sentido_contrario_synack_y_otros_destinos(tmp_path):
    ruido = [
        tcp(T0 + 1, src=B, dst=A, sport=8443, dport=40000, flags=SYNACK),
        tcp(T0 + 2, src=A, dst=B, sport=40000, dport=8443, flags=ACK),
        tcp(T0 + 3, src=B, dst=A, sport=5555, dport=8443, flags=SYN),
        tcp(T0 + 4, src=A, dst=B, sport=5556, dport=80, flags=SYN),
        udp(T0 + 5, src=A, dst=B, sport=5557, dport=8443, payload=b"x"),
    ]
    a = analisis(tmp_path, sorted(syns([0, 10]) + ruido, key=lambda p: p.ts))

    r = analyze_beacon(a, alerta())

    assert r["times"] == [T0, T0 + 10]


def test_beacon_udp_cuenta_datagramas_solo_de_ida(tmp_path):
    vuelta = [udp(T0 + t, src=B, dst=A, sport=9999, dport=40000, payload=b"y") for t in (1, 61)]
    a = analisis(tmp_path, sorted(datagramas([0, 60, 120]) + vuelta, key=lambda p: p.ts))

    r = analyze_beacon(a, alerta(port=9999, protocol="UDP"))

    assert r["times"] == [T0, T0 + 60, T0 + 120] and r["session_ids"] == [0]
    assert r["wireshark_filter"].endswith("udp.port==9999")


def test_beacon_sesion_iniciada_por_el_otro_extremo_cuenta_la_ida(tmp_path):
    primero = [udp(T0, src=B, dst=A, sport=9999, dport=40000, payload=b"y")]
    a = analisis(tmp_path, primero + datagramas([10, 20]))

    r = analyze_beacon(a, alerta(port=9999, protocol="UDP"))

    assert r["times"] == [T0 + 10, T0 + 20] and r["session_ids"] == [0]


def test_beacon_compara_las_ip_normalizadas(tmp_path):
    packets = [udp6(T0 + t, "2001:db8::1", "2001:db8::2", dport=9999) for t in (0, 10)]
    a = analisis(tmp_path, packets)
    larga = alerta("2001:0DB8:0000::0001", "2001:db8:0::2", 9999, "UDP")

    r = analyze_beacon(a, larga)

    assert (r["src"], r["dst"], r["events"]) == ("2001:db8::1", "2001:db8::2", 2)


# ------------------------------------------------------------------ topes

def test_beacon_mas_de_1000_eventos_recorta_y_avisa(tmp_path):
    a = analisis(tmp_path, datagramas(range(0, 10010, 10)))  # 1001 eventos

    r = analyze_beacon(a, alerta(port=9999, protocol="UDP"))

    assert r["truncated"] is True and r["events"] == len(r["times"]) == 1000
    assert len(r["intervals"]) == 999 and r["times"][-1] == T0 + 9990


def test_beacon_justo_1000_eventos_no_recorta(tmp_path):
    a = analisis(tmp_path, datagramas(range(0, 10000, 10)))

    r = analyze_beacon(a, alerta(port=9999, protocol="UDP"))

    assert r["truncated"] is False and r["events"] == 1000


def test_beacon_alerta_despues_del_tope_de_eventos_conserva_at_alert(tmp_path, monkeypatch):
    monkeypatch.setattr(beacon, "MAX_EVENTS", 5)
    a = analisis(tmp_path, syns([i * 10 for i in range(12)]))

    r = analyze_beacon(a, a.alerts[0])

    assert r["events"] == 5 and r["truncated"] is True and r["at_alert"]["events"] == 10


def test_beacon_mas_de_200_conversaciones_recorta_los_ids(tmp_path):
    a = analisis(tmp_path, syns([i * 10 for i in range(201)]))

    r = analyze_beacon(a, alerta())

    assert r["session_ids"] == list(range(200)) and r["truncated"] is True and r["events"] == 201


def test_beacon_tope_de_paquetes_deja_de_leer_y_avisa(tmp_path, monkeypatch):
    monkeypatch.setattr(beacon, "MAX_PACKETS", 3)
    a = analisis(tmp_path, syns([0, 10, 20, 30, 40]))

    r = analyze_beacon(a, alerta())

    assert r["events"] == 3 and r["truncated"] is True


# ------------------------------------------------------------------ errores

def test_beacon_sin_conversaciones_que_coincidan_falla(tmp_path):
    a = analisis(tmp_path, syns([0, 10]))

    with pytest.raises(NoConversations):
        analyze_beacon(a, alerta(port=1234))


@pytest.mark.parametrize("cambios", [
    {"port": None}, {"port": 0}, {"port": 65536}, {"port": True}, {"port": "8443"},
    {"protocol": None}, {"protocol": "ICMP"}, {"protocol": []}, {"src": "no-es-ip"}, {"dst": ""},
])
def test_beacon_alerta_con_datos_inservibles_falla(tmp_path, cambios):
    a = analisis(tmp_path, syns([0, 10]))

    with pytest.raises(UnusableAlert):
        analyze_beacon(a, alerta(**cambios))


@pytest.mark.parametrize("rule_id", ["port_scan", "no_cargada"])
def test_beacon_alerta_de_otra_regla_falla(tmp_path, rule_id):
    a = analisis(tmp_path, syns([0, 10]), rules=load_rules(ROOT / "rules"))

    with pytest.raises(UnusableAlert):
        analyze_beacon(a, alerta(rule=rule_id))


def test_beacon_con_el_tope_de_sesiones_alcanzado_avisa_truncated(tmp_path):
    a = analisis(tmp_path, syns([0, 10, 20]))
    a.result.truncated = True  # el tope real son 500.000 sesiones: pueden faltar eventos

    r = analyze_beacon(a, alerta())

    assert r["truncated"] is True and r["events"] == 3
