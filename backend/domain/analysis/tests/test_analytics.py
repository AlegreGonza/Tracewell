"""Tests de backend/domain/analysis/analytics.py: agregados de la pantalla de análisis de datos."""
import json
from dataclasses import asdict
from pathlib import Path
from types import SimpleNamespace

import dpkt
import pytest

from backend.domain.analysis.analytics import build_analytics
from backend.domain.analysis.analyzer import analyze
from backend.domain.analysis.names import NameBook
from backend.domain.export.json_export import session_to_dict
from backend.domain.rules.engine import Alert
from backend.domain.rules.tests.test_engine import dns_pkt, udp
from backend.domain.rules.tests.test_extra_detectors import udp6
from backend.domain.sessions.grouper import GroupingResult, Session, group_packets

ROOT = Path(__file__).resolve().parents[4]
LOCAL, LOCAL2 = "10.0.0.1", "192.168.1.7"
PUB, PUB2 = "45.33.32.156", "8.8.8.8"
LOCAL6, PUB6 = "fd00::1", "2606:4700::1111"
T0 = 1000.0
SIN_DATOS = {"start": None, "bin_seconds": 0.0}


def sesion(src=LOCAL, dst=PUB, dport=443, protocol="TCP", total=100, first=T0, duration=0.0, sport=40000):
    return Session(protocol, src, sport, dst, dport, packets=1, bytes=total, first_ts=first, last_ts=first + duration)


def alerta(ts, severity="high"):
    return Alert("r", "n", severity, "T1", "n", "t", "d", LOCAL, PUB, ts, {})


def analisis(sessions=(), alerts=(), names=None, **result):
    grouping = GroupingResult(sessions=list(sessions), **result)
    return SimpleNamespace(result=grouping, alerts=list(alerts), names=names or NameBook())


def pcap(tmp_path, packets):
    path = tmp_path / "analytics.pcap"
    with open(path, "wb") as f:
        writer = dpkt.pcap.Writer(f)
        for p in packets:
            writer.writepkt(p.data, ts=p.ts)
    return analyze(path, [])


def ida_y_vuelta(local, remoto, make=udp):
    """Dos de ida (con 10 y 20 B de datos) y una vuelta (300 B)."""
    return [
        make(T0, src=local, dst=remoto, sport=40000, dport=443, payload=b"a" * 10),
        make(T0 + 1, src=remoto, dst=local, sport=443, dport=40000, payload=b"b" * 300),
        make(T0 + 2, src=local, dst=remoto, sport=40000, dport=443, payload=b"a" * 20),
    ]


# ------------------------------------------------------------------ vacío y generales

def test_analytics_sin_sesiones_devuelve_todo_vacio_con_tramos_fijos():
    r = build_analytics(analisis())

    assert r == {
        "sessions_total": 0, "truncated": False, "destinations": [], "ports": [],
        "heatmap": {**SIN_DATOS, "bins": 0, "hosts": []},
        "durations": [{"label": x, "count": 0} for x in ("< 1 s", "1–10 s", "10–60 s", "1–10 min", "> 10 min")],
        "sizes": [{"label": x, "count": 0} for x in
                  ("< 1 KB", "1–10 KB", "10–100 KB", "100 KB–1 MB", "1–10 MB", "> 10 MB")],
        "dns_domains": [], "alerts": {**SIN_DATOS, "items": []},
    }


@pytest.mark.parametrize("tope_sesiones, dns_descartados, esperado", [(False, 0, False), (True, 0, True), (False, 1, True)])
def test_analytics_truncated_si_algo_se_recorto(tope_sesiones, dns_descartados, esperado):
    names = NameBook()
    names.dns_log.dropped = dns_descartados

    r = build_analytics(analisis([sesion()], names=names, truncated=tope_sesiones))

    assert (r["truncated"], r["sessions_total"]) == (esperado, 1)


# ------------------------------------------------------------------ destinos y sentidos

@pytest.mark.parametrize("local, remoto, make, largo", [
    (LOCAL, PUB, udp, 42),
    (LOCAL6, PUB6, lambda ts, **kw: udp6(ts, **kw), 62),
])
def test_destinos_bytes_por_sentido_con_sesion_saliente(tmp_path, local, remoto, make, largo):
    a = pcap(tmp_path, ida_y_vuelta(local, remoto, make))

    r = build_analytics(a)

    assert r["destinations"] == [{"ip": remoto, "sent": 2 * largo + 30, "received": largo + 300, "sessions": 1}]


def test_destinos_sesion_iniciada_desde_afuera_invierte_los_sentidos(tmp_path):
    entrante = [
        udp(T0, src=PUB, dst=LOCAL, sport=443, dport=40000, payload=b"b" * 300),
        udp(T0 + 1, src=LOCAL, dst=PUB, sport=40000, dport=443, payload=b"a" * 10),
    ]

    r = build_analytics(pcap(tmp_path, entrante))

    assert r["destinations"] == [{"ip": PUB, "sent": 52, "received": 342, "sessions": 1}]


def test_destinos_solo_sesiones_con_exactamente_un_extremo_externo():
    sessions = [sesion(LOCAL, LOCAL2), sesion(PUB, PUB2), sesion(LOCAL, "224.0.0.251"), sesion(LOCAL, "100.64.0.1")]

    r = build_analytics(analisis(sessions))

    assert r["destinations"] == []


def test_destinos_maximo_15_ordenados_por_bytes_totales():
    sessions = [sesion(dst=f"45.33.32.{i}", total=i * 10) for i in range(1, 21)]
    sessions.append(sesion(dst="45.33.32.1", total=5000, sport=1))

    found = build_analytics(analisis(sessions))["destinations"]

    assert [d["ip"] for d in found] == ["45.33.32.1"] + [f"45.33.32.{i}" for i in range(20, 6, -1)]
    assert (found[0]["sessions"], found[0]["sent"] + found[0]["received"]) == (2, 5010)


def test_los_bytes_por_sentido_no_cambian_la_sesion_ni_sus_salidas():
    a, b = group_packets(ida_y_vuelta(LOCAL, PUB)).sessions[0], group_packets(ida_y_vuelta(LOCAL, PUB)).sessions[0]
    b.src_bytes = 0

    assert a == b and "src_bytes" not in repr(a)
    assert "src_bytes" not in session_to_dict(0, a)
    assert a.src_bytes == 114 and asdict(a)["bytes"] == 456


# ------------------------------------------------------------------ puertos

def test_puertos_agrupan_por_protocolo_y_puerto_de_destino():
    sessions = [
        sesion(dport=443, total=10), sesion(dport=443, total=20), sesion(dport=443, total=5, protocol="UDP"),
        sesion(dport=4444, total=7), sesion(dport=None, protocol="ICMP"),
    ]

    r = build_analytics(analisis(sessions))

    assert r["ports"] == [
        {"protocol": "TCP", "port": 443, "sessions": 2, "bytes": 30, "service": "HTTPS"},
        {"protocol": "TCP", "port": 4444, "sessions": 1, "bytes": 7, "service": None},
        {"protocol": "UDP", "port": 443, "sessions": 1, "bytes": 5, "service": "HTTPS"},
    ]


def test_puertos_maximo_15_por_sesiones():
    sessions = [sesion(dport=port) for port in range(1000, 1020)] + [sesion(dport=1019)]

    found = build_analytics(analisis(sessions))["ports"]

    assert len(found) == 15 and (found[0]["port"], found[0]["sessions"]) == (1019, 2)


# ------------------------------------------------------------------ mapa de calor

def test_heatmap_cuenta_inicios_por_tramo_en_ambos_extremos():
    sessions = [
        sesion(LOCAL, LOCAL2, first=T0), sesion(LOCAL, PUB, first=T0 + 1), sesion(PUB, LOCAL, first=T0 + 10),
        sesion(PUB, PUB2, first=T0 + 5),
    ]

    heatmap = build_analytics(analisis(sessions))["heatmap"]

    assert (heatmap["start"], heatmap["bin_seconds"], heatmap["bins"]) == (T0, 1.0, 11)
    assert heatmap["hosts"] == [
        {"ip": LOCAL, "values": [1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1]},
        {"ip": LOCAL2, "values": [1] + [0] * 10},
    ]


def test_heatmap_captura_larga_usa_48_tramos_y_el_ultimo_incluye_el_final():
    sessions = [sesion(first=T0 + t) for t in (0, 19.9, 20, 959, 960)]

    heatmap = build_analytics(analisis(sessions))["heatmap"]

    assert (heatmap["bin_seconds"], heatmap["bins"]) == (20.0, 48)
    values = heatmap["hosts"][0]["values"]
    assert (len(values), values[0], values[1], values[47], sum(values)) == (48, 2, 1, 2, 5)


def test_heatmap_un_solo_instante_un_tramo():
    heatmap = build_analytics(analisis([sesion()]))["heatmap"]

    assert heatmap == {"start": T0, "bin_seconds": 1.0, "bins": 1, "hosts": [{"ip": LOCAL, "values": [1]}]}


def test_heatmap_excluye_globales_y_multicast_y_cuenta_ipv6_local():
    sessions = [sesion(LOCAL6, "ff02::fb"), sesion(PUB6, "224.0.0.251"), sesion("fe80::2", PUB6)]

    hosts = build_analytics(analisis(sessions))["heatmap"]["hosts"]

    assert [h["ip"] for h in hosts] == [LOCAL6, "fe80::2"]


def test_heatmap_maximo_12_equipos_los_de_mas_sesiones():
    sessions = [sesion(src=f"10.0.1.{i}") for i in range(1, 16)] + [sesion(src="10.0.1.15")]

    hosts = build_analytics(analisis(sessions))["heatmap"]["hosts"]

    assert len(hosts) == 12 and hosts[0] == {"ip": "10.0.1.15", "values": [2]}


def test_heatmap_sin_equipos_locales_vacio():
    heatmap = build_analytics(analisis([sesion(PUB, PUB2)]))["heatmap"]

    assert heatmap == {**SIN_DATOS, "bins": 0, "hosts": []}


# ------------------------------------------------------------------ duraciones y tamaños

def test_duraciones_en_sus_tramos_con_los_bordes_hacia_arriba():
    sessions = [sesion(duration=d) for d in (-2, 0, 0.999, 1, 10, 59.9, 60, 599, 600, 9000)]

    found = build_analytics(analisis(sessions))["durations"]

    assert [x["count"] for x in found] == [3, 1, 2, 2, 2]


def test_tamanos_en_sus_tramos_con_kb_de_1024():
    k, m = 1024, 1024 * 1024
    sessions = [sesion(total=n) for n in (0, k - 1, k, 10 * k, 100 * k, m - 1, m, 10 * m, 99 * m)]

    found = build_analytics(analisis(sessions))["sizes"]

    assert [x["count"] for x in found] == [2, 1, 1, 2, 1, 2]


# ------------------------------------------------------------------ DNS

def test_dns_suma_consultas_por_nombre_y_omite_las_que_no_tienen(tmp_path):
    packets = [dns_pkt(T0 + i, "a.example.com") for i in range(3)] + [dns_pkt(T0 + 5, "solo-resp.test", qr=True)]
    packets.append(dns_pkt(T0 + 6, "b.example.com"))
    a = pcap(tmp_path, packets)
    aaaa = bytes(dpkt.dns.DNS(id=2, qd=[dpkt.dns.DNS.Q(name="a.example.com", type=28)]))
    a.names.dns_log.add(T0 + 7, LOCAL, PUB2, aaaa)

    r = build_analytics(a)

    assert r["dns_domains"] == [{"name": "a.example.com", "queries": 4}, {"name": "b.example.com", "queries": 1}]


def test_dns_maximo_15_nombres(tmp_path):
    a = pcap(tmp_path, [dns_pkt(T0 + i, f"n{i:02}.test") for i in range(20)])

    assert len(build_analytics(a)["dns_domains"]) == 15


# ------------------------------------------------------------------ alertas en el tiempo

def test_alertas_incluyen_los_tramos_vacios_y_todas_las_severidades():
    cero = {"low": 0, "medium": 0, "high": 0, "critical": 0}
    alerts = [alerta(T0 + 3, "low"), alerta(T0), alerta(T0, "critical"), alerta(T0)]

    found = build_analytics(analisis(alerts=alerts))["alerts"]

    assert (found["start"], found["bin_seconds"]) == (T0, 1.0)
    assert found["items"] == [
        {"t": T0, "counts": {**cero, "high": 2, "critical": 1}},
        {"t": T0 + 1, "counts": cero},
        {"t": T0 + 2, "counts": cero},
        {"t": T0 + 3, "counts": {**cero, "low": 1}},
    ]


def test_alertas_maximo_48_tramos():
    found = build_analytics(analisis(alerts=[alerta(T0), alerta(T0 + 86400)]))["alerts"]

    assert len(found["items"]) == 48 and found["bin_seconds"] == 1800.0
    assert found["items"][-1]["counts"]["high"] == 1


@pytest.mark.parametrize("roto", [float("nan"), float("inf"), float("-inf")])
def test_instantes_no_finitos_no_rompen_ni_salen_en_el_json(roto):
    a = analisis([sesion(first=roto), sesion(first=T0)], alerts=[alerta(roto), alerta(T0)])

    r = build_analytics(a)

    json.dumps(r, allow_nan=False)
    assert r["heatmap"]["start"] == r["alerts"]["start"] == T0
    assert sum(r["heatmap"]["hosts"][0]["values"]) == 1
    assert sum(x["count"] for x in r["durations"]) == 1  # la rota no tiene duración finita


def test_analytics_de_la_demo_es_coherente():
    a = analyze(ROOT / "samples" / "demo.pcap", [])

    r = build_analytics(a)

    json.dumps(r, allow_nan=False)
    assert r["sessions_total"] == len(a.result.sessions) == sum(x["count"] for x in r["sizes"])
    assert all(len(h["values"]) == r["heatmap"]["bins"] for h in r["heatmap"]["hosts"])
    assert all(0 <= s.src_bytes <= s.bytes for s in a.result.sessions)
