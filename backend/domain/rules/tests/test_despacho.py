"""Equivalencia: el despacho filtrado de `RuleRunner` da lo mismo que entregar todo a todos."""
import random
from dataclasses import asdict, replace

import pytest

from backend.domain.analysis.tests.test_tls import cert, cert_message, client_hello, d_name, server_hello
from backend.domain.analysis.tls import ja4, parse_client_hello
from backend.domain.pcap.reader import Packet
from backend.domain.rules.builder import RuleForm, build_rule, to_dict
from backend.domain.rules.engine import DETECTORS, Detector, RuleRunner, _decode, load_rules
from backend.domain.rules.tests.test_engine import REAL_RULES, dns_query, tcp, udp
from backend.domain.rules.tests.test_threat_detectors import icmp, icmp6, nx, random_names

IPS = ["10.0.0.1", "10.0.0.2", "10.0.0.3", "192.168.1.10", "45.33.32.156", "185.199.108.153"]
PORTS = [21, 22, 53, 80, 443, 445, 135, 3389, 4444, 8080, 40000, 40001, 2222]
# SYN, SYN+ACK, ACK, PSH+ACK, RST, FIN, SYN+PSH, nada
FLAGS = [0x02, 0x02, 0x12, 0x10, 0x18, 0x18, 0x04, 0x01, 0x0A, 0x00]

# Umbrales bajos para que el tráfico aleatorio haga saltar a todos los detectores.
UMBRALES = {
    "port_scan": {"min_ports": 3, "long_threshold": 4},
    "beaconing": {"min_events": 4, "min_interval_seconds": 0.1, "max_jitter": 1.0, "max_pairs_per_port": 0},
    "brute_force": {"min_attempts": 3, "long_attempts": 3},
    "syn_flood": {"min_syns": 10, "min_pps": 0.0, "window_seconds": 1000.0},
    "host_sweep": {"min_hosts": 3},
    "suspicious_ports": {"min_hosts": 2},
    "smb_rpc_lateral": {"min_hosts": 3},
    "large_upload": {"min_bytes": 1000, "min_ratio": 1.0},
    "dga_nxdomain": {"min_nxdomain": 3, "min_random_ratio": 0.0},
    "dns_suspicious": {"min_unique_subdomains": 3},
    "icmp_tunnel": {"min_large_packets": 2, "min_packets": 5},
    "user_agent": {"min_length": 6},
}


def reglas_a_probar():
    """Reglas incluidas (de fábrica y sensibles), del usuario y con exclusiones."""
    huella = ja4(parse_client_hello(client_hello()))
    sensibles = []
    for r in load_rules(REAL_RULES):
        extra = dict(UMBRALES.get(r.detector, {}))
        if r.detector == "ja4_blocklist":
            extra["fingerprints"] = [huella]
        sensibles.append(replace(r, id=r.id + "_s", params={**r.params, **extra}))
    por_host = [replace(r, id=r.id + "_h", params={**r.params, "allow_hosts": ["10.0.0.3/32"]}) for r in sensibles]
    por_puerto = [replace(r, id=r.id + "_p", params={**r.params, "allow_services": [22, 443]}) for r in sensibles]
    usuario = [
        build_rule(to_dict(RuleForm(name=f"usuario {p}", protocol=p, min_events=3, window_seconds=1000.0)))
        for p in ("any", "tcp", "udp")
    ]
    return load_rules(REAL_RULES) + sensibles + por_host + por_puerto + usuario


def cargas(rng):
    """Cargas útiles que miran los detectores, más basura."""
    der = cert(issuer=d_name(cn="x"), subject=d_name(cn="x"))
    hola = client_hello()
    return [
        b"", b"", b"", b"USER ana\r\n", b"PASS secreta\r\n", b"+OK pop\r\n", b"220 ftp\r\n", b"SSH-2.0-x\r\n",
        dns_query("a" * 50 + ".evil.com"), dns_query(f"s{rng.randrange(99)}.tunel.com"), dns_query("x.com", qr=True),
        b"GET / HTTP/1.1\r\nHost: h\r\nUser-Agent: sqlmap/1\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: h\r\nUser-Agent: curl/8\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: h\r\nUser-Agent: \r\n\r\n",
        hola, hola[:20], hola[20:], server_hello(), cert_message(der), server_hello() + cert_message(der),
        rng.randbytes(rng.randrange(1, 700)),
    ]


def paquete_aleatorio(ts, rng, datos):
    src, dst = rng.sample(IPS, 2)
    sport, dport = rng.choice(PORTS), rng.choice(PORTS)
    clase = rng.randrange(20)
    if clase < 11:
        return tcp(ts, src, dst, sport, dport, rng.choice(FLAGS), rng.choice(datos))
    if clase < 16:
        return udp(ts, src, dst, sport, dport, rng.choice(datos))
    if clase < 18:
        return nx(ts, rng.choice(random_names(30)), client=dst, resolver=src)
    size = rng.choice([0, 8, 300, 1200])
    if clase == 18:
        return icmp(ts, src, dst, size=size, kind=rng.choice([0, 3, 8]))
    return icmp6(ts, size=size, kind=rng.choice([128, 129, 135]))


def romper(pkt, rng):
    """Trunca la trama o le cambia unos bytes."""
    data = bytearray(pkt.data)
    if rng.random() < 0.5:
        data = data[: rng.randrange(len(data))]
    else:
        for _ in range(rng.randrange(1, 6)):
            data[rng.randrange(len(data))] = rng.randrange(256)
    return Packet(pkt.ts, bytes(data), pkt.origlen)


def trafico(semilla, n=6000):
    rng = random.Random(semilla)
    datos = cargas(rng)
    ts = 1_700_000_000.0
    for _ in range(n):
        ts += rng.uniform(0.0, 0.5)
        pkt = paquete_aleatorio(ts, rng, datos)
        yield romper(pkt, rng) if rng.random() < 0.1 else pkt


def todo_a_todos(reglas, decodificados):
    """Referencia sin atajos: cada detector recibe cada paquete que sus exclusiones dejan pasar."""
    detectores = [DETECTORS[r.detector](r) for r in reglas]
    alertas = [a for d in decodificados for det in detectores if not det.allow.allows(d) for a in det.feed(d)]
    return sorted(alertas, key=lambda a: a.first_ts)


@pytest.mark.parametrize("semilla", [1, 2, 3])
def test_despacho_trafico_aleatorio_y_roto_da_las_mismas_alertas_que_todo_a_todos(semilla):
    reglas = reglas_a_probar()
    decodificados = [d for d in map(_decode, trafico(semilla)) if d is not None]
    runner = RuleRunner(reglas)

    for d in decodificados:
        runner.feed(d)

    esperado = todo_a_todos(reglas, decodificados)
    # repr compara también el orden de las claves de la evidencia
    assert [repr(asdict(a)) for a in runner.alerts()] == [repr(asdict(a)) for a in esperado]
    sensibles = {r.detector for r in reglas}
    assert {r.detector for r in reglas if any(a.rule_id == r.id for a in esperado)} == sensibles


def test_despacho_detector_sin_filtro_propio_recibe_todos_los_paquetes(monkeypatch):
    vistos = []

    class Espia(Detector):
        def feed(self, d):
            vistos.append(d)
            return []

    monkeypatch.setitem(DETECTORS, "espia", Espia)
    regla = replace(load_rules(REAL_RULES)[0], detector="espia", params={})
    decodificados = [d for d in map(_decode, trafico(4, 300)) if d is not None]
    runner = RuleRunner([regla])

    for d in decodificados:
        runner.feed(d)

    assert vistos == decodificados
