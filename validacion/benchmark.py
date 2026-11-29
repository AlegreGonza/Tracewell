"""Benchmark repetible del análisis: tiempo, memoria pico y huella de la salida."""
from __future__ import annotations

import argparse
import cProfile
import hashlib
import heapq
import json
import pstats
import random
import statistics
import subprocess
import sys
import tempfile
import time
from dataclasses import fields, is_dataclass
from itertools import islice
from operator import itemgetter
from pathlib import Path
from typing import Iterator, List, Tuple

import psutil

RAIZ = Path(__file__).resolve().parent.parent
if str(RAIZ) not in sys.path:
    sys.path.insert(0, str(RAIZ))

from backend.domain.analysis.analyzer import analyze  # noqa: E402
from backend.domain.analysis.dns_log import DnsLog  # noqa: E402
from backend.domain.rules.engine import load_rules  # noqa: E402
from samples.generate_demo import dns_answer, dns_query, tcp, udp  # noqa: E402
from validacion.generar_corpus import ACK, CASOS, PSH, SEMILLA, SYN, T0, WEB, construir_paquetes, escribir_pcap  # noqa: E402

# Paquetes por flujo: con 300.000 paquetes son 500 y 50.000 flujos de fondo.
ESCENARIOS = {"pocos_flujos": 600, "muchos_flujos": 6}
# Casos chicos del corpus mezclados con el fondo para que las reglas tengan qué detectar.
ATAQUES = ("pos_ataque_combinado", "pos_dns_tunel", "pos_dns_dga", "pos_beaconing_tcp", "pos_syn_flood",
           "pos_barrido_vnc")
VENTANA = 200  # flujos abiertos a la vez
TAMANOS = (64, 200, 536, 900, 1300)
RELLENO = random.Random(SEMILLA).randbytes(max(TAMANOS))

Paquete = Tuple[float, bytes]


# ------------------------------------------------------------------ tráfico

def _datos(rng: random.Random) -> bytes:
    return RELLENO[:rng.choice(TAMANOS)]


def _conversacion(cli: str, srv: str, sport: int, dport: int, mensajes) -> Iterator[bytes]:
    """Saludo TCP y luego los mensajes (viene del cliente, datos) con números de secuencia."""
    yield tcp(cli, srv, sport, dport, SYN)
    yield tcp(srv, cli, dport, sport, SYN | ACK, ack=2)
    yield tcp(cli, srv, sport, dport, ACK, seq=2, ack=2)
    ida, vuelta = (cli, srv, sport, dport), (srv, cli, dport, sport)
    seq = {ida: 2, vuelta: 2}
    for del_cliente, datos in mensajes:
        este, otro = (ida, vuelta) if del_cliente else (vuelta, ida)
        yield tcp(*este, PSH | ACK if datos else ACK, datos, seq=seq[este], ack=seq[otro])
        seq[este] += len(datos)


def _msj_http(host: str, rng: random.Random):
    while True:
        yield True, (f"GET /r/{rng.randrange(10**6)} HTTP/1.1\r\nHost: {host}\r\n"
                     "User-Agent: Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0\r\nAccept: */*\r\n\r\n").encode()
        cuerpo = _datos(rng)
        yield False, b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n" % len(cuerpo) + cuerpo
        yield True, b""


def _vector(datos: bytes, largo: int = 2) -> bytes:
    return len(datos).to_bytes(largo, "big") + datos


def _registro(tipo: int, datos: bytes) -> bytes:
    return bytes([tipo, 3, 3]) + _vector(datos)


def _client_hello(host: str, rng: random.Random) -> bytes:
    sni = _vector(b"\x00" + _vector(host.encode()))
    extensiones = b"\x00\x00" + _vector(sni) + b"\x00\x2b" + _vector(b"\x02\x03\x04")
    cuerpo = (b"\x03\x03" + rng.randbytes(32) + b"\x00" + _vector(b"\x13\x01\x13\x02\xc0\x2f") + b"\x01\x00"
              + _vector(extensiones))
    return _registro(0x16, b"\x01" + _vector(cuerpo, 3))


def _msj_tls(host: str, rng: random.Random):
    yield True, _client_hello(host, rng)
    saludo = b"\x03\x03" + rng.randbytes(32) + b"\x00\x13\x01\x00\x00\x00"
    yield False, _registro(0x16, b"\x02" + _vector(saludo, 3))
    while True:
        yield True, _registro(0x17, _datos(rng))
        yield False, _registro(0x17, _datos(rng))
        yield True, b""


def _dns(cli: str, sport: int, host: str, rng: random.Random) -> Iterator[bytes]:
    while True:
        txid = rng.randrange(0x10000)
        yield udp(cli, "10.0.0.1", sport, 53, dns_query(host, txid))
        yield udp("10.0.0.1", cli, 53, sport, dns_answer(host, WEB, txid))


def _udp_datos(cli: str, srv: str, sport: int, rng: random.Random) -> Iterator[bytes]:
    while True:
        yield udp(cli, srv, sport, 3478, _datos(rng))
        yield udp(srv, cli, 3478, sport, _datos(rng))


def _flujo(i: int, rng: random.Random) -> Iterator[bytes]:
    """Flujo sin fin con 5-tupla propia: 30 % HTTP, 30 % TLS, 20 % DNS y 20 % UDP."""
    cli, sport = f"10.1.{i // 60000 % 256}.{2 + i % 50}", 1024 + i % 60000
    srv, host = f"93.184.{i % 4}.{1 + i % 40}", f"s{i % 40}.example.com"
    tipo = i % 10
    if tipo < 3:
        return _conversacion(cli, srv, sport, 80, _msj_http(host, rng))
    if tipo < 6:
        return _conversacion(cli, srv, sport, 443, _msj_tls(host, rng))
    if tipo < 8:
        return _dns(cli, sport, host, rng)
    return _udp_datos(cli, srv, sport, rng)


def _fondo(rng: random.Random, paquetes: int, flujos: int) -> Iterator[Paquete]:
    """Reparte `paquetes` entre `flujos` y los intercala dentro de una ventana (en streaming)."""
    base, resto = divmod(paquetes, flujos)
    nuevos = (islice(_flujo(i, rng), base + (i < resto)) for i in range(flujos))
    activos = list(islice(nuevos, VENTANA))
    ts = T0
    while activos:
        k = rng.randrange(len(activos))
        trama = next(activos[k], None)
        if trama is not None:
            ts += rng.uniform(0.0002, 0.002)
            yield ts, trama
            continue
        siguiente = next(nuevos, None)
        if siguiente is None:
            activos.pop(k)
        else:
            activos[k] = siguiente


def generar_trafico(paquetes: int, flujos: int, semilla: int = SEMILLA) -> Iterator[Paquete]:
    """Exactamente `paquetes` tramas en orden temporal; como mínimo 6 por flujo de fondo."""
    ataques = [construir_paquetes(c, semilla) for c in CASOS if c.id in ATAQUES]
    fondo = paquetes - sum(map(len, ataques))
    if fondo < 6:
        raise ValueError(f"hacen falta al menos {paquetes - fondo + 6} paquetes")
    fuente = _fondo(random.Random(semilla), fondo, max(1, min(flujos, fondo // 6)))
    return heapq.merge(fuente, *ataques, key=itemgetter(0))


# ------------------------------------------------------------------- huella

def _canonico(valor):
    """Forma JSON independiente del orden de diccionarios y conjuntos."""
    if is_dataclass(valor):
        return {f.name: _canonico(getattr(valor, f.name)) for f in fields(valor)}
    if isinstance(valor, DnsLog):
        return _canonico(vars(valor))
    if isinstance(valor, dict):
        return sorted(([_canonico(k), _canonico(v)] for k, v in valor.items()), key=repr)
    if isinstance(valor, (set, frozenset)):
        return sorted(map(_canonico, valor), key=repr)
    if isinstance(valor, (list, tuple)):
        return [_canonico(v) for v in valor]
    if valor is None or isinstance(valor, (str, int, float)):
        return valor
    raise TypeError(f"la huella no sabe serializar {type(valor).__name__}")


def huella(a) -> str:
    """SHA-256 de la salida del análisis, sin la ruta, las reglas de entrada ni cachés."""
    salida = {"info": a.info, "result": a.result, "alerts": a.alerts, "names": a.names, "timeline": a.timeline}
    return hashlib.sha256(json.dumps(_canonico(salida)).encode()).hexdigest()


# ----------------------------------------------------------------- medición

def _pico_mb() -> float:
    """Pico de memoria residente de ESTE proceso desde que arrancó, en MB."""
    if sys.platform == "win32":
        info = psutil.Process().memory_info()
        return (getattr(info, "peak_rss", None) or info.peak_wset) / 2**20  # psutil 8 lo renombra
    # shortcut: solo Windows y Linux; VmHWM, porque ru_maxrss puede heredar el pico del padre
    estado = Path("/proc/self/status").read_text()
    return int(estado.split("VmHWM:")[1].split()[0]) / 1024


def _hijo(pcap: str, modo: str, accion: str) -> None:
    """Corre en un proceso limpio: mide (imprime JSON) o perfila un análisis."""
    reglas = load_rules(RAIZ / "rules") if modo == "con" else []
    if accion == "perfil":
        perfil = cProfile.Profile()
        perfil.runcall(analyze, pcap, reglas)
        pstats.Stats(perfil, stream=sys.stdout).sort_stats("cumulative").print_stats(25)
        return
    base = _pico_mb()
    inicio = time.perf_counter()
    a = analyze(pcap, reglas)
    segundos = time.perf_counter() - inicio
    pico = _pico_mb()  # antes de la huella, que también gasta memoria
    print(json.dumps({"segundos": segundos, "pico_mb": pico, "base_mb": base, "huella": huella(a),
                      "sesiones": len(a.result.sessions), "alertas": len(a.alerts)}))


def _modo(con_reglas: bool) -> str:
    return "con" if con_reglas else "sin"


def _lanzar(pcap: Path, con_reglas: bool, accion: str) -> str:
    orden = [sys.executable, __file__, "--hijo", str(pcap), _modo(con_reglas), accion]
    return subprocess.run(orden, check=True, stdout=subprocess.PIPE, text=True).stdout


def medir_en_hijo(pcap: Path, con_reglas: bool) -> dict:
    return json.loads(_lanzar(pcap, con_reglas, "medir"))


def _rango(valores: List[float], decimales: int) -> str:
    """Mediana (mínimo-máximo)."""
    return (f"{statistics.median(valores):.{decimales}f} "
            f"({min(valores):.{decimales}f}-{max(valores):.{decimales}f})")


def _fila(nombre: str, con_reglas: bool, paquetes: int, corridas: List[dict]) -> str:
    segundos = [c["segundos"] for c in corridas]
    ultima = corridas[-1]
    huellas = {c["huella"] for c in corridas}
    marca = ultima["huella"][:16] if len(huellas) == 1 else "INESTABLE"
    return (f"| {nombre} | {_modo(con_reglas)} | {_rango(segundos, 2)} "
            f"| {paquetes / statistics.median(segundos):.0f} | {_rango([c['pico_mb'] for c in corridas], 1)} "
            f"| {statistics.median(c['base_mb'] for c in corridas):.1f} | {ultima['sesiones']} "
            f"| {ultima['alertas']} | `{marca}` |")


def _escenario(carpeta: Path, nombre: str, args) -> bool:
    """Genera el pcap, lo mide con y sin reglas y lo borra. False si la huella varió."""
    pcap = carpeta / f"{nombre}.pcap"
    escribir_pcap(pcap, generar_trafico(args.paquetes, args.paquetes // ESCENARIOS[nombre]))
    print(f"\n{nombre}: {args.paquetes} paquetes, {pcap.stat().st_size / 2**20:.1f} MB\n")
    print("| Escenario | Reglas | Segundos: mediana (min-max) | Paq/s | Pico MB: mediana (min-max) "
          "| MB antes de analizar | Sesiones | Alertas | Huella |")
    print("|---|---|---:|---:|---:|---:|---:|---:|---|")
    estable = True
    for con_reglas in (True, False):
        corridas = [medir_en_hijo(pcap, con_reglas) for _ in range(args.corridas)]
        estable &= len({c["huella"] for c in corridas}) == 1
        print(_fila(nombre, con_reglas, args.paquetes, corridas), flush=True)
    for con_reglas in (True, False) if args.perfil else ():
        print(f"\nPerfil de {nombre}, reglas: {_modo(con_reglas)}")
        print(_lanzar(pcap, con_reglas, "perfil"), flush=True)
    pcap.unlink()
    return estable


def _positivo(texto: str) -> int:
    valor = int(texto)
    if valor < 1:
        raise argparse.ArgumentTypeError("debe ser 1 o más")
    return valor


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["--hijo"]:
        _hijo(*argv[1:])
        return 0
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--paquetes", type=_positivo, default=300_000)
    p.add_argument("--corridas", type=_positivo, default=3)
    p.add_argument("--escenario", choices=list(ESCENARIOS), help="por defecto, todos")
    p.add_argument("--perfil", action="store_true", help="agrega una corrida con cProfile (no cuenta en los tiempos)")
    args = p.parse_args(argv)
    with tempfile.TemporaryDirectory(prefix="tracewell-bench-") as tmp:
        nombres = [args.escenario] if args.escenario else ESCENARIOS
        estables = [_escenario(Path(tmp), n, args) for n in nombres]
    return 0 if all(estables) else 1


if __name__ == "__main__":
    sys.exit(main())
