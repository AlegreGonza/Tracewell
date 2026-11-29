"""Detectores adicionales."""
from __future__ import annotations

import ipaddress
import math
import statistics
from collections import deque
from typing import Deque, Dict, List, Tuple, Type

from backend.domain.analysis.owners import is_documentation
from backend.domain.rules import engine as _engine
from backend.domain.rules.engine import (
    TCP_ACK, TCP_SYN, Decoded, Detector, DnsSuspiciousDetector, _int_range, _LRU, _num_range, _port_list,
    is_pure_syn, wants_syn_or_udp, wants_tcp_data, wants_tcp_syn, wants_udp_data,
)

# Puertos de servicios que hablan a intervalos regulares de forma normal
_REGULAR_PORTS = [53, 123, 5353, 137, 138, 1900, 67, 68]
# Resolvedores públicos conocidos: consultar DNS directamente a ellos no es raro.
_PUBLIC_RESOLVERS = [
    "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220",
    "2606:4700:4700::1111", "2606:4700:4700::1001", "2001:4860:4860::8888", "2001:4860:4860::8844",
]
_MAX_TRACKED_EVENTS = 200


def _push_recent(seen: _LRU, key, item, maxlen: int) -> Deque:
    """Agrega `item` a la ventana deslizante de `key` (últimos `maxlen`) y refresca su recencia."""
    recent = seen.get(key) or deque(maxlen=maxlen)
    recent.append(item)
    seen[key] = recent
    return recent


def _ports_or_empty(v):
    """Lista de puertos que puede estar vacía (`_port_list` exige al menos uno)."""
    if isinstance(v, list) and not v:
        return []
    return _port_list(v)


def _bool(v):
    if not isinstance(v, bool):
        raise ValueError(f"debe ser true o false, recibí {v!r}")
    return v


def _ip_list(v):
    """Lista (puede ser vacía) de direcciones IP; se normalizan."""
    if not isinstance(v, list):
        raise ValueError(f"debe ser una lista de direcciones IP, recibí {v!r}")
    out = []
    for item in v:
        try:
            out.append(ipaddress.ip_address(str(item)).compressed)
        except ValueError:
            raise ValueError(f"no es una dirección IP: {item!r}") from None
    return out


def _is_external(ip_text: str) -> bool:
    """True si la IP es pública o de documentación (no privada, loopback, link-local ni multicast)."""
    try:
        ip = ipaddress.ip_address(ip_text)
    except ValueError:
        return False
    # is_global es verdadero para algunos rangos multicast
    return (ip.is_global or is_documentation(ip)) and not ip.is_multicast


# ------------------------------------------------------------------ beaconing

class BeaconingDetector(Detector):
    """Conexiones (o datagramas) hacia un mismo destino a intervalos regulares."""

    wants = staticmethod(wants_syn_or_udp)

    PARAMS = {
        "min_events": (_int_range(4, 1000), 10),
        "min_interval_seconds": (_num_range(0.1), 5.0),
        "max_jitter": (_num_range(0.0, 1.0), 0.20),  # MAD / mediana de los intervalos
        "ignore_ports": (_ports_or_empty, _REGULAR_PORTS),
        # Más pares (origen, destino) con el mismo ritmo en un puerto = protocolo, no un beacon (0 = apagado).
        "max_pairs_per_port": (_int_range(0, 1000), 3),
    }

    def __init__(self, rule):
        super().__init__(rule)
        self._times = _LRU()  # (proto, origen, destino, puerto) -> instantes
        self._alerted = _LRU()
        self._rhythmic = _LRU()  # (proto, puerto) -> pares que ya muestran un ritmo regular

    def is_event(self, d: Decoded) -> bool:
        """SYN puro o datagrama UDP hacia un puerto que no se ignora."""
        return (is_pure_syn(d) or d.proto == 17) and d.dport not in self.p["ignore_ports"]

    def record(self, key, ts: float) -> List[float]:
        """Suma el instante a la ventana de `key` y la devuelve."""
        times = self._times.get(key) or []
        times.append(ts)
        del times[:-_MAX_TRACKED_EVENTS]
        self._times[key] = times  # refresca la recencia
        return times

    def _note_rhythm(self, d: Decoded, pair) -> None:
        pairs = self._rhythmic.get((d.proto, d.dport)) or set()
        if len(pairs) < 1000:  # tope por puerto
            pairs.add(pair)
        self._rhythmic[(d.proto, d.dport)] = pairs

    def _is_protocol(self, d: Decoded) -> bool:
        """Muchos pares con el mismo ritmo en un puerto: latidos de un protocolo (juegos, VPN, keepalive)."""
        limit = self.p.get("max_pairs_per_port", 0)
        return bool(limit) and len(self._rhythmic.get((d.proto, d.dport), ())) > limit

    @staticmethod
    def median_mad(times: List[float], floor: float = -math.inf) -> Tuple[float, float]:
        """(intervalo mediano, MAD); si la mediana no llega a `floor`, MAD infinita sin calcularla."""
        gaps = [b - a for a, b in zip(times, times[1:])]
        median = statistics.median(gaps)
        if median < floor:
            return median, math.inf
        return median, statistics.median(abs(g - median) for g in gaps)

    @staticmethod
    def jitter(median: float, mad: float) -> float:
        """MAD / mediana; infinito si la mediana no es positiva."""
        return mad / median if median > 0 else float("inf")

    def is_regular(self, median: float, jitter: float) -> bool:
        """True si el ritmo cumple los umbrales de la regla."""
        return median >= self.p["min_interval_seconds"] and jitter <= self.p["max_jitter"]

    def _regularity(self, times: List[float]) -> Tuple[float, float]:
        """(intervalo mediano, MAD / mediana); la mediana tolera intervalos atípicos."""
        median, mad = self.median_mad(times, self.p["min_interval_seconds"])  # por debajo no es regular
        return median, self.jitter(median, mad)

    def feed(self, d):
        if not self.is_event(d):
            return []
        key = (d.proto, d.src, d.dst, d.dport)
        if key in self._alerted:
            return []
        times = self.record(key, d.ts)
        minimum = self.p["min_events"]
        if len(times) < minimum // 2:
            return []
        median, jitter = self._regularity(times)
        regular = self.is_regular(median, jitter)
        if regular and len(times) <= minimum:
            self._note_rhythm(d, key)  # candidatos: así el primero que llega ya ve a los demás
        if len(times) < minimum or not regular:
            return []
        self._alerted[key] = True
        if self._is_protocol(d):
            return []
        mean = (times[-1] - times[0]) / (len(times) - 1)
        return [self._alert(d, {
            "events": len(times), "mean_interval_seconds": round(mean, 2), "jitter": round(jitter, 3),
            "destination_port": d.dport, "protocol": "TCP" if d.proto == 6 else "UDP",
        }, ts=times[0])]


# ------------------------------------------------------------- inundación SYN

class SynFloodDetector(Detector):
    """Muchísimos SYN hacia un mismo destino y puerto en muy poco tiempo (denegación de servicio)."""

    wants = staticmethod(wants_tcp_syn)

    PARAMS = {
        "min_syns": (_int_range(10, 1_000_000), 200),
        "window_seconds": (_num_range(0.001), 10.0),
        # Ritmo mínimo (SYN por segundo): una ráfaga lenta de un origen no es una inundación (0 = sin mínimo).
        "min_pps": (_num_range(0.0), 50.0),
    }

    def __init__(self, rule):
        super().__init__(rule)
        self._seen = _LRU()  # (destino, puerto) -> últimos SYN (instante, origen)
        self._alerted = _LRU()

    def feed(self, d):
        if not is_pure_syn(d):
            return []
        key = (d.dst, d.dport)
        if key in self._alerted:
            return []
        recent = _push_recent(self._seen, key, (d.ts, d.src), self.p["min_syns"])
        if len(recent) < self.p["min_syns"]:
            return []
        span = recent[-1][0] - recent[0][0]
        if span > self.p["window_seconds"]:
            return []  # los SYN más recientes no caben en la ventana
        if len(recent) / max(span, 0.001) < self.p.get("min_pps", 0):
            return []  # demasiado lento para ser una inundación; puede alcanzar el ritmo más adelante
        self._alerted[key] = True
        return [self._alert(d, {
            "syn_packets": len(recent), "distinct_sources": len({src for _, src in recent}),
            "window_seconds": round(span, 3), "destination_port": d.dport,
        }, ts=recent[0][0])]


# --------------------------------------------------------- puertos sospechosos

class SuspiciousPortsDetector(Detector):
    """Intentos de conexión a puertos que usan herramientas de ataque o puertas traseras conocidas."""

    wants = staticmethod(wants_tcp_syn)

    PARAMS = {
        "ports": (_port_list, [4444, 31337, 1337, 12345, 54321]),
        # Un origen público toca el puerto en muchos destinos = barrido de internet: una sola alerta
        # al llegar a este número de destinos. Un origen interno alerta al primer SYN.
        "min_hosts": (_int_range(1, 1000), 3),
    }

    def __init__(self, rule):
        super().__init__(rule)
        self._alerted = _LRU()
        self._hosts = _LRU()  # (origen público, puerto) -> destinos distintos vistos

    def _external_hit(self, d: Decoded):
        """Evidencia al llegar a `min_hosts` destinos distintos; antes solo cuenta (None)."""
        key = (d.src, d.dport)
        hosts = self._hosts.get(key) or {}
        hosts.setdefault(d.dst, d.ts)
        self._hosts[key] = hosts
        if len(hosts) < self.p["min_hosts"]:
            return None
        self._hosts.pop(key, None)
        self._alerted[key] = True
        return {"port": d.dport, "source_port": d.sport, "distinct_hosts": len(hosts),
                "first_destination": next(iter(hosts))}

    def feed(self, d):
        # Solo el SYN que inicia la conexión
        if not is_pure_syn(d) or d.dport not in self.p["ports"]:
            return []
        external = _is_external(d.src)
        key = (d.src, d.dport) if external else (d.src, d.dst, d.dport)
        if key in self._alerted:
            return []
        if external:
            evidence = self._external_hit(d)
        else:
            self._alerted[key] = True
            evidence = {"port": d.dport, "source_port": d.sport}
        return [self._alert(d, evidence)] if evidence else []


# ------------------------------------------------------------ barrido de red

class HostSweepDetector(Detector):
    """Una IP prueba el mismo puerto en muchos equipos distintos sin que respondan (barrido de red)."""

    wants = staticmethod(wants_tcp_syn)

    PARAMS = {
        "min_hosts": (_int_range(3, 100_000), 20),
        "window_seconds": (_num_range(0.001), 60.0),
    }

    def __init__(self, rule):
        super().__init__(rule)
        self._seen = _LRU()  # (origen, puerto) -> {destino: instante} de los SYN sin respuesta
        self._alerted = _LRU()

    def _note_answer(self, d: Decoded) -> None:
        """Un SYN+ACK marca ese destino como servicio real: no cuenta para el barrido."""
        if d.proto != 6 or d.flags & (TCP_SYN | TCP_ACK) != TCP_SYN | TCP_ACK:
            return
        hosts = self._seen.get((d.dst, d.sport))
        if hosts:
            hosts.pop(d.src, None)

    def feed(self, d):
        if not is_pure_syn(d):
            self._note_answer(d)
            return []
        key = (d.src, d.dport)
        if key in self._alerted:
            return []
        hosts = self._seen.get(key) or {}
        hosts[d.dst] = d.ts
        self._seen[key] = hosts
        minimum = self.p["min_hosts"]
        if len(hosts) < minimum:
            return []
        for host in [h for h, t in hosts.items() if d.ts - t > self.p["window_seconds"]]:
            del hosts[host]
        if len(hosts) < minimum:
            return []
        self._alerted[key] = True
        self._seen.pop(key, None)
        return [self._alert(d, {
            "distinct_hosts": len(hosts), "sample_hosts": sorted(hosts)[:10],
            "destination_port": d.dport, "window_seconds": self.p["window_seconds"], "threshold": minimum,
        }, ts=min(hosts.values()))]


# ------------------------------------------------------ DNS a resolvedor raro

class DnsUnusualResolverDetector(Detector):
    """Consultas DNS enviadas directo a un servidor público que no está en la lista de conocidos."""

    wants = staticmethod(wants_udp_data)

    PARAMS = {"allowed_resolvers": (_ip_list, _PUBLIC_RESOLVERS)}

    def __init__(self, rule):
        super().__init__(rule)
        self._allowed = frozenset(self.p["allowed_resolvers"])
        self._alerted = _LRU()

    def feed(self, d):
        if d.proto != 17 or d.dport != 53 or not d.payload or not _is_external(d.dst):
            return []
        if ipaddress.ip_address(d.dst).compressed in self._allowed:
            return []
        dns = DnsSuspiciousDetector._parse_query(d.payload)
        key = (d.src, d.dst)
        if dns is None or not dns.qd or key in self._alerted:
            return []
        self._alerted[key] = True
        return [self._alert(d, {"resolver": d.dst, "first_query": dns.qd[0].name.lower(), "qtype": dns.qd[0].type})]


# ------------------------------------------------------------- subidas grandes

class LargeUploadDetector(Detector):
    """Mucho más tráfico saliente que entrante hacia un mismo destino externo (posible exfiltración)."""

    @staticmethod
    def wants(proto: int, syn: bool, data: bool) -> bool:
        return data and proto in (6, 17)

    PARAMS = {
        "min_bytes": (_int_range(1_000, 10**12), 10_000_000),
        "min_ratio": (_num_range(1.0), 5.0),
        "external_only": (_bool, True),
    }

    def __init__(self, rule):
        super().__init__(rule)
        self._sent = _LRU()  # (origen, destino) -> bytes de datos enviados
        self._alerted = _LRU()

    def feed(self, d):
        size = len(d.payload)
        if not size or d.proto not in (6, 17):
            return []
        key = (d.src, d.dst)
        total = self._sent.get(key, 0) + size
        self._sent[key] = total
        if total < self.p["min_bytes"] or key in self._alerted:
            return []
        if self.p["external_only"] and not _is_external(d.dst):
            return []
        back = self._sent.get((d.dst, d.src), 0)
        if total < self.p["min_ratio"] * max(back, 1):
            return []
        self._alerted[key] = True
        return [self._alert(d, {
            "bytes_sent": total, "bytes_received": back, "ratio": round(total / max(back, 1), 1),
            "destination_port": d.dport,
        })]


# --------------------------------------------------------------- fuerza bruta

class BruteForceDetector(Detector):
    """Muchos intentos de conexión de una IP a SSH o RDP en poco tiempo."""

    @staticmethod
    def wants(proto: int, syn: bool, data: bool) -> bool:
        return syn or wants_tcp_data(proto, syn, data)  # los datos traen el saludo SSH

    PARAMS = {
        "min_attempts": (_int_range(3, 100_000), 10),
        "window_seconds": (_num_range(0.001), 60.0),
        "ports": (_port_list, [22, 3389]),
        # Segunda ventana, larga, contra la fuerza bruta lenta (0 = apagada).
        "long_window_seconds": (_num_range(0.0), 0.0),
        "long_attempts": (_int_range(3, 100_000), 10),
    }

    def __init__(self, rule):
        super().__init__(rule)
        self._seen = _LRU()  # (origen, destino, puerto) -> instantes de los últimos
        self._seen_long = _LRU()  # lo mismo, para la ventana larga
        self._alerted = _LRU()
        self._greetings = _LRU()  # (origen, puerto, destino, puerto) que enviaron saludo SSH
        self._ssh = _LRU()  # (ip, puerto) de conexiones con saludo en ambos sentidos

    def _note_ssh(self, d: Decoded) -> None:
        """Reconoce SSH por contenido: exige el saludo de los dos lados de la conexión."""
        if d.proto != 6 or d.payload[:4].upper() != b"SSH-":
            return
        self._greetings[(d.src, d.sport, d.dst, d.dport)] = True
        if (d.dst, d.dport, d.src, d.sport) in self._greetings:
            # Se anotan ambos extremos: al puerto efímero del cliente nadie le abre conexiones.
            self._ssh[(d.src, d.sport)] = True
            self._ssh[(d.dst, d.dport)] = True

    def _fired(self, seen: _LRU, key, d: Decoded, attempts: int, window: float):
        """(intentos, duración) si los últimos `attempts` caben en `window`; None si no."""
        recent = _push_recent(seen, key, d.ts, attempts)
        if len(recent) < attempts or recent[-1] - recent[0] > window:
            return None  # faltan intentos, o los más recientes no caben en la ventana
        return recent

    def feed(self, d):
        self._note_ssh(d)
        if not is_pure_syn(d):
            return []
        is_ssh = (d.dst, d.dport) in self._ssh
        if not is_ssh and d.dport not in self.p["ports"]:
            return []
        key = (d.src, d.dst, d.dport)
        if key in self._alerted:
            return []
        threshold = self.p["min_attempts"]
        recent = self._fired(self._seen, key, d, threshold, self.p["window_seconds"])
        long_window = self.p.get("long_window_seconds", 0)
        if recent is None and long_window:
            threshold = self.p.get("long_attempts", 10)
            recent = self._fired(self._seen_long, key, d, threshold, long_window)
        if recent is None:
            return []
        self._alerted[key] = True
        return [self._alert(d, {
            "service": "SSH" if is_ssh or d.dport == 22 else "RDP" if d.dport == 3389 else f"puerto {d.dport}",
            "destination_port": d.dport, "attempts": len(recent),
            "window_seconds": round(recent[-1] - recent[0], 3), "threshold": threshold,
        }, ts=recent[0])]


# ------------------------------------------------------ regla personalizada

_PROTOCOLS = {"any": None, "tcp": 6, "udp": 17}


def _protocol(v):
    if not isinstance(v, str) or v.lower() not in _PROTOCOLS:
        raise ValueError(f"debe ser uno de {sorted(_PROTOCOLS)}, recibí {v!r}")
    return v.lower()


def _ip_or_network(v):
    """IP o red CIDR (texto); vacío = cualquiera. Se devuelve normalizado."""
    if v in (None, ""):
        return ""
    try:
        return str(ipaddress.ip_network(str(v).strip(), strict=False))
    except ValueError:
        raise ValueError(f"no es una IP ni una red CIDR: {v!r}") from None


def _port_or_zero(v):
    """Puerto de destino 1..65535; 0 = cualquiera."""
    if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= 65535:
        raise ValueError(f"debe ser un entero entre 0 y 65535 (0 = cualquiera), recibí {v!r}")
    return v


def _in_network(ip_text: str, network: str) -> bool:
    try:
        return ipaddress.ip_address(ip_text) in ipaddress.ip_network(network)
    except ValueError:  # versión de IP distinta o texto raro
        return False


class ThresholdDetector(Detector):
    """Regla creada por el analista: N eventos que cumplen un filtro en una ventana de tiempo."""

    wants = staticmethod(wants_syn_or_udp)

    PARAMS = {
        "protocol": (_protocol, "any"),
        "src_ip": (_ip_or_network, ""),
        "dst_ip": (_ip_or_network, ""),
        "port": (_port_or_zero, 0),
        "min_events": (_int_range(2, 1_000_000), 20),
        "window_seconds": (_num_range(0.001), 60.0),
    }

    def __init__(self, rule):
        super().__init__(rule)
        self._seen = _LRU()
        self._alerted = _LRU()

    def _matches(self, d: Decoded) -> bool:
        p = self.p
        if d.proto not in (6, 17):  # ICMP es de otros detectores
            return False
        wanted = _PROTOCOLS[p["protocol"]]
        if wanted is not None and d.proto != wanted:
            return False
        if d.proto == 6 and not is_pure_syn(d):
            return False
        if p["port"] and d.dport != p["port"]:
            return False
        if p["src_ip"] and not _in_network(d.src, p["src_ip"]):
            return False
        return not (p["dst_ip"] and not _in_network(d.dst, p["dst_ip"]))

    def feed(self, d):
        if not self._matches(d):
            return []
        key = (d.src, d.dst)
        if key in self._alerted:
            return []
        recent = _push_recent(self._seen, key, d.ts, self.p["min_events"])
        if len(recent) < self.p["min_events"]:
            return []
        span = recent[-1] - recent[0]
        if span > self.p["window_seconds"]:
            return []
        self._alerted[key] = True
        return [self._alert(d, {
            "events": len(recent), "window_seconds": round(span, 3), "threshold": self.p["min_events"],
            "protocol": self.p["protocol"], "destination_port": d.dport,
        }, ts=recent[0])]


DETECTORS: Dict[str, Type[Detector]] = {
    "beaconing": BeaconingDetector,
    "syn_flood": SynFloodDetector,
    "suspicious_ports": SuspiciousPortsDetector,
    "host_sweep": HostSweepDetector,
    "dns_unusual_resolver": DnsUnusualResolverDetector,
    "large_upload": LargeUploadDetector,
    "brute_force": BruteForceDetector,
    "threshold": ThresholdDetector,
}

# Detectores de amenazas: van al final porque reusan los helpers de este módulo
from backend.domain.rules import threat_detectors as _threat  # noqa: E402

DETECTORS.update(getattr(_threat, "DETECTORS", {}))

# Si este módulo se importó ANTES que engine, engine ya terminó de cargarse
_engine.DETECTORS.update(DETECTORS)
