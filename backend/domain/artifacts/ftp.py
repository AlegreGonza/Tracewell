"""FTP: sigue el canal de control (puerto 21) y le asocia el canal de datos."""
from __future__ import annotations

import ipaddress
import re
from collections import OrderedDict
from typing import Dict, Optional, Tuple

from backend.domain.artifacts import model
from backend.domain.artifacts.tcp import ACK, FIN, SYN, Segment, TcpStream, distance

CONTROL_PORT = 21
MAX_LINE = 4096
MAX_SIZE_DIGITS = 18
_FILE_COMMANDS = ("RETR", "STOR", "STOU", "APPE")
_LISTINGS = ("LIST", "NLST", "MLSD")
_REPLY = re.compile(r"^(\d{3})([ -])(.*)$")
_HOST_PORT = re.compile(r"(?<!\d)(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3}),(\d{1,3})(?!\d)")
_EPSV = re.compile(r"\(([!-~])\1\1(\d{1,5})\1\)")
_BYTES = re.compile(r"\((\d{1,18}) bytes\)")


def _six(text: str) -> Optional[Tuple[str, int]]:
    """(ip, puerto) de «h1,h2,h3,h4,p1,p2», como en PORT y en la respuesta 227."""
    found = _HOST_PORT.search(text)
    if found is None:
        return None
    n = [int(x) for x in found.groups()]
    return None if max(n) > 255 else (".".join(map(str, n[:4])), n[4] * 256 + n[5])


def _extended(arg: str) -> Optional[Tuple[str, int]]:
    """(ip, puerto) del argumento de EPRT: |familia|ip|puerto| (RFC 2428)."""
    parts = arg.split(arg[:1]) if arg else []
    if len(parts) != 5 or not (parts[3].isascii() and parts[3].isdigit() and len(parts[3]) <= 5):
        return None
    try:
        return ipaddress.ip_address(parts[2]).compressed, int(parts[3])
    except ValueError:
        return None


class _Side:
    """Lo que mandó un extremo por el canal de datos."""

    def __init__(self, budget: model.Budget):
        self.buf = model.SparseBuffer(budget)
        self.base: Optional[int] = None
        self.syn = False
        self.fin: Optional[int] = None  # offset donde cerró

    def add(self, seg: Segment, issues: set) -> None:
        if seg.flags & SYN:
            start = (seg.seq + 1) & 0xFFFFFFFF
            if self.base is not None and self.base != start:
                issues.add("conexiones_multiples")
                return
            self.base, self.syn = start, True
        if not seg.data and not seg.flags & FIN:
            return
        seq = (seg.seq + 1 if seg.flags & SYN else seg.seq) & 0xFFFFFFFF
        if self.base is None:
            self.base = seq
        offset = distance(seq, self.base)
        if offset < 0:  # anterior al inicio conocido
            issues.add("tamano_inconsistente")
            return
        self.buf.write(offset, seg.data)
        if seg.flags & FIN:
            if self.fin not in (None, offset + seg.length):
                issues.add("tamano_inconsistente")
            self.fin = offset + seg.length


class _Transfer:
    """Un canal de datos negociado y el comando que lo usa."""

    def __init__(self, control: "_Control", listener: str, ip: str, port: int, budget: model.Budget):
        self.control = control
        self.listener = listener  # quién escucha: "server" (pasivo) o "client" (activo)
        self.port = port
        peer = control.server if listener == "server" else control.client
        other = control.client if listener == "server" else control.server
        # En activo la IP anunciada debe ser la del cliente: si no, no se asocia tráfico ajeno
        self.key = (peer, port, other) if listener == "server" or ip == control.client else None
        self.other_port: Optional[int] = None
        self.sides = {"client": _Side(budget), "server": _Side(budget)}
        self.command: Optional[str] = None
        self.name = ""
        self.binary = False
        self.rest = False
        self.expected: Optional[int] = None
        self.reply: Optional[str] = None
        self.first_packet = 0
        self.issues: set = set()

    def add(self, seg: Segment, from_listener: bool) -> None:
        other_port = seg.dport if from_listener else seg.sport
        opening = seg.flags & SYN or seg.data
        if self.other_port is None:
            if not opening and not seg.flags & FIN:
                return
            self.other_port = other_port
        elif other_port != self.other_port:
            if opening:
                self.issues.add("conexiones_multiples")
            return
        if seg.flags & SYN and not seg.flags & ACK and from_listener:
            self.issues.add("conexiones_multiples")  # quien escucha no inicia la conexión
        peer = "client" if self.listener == "server" else "server"
        self.sides[self.listener if from_listener else peer].add(seg, self.issues)

    def release(self) -> None:
        for side in self.sides.values():
            side.buf.release()


class _Control:
    def __init__(self, client: str, client_port: int, server: str, transit: model.Budget):
        self.client, self.client_port, self.server = client, client_port, server
        # Sin espera: retener líneas haría perder la negociación antes de que empiecen los datos
        self.streams = {"client": TcpStream(transit, 0), "server": TcpStream(transit, 0)}
        self.isn: Optional[int] = None  # del SYN del cliente
        self.lines = {"client": b"", "server": b""}
        self.binary = False  # el modo por defecto de FTP es ASCII
        self.rest = False
        self.size_of: Optional[str] = None  # argumento del último SIZE
        self.sizes: Optional[Tuple[str, int]] = None
        self.multiline: Optional[str] = None
        self.auth = False
        self.encrypted = False
        self.pending: Optional[_Transfer] = None  # negociado, sin comando todavía
        self.active: Optional[_Transfer] = None  # con comando, esperando la respuesta final


class FtpExtractor:
    def __init__(self, sink: model.Sink):
        self.sink = sink
        self.controls: "OrderedDict[tuple, _Control]" = OrderedDict()
        self.transfers: "OrderedDict[int, _Transfer]" = OrderedDict()  # id(t) -> t
        self.by_key: Dict[tuple, _Transfer] = {}

    # ------------------------------------------------------------- canal de datos

    def data_segment(self, seg: Segment) -> Optional[Tuple[_Transfer, bool]]:
        """(transferencia, ¿lo manda quien escucha?) si el segmento es de un canal esperado."""
        found = self.by_key.get((seg.dst, seg.dport, seg.src))
        if found is not None:
            return found, False
        found = self.by_key.get((seg.src, seg.sport, seg.dst))
        return None if found is None else (found, True)

    # ----------------------------------------------------------- canal de control

    def control_segment(self, seg: Segment, index: int) -> None:
        from_server = seg.sport == CONTROL_PORT
        key = (seg.dst, seg.dport, seg.src) if from_server else (seg.src, seg.sport, seg.dst)
        control = self.controls.get(key)
        client_syn = not from_server and seg.flags & SYN and not seg.flags & ACK
        if control is not None and client_syn and control.isn != seg.seq:
            self._close_control(self.controls.pop(key))  # puerto reutilizado: nada se hereda
            control = None
        if control is None:
            if not seg.data and not seg.flags & SYN:
                return
            control = self.controls[key] = _Control(*key, self.sink.transit)
            if client_syn:
                control.isn = seg.seq
            if len(self.controls) > model.MAX_CONNECTIONS:
                old = self.controls.popitem(last=False)[1]
                if old.active is not None:
                    self.sink.capped = True
                self._close_control(old)
        self.controls.move_to_end(key)
        side = "server" if from_server else "client"
        self._consume(control, side, control.streams[side].feed(seg), index)

    def _consume(self, control: _Control, side: str, pieces, index: int) -> None:
        for piece in pieces:
            if control.encrypted:
                return
            if piece is None:
                self._control_gap(control, side)
                continue
            *lines, rest = (control.lines[side] + piece).split(b"\n")
            if len(rest) > MAX_LINE:
                rest = b""
                self._control_gap(control, side)
            control.lines[side] = rest
            for raw in lines:
                if len(raw) <= MAX_LINE and not control.encrypted:
                    text = raw.rstrip(b"\r").decode("utf-8", "replace")
                    if side == "client":
                        self._command(control, text, index)
                    else:
                        self._reply(control, text)

    def _control_gap(self, control: _Control, side: str) -> None:
        """Se perdieron líneas: no se sabe qué se negoció ni qué contestó."""
        control.lines[side] = b""
        if side == "client":  # pudo perderse un TYPE
            control.binary = False
        else:
            control.multiline = None
        for transfer in self.transfers.values():
            if transfer.control is control:
                transfer.issues.add("hueco_en_control")

    def _command(self, control: _Control, line: str, index: int) -> None:
        verb, _, arg = line.partition(" ")
        verb = verb.upper()
        if verb == "TYPE":
            control.binary = arg.strip().upper() in ("I", "L 8")
        elif verb == "REST":
            control.rest = arg.strip() != "0"
        elif verb == "SIZE":
            control.size_of = arg
        elif verb == "AUTH":
            control.auth = True
        elif verb in ("PORT", "EPRT"):
            target = _six(arg) if verb == "PORT" else _extended(arg.strip())
            if target is not None:
                self._negotiate(control, "client", *target)
        elif verb in _FILE_COMMANDS or verb in _LISTINGS:
            self._start(control, verb, arg, index)

    def _reply(self, control: _Control, line: str) -> None:
        found = _REPLY.match(line)
        if control.multiline is not None:
            if found is None or found.group(1) != control.multiline or found.group(2) != " ":
                return
            control.multiline = None
        elif found is None:
            return
        elif found.group(2) == "-":
            control.multiline = found.group(1)
            return
        code, text = int(found.group(1)), found.group(3)
        if code == 227:
            target = _six(text)
            if target is not None:
                self._negotiate(control, "server", *target)
        elif code == 229:
            port = _EPSV.search(text)
            if port is not None:
                self._negotiate(control, "server", control.server, int(port.group(2)))
        elif code == 213:
            digits = text.strip()
            if control.size_of is not None and digits.isascii() and digits.isdigit() and len(digits) <= MAX_SIZE_DIGITS:
                control.sizes = (control.size_of, int(digits))
        elif code == 234 and control.auth:
            control.encrypted = True
            self.sink.unsupported["ftps"] += 1
        elif control.active is not None:
            self._progress(control, code, text)

    def _progress(self, control: _Control, code: int, text: str) -> None:
        transfer = control.active
        if code in (125, 150):
            declared = _BYTES.search(text)
            if declared and transfer.command == "RETR" and transfer.expected is None and not transfer.rest:
                transfer.expected = int(declared.group(1))
        elif code in (226, 250) or code >= 400:
            transfer.reply = "ok" if code < 400 else "error"
            control.active = None

    def _negotiate(self, control: _Control, listener: str, ip: str, port: int) -> None:
        if control.pending is not None:
            self._finish(control.pending)
        transfer = control.pending = _Transfer(control, listener, ip, port, self.sink.total)
        if transfer.key is not None:
            previous = self.by_key.get(transfer.key)
            if previous is not None:
                self._finish(previous)  # el mismo puerto se vuelve a usar
            self.by_key[transfer.key] = transfer
        self.transfers[id(transfer)] = transfer
        if len(self.transfers) > model.MAX_TRANSFERS:
            oldest = next(iter(self.transfers.values()))
            if oldest.reply is None:  # una ya confirmada no pierde nada
                self.sink.capped = True
                oldest.issues.add("expulsado_por_tope")
            self._finish(oldest)

    def _start(self, control: _Control, verb: str, arg: str, index: int) -> None:
        transfer, control.pending = control.pending, None
        rest, control.rest = control.rest, False
        if transfer is None:
            if verb in _FILE_COMMANDS:
                self.sink.unsupported["ftp_sin_negociacion"] += 1
            return
        control.active = transfer
        transfer.command, transfer.name, transfer.first_packet = verb, arg, index
        transfer.binary, transfer.rest = control.binary, rest
        if verb == "RETR" and not rest and control.sizes is not None and control.sizes[0] == arg:
            transfer.expected = control.sizes[1]

    # ------------------------------------------------------------------- cierre

    def _finish(self, transfer: _Transfer) -> None:
        if self.transfers.pop(id(transfer), None) is None:
            return
        control = transfer.control
        if self.by_key.get(transfer.key) is transfer:
            del self.by_key[transfer.key]
        if control.pending is transfer:
            control.pending = None
        if control.active is transfer:
            control.active = None
        if transfer.command in _FILE_COMMANDS:
            self._report(transfer)
        else:
            transfer.release()

    def _report(self, t: _Transfer) -> None:
        download = t.command == "RETR"
        side = t.sides["server" if download else "client"]
        other = t.sides["client" if download else "server"]
        if t.reply == "error" and not side.buf.stored:  # rechazado: no se transfirió nada
            t.release()
            return
        issues = _data_issues(t, side)
        if other.buf.stored:
            issues.add("datos_en_ambos_sentidos")
        other.buf.release()
        if any(stream.held for stream in t.control.streams.values()):
            issues.add("hueco_en_control")
        control, passive = t.control, t.listener == "server"
        self.sink.emit(
            side.buf, issues, t.name, t.expected, protocol="FTP",
            direction="descarga" if download else "subida", first_packet=t.first_packet,
            client_ip=control.client, client_port=t.other_port if passive else t.port,
            server_ip=control.server, server_port=t.port if passive else t.other_port)

    def _close_control(self, control: _Control) -> None:
        for transfer in [t for t in self.transfers.values() if t.control is control]:
            self._finish(transfer)
        for stream in control.streams.values():
            stream.close()

    def finish(self) -> None:
        for control in self.controls.values():  # primero las líneas retenidas tras un hueco
            for side, stream in control.streams.items():
                self._consume(control, side, stream.flush(), 0)
        for transfer in list(self.transfers.values()):
            self._finish(transfer)
        self.controls.clear()


def _data_issues(t: _Transfer, side: _Side) -> set:
    """Por qué lo reunido no se puede dar por el archivo entero (vacío = fiel)."""
    issues = set(t.issues)
    buf = side.buf
    if t.other_port is None:
        issues.add("sin_canal_de_datos")
    else:
        if not side.syn:
            issues.add("sin_syn")
        if side.fin is None:
            issues.add("sin_fin")
        if buf.contiguous() < (buf.end if side.fin is None else side.fin):
            issues.add("huecos")
        elif side.fin is not None and buf.end > side.fin:
            issues.add("tamano_inconsistente")
    if t.reply is None:
        issues.add("sin_confirmacion")
    elif t.reply == "error":
        issues.add("error_ftp")
    if not t.binary:
        issues.add("modo_no_binario")
    if t.rest:
        issues.add("reanudada")
    if t.command == "APPE":
        issues.add("anexado")
    if t.expected is not None and t.binary and t.expected != buf.stored:
        issues.add("tamano_inconsistente")
    return issues
