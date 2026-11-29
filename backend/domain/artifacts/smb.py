"""SMB2/3 en claro sobre TCP 445: arma los archivos leídos y escritos, por offset ([MS-SMB2] 2.2)."""
from __future__ import annotations

import re
import struct
from collections import OrderedDict
from typing import NamedTuple, Optional

from backend.domain.artifacts import model
from backend.domain.artifacts.tcp import ACK, SYN, Segment, TcpStream

PORT = 445
MAX_MESSAGE = 9_000_000  # lecturas y escrituras grandes llegan a 8 MiB
MAX_TREES = 1024
CREATE, CLOSE, READ, WRITE, TREE_CONNECT, SET_INFO = 5, 6, 8, 9, 3, 17
STATUS_PENDING = 0x103
FLAG_RESPONSE, FLAG_ASYNC, FLAG_RELATED = 1, 2, 4
_SAME_AS_PREVIOUS = b"\xff" * 16
_HEADER = struct.Struct("<4sHHIHHIIQ")
_START = re.compile(rb"\x00[\x00-\xff]{3}[\xfc-\xfe]SMB")
_UNREADABLE = {b"\xfdSMB": "smb_cifrado", b"\xfcSMB": "smb_comprimido"}


def _u(fmt: str, data: bytes, offset: int) -> int:
    return struct.unpack_from(fmt, data, offset)[0]


class _Request(NamedTuple):
    command: int
    ref: object = None  # FileId (bytes) o el MessageId del CREATE del mismo compuesto (int)
    name: str = ""
    offset: int = 0  # en SET_INFO, el nuevo fin de archivo
    length: int = 0
    data: bytes = b""
    rdma: bool = False


class _Handle:
    def __init__(self, name: str, action: Optional[int], eof: Optional[int], index: int):
        self.name, self.action, self.eof, self.first_packet = name, action, eof, index
        self.read: Optional[model.SparseBuffer] = None
        self.write: Optional[model.SparseBuffer] = None
        self.set_eof: Optional[int] = None
        self.close_eof: Optional[int] = None
        self.closed = False
        self.issues: set = set() if action is not None else {"sin_apertura"}


class _Direction:
    def __init__(self, transit: model.Budget):
        self.tcp = TcpStream(transit, history=model.MAX_HISTORY_BYTES)
        self.buf = bytearray()
        self.synced = False  # False = hay que buscar dónde empieza un mensaje
        self.isn: Optional[int] = None


class _Connection:
    def __init__(self, key: tuple, transit: model.Budget):
        self.key = key  # (ip cliente, puerto cliente, ip servidor)
        self.sides = {"client": _Direction(transit), "server": _Direction(transit)}
        self.pending: "OrderedDict[int, _Request]" = OrderedDict()
        self.created: "OrderedDict[int, bytes]" = OrderedDict()  # MessageId del CREATE -> FileId
        self.ignored: "OrderedDict[bytes, None]" = OrderedDict()  # directorios y tuberías
        self.pipes: set = set()  # (SessionId, TreeId) de tipo tubería
        self.reported: set = set()
        self.marked: set = set()  # avisos que ya tienen todos los handles abiertos
        self.poisoned: set = set()  # retransmisiones no fieles: afectan a todo lo posterior
        self.emitted: list = []  # (posición del artefacto, {sentido: posición del flujo al terminar})


def _fid(conn: _Connection, ref) -> Optional[bytes]:
    """FileId de un pedido; un entero apunta al CREATE del mismo compuesto."""
    return conn.created.get(ref) if isinstance(ref, int) else ref


def _bounded(table: OrderedDict, key, value, limit: int) -> list:
    """Guarda en un dict acotado y devuelve los valores expulsados."""
    table[key] = value
    out = []
    while len(table) > limit:
        out.append(table.popitem(last=False)[1])
    return out


class SmbExtractor:
    def __init__(self, sink: model.Sink):
        self.sink = sink
        self.conns: "OrderedDict[tuple, _Connection]" = OrderedDict()
        self.handles: "OrderedDict[tuple, _Handle]" = OrderedDict()  # (conexión, FileId)

    # ------------------------------------------------------------ flujo y tramas

    def segment(self, seg: Segment, index: int) -> None:
        from_server = seg.sport == PORT
        key = (seg.dst, seg.dport, seg.src) if from_server else (seg.src, seg.sport, seg.dst)
        side = "server" if from_server else "client"
        conn = self.conns.get(key)
        if conn is not None and side == "client" and seg.flags & SYN and not seg.flags & ACK \
                and conn.sides[side].isn not in (None, seg.seq):
            self._close_connection(self.conns.pop(key))  # el puerto se reutilizó
            conn = None
        if conn is None:
            if not seg.data and not seg.flags & SYN:
                return
            conn = _Connection(key, self.sink.transit)
            for old in _bounded(self.conns, key, conn, model.MAX_CONNECTIONS):
                if old.pending or any(k == old.key for k, _ in self.handles):
                    self.sink.capped = True
                self._close_connection(old, "expulsado_por_tope")
        self.conns.move_to_end(key)
        direction = conn.sides[side]
        if seg.flags & SYN:
            direction.isn, direction.synced = seg.seq, True
        self._consume(conn, side, direction.tcp.feed(seg), index)

    def _consume(self, conn: _Connection, side: str, pieces, index: int) -> None:
        direction = conn.sides[side]
        self._conflicts(conn, side)
        for piece in pieces:
            if piece is None:
                self._lost(conn, direction)
            elif self.sink.transit.take(len(piece)):
                direction.buf += piece
                self._frames(conn, side, index)
            else:
                self._lost(conn, direction)

    def _conflicts(self, conn: _Connection, side: str) -> None:
        """Lo repetido con otro contenido invalida lo abierto, lo posterior y lo ya informado."""
        found = conn.sides[side].tcp.conflicts
        for position, issue in found:
            conn.poisoned.add(issue)  # lo abierto lo hereda al terminar
            # Los que terminaron después de esos bytes pudieron usarlos; van al final de la lista
            while conn.emitted and conn.emitted[-1][1][side] > position:
                self.sink.retract(conn.emitted.pop()[0], issue)
        found.clear()

    def _discard(self, direction: _Direction, n: int) -> None:
        del direction.buf[:n]
        self.sink.transit.give(n)

    def _lost(self, conn: _Connection, direction: _Direction) -> None:
        """Faltan bytes: lo abierto ya no es fiable y hay que volver a encontrar un mensaje."""
        self._discard(direction, len(direction.buf))
        direction.synced = False
        self._mark(conn, "hueco_en_la_captura")

    def _mark(self, conn: _Connection, issue: str) -> None:
        if issue in conn.marked:  # sin esto, cada cabecera falsa recorre todos los handles
            return
        conn.marked.add(issue)
        for (key, _), handle in self.handles.items():
            if key == conn.key:
                handle.issues.add(issue)

    def _frames(self, conn: _Connection, side: str, index: int) -> None:
        direction = conn.sides[side]
        buf = direction.buf
        while True:
            if not direction.synced:
                found = _START.search(buf)
                if found is None:
                    self._discard(direction, max(len(buf) - 7, 0))
                    return
                self._discard(direction, found.start())
                direction.synced = True
            if len(buf) < 4:
                return
            size = int.from_bytes(buf[1:4], "big")
            if buf[0] != 0 or size > MAX_MESSAGE:
                self._discard(direction, 1)
                direction.synced = False
                self._mark(conn, "hueco_en_la_captura")
                continue
            if len(buf) < 4 + size:
                return
            message = bytes(buf[4:4 + size])
            self._discard(direction, 4 + size)
            self._message(conn, side, message, index)

    # ------------------------------------------------------------------ mensajes

    def _message(self, conn: _Connection, side: str, message: bytes, index: int) -> None:
        magic = message[:4]
        if magic in _UNREADABLE:
            self._unsupported(conn, _UNREADABLE[magic])
        elif magic == b"\xffSMB":
            if message[4:5] != b"\x72":  # NEGOTIATE en SMB1 es el arranque normal de SMB2
                self._unsupported(conn, "smb1")
        else:
            self._compound(conn, side, message, index)

    def _unsupported(self, conn: _Connection, what: str) -> None:
        if what not in conn.reported:
            conn.reported.add(what)
            self.sink.unsupported[what] += 1
        self._mark(conn, what)

    def _compound(self, conn: _Connection, side: str, message: bytes, index: int) -> None:
        start, previous = 0, None  # `previous`: a qué archivo apuntó el pedido anterior
        while start < len(message):
            if len(message) - start < 64 or message[start:start + 4] != b"\xfeSMB":
                self._mark(conn, "mensaje_malformado")
                return
            _, _, _, status, command, _, flags, following, mid = _HEADER.unpack_from(message, start)
            if following and (following < 64 or following % 8 or following >= len(message) - start):
                self._mark(conn, "mensaje_malformado")
                return
            # Solo esta parte: copiar el resto en cada vuelta sería cuadrático
            part = message[start:start + following] if following else message[start:]
            tree = None if flags & FLAG_ASYNC else (_u("<Q", part, 40), _u("<I", part, 36))
            try:
                if side == "client" and not flags & FLAG_RESPONSE:
                    previous = self._request(conn, command, flags, mid, tree, part, previous)
                elif side == "server" and flags & FLAG_RESPONSE and status != STATUS_PENDING:
                    self._response(conn, command, status, mid, tree, part, index)
            except struct.error:  # más corto de lo que dice su tipo
                self._mark(conn, "mensaje_malformado")
            if not following:
                return
            start += following

    def _request(self, conn, command, flags, mid, tree, m: bytes, previous):
        """Guarda el pedido hasta ver su respuesta; devuelve el archivo al que apunta."""
        if command == CREATE:
            at, size = _u("<H", m, 108), _u("<H", m, 110)
            name = m[at:at + size].decode("utf-16-le", "replace")[:model.MAX_NAME]
            self._remember(conn, mid, _Request(command, name=name))
            return mid
        if command in (CLOSE, READ, WRITE, SET_INFO):
            at = 72 if command == CLOSE else 80
            fid = struct.unpack_from("16s", m, at)[0]
            ref = previous if flags & FLAG_RELATED and fid == _SAME_AS_PREVIOUS else fid
            if command == CLOSE:
                request = _Request(command, ref)
            elif command == READ:
                request = _Request(command, ref, offset=_u("<Q", m, 72), length=_u("<I", m, 68))
            elif command == WRITE:
                start, length = _u("<H", m, 66), _u("<I", m, 68)
                request = _Request(command, ref, offset=_u("<Q", m, 72), length=length,
                                   data=m[start:start + length], rdma=_u("<I", m, 96) != 0)
            else:
                if (m[66], m[67]) != (1, 20):  # solo FileEndOfFileInformation
                    return ref
                request = _Request(command, ref, offset=_u("<Q", m, _u("<H", m, 72)))
            self._remember(conn, mid, request)
            return ref
        if command == TREE_CONNECT:
            self._remember(conn, mid, _Request(command))
        return previous

    def _remember(self, conn: _Connection, mid: int, request: _Request) -> None:
        old = conn.pending.pop(mid, None)
        if old is not None:
            self.sink.transit.give(len(old.data))
        if request.data and not self.sink.transit.take(len(request.data)):
            self._mark(conn, "tope_de_bytes")
            return
        for dropped in _bounded(conn.pending, mid, request, model.MAX_PENDING):
            self.sink.capped = True
            self.sink.transit.give(len(dropped.data))
            self._mark(conn, "expulsado_por_tope")

    def _response(self, conn, command, status, mid, tree, m: bytes, index: int) -> None:
        request = conn.pending.pop(mid, None)
        if request is None or request.command != command:
            if command == WRITE and status == 0:  # hubo una escritura que no se vio
                self._mark(conn, "hueco_en_la_captura")
            return
        self.sink.transit.give(len(request.data))
        if command == TREE_CONNECT:
            if status == 0 and tree is not None:
                is_pipe = struct.unpack_from("<B", m, 66)[0] == 2
                if is_pipe and len(conn.pipes) < MAX_TREES:
                    conn.pipes.add(tree)
                else:
                    conn.pipes.discard(tree)
        elif command == CREATE:
            if status == 0:
                self._opened(conn, request, tree, mid, m, index)
        else:
            fid = _fid(conn, request.ref)
            if fid is not None and tree not in conn.pipes and fid not in conn.ignored:
                self._operation(conn, fid, request, status, m, index)

    def _opened(self, conn, request: _Request, tree, mid: int, m: bytes, index: int) -> None:
        action, eof, attributes = _u("<I", m, 68), _u("<Q", m, 112), _u("<I", m, 120)
        fid = struct.unpack_from("16s", m, 128)[0]
        _bounded(conn.created, mid, fid, model.MAX_PENDING)
        if (conn.key, fid) in self.handles:
            self._finish_handle(conn, fid)
        conn.ignored.pop(fid, None)
        if attributes & 0x10 or tree in conn.pipes:
            _bounded(conn.ignored, fid, None, model.MAX_PENDING)
            return
        self._add_handle(conn, fid, _Handle(request.name, action, eof, index))

    def _add_handle(self, conn: _Connection, fid: bytes, handle: _Handle) -> None:
        # El mismo FileId en otra conexión al mismo servidor: multicanal, ninguna lo ve todo
        for (key, other_fid), other in self.handles.items():
            if other_fid == fid and key[2] == conn.key[2]:
                other.issues.add("multicanal")
                handle.issues.add("multicanal")
        self.handles[(conn.key, fid)] = handle
        conn.marked.clear()  # el handle nuevo todavía no tiene ningún aviso
        while len(self.handles) > model.MAX_HANDLES:
            (key, oldest), victim = next(iter(self.handles.items()))
            self.sink.capped = True
            victim.issues.add("expulsado_por_tope")
            self._finish_handle(self.conns[key], oldest)

    def _operation(self, conn, fid: bytes, request: _Request, status: int, m: bytes, index: int) -> None:
        handle = self.handles.get((conn.key, fid))
        command = request.command
        if handle is None:
            if status != 0 or command not in (READ, WRITE):
                return
            handle = _Handle("", None, None, index)
            self._add_handle(conn, fid, handle)
        if command == CLOSE:
            if status == 0:
                if _u("<H", m, 66) & 1:  # SMB2_CLOSE_FLAG_POSTQUERY_ATTRIB: trae el tamaño final
                    handle.close_eof = _u("<Q", m, 112)
                handle.closed = True
                self._finish_handle(conn, fid)
        elif command == READ:
            if status == 0:
                self._read(handle, request, m)
        elif command == WRITE:
            self._write(handle, request, status, m)
            self._check_shared(conn, handle)
        elif status == 0:
            if handle.write is not None and request.offset < handle.write.end:
                handle.issues.add("tamano_inconsistente")  # recorta lo ya escrito
            handle.set_eof = request.offset

    def _check_shared(self, conn: _Connection, writer: _Handle) -> None:
        """Otro handle abierto movió datos del archivo que se escribe: ninguno lo ve entero."""
        for (key, _), other in self.handles.items():
            if other is not writer and key[2] == conn.key[2] and writer.name \
                    and other.name.lower() == writer.name.lower() and (other.read or other.write):
                other.issues.add("otro_handle")
                writer.issues.add("otro_handle")

    def _read(self, handle: _Handle, request: _Request, m: bytes) -> None:
        start, length = struct.unpack_from("<B", m, 66)[0], _u("<I", m, 68)
        data = m[start:start + length]
        if request.rdma:
            handle.issues.add("rdma")
        if len(data) != length or length > request.length:
            handle.issues.add("mensaje_malformado")
        if handle.read is None:
            handle.read = model.SparseBuffer(self.sink.total)
        handle.read.write(request.offset, data)

    def _write(self, handle: _Handle, request: _Request, status: int, m: bytes) -> None:
        if handle.write is None:
            handle.write = model.SparseBuffer(self.sink.total)
        if status != 0:
            handle.issues.add("escritura_fallida")
            return
        count = _u("<I", m, 68)
        if request.rdma:  # los datos viajaron por RDMA, no por esta conexión
            handle.issues.add("rdma")
            return
        if count > len(request.data):
            handle.issues.add("mensaje_malformado")
        handle.write.write(request.offset, request.data[:count])

    # ------------------------------------------------------------------- cierre

    def _finish_handle(self, conn: _Connection, fid: bytes) -> None:
        handle = self.handles.pop((conn.key, fid))
        handle.issues |= conn.poisoned
        if any(side.tcp.held for side in conn.sides.values()):
            handle.issues.add("hueco_en_la_captura")
        if any(r.command == WRITE and _fid(conn, r.ref) == fid for r in conn.pending.values()):
            handle.issues.add("escritura_sin_confirmar")
            if handle.write is None:
                handle.write = model.SparseBuffer(self.sink.total)
        if handle.read is not None and handle.write is not None:
            handle.issues.add("lectura_y_escritura")
        if handle.read is not None:
            self._report(conn, handle, handle.read, "descarga", handle.eof, set(handle.issues))
        if handle.write is not None:
            self._report_write(conn, handle, handle.write)

    def _report_write(self, conn: _Connection, handle: _Handle, buf: model.SparseBuffer) -> None:
        issues = set(handle.issues)
        if not handle.closed:
            issues.add("sin_cierre")
        expected = max(buf.end, handle.set_eof or 0)
        # Un archivo que ya existía conserva su tamaño salvo que se lo haya redefinido
        if handle.action == 1 and handle.set_eof is None:
            expected = max(expected, handle.eof or 0)
        self._report(conn, handle, buf, "subida", expected, issues)

    def _report(self, conn, handle: _Handle, buf, direction: str, expected: Optional[int], issues: set) -> None:
        if buf.contiguous() < max(buf.end, expected or 0):
            issues.add("huecos")
        elif expected is not None and buf.end > expected:
            issues.add("tamano_inconsistente")
        if handle.close_eof is not None and expected is not None and handle.close_eof != expected:
            issues.add("tamano_inconsistente")
        client, client_port, server = conn.key
        position = self.sink.emit(
            buf, issues, handle.name, expected, protocol="SMB2", direction=direction,
            first_packet=handle.first_packet, client_ip=client, client_port=client_port,
            server_ip=server, server_port=PORT)
        if position is not None:
            conn.emitted.append((position, {side: d.tcp.delivered for side, d in conn.sides.items()}))

    def _close_connection(self, conn: _Connection, issue: Optional[str] = None) -> None:
        if issue:
            self._mark(conn, issue)
        for key, fid in [k for k in self.handles if k[0] == conn.key]:
            self._finish_handle(conn, fid)
        for side in conn.sides.values():
            side.tcp.close()
            self._discard(side, len(side.buf))
        for request in conn.pending.values():
            self.sink.transit.give(len(request.data))
        conn.pending.clear()

    def finish(self) -> None:
        for conn in self.conns.values():  # primero lo retenido tras un hueco
            for side, direction in conn.sides.items():
                self._consume(conn, side, direction.tcp.flush(), 0)
        for conn in list(self.conns.values()):
            self._close_connection(conn)
        self.conns.clear()
