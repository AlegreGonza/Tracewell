"""Estado compartido de la API y contexto que reciben las rutas."""
from __future__ import annotations

import itertools
import shutil
import threading
import tomllib
from importlib import metadata
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Callable, Dict, Optional

from fastapi import Depends, HTTPException, Request

from backend.domain.analysis.analyzer import Analysis
from backend.domain.enrichment.ip_database import IpDatabase
from backend.domain.files import FileGrants
from backend.domain.rules.iocs import IocSet
from backend.domain.pcap.live import LiveCapture, PacketSource
from backend.domain.pcap.processes import ProcessSampler, ProcessTable
from backend.domain.rules.engine import Rule
from backend.domain.sessions.query import compute_stats

if TYPE_CHECKING:
    from backend.controllers.jobs import AnalyzeJob


ROOT = Path(__file__).resolve().parents[2]  # raíz del proyecto (donde está pyproject.toml)


def _read_version() -> str:
    """Versión del proyecto: pyproject.toml de la raíz; si no está, la del paquete instalado."""
    try:
        with open(ROOT / "pyproject.toml", "rb") as f:
            return str(tomllib.load(f)["project"]["version"])
    except (OSError, tomllib.TOMLDecodeError, KeyError):
        pass  # sin pyproject.toml (paquete instalado): se usa la metadata
    try:
        return metadata.version("tracewell")
    except metadata.PackageNotFoundError:
        return "0.0.0+unknown"


VERSION = _read_version()


class _State:
    def __init__(self):
        self.lock = threading.Lock()
        self.stop_lock = threading.Lock()  # serializa "detener + analizar" de la captura en vivo
        self.analysis: Optional[Analysis] = None
        self.live: Optional[LiveCapture] = None
        self.live_result: Optional[dict] = None  # resultado de /live/stop, para repetirlo sin reanalizar
        self.owned_dir: Optional[Path] = None  # carpeta temporal de la que depende el análisis actual
        self.sampler: Optional[ProcessSampler] = None  # muestreador de procesos de la captura en vivo en curso
        self.processes: Optional[ProcessTable] = None  # procesos observados del análisis actual
        self.notes: Dict[int, dict] = {}  # notas del analista por id de sesión
        self.iocs: Optional[IocSet] = None  # lista de IOC cargada; NO se reemplaza al cambiar de análisis
        self.iocs_name: Optional[str] = None  # solo el nombre del archivo de IOC
        # (base de ASN/país, nombre del archivo); como los IOC, sobrevive al cambio de captura
        self.ipdb: Optional[tuple[IpDatabase, str]] = None
        self.ipdb_busy = threading.Lock()  # una carga o un borrado a la vez
        self.turns = itertools.count(1)  # orden en que el usuario pidió cada carga
        self.applied_turn = 0  # turno del último cambio aplicado: uno anterior ya no vale
        self.job: Optional[AnalyzeJob] = None  # trabajo de análisis en curso o el último
        self.job_threads: list[threading.Thread] = []  # hilos vivos, para esperarlos al cerrar


@dataclass
class Ctx:
    """Todo lo que las rutas necesitan: estado + dependencias externas inyectadas."""
    state: _State
    rules: list[Rule]
    samples_dir: Path
    live_dir: Optional[Path]
    make_source: Callable[[str], PacketSource]
    interface_lister: Optional[Callable]
    analyze: Callable[..., Analysis]  # (ruta, reglas[, progress])
    make_sampler: Optional[Callable[[], Optional[ProcessSampler]]] = None  # None: sin columna Proceso
    rules_dir: Optional[Path] = None  # carpeta de usuario donde el panel guarda las reglas nuevas
    allowed_dirs: tuple[Path, ...] = ()  # carpetas desde donde se abren archivos del usuario
    grants: Optional[FileGrants] = None  # archivos elegidos en el diálogo nativo


def get_ctx(request: Request) -> Ctx:
    """Dependencia de FastAPI: el contexto guardado en `app.state` al crear la app."""
    return request.app.state.ctx


CtxDep = Annotated[Ctx, Depends(get_ctx)]


def _session_id(a: Analysis, s) -> int:
    """Id de una sesión del análisis."""
    sid = a.session_id(s.key)
    if sid is None:
        raise RuntimeError("sesión sin id en el análisis actual")
    return sid


def _rmtree(path: Optional[Path]) -> None:
    """Borra una carpeta temporal si existe, sin quejarse si ya no está."""
    if path is not None:
        shutil.rmtree(path, ignore_errors=True)


def current(ctx: Ctx) -> Analysis:
    """Análisis actual, o 409 si todavía no se analizó nada."""
    a = ctx.state.analysis
    if a is None:
        raise HTTPException(409, "no hay una captura analizada: usá /api/analyze, /api/demo o la captura en vivo")
    return a


def summary(a: Analysis, has_processes: bool = False) -> dict:
    """Resumen de un análisis para las respuestas de analyze/demo/capture."""
    return {
        "source": a.path.name,
        "format": a.info.format,
        "linktype": a.info.linktype,
        "snaplen": a.info.snaplen,
        "stats": asdict(compute_stats(a.result)),
        "alerts": len(a.alerts),
        "rules": [{"id": r.id, "name": r.name, "severity": r.severity} for r in a.rules],
        "processes": has_processes,
    }


def clear_analysis(ctx: Ctx) -> None:
    """Vuelve al estado inicial (sin captura cargada)."""
    state = ctx.state
    with state.lock:
        _cancel_job(state)
        state.applied_turn = next(state.turns)  # lo pedido antes de cerrar no la reabre
        previous = state.owned_dir
        state.analysis, state.owned_dir, state.processes, state.notes = None, None, None, {}
    _rmtree(previous)


def _cancel_job(state: _State, before: Optional[int] = None) -> None:
    """Cancela el trabajo en curso, salvo que se haya pedido después del turno `before`."""
    job = state.job
    if job is not None and (before is None or job.turn < before):
        job.cancel()


def swap_analysis(
    state: _State, a: Analysis, turn: int, owned_dir: Optional[Path] = None,
    processes: Optional[ProcessTable] = None,
) -> Optional[Path]:
    """Cambia el análisis (con `state.lock` tomado) y devuelve la carpeta temporal a borrar."""
    state.applied_turn = turn
    previous = state.owned_dir
    state.analysis = a
    state.owned_dir = owned_dir
    state.processes = processes
    state.notes = {}  # los ids de sesión cambian con cada análisis
    return previous if previous != owned_dir else None


SUPERSEDED = "resultado descartado: mientras se analizaba, otra carga o un cierre posterior lo reemplazó"


def set_analysis(
    ctx: Ctx, a: Analysis, owned_dir: Optional[Path] = None, processes: Optional[ProcessTable] = None,
    turn: Optional[int] = None,
) -> dict:
    """Aplica el análisis pedido en `turn` (None = ahora); 409 si ya se aplicó algo pedido después."""
    state = ctx.state
    with state.lock:
        turn = next(state.turns) if turn is None else turn
        if turn < state.applied_turn:
            raise HTTPException(409, SUPERSEDED)
        _cancel_job(state, before=turn)
        stale = swap_analysis(state, a, turn, owned_dir, processes)
    _rmtree(stale)
    return summary(a, has_processes=processes is not None)
