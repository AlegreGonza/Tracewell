"""Análisis como trabajo en segundo plano: progreso, cancelación y reemplazo atómico."""
from __future__ import annotations

import logging
import threading
import uuid
from pathlib import Path
from typing import Optional

from fastapi import HTTPException

from backend.controllers.state import Ctx, _rmtree, _State, summary, swap_analysis
from backend.domain.pcap.reader import PcapError
from backend.domain.sessions.grouper import UnsupportedLinktype

logger = logging.getLogger("tracewell")

STOP_TIMEOUT = 5.0  # espera máxima por cada hilo al cerrar la app


class _Cancelled(Exception):
    """Corta el análisis desde el aviso de avance."""


class AnalyzeJob:
    """Un análisis en segundo plano. `state` solo cambia con `_State.lock` tomado."""

    def __init__(self, turn: int, total_bytes: int):
        self.id = uuid.uuid4().hex
        self.turn = turn
        self.state = "running"
        self.packets = self.bytes_read = 0
        self.total_bytes = total_bytes
        self.error: Optional[str] = None
        self.summary: Optional[dict] = None
        self.thread: Optional[threading.Thread] = None

    def cancel(self) -> None:
        """Si sigue corriendo lo marca cancelado; el hilo lo ve en su próximo aviso."""
        if self.state == "running":
            self.state = "cancelled"

    def progress(self, packets: int, bytes_read: int) -> None:
        if self.state != "running":
            raise _Cancelled
        self.packets, self.bytes_read = packets, min(bytes_read, self.total_bytes)

    def snapshot(self) -> dict:
        return {
            "job_id": self.id, "state": self.state, "packets": self.packets,
            "bytes_read": self.bytes_read, "total_bytes": self.total_bytes,
            "error": self.error, "summary": self.summary,
        }


def _error_message(exc: Exception) -> str:
    """Mensaje para el cliente: nunca rutas ni detalles de un error inesperado."""
    if isinstance(exc, (PcapError, UnsupportedLinktype)):
        return str(exc)
    if isinstance(exc, FileNotFoundError):
        return "el archivo no existe"
    if isinstance(exc, OSError):  # str(exc) trae la ruta; strerror no
        return f"no se pudo leer el archivo: {exc.strerror or 'error del sistema'}"
    return "error interno"


def _analyze_and_publish(ctx: Ctx, job: AnalyzeJob, path: Path) -> None:
    """Analiza y, solo si nadie canceló, reemplaza el análisis actual en un paso."""
    analysis = ctx.analyze(path, ctx.rules, job.progress)
    job.progress(job.packets, job.bytes_read)  # cancelado al terminar de leer: no armar el resumen
    result = summary(analysis)  # fuera del lock: con muchas sesiones tarda
    with ctx.state.lock:
        if job.state != "running":
            return
        if job.turn < ctx.state.applied_turn:
            job.state = "cancelled"
            return
        stale = swap_analysis(ctx.state, analysis, job.turn)
        job.summary, job.bytes_read, job.state = result, job.total_bytes, "done"
    _rmtree(stale)


def _run(ctx: Ctx, job: AnalyzeJob, path: Path) -> None:
    """Cuerpo del hilo: ningún error lo mata en silencio."""
    try:
        _analyze_and_publish(ctx, job, path)
    except _Cancelled:
        logger.debug("análisis %s cancelado", job.id)
    except Exception as exc:  # borde de hilo: se informa en el trabajo y queda en el log
        logger.warning("falló el análisis en segundo plano", exc_info=True)
        with ctx.state.lock:
            if job.state == "running":
                job.error, job.state = _error_message(exc), "error"


def start_job(ctx: Ctx, path: Path) -> str:
    """Lanza el análisis de `path` (ya validado); 409 si hay otro en curso."""
    total = path.stat().st_size
    state = ctx.state
    with state.lock:
        if state.job is not None and state.job.state == "running":
            raise HTTPException(409, "ya hay un análisis en curso: esperá a que termine o cancelalo")
        job = AnalyzeJob(next(state.turns), total)
        job.thread = threading.Thread(
            target=_run, args=(ctx, job, path), name="tracewell-analyze", daemon=True)
        job.thread.start()  # para publicar necesita este lock: no puede adelantarse
        state.job = job
        state.job_threads = [t for t in state.job_threads if t.is_alive()] + [job.thread]
    return job.id


def _find(state: _State, job_id: str) -> AnalyzeJob:
    job = state.job
    if job is None or job.id != job_id:
        raise HTTPException(404, "el trabajo de análisis no existe")
    return job


def job_status(ctx: Ctx, job_id: str) -> dict:
    with ctx.state.lock:
        return _find(ctx.state, job_id).snapshot()


def cancel_job(ctx: Ctx, job_id: str) -> dict:
    """Idempotente: un trabajo ya terminado conserva su estado final."""
    with ctx.state.lock:
        job = _find(ctx.state, job_id)
        job.cancel()
        return job.snapshot()


def stop_jobs(state: _State) -> None:
    """Cierre de la app: cancela y espera a los hilos (daemon: ninguno impide salir)."""
    with state.lock:
        if state.job is not None:
            state.job.cancel()
        threads = list(state.job_threads)
    for thread in threads:
        thread.join(STOP_TIMEOUT)
        if thread.is_alive():
            logger.warning("un análisis cancelado no terminó en %.0f s", STOP_TIMEOUT)
