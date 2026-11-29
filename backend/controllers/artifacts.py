"""Archivos transferidos de la captura actual, con caché de una sola captura."""
from __future__ import annotations

import threading
import weakref
from typing import Optional, Tuple

from fastapi import HTTPException

from backend.controllers.state import Ctx, current
from backend.domain.analysis.analyzer import Analysis
from backend.domain.artifacts.model import ArtifactResult
from backend.domain.artifacts.scan import ScanCancelled, scan_artifacts
from backend.domain.pcap.reader import file_signature

_lock = threading.Lock()  # un solo escaneo a la vez
_cached: Optional[Tuple[weakref.ref, tuple, ArtifactResult]] = None  # (análisis, firma, resultado)


def _forget(dead: weakref.ref) -> None:
    """El análisis cacheado se liberó (captura cerrada o cambiada): se suelta su contenido."""
    global _cached
    # Sin el lock: puede dispararse en un hilo que ya lo tiene
    if _cached is not None and _cached[0] is dead:
        _cached = None


def _result(ctx: Ctx) -> ArtifactResult:
    """Resultado de la captura actual; 409 sin captura o si cambia mientras se lee."""
    global _cached
    a: Analysis = current(ctx)
    with _lock:
        try:
            signature = file_signature(a.path)
        except OSError:
            _cached = None
            raise
        hit = _cached
        if hit is not None and hit[0]() is a and hit[1] == signature:
            found = hit[2]
        else:
            _cached = hit = None  # se suelta lo anterior antes de armar lo nuevo
            try:
                found = scan_artifacts(a.path, lambda: ctx.state.analysis is not a)
            except ScanCancelled:
                found = None
        if found is not None:
            with ctx.state.lock:  # un cambio de captura no puede colarse entre mirar y guardar
                if ctx.state.analysis is a:
                    _cached = (weakref.ref(a, _forget), signature, found)
                    return found
    current(ctx)  # sin captura: el mismo error que el resto de la API
    raise HTTPException(409, "la captura cambió mientras se buscaban archivos: volvé a pedirlos")


def artifact_list(ctx: Ctx) -> dict:
    """Metadatos de los artefactos (sin contenido); `id` es la posición en la lista."""
    result = _result(ctx)
    return {
        "artifacts": [{"id": i, **x.as_dict()} for i, x in enumerate(result.artifacts)],
        "capped": result.capped, "unsupported": result.unsupported,
    }


def artifact_content(ctx: Ctx, artifact_id: int) -> Tuple[bytes, str]:
    """(contenido, safe_name) de un artefacto completo; 404 en otro caso."""
    found = _result(ctx).artifacts
    if 0 <= artifact_id < len(found):
        artifact = found[artifact_id]
        if artifact.content is not None:  # solo lo completo tiene contenido
            return artifact.content, artifact.safe_name
    raise HTTPException(404, "no hay un archivo completo con ese id")
