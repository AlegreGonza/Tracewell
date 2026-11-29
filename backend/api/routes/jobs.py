"""Rutas del análisis como trabajo: iniciar, consultar el avance y cancelar."""
from __future__ import annotations

from fastapi import APIRouter

from backend.controllers.jobs import cancel_job, job_status, start_job
from backend.controllers.state import CtxDep
from backend.domain.analysis.analyzer import check_capture

from .analysis import AnalyzeRequest, allowed_capture

router = APIRouter(prefix="/api/analyze/jobs")


@router.post("", status_code=202)
def create_job(req: AnalyzeRequest, ctx: CtxDep):
    path = allowed_capture(ctx, req.path)
    check_capture(path)  # estos errores salen acá, con los mismos códigos que POST /api/analyze
    return {"job_id": start_job(ctx, path)}


@router.get("/{job_id}")
def get_job(job_id: str, ctx: CtxDep):
    return job_status(ctx, job_id)


@router.delete("/{job_id}")
def delete_job(job_id: str, ctx: CtxDep):
    return cancel_job(ctx, job_id)
