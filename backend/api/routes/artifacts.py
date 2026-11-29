"""Rutas de los archivos transferidos por FTP y SMB2."""
from __future__ import annotations

from fastapi import APIRouter
from fastapi.responses import Response

from backend.controllers.artifacts import artifact_content, artifact_list
from backend.controllers.state import CtxDep

router = APIRouter(prefix="/api")


@router.get("/artifacts")
def artifacts(ctx: CtxDep):
    """Archivos transferidos en la captura (metadatos; se calculan al primer pedido)."""
    return artifact_list(ctx)


@router.get("/artifacts/{artifact_id}/body")
def artifact_body(artifact_id: int, ctx: CtxDep):
    """Descarga un archivo completo como `.bin`; el nombre sale solo de `safe_name`."""
    content, safe_name = artifact_content(ctx, artifact_id)
    return Response(
        content=content, media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{safe_name}.bin"', "X-Content-Type-Options": "nosniff"},
    )
