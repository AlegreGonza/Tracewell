"""Rutas de la base local de ASN/país (`/api/ip-database`)."""
from __future__ import annotations

from fastapi import APIRouter
from pydantic import BaseModel, Field

from backend.controllers.enrichment import clear_ipdb, ipdb_status, load_ipdb
from backend.controllers.state import CtxDep
from backend.domain.files import IP_DB_EXTENSIONS, require_allowed_file

router = APIRouter(prefix="/api")


class IpDatabaseRequest(BaseModel):
    path: str = Field(min_length=1, max_length=4096)


@router.get("/ip-database")
def ip_database_status(ctx: CtxDep):
    return ipdb_status(ctx.state)


@router.post("/ip-database")
def ip_database_load(req: IpDatabaseRequest, ctx: CtxDep):
    """Con una base al tope puede tardar decenas de segundos; corre en el grupo de hilos, no en el bucle de eventos."""
    path = require_allowed_file(req.path, ctx.allowed_dirs, "archivo CSV o TSV", IP_DB_EXTENSIONS, ctx.grants)
    return load_ipdb(ctx, path)  # además, `load_database` rechaza toda ruta de red


@router.delete("/ip-database")
def ip_database_clear(ctx: CtxDep):
    return clear_ipdb(ctx)
