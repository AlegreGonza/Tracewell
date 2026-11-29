"""Controlador de «enrichment»: base local de ASN/país que aporta el usuario."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path

from fastapi import HTTPException

from backend.controllers.state import Ctx, _State
from backend.domain.enrichment.ip_database import attribution, load_database, lookup


def ipdb_status(state: _State) -> dict:
    loaded = state.ipdb  # una sola lectura: base y nombre no se desparejan
    if loaded is None:
        return {"loaded": False, "source": None, "ranges": 0, "fields": [], "attribution": None}
    db, name = loaded
    return {"loaded": True, "source": name, "ranges": db.ranges, "fields": db.fields,
            "attribution": attribution(db, name)}


@contextmanager
def _exclusive(state: _State):
    if not state.ipdb_busy.acquire(blocking=False):
        raise HTTPException(409, "hay una base de IP cargándose: esperá a que termine")
    try:
        yield
    finally:
        state.ipdb_busy.release()


def load_ipdb(ctx: Ctx, path: Path) -> dict:
    """Carga `path` (ya autorizado); si no sirve, queda la base anterior."""
    with _exclusive(ctx.state):
        ctx.state.ipdb = (load_database(path), path.name)  # solo el nombre: la ruta es del usuario
        return ipdb_status(ctx.state)


def clear_ipdb(ctx: Ctx) -> dict:
    with _exclusive(ctx.state):
        ctx.state.ipdb = None
        return ipdb_status(ctx.state)


def add_geo(ctx: Ctx, item: dict, ip_key: str = "ip", out_key: str = "geo") -> dict:
    """Agrega ASN/país de `item[ip_key]`; la clave solo aparece si hay base y cubre esa IP."""
    loaded = ctx.state.ipdb
    info = None if loaded is None else lookup(loaded[0], item[ip_key])
    if info is not None:
        item[out_key] = asdict(info)
    return item
