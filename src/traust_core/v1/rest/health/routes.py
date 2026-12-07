from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from traust_core.v1.models.base import Dto
from traust_core.v1.repositories.objects.probe import object_store_answers
from traust_core.v1.repositories.sql import database_answers

router = APIRouter(tags=["health"])

log = logging.getLogger(__name__)


class Health(Dto):
    status: str


class Ready(Dto):
    status: str
    checks: dict[str, str]


@router.get("/v1/healthz")
async def healthz() -> Health:
    """Liveness: the process answers. No auth, no database."""
    return Health(status="ok")


def _check_database(ctx: Any) -> None:
    database_answers(ctx.database)


def _check_migrations(ctx: Any) -> None:
    """The store stands current against the db-contract and data channels (read-only —
    "not even the stamp table"). ctx.database folds the same refusals in, indistinguishable
    from "unreachable" in the body; this is the named check that tells them apart."""
    pending = ctx.pending_db_upgrades()
    if pending:
        names = ", ".join(u.name for u in pending)
        log.warning("readyz: %d pending db upgrade(s): %s", len(pending), names)
        raise RuntimeError("the store is behind the db-contract channel")
    waiting = ctx.pending_data_migrations()
    if waiting:
        names = ", ".join(entry.name for entry in waiting)
        log.warning("readyz: %d pending data migration(s): %s", len(waiting), names)
        raise RuntimeError("the store is behind the data channel")


def _check_object_store(ctx: Any) -> None:
    # artifacts_path() raises when s3 is configured, so it is only read for a
    # local store — hoisting it unconditionally made every S3 deployment report
    # object_store failed, 503 forever (the review's REGRESSION).
    s3_configured = ctx.config.artifacts.s3 is not None
    local_root = None if s3_configured else ctx.config.artifacts_path()
    object_store_answers(ctx.object_store, s3_configured=s3_configured, local_root=local_root)


@router.get("/v1/readyz", response_model=None)
def readyz(request: Request) -> JSONResponse | Ready:
    """Readiness: the dependencies a request needs are reachable. No auth; the body
    names only ok/failed per check, never the error. Plain `def`: the checks block on
    the database and object store, so they run in the threadpool, never on the event
    loop liveness answers on."""
    ctx = request.app.state.context
    checks: dict[str, str] = {}
    ok = True

    try:
        _check_database(ctx)
        checks["database"] = "ok"
    except Exception:
        log.warning("readyz: database check failed", exc_info=True)
        checks["database"] = "failed"
        ok = False

    try:
        _check_migrations(ctx)
        checks["migrations"] = "ok"
    except Exception:
        log.warning("readyz: store is behind a migration channel", exc_info=True)
        checks["migrations"] = "failed"
        ok = False

    try:
        _check_object_store(ctx)
        checks["object_store"] = "ok"
    except Exception:
        log.warning("readyz: object store check failed", exc_info=True)
        checks["object_store"] = "failed"
        ok = False

    if not ok:
        body = Ready(status="unavailable", checks=checks).model_dump(mode="json")
        return JSONResponse(status_code=503, content=body)
    return Ready(status="ready", checks=checks)
