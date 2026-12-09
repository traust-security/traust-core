from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from traust_core.v1.errors import ConfigError, StoreRefused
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


class _Behind(RuntimeError):
    """The store is behind a migration channel; the check already logged the entries."""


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
        raise _Behind("the store is behind the db-contract channel")
    waiting = ctx.pending_data_migrations()
    if waiting:
        names = ", ".join(entry.name for entry in waiting)
        log.warning("readyz: %d pending data migration(s): %s", len(waiting), names)
        raise _Behind("the store is behind the data channel")


def _check_object_store(ctx: Any) -> None:
    object_store_answers(ctx.object_store)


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
    except StoreRefused as refusal:
        # the open's refusal: it logged its own warning with the reason, so DEBUG here
        log.debug("readyz: the store refused to open (%s)", refusal)
        checks["database"] = "failed"
        ok = False
    except ConfigError as error:
        # a setup error (URL, credentials) nothing logged yet: its text, never a traceback
        log.warning("readyz: the store cannot be configured (%s)", error)
        checks["database"] = "failed"
        ok = False
    except Exception:
        log.warning("readyz: database check failed", exc_info=True)
        checks["database"] = "failed"
        ok = False

    try:
        _check_migrations(ctx)
        checks["migrations"] = "ok"
    except _Behind:
        checks["migrations"] = "failed"
        ok = False
    except Exception as error:
        # the error's text can carry the statement: its class at WARNING, the rest at DEBUG
        log.warning("readyz: could not read the migration channels (%s)", type(error).__name__)
        log.debug("readyz: migration channel read failed", exc_info=True)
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
