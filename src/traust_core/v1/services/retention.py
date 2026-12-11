"""Artifact retention: an artifact kind's bytes past its configured window are deleted.

Only the bytes: the artifact table is append-only (its rows reject UPDATE and DELETE), so a
pruned document keeps its row (id, digest, uri) and its content answers 404, while its metadata
still reads. Kinds the config does not name are kept forever, and assessment-held documents are
never pruned — they are the audit record, not a cadence's snapshot.

A window bounds the bytes some artifact row names. Bytes no row names are what a recording left
when its transaction rolled back after staging; `OrphanedObjects` removes those once they are
older than a grace period. Rendered companions, which never get a row, are left alone.
"""

from __future__ import annotations

import json
import logging
from collections import Counter
from collections.abc import Mapping
from contextlib import nullcontext
from datetime import datetime, timedelta
from uuid import UUID

from traust_core.v1.errors import ConfigError, NotFoundError, RepositoryError, ValidationError
from traust_core.v1.models.assessment import Artifact
from traust_core.v1.models.base import Dto
from traust_core.v1.providers.clock import Clock
from traust_core.v1.repositories.objects.store import (
    ObjectKey,
    ObjectStore,
    ReclamationCheck,
    WriteTimes,
)
from traust_core.v1.repositories.traust.assessments import AssessmentsUnitOfWork
from traust_core.v1.services.artifact_publishing import ArtifactLane, staged_key

log = logging.getLogger(__name__)
_BATCH = 500  # expired documents read per page of one kind's pass
_CURSOR = "state/retention/{kind}.json"  # where a kind's pass resumes, in the store it prunes
# Staging and its transaction share one call; bytes younger than this may still be published.
ORPHAN_GRACE = timedelta(days=7)
_ARTIFACTS = "artifacts"
_ORPHAN_BATCH = 50  # keys deleted per hold of the bytes lock: writers wait at most one batch
_CATALOG = "state/orphans/catalog.json"  # the catalog the store's orphans are judged against


class Pruned(Dto):
    """One kind's pass: removed, still referenced by a surviving row, unreadable rows, and the
    failure that ended the pass early (`stopped`, None when the kind finished)."""

    kind: str
    window: timedelta
    deleted: int
    retained: int
    unreadable: int
    stopped: str | None = None

    @property
    def complete(self) -> bool:
        return self.stopped is None


class Sweep(Dto):
    """The pass over every configured kind."""

    kinds: tuple[Pruned, ...] = ()

    @property
    def complete(self) -> bool:
        return all(pruned.complete for pruned in self.kinds)


class ArtifactRetention:
    """Delete an artifact kind's bytes past its window; a kind with no window is left alone."""

    def __init__(
        self,
        objects: ObjectStore,
        uow: AssessmentsUnitOfWork,
        clock: Clock,
        windows: Mapping[str, timedelta],
    ) -> None:
        self._objects = objects
        self._rows = ArtifactLane(uow)
        self._clock = clock
        self._windows = dict(windows)

    def sweep(self, *, full: bool = False) -> Sweep:
        """Every configured kind, by name for a stable log and result; `full` ignores where the
        last pass stopped and walks each kind from its oldest expired row again."""
        return Sweep(
            kinds=tuple(
                pruned
                for kind in sorted(self._windows)
                if (pruned := self.prune(kind, full=full)) is not None
            )
        )

    def prune(self, kind: str, *, full: bool = False) -> Pruned | None:
        """One kind's expired imported documents; None when the config gives the kind no window."""
        window = self._windows.get(kind)
        if window is None:
            return None
        cutoff = self._clock.now() - window
        cursor = None if full else self._cursor(kind)
        deleted = retained = unreadable = 0
        first = True
        while rows := self._expired(kind, cutoff, cursor):
            if first:
                # Check that the store is there and that pruning actually reclaims its bytes.
                first = False
                try:
                    self._objects.ready()
                    if isinstance(self._objects, ReclamationCheck):
                        self._objects.check_reclamation()
                except RepositoryError as e:
                    return self._failed(kind, window, e, deleted, retained, unreadable)
            kept: set[str] | None = None
            for row in rows:
                try:
                    key = ObjectKey.parse(row.uri)
                except ValidationError:
                    unreadable += 1
                    continue
                try:
                    present = self._objects.exists(key)
                except ValidationError:
                    unreadable += 1  # a key that resolves outside the store is never touched
                    continue
                except RepositoryError as e:
                    return self._failed(kind, window, e, deleted, retained, unreadable)
                if not present:
                    continue
                if kept is None:
                    # Read per page, not per pass: whatever a surviving row referenced since
                    # the last page stays protected before this page's bytes go.
                    kept = self._kept(kind, cutoff)
                if row.uri in kept:
                    retained += 1
                    continue
                try:
                    self._objects.delete(key)
                except ValidationError:
                    unreadable += 1  # a key that resolves outside the store is never deleted
                    continue
                except RepositoryError as e:
                    return self._failed(kind, window, e, deleted, retained, unreadable)
                deleted += 1
            assert rows[-1].created_at is not None and rows[-1].id is not None
            cursor = (rows[-1].created_at, rows[-1].id)
            self._resume(kind, cursor)
        if deleted or retained or unreadable:
            log.info(
                "artifact retention kind=%s window=%s deleted=%d retained=%d unreadable=%d",
                kind,
                window,
                deleted,
                retained,
                unreadable,
            )
        return Pruned(
            kind=kind, window=window, deleted=deleted, retained=retained, unreadable=unreadable
        )

    def _failed(
        self,
        kind: str,
        window: timedelta,
        error: RepositoryError,
        deleted: int,
        retained: int,
        unreadable: int,
    ) -> Pruned:
        """Stop the kind at its first refused store call, keeping what the pass did: a store that
        is down would otherwise be hammered once per document. The next pass resumes here."""
        log.warning("artifact retention stopped kind=%s after %d deleted: %s", kind, deleted, error)
        return Pruned(
            kind=kind,
            window=window,
            deleted=deleted,
            retained=retained,
            unreadable=unreadable,
            stopped=type(error).__name__,
        )

    def _kept(self, kind: str, cutoff: datetime) -> set[str]:
        return self._rows.kept(kind, cutoff)

    def _expired(
        self, kind: str, cutoff: datetime, after: tuple[datetime, UUID] | None
    ) -> list[Artifact]:
        return self._rows.expired(kind, cutoff, limit=_BATCH, after=after)

    def _cursor(self, kind: str) -> tuple[datetime, UUID] | None:
        """Where the last pass over the kind stopped; None when it never ran, or when the cursor
        is unreadable (which costs one full walk and nothing else)."""
        key = ObjectKey.parse(_CURSOR.format(kind=kind))
        try:
            raw = self._objects.get(self._objects.stat(key))
        except NotFoundError:
            return None
        except (RepositoryError, ValidationError) as e:
            log.warning(
                "artifact retention kind=%s: cursor unreadable (%s)", kind, type(e).__name__
            )
            return None
        try:
            document = json.loads(raw)
            return (datetime.fromisoformat(document["created_at"]), UUID(document["id"]))
        except (ValueError, KeyError, TypeError):
            log.warning("artifact retention kind=%s: unreadable cursor, walking the kind", kind)
            return None

    def _resume(self, kind: str, cursor: tuple[datetime, UUID]) -> None:
        """Remember the page just finished: the next pass starts after it instead of re-reading
        the rows whose bytes are already gone (append-only rows can never be marked pruned)."""
        key = ObjectKey.parse(_CURSOR.format(kind=kind))
        document = {"created_at": cursor[0].isoformat(), "id": str(cursor[1])}
        try:
            self._objects.put(key, json.dumps(document).encode())
        except RepositoryError as e:
            log.warning("artifact retention kind=%s: cursor not saved (%s)", kind, type(e).__name__)


class Orphans(Dto):
    """One orphan pass: artifact objects listed, unnamed bytes past the grace period (deleted
    when applied), unnamed bytes still inside it, whether the store is bound to this catalog,
    and the failure that ended the pass."""

    listed: int = 0
    orphaned: int = 0
    deleted: int = 0
    young: int = 0
    bound: bool = False
    stopped: str | None = None

    @property
    def complete(self) -> bool:
        return self.stopped is None


class OrphanedObjects:
    """Delete the staged artifact bytes no row names once they are past `ORPHAN_GRACE`: what a
    recording left when its transaction rolled back after staging. Deleting needs the store
    bound to this catalog (`bind`), and each batch holds the bytes lock writers of new rows
    take shared, so a row is never admitted for bytes this pass removed."""

    def __init__(self, objects: ObjectStore, uow: AssessmentsUnitOfWork, clock: Clock) -> None:
        self._objects = objects
        self._rows = ArtifactLane(uow)
        self._clock = clock

    def bind(self) -> UUID:
        """Bind the store to this catalog, by its first artifact row: an operator's call, made
        once, against the catalog that wrote the store. Refused for an empty catalog and for a
        store already bound to another."""
        catalog = self._rows.catalog()
        if catalog is None:
            raise ConfigError("this catalog has no artifact rows: it cannot own the store")
        bound = self._bound_to()
        if bound not in (None, catalog):
            raise ConfigError(f"the store is bound to catalog {bound}, not {catalog}")
        payload = json.dumps({"artifact_id": str(catalog)}).encode()
        self._objects.put(ObjectKey.parse(_CATALOG), payload)
        return catalog

    def sweep(self, *, apply: bool) -> Orphans:
        """Count the orphans; delete them only when `apply` and the store is bound here."""
        if not isinstance(self._objects, WriteTimes):
            raise ConfigError("the object store cannot tell when bytes were written")
        tally: Counter[str] = Counter()
        bound = False
        stopped = None
        cutoff = self._clock.now() - ORPHAN_GRACE
        try:
            self._objects.ready()
            catalog = self._rows.catalog()
            bound = catalog is not None and self._bound_to() == catalog
            if apply and not bound:
                raise ConfigError(
                    "the store is not bound to this catalog: run the pass with --bind first"
                )
            if apply and isinstance(self._objects, ReclamationCheck):
                self._objects.check_reclamation()
            named = self._rows.named()
            batch: list[ObjectKey] = []
            for key in self._objects.list(_ARTIFACTS):
                tally["listed"] += 1
                if staged_key(str(key)) and not _names(key) & named:
                    batch.append(key)
                if len(batch) == _ORPHAN_BATCH:
                    self._collect(self._objects, batch, cutoff, tally, apply=apply)
                    batch = []
            self._collect(self._objects, batch, cutoff, tally, apply=apply)
        except (RepositoryError, ValidationError) as e:
            log.warning("orphan sweep stopped after %d deleted: %s", tally["deleted"], e)
            stopped = type(e).__name__
        found = Orphans(**tally, bound=bound, stopped=stopped)
        if found.orphaned or found.young:
            log.info(
                "orphan sweep listed=%d orphaned=%d deleted=%d young=%d",
                found.listed,
                found.orphaned,
                found.deleted,
                found.young,
            )
        return found

    def _collect(
        self,
        objects: WriteTimes,
        batch: list[ObjectKey],
        cutoff: datetime,
        tally: Counter[str],
        *,
        apply: bool,
    ) -> None:
        if not batch:
            return
        # Counting deletes nothing, so it never holds writers back with the lock.
        guard = self._rows.bytes_exclusive() if apply else nullcontext(self._rows.named_among)
        with guard as named:
            # Under the lock no new row can be admitted: those committed since the pass read
            # every uri are seen here, and a writer that comes after finds its bytes gone.
            taken = named([name for key in batch for name in _names(key)])
            for key in batch:
                if _names(key) & taken:
                    continue
                try:
                    # a re-staged identical document rewrites its bytes: read just before deleting
                    written = objects.written_at(key)
                    if written is None:
                        continue
                    if written > cutoff:
                        tally["young"] += 1
                        continue
                    tally["orphaned"] += 1
                    if apply:
                        self._objects.delete(key)
                        tally["deleted"] += 1
                except ValidationError:
                    continue  # a key that resolves outside the store is never touched

    def _bound_to(self) -> UUID | None:
        try:
            raw = self._objects.get(self._objects.stat(ObjectKey.parse(_CATALOG)))
        except NotFoundError:
            return None
        try:
            artifact_id = json.loads(raw)["artifact_id"]
            if not isinstance(artifact_id, str):
                raise TypeError("artifact_id is not a string")
            return UUID(artifact_id)
        except (ValueError, KeyError, TypeError) as e:
            raise RepositoryError("the store's catalog binding is unreadable") from e


def _names(key: ObjectKey) -> set[str]:
    """How a row may name a staged key: the key itself, or the digest its name begins with."""
    return {str(key), str(key).rsplit("/", 1)[1][:64]}
