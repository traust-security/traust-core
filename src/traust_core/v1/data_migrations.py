"""Core's upgrade machinery: the db contract's channel onboarding for a store
from before it, and the data channel's versioned Python entries that fill
what the application knows.

The contracts channel owns shape (DDL) and its runner; traust_core.v1.repositories
owns repositories; this module owns what opening a store (or the operator's
doors) does with them: verifying what a pre-channel store carries (one sentinel
column per shipped script, in channel order, stopping at the first gap),
stamping the verified prefix in one transaction, and applying the remainder
through the numbered runner. A store is never stamped for objects it does not
carry, and the stamp table is never created ahead of the stamps it records.

The data channel fills what the application knows - migrations that need
application logic SQL cannot carry (the state projection's fold is
the first). Entries are plain callables over an engine, ordered, hash-stamped
on a core-owned bookkeeping table (`core_upgrade`), applied once and a no-op
forever after - mirroring the contracts runner deliberately.

An entry must be safe to replay: it commits its own work and its stamp
separately, so a crash between the two re-runs the entry - the backfill only
fills NULLs, and every future entry must hold the same property.

A deployed database's data migrations are its deployment's, exactly as its
DDL upgrades are: `Context` refuses to open a store with pending entries
rather than apply them behind its operator's back. Local stores apply the
channel at open, after the DDL channel - an entry may assume every DDL
script has run.

The runner is an implementation, not a contract: each entry is a plain
callable so a later runner (Alembic in runner-only mode is the named growth
path) can adopt them unchanged.
"""

from __future__ import annotations

import contextlib
import hashlib
import inspect
import logging
import re
from collections.abc import Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING
from uuid import UUID

import sqlalchemy as sa
from sqlalchemy.engine import Engine

from traust_core.v1 import contracts
from traust_core.v1.errors import ConfigError, StoreRefused
from traust_core.v1.models.findings import MOVE_FIELDS
from traust_core.v1.repositories.sql import Dialect, on_driver_connection

if TYPE_CHECKING:
    from traust_core.v1.repositories.objects import ObjectStore
    from traust_core.v1.services.exposure import AdvisoryCvssReader

log = logging.getLogger(__name__)

_STAMP_DDL = {
    "postgresql": """
        CREATE TABLE IF NOT EXISTS core_upgrade (
            name TEXT PRIMARY KEY,
            sha256 TEXT NOT NULL,
            applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )
    """,
    "sqlite": """
        CREATE TABLE IF NOT EXISTS core_upgrade (
            name TEXT PRIMARY KEY,
            sha256 TEXT NOT NULL,
            applied_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
        )
    """,
}


class DataMigrationError(Exception):
    """The data channel, or a database's stamps, violate the entry contract."""


@dataclass(frozen=True, slots=True)
class DataMigration:
    """One entry: a callable over the engine, hashed by its own source so an
    edit after databases applied it is refused (fix forward with a new entry)."""

    name: str
    fn: (
        Callable[[Engine, AdvisoryCvssReader | None], None]
        | Callable[[Engine, ObjectStore | None], None]
    )
    # an entry that reads artifact bytes takes the object store instead of the cvss reader
    reads_objects: bool = False

    @property
    def sha256(self) -> str:
        return hashlib.sha256(inspect.getsource(self.fn).encode()).hexdigest()


def _state_projection_backfill(engine: Engine, cvss: AdvisoryCvssReader | None) -> None:
    """Stamp the folded state on every finding's latest decision: the decisions
    written before the projection existed. Fresh stores carry none and finish
    in seconds; replay is safe (the stamp fills NULLs only)."""
    from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
    from traust_core.v1.services.findings import state_history
    from traust_core.v1.services.findings.rating import RatingConfig, RatingPolicy

    uow = SqlTraustUnitOfWork(engine)
    rating = RatingPolicy(RatingConfig())
    with uow.write() as u:
        repository_ids = [
            row[0] for row in uow.connection.execute(sa.text("SELECT id FROM repository"))
        ]
        result = state_history.backfill(u, rating, repository_ids, cvss)
        u.commit()
    log.info(
        "data channel: state projection stamped=%d absent=%d",
        result.stamped,
        result.absent,
        extra={"operation": "data.apply", "outcome": "stamped", "count": result.stamped},
    )


def _finding_current_backfill(engine: Engine, cvss: AdvisoryCvssReader | None) -> None:
    """Stamp every finding's current answer (state, effective severity, decided) from the
    fold: the findings written before core stamped them. Replay is safe (a restamp)."""
    from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
    from traust_core.v1.services.findings import state_history
    from traust_core.v1.services.findings.rating import RatingConfig, RatingPolicy

    uow = SqlTraustUnitOfWork(engine)
    rating = RatingPolicy(RatingConfig())
    with uow.write() as u:
        repository_ids = [
            row[0] for row in uow.connection.execute(sa.text("SELECT id FROM repository"))
        ]
        stamped = state_history.restamp_all(u, rating, repository_ids, cvss)
        u.commit()
    log.info(
        "data channel: finding current answer stamped=%d",
        stamped,
        extra={"operation": "data.apply", "outcome": "stamped", "count": stamped},
    )


def _artifact_role_backfill(engine: Engine, cvss: AdvisoryCvssReader | None) -> None:
    """Stamp the report artifacts' roles: the baseline audit and the cumulative restatement
    share kind = schema = 'report', and the row never kept which was which (the parse-time
    knowledge died with the publishing call). The one signal that survived is the arrival
    order, applied here once at the data level, partitioned per audit history: each
    (repository, component target) pair — whole-repository audits in their own NULL-target
    partition — ranks its own earliest report as the baseline, the rest cumulative. The
    same approximation consumers make per request, with its known failure (a corpus holding
    only a restatement labels it baseline) now a stored fact, and a failed heuristic a
    visible one. Imported report artifacts belong to no repository and keep NULL. Replay is
    safe: the stamp fills NULLs only."""
    with engine.begin() as connection:
        result = connection.execute(
            sa.text(
                """
                WITH ranked AS (
                    SELECT a.id AS id,
                           ROW_NUMBER() OVER (
                               PARTITION BY ref.repository_id, s.target_purl
                               ORDER BY a.created_at, a.id
                           ) AS arrival
                    FROM artifact AS a
                    JOIN assessment AS s ON s.id = a.assessment_id
                    JOIN repository_ref AS ref ON ref.id = s.repository_ref_id
                    WHERE a.kind = 'report'
                )
                UPDATE artifact
                SET role = CASE WHEN ranked.arrival = 1 THEN 'baseline' ELSE 'cumulative' END
                FROM ranked
                WHERE artifact.id = ranked.id AND artifact.role IS NULL
                """
            )
        )
        stamped = (
            connection.exec_driver_sql("SELECT changes()").scalar_one()
            if engine.dialect.name == "sqlite"
            else result.rowcount
        )
    log.info(
        "data channel: artifact role stamped=%d",
        stamped,
        extra={"operation": "data.apply", "outcome": "stamped", "count": stamped},
    )


def _assessment_impact_backfill(engine: Engine, objects: ObjectStore | None) -> None:
    """Give every impact assessment recorded before `assessment_impact` (contracts 0014) its
    row, from its impact-analysis document: the advisory, pin and verdict it states. One
    whose advisory the registry never kept stays without one, as the reads already skip
    it. Replay is safe: only an assessment without a row gets one."""
    from traust_core.v1.models.artifacts import ImpactAnalysisArtifact
    from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
    from traust_core.v1.services.artifact_publishing import stored_bytes
    from traust_core.v1.services.exposure import assessment_impact_of

    uow = SqlTraustUnitOfWork(engine)
    filled = skipped = 0
    with uow.write() as u:
        rows = u.connection.execute(
            sa.text(
                "SELECT s.id, a.id FROM assessment AS s"
                " JOIN artifact AS a ON a.assessment_id = s.id AND a.kind = :kind"
                " LEFT JOIN assessment_impact AS i ON i.assessment_id = s.id"
                " WHERE s.kind = 'impact' AND i.id IS NULL"
            ),
            {"kind": ImpactAnalysisArtifact.schema},
        ).all()
        rows = [(UUID(str(assessment)), UUID(str(artifact))) for assessment, artifact in rows]
        if rows and objects is None:
            raise DataMigrationError("assessment_impact backfill reads artifacts: no object store")
        artifacts = {a.id: a for a in u.artifacts.list_by_ids([artifact for _, artifact in rows])}
        for assessment_id, artifact_id in rows:
            assert objects is not None
            doc = ImpactAnalysisArtifact.parse(stored_bytes(objects, artifacts[artifact_id]))
            facts = assessment_impact_of(u, assessment_id, doc)
            if facts is None:
                skipped += 1
                continue
            u.assessment_impacts.add(facts)
            filled += 1
        u.commit()
    log.info(
        "data channel: assessment_impact filled=%d skipped=%d (advisory never kept)",
        filled,
        skipped,
        extra={"operation": "data.apply", "outcome": "stamped", "count": filled},
    )


def _severity_review_backfill(engine: Engine, cvss: AdvisoryCvssReader | None) -> None:
    """D16: open one `severity_without_evidence` review per decision a person recorded with a
    severity level before levels were refused, in force (not restated); its level keeps applying
    until the review settles. An assessor's level (a cloud-config audit's rubric level, even one a
    restatement carried onto a person's row) is read as its occurrence's reported level instead
    and opens none. Then restamp every finding's
    current answer under the new fold. Replay is safe: a decision that has such a review, in
    any status, gets no second one, and the restamp is a restamp."""
    from traust_core.v1.models.findings import (
        ReviewItem,
        judgement_order,
        normalize_decision,
        persons_level,
    )
    from traust_core.v1.models.vocabulary import ReviewItemStatus, ReviewReason
    from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
    from traust_core.v1.services.findings import state_history
    from traust_core.v1.services.findings.rating import RatingConfig, RatingPolicy

    reason = ReviewReason.SEVERITY_WITHOUT_EVIDENCE
    uow = SqlTraustUnitOfWork(engine)
    opened = 0
    with uow.write() as u:
        rows = u.connection.execute(
            sa.text(
                "SELECT DISTINCT finding_id FROM decision"
                " WHERE severity IS NOT NULL AND assessment_id IS NULL"
            )
        ).all()
        for finding_id in sorted((UUID(str(row[0])) for row in rows), key=str):
            reviewed = {
                item.decision_id
                for item in u.review_items.list_for_finding(finding_id)
                if item.reason == reason
            }
            history = u.decisions.list_for_finding(finding_id)
            for decision in judgement_order(history):  # in force: restated decisions left out
                if (
                    normalize_decision(decision).severity is not None
                    and persons_level(decision, history)  # never an assessor's, even restated
                    and decision.id not in reviewed
                ):
                    u.review_items.add(
                        ReviewItem(
                            finding_id=finding_id,
                            decision_id=decision.id,
                            reason=reason,
                            status=ReviewItemStatus.PENDING,
                        )
                    )
                    opened += 1
        repository_ids = [
            row[0] for row in u.connection.execute(sa.text("SELECT id FROM repository"))
        ]
        stamped = state_history.restamp_all(u, RatingPolicy(RatingConfig()), repository_ids, cvss)
        u.commit()
    log.info(
        "data channel: severity reviews opened=%d, finding current answer stamped=%d",
        opened,
        stamped,
        extra={"operation": "data.apply", "outcome": "stamped", "count": opened},
    )


def run_data_channel(
    engine: Engine,
    *,
    local: bool,
    cvss: AdvisoryCvssReader | None,
    objects: ObjectStore | None = None,
) -> None:
    """The data channel follows the DDL channel's rule: a local store applies it,
    a configured database's data migrations are its deployment's - pending ones
    are refused, not applied behind its operator's back."""
    if local:
        run(engine, cvss=cvss, objects=objects)
        return
    waiting = pending(engine)
    if waiting:
        names = ", ".join(entry.name for entry in waiting)
        log.warning(
            "configured database refused: behind the data channel, %d entr(y/ies) pending: %s "
            "- its deployment applies them, not this open",
            len(waiting),
            names,
            extra={"operation": "store.bootstrap", "outcome": "refused_pending_data"},
        )
        raise StoreRefused(
            f"the database is behind the data channel ({len(waiting)} pending: {names}): "
            "a configured database's data migrations are its deployment's - apply them "
            "with `traust-server db upgrade --apply` (Context.apply_data_migrations()) "
            "with its owners"
        )


ENTRIES: tuple[DataMigration, ...] = (
    DataMigration("0001_state_projection_backfill", _state_projection_backfill),
    DataMigration("0002_finding_current_backfill", _finding_current_backfill),
    # the same restamp, run again: the stamp now carries the validity (contracts 0006)
    DataMigration("0003_finding_current_validity_backfill", _finding_current_backfill),
    DataMigration("0004_finding_current_cvss_backfill", _finding_current_backfill),
    DataMigration("0005_artifact_role_backfill", _artifact_role_backfill),
    # the same restamp: the vendor source and its product-scoped scores select anew (D2)
    DataMigration("0006_finding_current_vendor_cvss_backfill", _finding_current_backfill),
    DataMigration(
        "0007_assessment_impact_backfill", _assessment_impact_backfill, reads_objects=True
    ),
    # D16: a review per pre-D16 severity level; cloud-config levels read as the occurrence's
    DataMigration("0008_severity_without_evidence_reviews", _severity_review_backfill),
)


def pending(engine: Engine) -> list[DataMigration]:
    """Entries the database has not run, in order, read without touching the schema; drift
    is refused either way."""
    with engine.connect() as conn:
        if not sa.inspect(conn).has_table("core_upgrade"):
            return list(ENTRIES)
        stamped = {
            str(name): str(sha)
            for name, sha in conn.exec_driver_sql(
                "SELECT name, sha256 FROM core_upgrade"
            ).fetchall()
        }
    authored = {entry.name: entry for entry in ENTRIES}
    for name in sorted(set(stamped) - set(authored)):
        raise DataMigrationError(f"the database ran data migration {name}, which ships no more")
    waiting: list[DataMigration] = []
    for entry in ENTRIES:
        recorded = stamped.get(entry.name)
        if recorded is None:
            waiting.append(entry)
        elif recorded != entry.sha256:
            raise DataMigrationError(
                f"data migration {entry.name} changed after databases applied it: "
                "fix forward with a new entry"
            )
    return waiting


def run(
    engine: Engine, *, cvss: AdvisoryCvssReader | None, objects: ObjectStore | None = None
) -> list[DataMigration]:
    """Apply pending entries; each commits its work, then its stamp. `cvss` reads the
    advisories' authority scores, so a restamped severity is the views' own; `objects`
    reads the artifacts an entry rebuilds facts from."""
    applied: list[DataMigration] = []
    with _one_runner(engine):
        with engine.begin() as conn:
            conn.exec_driver_sql(_STAMP_DDL[engine.dialect.name])
        for entry in pending(engine):
            try:
                if entry.reads_objects:
                    entry.fn(engine, objects)  # type: ignore[arg-type]
                else:
                    entry.fn(engine, cvss)  # type: ignore[arg-type]
                with engine.begin() as conn:
                    conn.exec_driver_sql(_insert(engine), (entry.name, entry.sha256))
                    recorded = conn.exec_driver_sql(_stamp_of(engine), (entry.name,)).scalar_one()
            except Exception as error:
                # the driver's text can carry the statement: the entry and the error's class
                raise DataMigrationError(
                    f"data migration {entry.name} failed ({type(error).__name__})"
                ) from error
            if recorded != entry.sha256:  # another runner stamped another revision meanwhile
                raise DataMigrationError(
                    f"data migration {entry.name} was stamped with another revision while it ran"
                )
            applied.append(entry)
    return applied


@contextlib.contextmanager
def _one_runner(engine: Engine) -> Iterator[None]:
    """One data-channel runner per database: an overlapping deploy job waits, then finds the
    entries stamped. A local store's opens are serialized in its process."""
    if engine.dialect.name != "postgresql":
        yield
        return
    conn: sa.Connection | None = None
    try:
        conn = engine.connect()
        conn.exec_driver_sql("SELECT pg_advisory_lock(hashtext('traust-core:data-channel'))")
        conn.commit()
    except Exception as error:
        if conn is not None:  # the lock may be held already: end the session, never pool it
            with contextlib.suppress(Exception):
                conn.invalidate()
        raise DataMigrationError(
            f"could not take the data channel's runner lock ({type(error).__name__})"
        ) from error
    with conn:
        try:
            yield
        finally:
            try:
                conn.exec_driver_sql(
                    "SELECT pg_advisory_unlock(hashtext('traust-core:data-channel'))"
                )
                conn.commit()
            except Exception as error:
                # end the session, never pool it holding the lock; the stamped entries stand
                conn.invalidate()
                log.warning("data channel: runner lock release failed (%s)", type(error).__name__)


def _stamp_of(engine: Engine) -> str:
    placeholder = "?" if engine.dialect.name == "sqlite" else "%s"
    return f"SELECT sha256 FROM core_upgrade WHERE name = {placeholder}"


def _insert(engine: Engine) -> str:
    placeholder = "?" if engine.dialect.name == "sqlite" else "%s"
    return (
        f"INSERT INTO core_upgrade (name, sha256) VALUES ({placeholder}, {placeholder}) "
        "ON CONFLICT (name) DO NOTHING"
    )


_STAMP_TABLE = {Dialect.POSTGRES: "traust.db_upgrade", Dialect.SQLITE: "db_upgrade"}
_EXISTS = {
    Dialect.POSTGRES: (
        "SELECT 1 FROM information_schema.tables "
        "WHERE table_schema = 'traust' AND table_name = 'db_upgrade'"
    ),
    Dialect.SQLITE: "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'db_upgrade'",
}
_BEGIN = {Dialect.POSTGRES: "BEGIN", Dialect.SQLITE: "BEGIN IMMEDIATE"}


def store_populated(engine: Engine) -> bool:
    """Any namespace's tables count as a populated store: on postgres they live
    in the traust schemas, not the default one ``get_table_names()`` inspects."""
    inspector = sa.inspect(engine)
    if Dialect.of(engine) == Dialect.POSTGRES:
        return any(
            inspector.get_table_names(schema=schema)
            for schema in ("traust", "traust_ops", "traust_ledger")
            if schema in inspector.get_schema_names()
        )
    return bool(inspector.get_table_names())


def channel_stamped(engine: Engine) -> bool:
    """The stamp table with at least one stamp in it: an empty one is the wreck a
    crashed enrollment leaves behind, not an enrolled store."""
    dialect = Dialect.of(engine)
    schema = "traust" if dialect == Dialect.POSTGRES else None
    if not sa.inspect(engine).has_table("db_upgrade", schema=schema):
        return False
    with engine.connect() as connection:
        return bool(
            connection.exec_driver_sql(f"SELECT 1 FROM {_STAMP_TABLE[dialect]} LIMIT 1").fetchone()
        )


# One sentinel column per shipped channel script, in channel order: a store
# carrying it is presumed to have applied that script whole. Verification walks
# the channel in order and stops at the first missing one, so a store from
# before the channel starts on it with everything it demonstrably carries
# stamped and everything else applied by the runner - never stamped over.
# A shipped script without a sentinel (a later core predates this map) is
# never stamped here, only run. One column is a proof of presence, not of
# shape: a store whose columns arrived by hand is its operator's to resolve.
# A script that adds no column is proved by the object it creates instead
# (its PostgreSQL constraint, every SQLite trigger it installs on its table,
# every index it creates).
_Sentinel = Callable[[sa.Inspector, bool], bool]


def _column(table: str, column: str, ops: bool = False) -> _Sentinel:
    def carries(inspector: sa.Inspector, postgres: bool) -> bool:
        schema = ("traust_ops" if ops else "traust") if postgres else None
        qualified = table if postgres else (f"ops_{table}" if ops else table)
        return inspector.has_table(qualified, schema=schema) and any(
            c["name"] == column for c in inspector.get_columns(qualified, schema=schema)
        )

    return carries


def _object(table: str, constraint: str, triggers: tuple[str, ...]) -> _Sentinel:
    def carries(inspector: sa.Inspector, postgres: bool) -> bool:
        if postgres:
            if not inspector.has_table(table, schema="traust"):
                return False
            checks = inspector.get_check_constraints(table, schema="traust")
            return any(c["name"] == constraint for c in checks)
        # every trigger the script installs, each on its table: one name alone
        # would stamp the script while the runner never installs the rest
        with inspector.bind.connect() as connection:
            installed = {
                str(name)
                for (name,) in connection.exec_driver_sql(
                    "SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = ?",
                    (table,),
                )
            }
        return set(triggers) <= installed

    return carries


def _indexes(*indexes: tuple[str, str]) -> _Sentinel:
    """Every (table, index) a script creates: one name alone would stamp a script the runner
    never finished. A store carrying some but not all runs the script, whose
    `CREATE INDEX IF NOT EXISTS` creates only the missing ones."""

    def carries(inspector: sa.Inspector, postgres: bool) -> bool:
        schema = "traust" if postgres else None
        return all(
            inspector.has_table(table, schema=schema)
            and any(i["name"] == index for i in inspector.get_indexes(table, schema=schema))
            for table, index in indexes
        )

    return carries


_PG_TRIGGERS = (
    "SELECT c.relname, t.tgname, t.tgenabled FROM pg_trigger t "
    "JOIN pg_class c ON c.oid = t.tgrelid "
    "JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'traust'"
)


@dataclass(frozen=True, slots=True)
class _Triggers:
    """Every one of a script's guards, by (table, trigger), each on its own table (and, on
    PostgreSQL, firing for ordinary sessions: enabled, never replica-only): one name alone
    would stamp a script the runner never finished."""

    postgres: tuple[tuple[str, str], ...]
    sqlite: tuple[tuple[str, str], ...]

    def __call__(self, inspector: sa.Inspector, postgres_store: bool) -> bool:
        with inspector.bind.connect() as connection:
            if postgres_store:
                rows = connection.exec_driver_sql(_PG_TRIGGERS)
                found = {(table, name) for table, name, enabled in rows if enabled in ("O", "A")}
                return set(self.postgres) <= found
            rows = connection.exec_driver_sql(
                "SELECT name, tbl_name FROM sqlite_master WHERE type = 'trigger'"
            )
            return set(self.sqlite) <= {(table, name) for name, table in rows}

    def partly(self, inspector: sa.Inspector, postgres_store: bool) -> bool:
        """Whether a PostgreSQL store has any of the guards, enabled or not: its script creates
        each unconditionally, so it can't run over one (SQLite's creates only those missing)."""
        if not postgres_store:
            return False
        with inspector.bind.connect() as connection:
            found = {(table, name) for table, name, _ in connection.exec_driver_sql(_PG_TRIGGERS)}
        return bool(set(self.postgres) & found)


def _triggers(postgres: Sequence[tuple[str, str]], sqlite: Sequence[tuple[str, str]]) -> _Triggers:
    return _Triggers(tuple(postgres), tuple(sqlite))


def _guarding(table: str, triggers: tuple[str, str], column: str) -> _Sentinel:
    """A script's recreated guard (PostgreSQL's trigger, SQLite's), proved by its definition
    naming `column`: the older guard of the same name doesn't (and, on PostgreSQL, firing for
    ordinary sessions)."""
    postgres_trigger, sqlite_trigger = triggers

    def carries(inspector: sa.Inspector, postgres_store: bool) -> bool:
        with inspector.bind.connect() as connection:
            if postgres_store:
                found = connection.exec_driver_sql(
                    "SELECT pg_get_triggerdef(t.oid) FROM pg_trigger t "
                    "JOIN pg_class c ON c.oid = t.tgrelid "
                    "JOIN pg_namespace n ON n.oid = c.relnamespace "
                    "WHERE n.nspname = 'traust' AND c.relname = %(table)s "
                    "AND t.tgname = %(name)s AND t.tgenabled IN ('O', 'A')",
                    {"table": table, "name": postgres_trigger},
                ).scalar()
            else:
                found = connection.exec_driver_sql(
                    "SELECT sql FROM sqlite_master WHERE type = 'trigger' "
                    "AND tbl_name = ? AND name = ?",
                    (table, sqlite_trigger),
                ).scalar()
        return found is not None and re.search(rf"\b{column}\b", str(found)) is not None

    return carries


@dataclass(frozen=True, slots=True)
class _Every:
    """A script that adds columns and guards: proved by all of them. A store carrying some
    but not all (`partly`) can't take the script again, its columns being there already."""

    parts: tuple[_Sentinel, ...]

    def __call__(self, inspector: sa.Inspector, postgres_store: bool) -> bool:
        return all(part(inspector, postgres_store) for part in self.parts)

    def partly(self, inspector: sa.Inspector, postgres_store: bool) -> bool:
        return any(part(inspector, postgres_store) for part in self.parts)


def _every(*sentinels: _Sentinel) -> _Every:
    return _Every(sentinels)


def _some(carries: _Sentinel, inspector: sa.Inspector, postgres_store: bool) -> bool:
    """Whether the store carries any of a script's objects: all of them, or part of a script
    proved by several."""
    if isinstance(carries, _Every):
        return carries.partly(inspector, postgres_store)
    return carries(inspector, postgres_store) or (
        isinstance(carries, _Triggers) and carries.partly(inspector, postgres_store)
    )


_ADVISORY_GUARDS = ("advisory", "advisory_package")


_CHANNEL_PREFIX_SENTINELS: tuple[tuple[str, _Sentinel], ...] = (
    ("0001_repository_disposition", _column("repository", "disposition")),
    ("0002_finding_state_columns", _column("decision", "folded_state")),
    ("0003_run_order_input", _column("run_order", "input_artifact_id", ops=True)),
    ("0004_run_order_lease_generation", _column("run_order", "lease_generation", ops=True)),
    ("0005_component_target_purl", _column("assessment", "target_purl")),
    ("0006_finding_current_validity", _column("finding", "current_validity")),
    ("0007_decision_challenged_cvss_vector", _column("decision", "challenged_cvss_vector")),
    ("0008_finding_current_cvss_score", _column("finding", "current_cvss_score")),
    ("0009_artifact_role", _column("artifact", "role")),
    (
        "0010_artifact_role_report",
        _object(
            "artifact",
            "chk_artifact_role_report",
            (
                "artifact_role_report_insert",
                "artifact_role_report_update",
                "artifact_reject_rowid_update",
            ),
        ),
    ),
    ("0011_finding_package", _column("finding", "package_id")),
    (
        "0012_advisory_append_only",
        _triggers(
            [
                (t, f"{t}_reject_{guard}")
                for t in _ADVISORY_GUARDS
                for guard in ("mutation", "truncate")
            ],
            [
                (t, f"{t}_reject_{guard}")
                for t in _ADVISORY_GUARDS
                for guard in ("replace", "rowid_replace", "nonpositive_rowid", "update", "delete")
            ],
        ),
    ),
    (
        "0013_decision_rebaseline_move",
        _every(
            *(_column("decision", column) for column in MOVE_FIELDS),
            _guarding(
                "decision",
                ("decision_reject_mutation", "decision_reject_update"),
                "to_fingerprint",
            ),
            _triggers(
                [("decision", "decision_reject_delete")],
                [
                    ("decision", f"decision_reject_{guard}")
                    for guard in ("reused_id", "replace", "rowid_replace", "nonpositive_rowid")
                ],
            ),
        ),
    ),
    ("0014_assessment_impact", _column("assessment_impact", "classification")),
    ("0015_dependency_replacement", _column("dependency", "replacement_package_id")),
    (
        "0016_advisory_created_index",
        _indexes(
            ("advisory", "idx_advisory_created"),
            ("advisory_package", "idx_advisory_package_created"),
        ),
    ),
)


@dataclass(frozen=True, slots=True)
class ChannelPlan:
    """What bringing a pre-channel store on would do, in two disjoint groups:
    the scripts it demonstrably carries (stamped as applied) and the ones left
    for the numbered runner to apply, in order."""

    verified: tuple[contracts.Upgrade, ...] = ()
    remainder: tuple[contracts.Upgrade, ...] = ()


def _verified_prefix(engine: Engine, shipped: list[contracts.Upgrade]) -> list[contracts.Upgrade]:
    """The prefix of the shipped channel the store verifiably carries, in order."""
    postgres = Dialect.of(engine) == Dialect.POSTGRES
    inspector = sa.inspect(engine)
    by_name = {upgrade.name: upgrade for upgrade in shipped}
    verified: list[contracts.Upgrade] = []
    sentinels = iter(_CHANNEL_PREFIX_SENTINELS)
    for name, carries in sentinels:
        upgrade = by_name.get(name)
        if upgrade is None:
            return verified
        if not carries(inspector, postgres):
            # the runner would replay every later script, so a store carrying one of them
            # lacks an earlier script's objects (dropped or disabled since): refused, never
            # half-replayed
            later = [n for n, c in sentinels if n in by_name and _some(c, inspector, postgres)]
            if isinstance(carries, (_Every, _Triggers)) and _some(carries, inspector, postgres):
                later = [*later, name]
            if later:
                carried = f"part of {name}" if later[0] == name else later[0]
                log.error("store refused: it carries %s but lacks %s's objects", carried, name)
                raise StoreRefused(
                    f"the store carries {carried} but lacks {name}'s objects (missing or "
                    f"disabled): restore them as {name} creates them before it joins the "
                    "upgrade channel"
                )
            return verified
        verified.append(upgrade)
    return verified


def plan_channel(engine: Engine) -> ChannelPlan:
    """Plan a pre-channel store's enrollment without touching the database."""
    shipped = contracts.shipped_db_upgrades(Dialect.of(engine))
    verified = _verified_prefix(engine, shipped)
    return ChannelPlan(tuple(verified), tuple(shipped[len(verified) :]))


def _stamp_verified(
    dbapi: object, dialect: Dialect, verified: list[contracts.Upgrade]
) -> list[contracts.Upgrade]:
    """Create the stamp table and stamp the verified prefix in one transaction: a
    crashed enrollment leaves no table (or no stamps) behind, and the next open
    enrolls from scratch. A concurrent open that wins the stamping makes this a
    no-op. Nothing is stamped on trust - only scripts whose objects the store
    carries, each with its own hash of the file's bytes."""
    stamp_table = _STAMP_TABLE[dialect]
    try:
        dbapi.execute(_BEGIN[dialect])  # type: ignore[attr-defined]
        for statement in contracts.stamp_table_statements(dialect):
            dbapi.execute(statement)  # type: ignore[attr-defined]
        for upgrade in verified:
            dbapi.execute(  # type: ignore[attr-defined]
                f"INSERT INTO {stamp_table} (name, sha256) "
                f"VALUES ('{upgrade.name}', '{upgrade.sha256}')"
            )
        dbapi.execute("COMMIT")  # type: ignore[attr-defined]
    except Exception as failure:
        with contextlib.suppress(Exception):  # rollback is best-effort
            dbapi.execute("ROLLBACK")  # type: ignore[attr-defined]
        try:
            stamped = {
                str(name): str(sha)
                for name, sha in dbapi.execute(  # type: ignore[attr-defined]
                    f"SELECT name, sha256 FROM {stamp_table}"
                ).fetchall()
            }
        except Exception as lookup:
            # no table to confirm a winner: the stamping's own failure, its cause kept and the
            # lookup chained behind it
            failure.add_note(f"the stamp table could not be read back ({type(lookup).__name__})")
            raise failure from (failure.__cause__ or lookup)
        if verified and all(stamped.get(upgrade.name) == upgrade.sha256 for upgrade in verified):
            return []  # a concurrent open stamped the store first
        # an empty table after a crash reads as nothing enrolled, so the next
        # open re-enrolls (the stamps here prove nothing either way)
        raise
    return verified


def bring_store_on_channel(engine: Engine) -> list[contracts.Upgrade]:
    """A store from before the channel starts on it: the scripts whose objects it
    carries are stamped as applied. The remainder is left for the caller to
    apply through the numbered runner - a local open applies it (opening is the
    consent), the operator's door plans it first and applies it under its own
    destructive-work check."""
    dialect = Dialect.of(engine)
    plan = plan_channel(engine)

    def stamp(dbapi: object) -> list[contracts.Upgrade]:
        return _stamp_verified(dbapi, dialect, list(plan.verified))

    stamped = on_driver_connection(engine, stamp)
    if stamped:
        log.info(
            "store on the channel dialect=%s stamped=%d names=%s",
            dialect,
            len(stamped),
            [upgrade.name for upgrade in stamped],
            extra={"operation": "store.channel", "outcome": "on", "count": len(stamped)},
        )
    return stamped


def run_channel(engine: Engine, *, local: bool) -> list[contracts.Upgrade]:
    """A local store is upgraded through the channel runner; a configured database's
    upgrades are its deployment's, so pending ones are refused here rather than applied
    behind its operator's back. The runner drives a raw DBAPI connection in autocommit
    because it manages its own transactions, one per script with its stamp."""
    dialect = Dialect.of(engine)
    try:
        if local:
            return on_driver_connection(
                engine, lambda dbapi: contracts.run_db_upgrades(dbapi, dialect)
            )
        pending = on_driver_connection(
            engine, lambda dbapi: contracts.pending_db_upgrades(dbapi, dialect)
        )
    except contracts.MigrationError as error:
        log.error("store refused: the db contract's upgrade channel rejected it - %s", error)
        raise ConfigError(
            f"the db contract's upgrade channel refused this store: {error}"
        ) from error
    if pending:
        log.warning(
            "configured database refused: behind the db contract, %d upgrade(s) pending: %s "
            "- its deployment applies them, not this open",
            len(pending),
            upgrade_plan(pending),
            extra={
                "operation": "store.bootstrap",
                "outcome": "refused_pending",
                "count": len(pending),
            },
        )
        raise StoreRefused(
            f"the database is behind the db contract ({len(pending)} upgrade(s) pending: "
            f"{upgrade_plan(pending)}): a configured database's upgrades are its "
            "deployment's - plan them with Context.pending_db_upgrades(), apply with "
            "Context.apply_db_upgrades() (the `traust-server db upgrade` command wraps both) "
            "with its owners"
        )
    return []


def upgrade_plan(pending: Iterable[contracts.Upgrade]) -> str:
    """One fragment per pending script: name, hash prefix, declared destructiveness."""
    parts = []
    for upgrade in pending:
        part = f"{upgrade.name} sha256:{upgrade.sha256[:12]}"
        if upgrade.destructive:
            part += f" [destructive: {upgrade.destructive}]"
        parts.append(part)
    return ", ".join(parts)
