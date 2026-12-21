from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from contextvars import copy_context
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from types import TracebackType
from typing import Any, Self, TypeVar
from urllib.parse import unquote
from uuid import UUID, uuid4

import sqlalchemy as sa
from sqlalchemy.engine import Connection, CursorResult, Engine
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.pool import SingletonThreadPool, StaticPool
from sqlalchemy.util import asbool

from traust_core.v1.errors import ConfigError, ConflictError, NotFoundError, RepositoryError
from traust_core.v1.repositories.unit_of_work import RecordingLock

_WRITE_INTENT = "traust_write_intent"
_RECORDING_LOCK = "traust_recording_lock"
_T = TypeVar("_T")


class Dialect(StrEnum):
    """The two databases the contracts DDL ships for; names match its directories."""

    SQLITE = "sqlite"
    POSTGRES = "postgres"

    @classmethod
    def of(cls, bind: Engine | Connection) -> Dialect:
        return cls.POSTGRES if bind.dialect.name == "postgresql" else cls.SQLITE


def _compact_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def create_database_engine(url: str | sa.URL) -> Engine:
    postgres = sa.make_url(url).get_backend_name() == "postgresql"
    engine = sa.create_engine(
        url,
        json_serializer=_compact_json,
        hide_parameters=True,
        # The audit's 1.24 GB sort spill guard (work_mem) and the contract schemas on the
        # search path, so raw-text SQL reaches traust.finding whatever the database role's
        # name (the dev rig's role happening to match the schema masked this). Both are
        # libpq options, not connect-time statements — a statement leaves the
        # connection in a transaction, and the upgrade runner needs to reach
        # autocommit on a freshly checked-out connection.
        connect_args={
            "options": ("-c work_mem=64MB -c search_path=traust,traust_ops,traust_ledger,public")
        }
        if postgres
        else {},
    )
    if postgres:
        return engine

    @sa.event.listens_for(engine, "connect")
    def _sqlite_functions(dbapi_conn: Any, _: Any) -> None:
        dbapi_conn.execute("PRAGMA foreign_keys = ON")
        # Contracts' uuid(): ext/misc/uuid.c in other drivers, registered here.
        dbapi_conn.create_function("uuid", 0, lambda: str(uuid4()))
        dbapi_conn.create_function(
            "unicode_lower",
            1,
            lambda value: value.lower() if value is not None else None,
            deterministic=True,
        )

    return engine


def contract_dialect(engine: Engine | Connection) -> Dialect:
    return Dialect.of(engine)


class UtcTimestamp(sa.TypeDecorator[datetime]):
    impl = sa.DateTime(timezone=True)
    cache_ok = True

    def load_dialect_impl(self, dialect: sa.Dialect) -> sa.TypeEngine[Any]:
        return dialect.type_descriptor(sa.Text() if dialect.name == "sqlite" else self.impl)

    def process_bind_param(self, value: datetime | None, dialect: sa.Dialect) -> Any:
        if value is None or dialect.name != "sqlite":
            return value
        # Contracts' TEXT format (millisecond precision, Z) so ordering survives mixed writers.
        if value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        stamp = value.astimezone(UTC)
        return stamp.strftime("%Y-%m-%dT%H:%M:%S") + f".{stamp.microsecond // 1000:03d}Z"

    def process_result_value(self, value: Any, dialect: sa.Dialect) -> datetime | None:
        if isinstance(value, str):
            value = datetime.fromisoformat(value)
        if value is not None and value.tzinfo is None:
            value = value.replace(tzinfo=UTC)  # SQLite CURRENT_TIMESTAMP is UTC without offset
        return value


class RecordUuid(sa.TypeDecorator[UUID]):
    # Native UUID on Postgres; on SQLite the hyphenated text uuid() writes,
    # so lookups match the stored form.
    impl = sa.Uuid
    cache_ok = True

    def load_dialect_impl(self, dialect: sa.Dialect) -> sa.TypeEngine[Any]:
        return dialect.type_descriptor(sa.Text() if dialect.name == "sqlite" else self.impl)

    def process_bind_param(self, value: UUID | None, dialect: sa.Dialect) -> Any:
        return str(value) if value is not None and dialect.name == "sqlite" else value

    def process_result_value(self, value: Any, dialect: sa.Dialect) -> UUID | None:
        return UUID(value) if isinstance(value, str) else value


class _GeneratedUuid(sa.FunctionElement[UUID]):
    name = "generated_uuid"
    inherit_cache = True


@compiles(_GeneratedUuid, "postgresql")
def _postgres_uuid(element: Any, compiler: Any, **kw: Any) -> str:
    return "gen_random_uuid()"


@compiles(_GeneratedUuid, "sqlite")
def _sqlite_uuid(element: Any, compiler: Any, **kw: Any) -> str:
    return "uuid()"


class _DbNow(sa.FunctionElement[datetime]):
    name = "db_now"
    inherit_cache = True


def db_now() -> _DbNow:
    """The database's own clock as a column value: an `updated_at` no touch trigger stamps."""
    return _DbNow()


@compiles(_DbNow, "postgresql")
def _postgres_now(element: Any, compiler: Any, **kw: Any) -> str:
    return "statement_timestamp()"


@compiles(_DbNow, "sqlite")
def _sqlite_now(element: Any, compiler: Any, **kw: Any) -> str:
    # Contracts' TEXT timestamp format, millisecond precision.
    return "strftime('%Y-%m-%dT%H:%M:%fZ','now')"


class UtcMonth(sa.FunctionElement[str]):
    """YYYY-MM of a timestamp column, in UTC, on either dialect."""

    type = sa.Text()
    name = "utc_month"
    inherit_cache = True


@compiles(UtcMonth, "postgresql")
def _postgres_month(element: Any, compiler: Any, **kw: Any) -> str:
    return f"to_char({compiler.process(element.clauses, **kw)} AT TIME ZONE 'UTC', 'YYYY-MM')"


@compiles(UtcMonth, "sqlite")
def _sqlite_month(element: Any, compiler: Any, **kw: Any) -> str:
    # Contracts' TEXT timestamps are already UTC ISO-8601.
    return f"substr({compiler.process(element.clauses, **kw)}, 1, 7)"


def record_columns() -> tuple[sa.Column[UUID], sa.Column[datetime], sa.Column[datetime]]:
    """Mutable base columns: UUIDv4 id; the touch trigger keeps updated_at."""
    return (
        sa.Column("id", RecordUuid, primary_key=True, server_default=_GeneratedUuid()),
        sa.Column("created_at", UtcTimestamp, nullable=False, server_default=_DbNow()),
        sa.Column("updated_at", UtcTimestamp, nullable=False, server_default=_DbNow()),
    )


def append_only_columns() -> tuple[sa.Column[UUID], sa.Column[datetime]]:
    """Append-only base columns: UUIDv4 id and created_at, no updated_at."""
    return (
        sa.Column("id", RecordUuid, primary_key=True, server_default=_GeneratedUuid()),
        sa.Column("created_at", UtcTimestamp, nullable=False, server_default=_DbNow()),
    )


def on_driver_connection(engine: Engine, run: Callable[[Any], _T]) -> _T:
    """Run `run` on a raw DBAPI connection in autocommit, for driver-level tools (the
    upgrade-channel runner) that manage their own transactions."""
    with engine.connect() as connection:
        connection.execution_options(isolation_level="AUTOCOMMIT")
        return run(connection.connection.dbapi_connection)


def apply_schema(engine: Engine, statements: Iterable[str]) -> None:
    try:
        with engine.begin() as conn:
            # Raw cursor, no params: a '%' in DDL text is never parsed as a placeholder.
            cursor = conn.connection.cursor()
            try:
                for stmt in statements:
                    cursor.execute(stmt)
            finally:
                cursor.close()
    # The raw cursor raises the driver's own errors, which SQLAlchemy never wraps.
    except (SQLAlchemyError, engine.dialect.loaded_dbapi.Error) as e:
        raise RepositoryError("apply schema failed", operation="apply_schema") from e


# The platform default file VFSes, whose locks every other default connection honours (not
# unix-dotfile, unix-flock, ...: a lock of another kind never excludes the default's writers)
_DEFAULT_LOCKING_VFS = frozenset({"unix", "win32", "win32-longpath"})


# Every name schema-qualified, the operator too, so nothing on a role's search_path (a
# function, a table, a `=` for names) can stand in for either value
_POSTGRES_IDENTITY = sa.text(
    "SELECT (SELECT system_identifier FROM pg_catalog.pg_control_system()), "
    "(SELECT oid FROM pg_catalog.pg_database "
    "WHERE datname OPERATOR(pg_catalog.=) pg_catalog.current_database())"
)


# The refusals an identity read meets on a restricted or managed server, by SQLSTATE
_REFUSALS = {"42501": "permission denied", "42883": "no such function", "0A000": "not supported"}


def _refusal(error: SQLAlchemyError) -> str:
    """A bounded reason for a refused read: the driver's SQLSTATE (named when it is a known
    refusal), else the error's type; never the server's message text."""
    sqlstate = getattr(getattr(error, "orig", None), "sqlstate", None)
    if not isinstance(sqlstate, str):
        return type(error).__name__
    known = _REFUSALS.get(sqlstate)
    return f"{known} (SQLSTATE {sqlstate})" if known else f"SQLSTATE {sqlstate}"


def store_identity(connection: Connection) -> str:
    """The database engine's own identity of the store `connection` is open on, an opaque
    string no row carries, so a copy of the rows never copies it:

    - `postgresql:<system_identifier>:<oid>`: the cluster's `pg_control_system()`
      identifier and `pg_database.oid` of `current_database()`. A `pg_dump` restore or a
      `CREATE DATABASE ... TEMPLATE` clone gets a new OID; the OID alone repeats across
      clusters (a fresh cluster's first database is usually 16384), so it is never used alone.
    - `sqlite:<st_dev>:<st_ino>:<path>`: the main database file SQLite opened (read through
      the connection, never from the configured URL), resolved, with its device and inode. A
      copied or restored file is a new file, so a new identity; a moved one is too.

    Either value unreadable (a role denied it, a managed platform answering NULL) refuses with
    the reason (`ConfigError`): a partial identity is never returned."""
    dialect = connection.dialect.name
    if dialect == "postgresql":
        try:
            sysid, oid = connection.execute(_POSTGRES_IDENTITY).one()
        except SQLAlchemyError as e:
            raise ConfigError(
                "the database's identity (pg_control_system().system_identifier and "
                f"pg_database.oid) can't be read: {_refusal(e)}"
            ) from e
        if sysid is None or oid is None:
            raise ConfigError(
                "the database answered only part of its identity (pg_control_system()."
                "system_identifier and pg_database.oid), and a partial identity is never used"
            )
        return f"postgresql:{sysid}:{oid}"
    if dialect == "sqlite":
        try:
            listed = connection.exec_driver_sql("PRAGMA database_list").all()
        except SQLAlchemyError as e:
            raise RepositoryError("the SQLite store's file is unreadable") from e
        file = next((row[2] for row in listed if row[1] == "main"), "")
        if not file:
            raise ConfigError("an in-memory or temporary SQLite store has no identity")
        return _file_identity(file)
    raise ConfigError(f"a {dialect} store has no identity core can read")


def _sqlite_filename(url: sa.URL) -> str:
    """The filename in a SQLite URL as SQLite reads it (the forms `in_memory` refuses aside):
    decoded only in URI mode and only when it begins with `file:`, any other filename taken
    literally, percent signs and all."""
    path = url.database or ""
    if asbool(url.query.get("uri", False)) and path.startswith("file:"):
        path = path.removeprefix("file:")
        if path.startswith("//"):  # file://authority/path
            path = "/" + path[2:].partition("/")[2]
        path = unquote(path)
    return path


def _opened_filename(engine: Engine) -> str:
    """The filename SQLite is handed when `engine` connects, as SQLite reads it: the dialect's
    own connect argument (SQLAlchemy makes a plain path absolute and collapses `..`, and
    appends the URL's SQLite options to a `file:` URI), ending where SQLite's filename ends."""
    (target, *_), params = engine.dialect.create_connect_args(engine.url)
    target = str(target)
    if params.get("uri") and target.startswith("file:"):
        target = "file:" + re.split(r"[?#]", target.removeprefix("file:"), maxsplit=1)[0]
    query = {"uri": "true"} if params.get("uri") else {}
    return _sqlite_filename(sa.URL.create("sqlite", database=target, query=query))


def _relative_sqlite(url: sa.URL) -> bool:
    """Whether a SQLite URL's filename is relative, so resolved against the working directory
    each time a connection opens."""
    return url.get_backend_name() == "sqlite" and not Path(_sqlite_filename(url)).is_absolute()


def _file_identity(file: str) -> str:
    """`sqlite:<st_dev>:<st_ino>:<path>` of the file `file` names now, resolved. A path with a
    control character has none (a marker never names one); a file that is gone or can't be
    read is a store failure (`RepositoryError`), never an identity."""
    try:
        path = Path(file).resolve(strict=True)
        found = path.stat()
    except (OSError, RuntimeError) as e:  # 3.11/3.12 raise RuntimeError for a symlink loop
        reason = e.strerror if isinstance(e, OSError) else "a symlink loop"
        raise RepositoryError(f"the SQLite store's file is gone or unreadable: {reason}") from e
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in str(path)):
        raise ConfigError("a SQLite store whose path holds a control character has no identity")
    return f"sqlite:{found.st_dev}:{found.st_ino}:{path}"


class SqlUnitOfWork:
    """Re-entrant shared transaction; a failed nested scope makes it rollback-only."""

    def __init__(self, engine: Engine) -> None:
        self._engine = engine
        self._connection: Connection | None = None
        self._depth = 0
        self._rollback_only = False
        self._after_commit: list[Callable[[], None]] = []

    @property
    def connection(self) -> Connection:
        if self._connection is None:
            raise RepositoryError(f"{type(self).__name__}: used outside a 'with' block")
        return self._connection

    def _open_repositories(self) -> None:
        pass

    def __enter__(self) -> Self:
        if self._depth == 0:
            try:
                self._connection = self._engine.connect()
            except SQLAlchemyError as e:
                name = type(self).__name__
                raise RepositoryError(f"{name}: connect failed", operation=f"{name}.connect") from e
            self._open_repositories()
            self.connection.info[_WRITE_INTENT] = False
            self.connection.info[_RECORDING_LOCK] = None
            self._rollback_only = False
        self._depth += 1
        return self

    @contextmanager
    def write(self, lock: RecordingLock | None = None) -> Iterator[Self]:
        """Take SQLite write intent before admission reads; ordinary reads remain unchanged.
        With `lock`, the recording lock too (SQLite's write intent is it), held to the
        transaction's end: first in a transaction this opens, and refused on PostgreSQL once the
        caller's open transaction has written or locked a row."""
        with self:
            connection = self.connection
            held = connection.info.get(_RECORDING_LOCK)
            if lock == RecordingLock.EXCLUSIVE and held == RecordingLock.SHARED:
                # waiting for every other recording while holding its share never ends
                raise RepositoryError("a recording sharing the lock can't hold it alone")
            if connection.dialect.name == "sqlite":
                driver = connection.connection.driver_connection
                if driver.in_transaction and not connection.info.get(_WRITE_INTENT):
                    raise RepositoryError(
                        "SQLite read transaction cannot safely acquire write intent"
                    )
                if not driver.in_transaction:
                    try:
                        connection.exec_driver_sql("BEGIN IMMEDIATE")
                    except SQLAlchemyError as error:
                        raise RepositoryError(
                            "cannot acquire SQLite write intent", operation="SqlUnitOfWork.write"
                        ) from error
                    connection.info[_WRITE_INTENT] = True
            elif lock is not None and held is None:
                # a transaction that wrote or locked a row before waiting for the lock can wait on
                # a recording that waits on that row: refused, never left to deadlock
                if (
                    connection.in_transaction()
                    and connection.exec_driver_sql(
                        "SELECT pg_current_xact_id_if_assigned() IS NOT NULL"
                    ).scalar()
                ):
                    raise RepositoryError("the recording lock comes before any row this writes")
                take = (
                    sa.func.pg_advisory_xact_lock_shared
                    if lock == RecordingLock.SHARED
                    else sa.func.pg_advisory_xact_lock
                )
                try:
                    connection.execute(sa.select(take(sa.func.hashtext(_RECORDING_LOCK), 0)))
                except SQLAlchemyError as error:
                    raise RepositoryError(
                        "cannot take the recording lock", operation="SqlUnitOfWork.write"
                    ) from error
            if lock is not None and held is None:
                connection.info[_RECORDING_LOCK] = lock
            yield self

    def held_lock(self) -> RecordingLock | None:
        """The recording lock this scope's transaction holds (`write(lock=...)`), if any."""
        return self.connection.info.get(_RECORDING_LOCK)

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        if exc_type is not None:
            self._rollback_only = True
        self._depth -= 1
        if self._depth > 0:
            return  # nested use: the outer owner owns the transaction
        try:
            self.rollback()
        finally:
            self.connection.close()
            self._connection = None

    def after_commit(self, event: Callable[[], None]) -> None:
        """Emit a service outcome only when the owning transaction has committed."""
        context = copy_context()
        if self._depth:
            self._after_commit.append(lambda: context.run(event))
        else:
            context.run(event)

    def commit(self) -> None:
        """Only the outer owner commits; a failed transaction requires rollback first."""
        connection = self.connection
        if self._depth == 1:
            if self._rollback_only:
                raise RepositoryError("cannot commit a rollback-only transaction; roll back first")
            connection.commit()
            connection.info[_WRITE_INTENT] = False
            connection.info[_RECORDING_LOCK] = None
            events, self._after_commit = self._after_commit, []
            for event in events:
                event()

    def rollback(self) -> None:
        self._after_commit.clear()
        self.connection.rollback()
        self.connection.info[_WRITE_INTENT] = False
        self.connection.info[_RECORDING_LOCK] = None
        self._rollback_only = False

    def in_memory(self) -> bool:
        """Whether this engine's store isn't plainly durable: SQLite `:memory:`, a
        single-connection pool, or in URI mode anything but a file on the platform's default
        locking VFS with no other option (a decoded `:memory:` filename, `memdb`, `nolock`,
        `mode`, `cache`, `unix-dotfile`, ...). Its scopes may share one connection, its writers
        may not exclude one another, or the store may vanish with its last connection. Asked of
        the engine, never by checking a connection out."""
        url = self._engine.url
        if url.get_backend_name() != "sqlite":
            return False
        if isinstance(self._engine.pool, (SingletonThreadPool, StaticPool)):
            return True
        database = url.database or ""
        if database in ("", ":memory:"):
            return True
        if not asbool(url.query.get("uri", False)):
            return False  # without URI mode SQLite opens the path as a file and ignores the rest
        path = database.removeprefix("file:")
        if path.startswith("//"):  # file://authority/path, or no path at all: a temporary db
            _, slash, rest = path[2:].partition("/")
            path = slash + rest
        filename = unquote(path)
        return (
            filename in ("", ":memory:")  # a pathless file: URI is a private temporary database
            # options or a fragment inside the filename (or encoded) can't be validated here,
            # and SQLite may end the filename at an escaped NUL (%00), leaving it empty
            or any(mark in path or mark in filename for mark in ("?", "#", "\x00"))
            or bool(set(url.query) - {"uri", "vfs"})
            or url.query.get("vfs", "unix") not in _DEFAULT_LOCKING_VFS
        )

    def store_identity(self) -> str:
        """The database engine's identity of this store (`store_identity`); a store that isn't
        plainly durable (`in_memory`) has none."""
        self._refuse_unidentifiable()
        with self as uow:
            return store_identity(uow.connection)

    def _refuse_unidentifiable(self) -> None:
        """Refuse a store with no identity before any scope opens (a caller's pending write
        stays committable)."""
        if self.in_memory():
            raise ConfigError("an in-memory SQLite store has no identity")
        if _relative_sqlite(self._engine.url):
            raise ConfigError(
                "a relative SQLite path has no identity: it names whatever file the working "
                "directory holds when a connection opens; configure an absolute path"
            )

    @contextmanager
    def identified(self) -> Iterator[tuple[Self, str]]:
        """A scope of its own and the identity of the store it reads, so what it reads comes
        from the database that identity names. On PostgreSQL the identity is the server's, read
        on the scope's connection. On SQLite a pooled connection can outlive a replacement of
        its file and keep reading the old one, so the scope's connection is new, made by the
        engine's own pool settings and creator (a fresh pool, never a pooled connection); the
        path SQLite is handed must name the file it opened both before it opens and after the
        scope's reads (`RepositoryError` otherwise). A store with no identity is refused before
        any scope opens."""
        self._refuse_unidentifiable()
        if self._engine.url.get_backend_name() != "sqlite":
            with self.independent() as uow:
                yield uow, uow.store_identity()  # type: ignore[misc]
            return
        before = _file_identity(_opened_filename(self._engine))
        engine = sa.create_engine(self._engine.url, pool=self._engine.pool.recreate())
        try:
            with type(self)(engine) as uow:
                identity = uow.store_identity()
                if identity != before:
                    raise RepositoryError("the database changed while it was read")
                yield uow, identity
            if _file_identity(_opened_filename(self._engine)) != identity:
                raise RepositoryError("the database changed while it was read")
        finally:
            engine.dispose()

    def file_backed(self) -> bool:
        """Whether the store is a SQLite file (no server answers for its identity)."""
        return self._engine.url.get_backend_name() == "sqlite"

    def independent(self) -> SqlUnitOfWork:
        """A sibling scope over the same engine: its own connection and transaction, so
        batched work commits without joining a caller's open transaction."""
        return type(self)(self._engine)


class SqlRepository:
    def __init__(self, connection: Connection) -> None:
        self._connection = connection

    def _insert_record(
        self, operation: str, table: sa.Table, values: Mapping[str, Any]
    ) -> dict[str, UUID | datetime]:
        """INSERT domain columns; returns the database-generated base columns the table has."""
        returning = [table.c.id, table.c.created_at]
        if "updated_at" in table.c:
            returning.append(table.c.updated_at)
        stmt = sa.insert(table).values(**values).returning(*returning)
        row = self._execute(operation, stmt).mappings().first()
        if row is None:
            # a guard that ignores an insert conflicting with a recorded row (SQLite's
            # `decision_reject_replace`, contracts 0013) leaves no row: the conflict it was
            raise ConflictError(f"{type(self).__name__}: {operation}: a recorded row holds it")
        return dict(row)

    def _update_record(
        self, operation: str, table: sa.Table, record_id: UUID, values: Mapping[str, Any]
    ) -> dict[str, UUID | datetime]:
        """UPDATE by id; returns the saved base columns (the touch trigger keeps updated_at)."""
        stmt = (
            sa.update(table)
            .where(table.c.id == record_id)
            .values(**values)
            .returning(table.c.id, table.c.created_at, table.c.updated_at)
        )
        row = self._execute(operation, stmt).mappings().first()
        if row is None:
            raise NotFoundError(f"{type(self).__name__}: {operation}: not found")
        saved = dict(row)
        if self._connection.dialect.name == "sqlite":
            # SQLite's AFTER UPDATE trigger fires after RETURNING is computed.
            saved["updated_at"] = (
                self._execute(
                    f"reread {record_id}",
                    sa.select(table.c.updated_at).where(table.c.id == record_id),
                )
                .scalars()
                .one()
            )
        return saved

    def _execute(
        self,
        operation: str,
        stmt: sa.Executable | str,
        params: Mapping[str, Any] | Sequence[Mapping[str, Any]] | None = None,
    ) -> CursorResult[Any]:
        statement = sa.text(stmt) if isinstance(stmt, str) else stmt
        name = type(self).__name__
        if isinstance(params, Sequence):
            bound: Any = [dict(p) for p in params]
        else:
            bound = dict(params or {})
        try:
            result = self._connection.execute(statement, bound)
            if self._connection.dialect.name == "sqlite" and isinstance(
                statement, sa.sql.dml.UpdateBase
            ):
                self._connection.info[_WRITE_INTENT] = True
            return result
        except IntegrityError as e:
            raise ConflictError(f"{name}: constraint violation") from e
        except SQLAlchemyError as e:
            raise RepositoryError(
                f"{name}: database operation failed", operation=f"{name}.execute"
            ) from e


def database_answers(engine: Engine) -> None:
    """The readiness probe's database check: SELECT 1 against the engine; raises on any
    failure. Lives here (not in the REST layer) so rest never imports sqlalchemy, and
    not a repository of its own — a probe, not a table."""
    with engine.connect() as conn:
        conn.execute(sa.text("SELECT 1"))
