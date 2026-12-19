"""SqlTraustUnitOfWork: one transaction over every repository, on both backends."""

from __future__ import annotations

from pathlib import Path

import pytest
from sqlalchemy.engine import Engine

from tests.v1.repositories.tables.conftest import Seed
from traust_core.v1.errors import ConflictError, RepositoryError
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork


def _intake(seed: Seed) -> dict[str, object]:
    """What intake writes for one scan: rows in inventory, 3a and 3b."""
    repo = seed.repository(url="https://github.com/org/tx")
    ref = seed.repository_ref(repo)
    assessment = seed.assessment(ref)
    finding = seed.finding(repo)
    occurrence = seed.occurrence(finding, assessment)
    decision = seed.decision(finding, actor=None, assessment_id=assessment.id)
    return {"repo": repo, "finding": finding, "occurrence": occurrence, "decision": decision}


def test_commit_makes_every_section_visible_together(engine: Engine) -> None:
    with SqlTraustUnitOfWork(engine) as uow:
        rows = _intake(Seed(uow))
        uow.commit()
    with SqlTraustUnitOfWork(engine) as other:
        assert other.repositories.find_by_url("https://github.com/org/tx") == rows["repo"]
        assert other.decisions.list_for_finding(rows["finding"].id) == [rows["decision"]]  # type: ignore[attr-defined]


def test_rollback_discards_every_section(engine: Engine) -> None:
    with SqlTraustUnitOfWork(engine) as uow:
        rows = _intake(Seed(uow))
        uow.rollback()
    with SqlTraustUnitOfWork(engine) as other:
        assert other.repositories.find_by_url("https://github.com/org/tx") is None
        assert other.occurrences.list_for_finding(rows["finding"].id) == []  # type: ignore[attr-defined]


def test_leaving_without_commit_rolls_back(engine: Engine) -> None:
    with SqlTraustUnitOfWork(engine) as uow:
        _intake(Seed(uow))
    with SqlTraustUnitOfWork(engine) as other:
        assert other.repositories.find_by_url("https://github.com/org/tx") is None


def test_an_exception_rolls_back_the_whole_unit(engine: Engine) -> None:
    with pytest.raises(RuntimeError), SqlTraustUnitOfWork(engine) as uow:
        _intake(Seed(uow))
        raise RuntimeError("a later step failed")
    with SqlTraustUnitOfWork(engine) as other:
        assert other.repositories.find_by_url("https://github.com/org/tx") is None


def test_a_conflict_midway_leaves_nothing_after_rollback(engine: Engine) -> None:
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        rows = _intake(seed)
        with pytest.raises(ConflictError):
            seed.decision(rows["finding"], statement_key=rows["decision"].statement_key)  # type: ignore[arg-type, attr-defined]
        uow.rollback()
    with SqlTraustUnitOfWork(engine) as other:
        assert other.repositories.find_by_url("https://github.com/org/tx") is None


def test_uncommitted_work_is_invisible_to_another_unit(engine: Engine) -> None:
    with SqlTraustUnitOfWork(engine) as writer:
        Seed(writer).repository(url="https://github.com/org/pending")
        with SqlTraustUnitOfWork(engine) as reader:
            assert reader.repositories.find_by_url("https://github.com/org/pending") is None
        writer.commit()
    with SqlTraustUnitOfWork(engine) as reader:
        assert reader.repositories.find_by_url("https://github.com/org/pending") is not None


def test_a_unit_of_work_can_be_reused_for_another_transaction(engine: Engine) -> None:
    uow = SqlTraustUnitOfWork(engine)
    with uow:
        Seed(uow).repository(url="https://github.com/org/one")
        uow.commit()
    with uow:
        assert uow.repositories.find_by_url("https://github.com/org/one") is not None


def test_repositories_are_unusable_outside_with(engine: Engine) -> None:
    with pytest.raises(RepositoryError, match="outside a 'with' block"):
        SqlTraustUnitOfWork(engine).connection  # noqa: B018


def test_every_repository_shares_the_units_connection(uow: SqlTraustUnitOfWork) -> None:
    connections = {id(r._connection) for r in vars(uow).values() if hasattr(r, "spec")}
    assert connections == {id(uow.connection)}
    assert len([r for r in vars(uow).values() if hasattr(r, "spec")]) == 35


@pytest.mark.parametrize(
    "url",
    [
        "sqlite://",
        "sqlite:///:memory:",
        "sqlite:///file::memory:?cache=shared&uri=true",  # a queue pool, still in memory
        "sqlite:///file:shared?mode=memory&cache=shared&uri=true",
        "sqlite:///file:/traust?vfs=memdb&uri=true",  # a queue pool, a shared memdb database
        "sqlite:///file:/traust?vfs=some-other-vfs&uri=true",  # not assumed durable
        "sqlite:///file:/tmp/t.db?vfs=unix-none&uri=true",  # its locks are no-ops
        "sqlite:///file:/tmp/t.db?vfs=win32-longpath-none&uri=true",
        "sqlite:///file:/tmp/t.db?vfs=unix&nolock=1&uri=true",  # locks off on the default VFS
        "sqlite:///file:/tmp/t.db?vfs=unix-dotfile&uri=true",  # a lock the default doesn't honour
        "sqlite:///file:%3Amemory%3A?cache=shared&uri=true",  # :memory:, percent-encoded
        "sqlite:///file:?uri=true",  # no path: a private temporary database
        "sqlite:///file:/tmp/t.db%3Fvfs%3Dunix-none?uri=true",  # an encoded query separator
        "sqlite:///file:/tmp/t.db%3Fnolock%3D1?uri=true",
        "sqlite:///file::memory:#catalog?uri=true",  # SQLite drops the fragment: :memory:
        "sqlite:///file://localhost?uri=true",  # an authority and no path: a temporary database
        "sqlite:///file:%2500suffix?uri=true",  # an escaped NUL: SQLite may read an empty name
    ],
)
def test_every_in_memory_sqlite_form_is_in_memory(uow: SqlTraustUnitOfWork, url: str) -> None:
    from traust_core.v1.repositories import create_database_engine

    assert not uow.in_memory()  # the durable stores the tables run on, SQLite and PostgreSQL
    memory = create_database_engine(url)
    try:
        assert SqlTraustUnitOfWork(memory).in_memory()
    finally:
        memory.dispose()


@pytest.mark.parametrize(
    "query",
    [
        "vfs=unix&uri=true",
        "vfs=win32&uri=true",
        "uri=true",
        "vfs=memdb",  # without URI mode SQLite opens the path as a file and ignores the vfs
    ],
)
def test_a_file_on_a_locking_vfs_or_outside_uri_mode_is_durable(tmp_path: Path, query: str) -> None:
    from traust_core.v1.repositories import create_database_engine

    prefix = "file:" if "uri=true" in query else ""
    durable = create_database_engine(f"sqlite:///{prefix}{tmp_path}/t.db?{query}")
    try:
        assert not SqlTraustUnitOfWork(durable).in_memory()
    finally:
        durable.dispose()


def test_a_disk_file_whose_name_starts_like_memory_is_durable(tmp_path: Path) -> None:
    from traust_core.v1.repositories import create_database_engine

    durable = create_database_engine("sqlite:///file::memory:backup?uri=true")
    try:
        assert not SqlTraustUnitOfWork(durable).in_memory()  # only exactly :memory: is memory
    finally:
        durable.dispose()


def test_options_carried_inside_the_database_component_are_never_trusted(tmp_path: Path) -> None:
    import sqlalchemy as sa

    from traust_core.v1.repositories import create_database_engine

    url = sa.engine.URL.create(
        "sqlite", database=f"file:{tmp_path}/t.db?vfs=unix-none", query={"uri": "true"}
    )
    engine = create_database_engine(url)  # the structured URL itself, never re-parsed
    try:
        assert SqlTraustUnitOfWork(engine).in_memory()
    finally:
        engine.dispose()


def test_the_recording_lock_is_refused_after_a_row_was_written_or_locked(engine: Engine) -> None:
    """PostgreSQL: a transaction that wrote or locked a row before waiting for the recording lock
    could wait on a recording that waits on that row, so the lock is refused there; after plain
    reads it is taken. SQLite's write intent is the lock, so it is taken either way."""
    from traust_core.v1.repositories.unit_of_work import RecordingLock

    postgres = engine.dialect.name == "postgresql"
    with SqlTraustUnitOfWork(engine) as setup:
        repo = Seed(setup).repository(url="https://forge.example.test/org/lock")
        setup.commit()
    assert repo.id is not None
    uow = SqlTraustUnitOfWork(engine)
    with uow:
        uow.repositories.get(repo.id)
        with uow.write(RecordingLock.SHARED):
            pass  # plain reads first: taken
    with uow:
        uow.repositories.get_for_update(repo.id)
        if postgres:
            with (
                pytest.raises(RepositoryError, match="comes before any row"),
                uow.write(RecordingLock.EXCLUSIVE),
            ):
                pass
        else:
            with uow.write(RecordingLock.EXCLUSIVE):
                pass


def test_a_transaction_sharing_the_recording_lock_cant_hold_it_alone(engine: Engine) -> None:
    """Holding it alone would wait for every other recording, its own share included."""
    from traust_core.v1.repositories.unit_of_work import RecordingLock

    uow = SqlTraustUnitOfWork(engine)
    with uow.write(RecordingLock.SHARED):
        with (
            pytest.raises(RepositoryError, match="can't hold it alone"),
            uow.write(RecordingLock.EXCLUSIVE),
        ):
            pass
        with uow.write(RecordingLock.SHARED):
            pass  # sharing again takes nothing more
