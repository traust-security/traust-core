"""The data channel's backfills on a store written before core stamped current_validity,
current_cvss_score and the report artifacts' roles."""

from __future__ import annotations

import logging
from decimal import Decimal
from pathlib import Path
from uuid import UUID

import pytest
import sqlalchemy as sa

from tests.v1.conftest import PG_URL, SQL_BACKENDS, contract_db
from tests.v1.repositories.tables.conftest import Seed, apart
from traust_core.v1 import data_migrations
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork

HUMAN = "human:analyst@example.com"
ENTRY = "0003_finding_current_validity_backfill"
CVSS_ENTRY = "0004_finding_current_cvss_backfill"
ROLE_ENTRY = "0005_artifact_role_backfill"
HIGH = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_an_existing_store_gets_every_findings_validity_from_the_fold(
    backend: str, tmp_path: Path
) -> None:
    with contract_db(backend, tmp_path) as engine:
        finding_table = "finding" if engine.dialect.name == "sqlite" else "traust.finding"
        with SqlTraustUnitOfWork(engine) as uow:
            seed = Seed(uow)
            repository = seed.repository(url="https://github.com/example/backfill-validity")
            refuted, not_affected, undecided = (seed.finding(repository) for _ in range(3))
            seed.decision(refuted, validity="false_positive", actor=HUMAN)
            seed.decision(not_affected, validity="not_affected", actor=HUMAN)
            uow.commit()
        with engine.begin() as conn:  # the store as 0006 leaves it: rows unstamped, entry pending
            conn.exec_driver_sql(f"UPDATE {finding_table} SET current_validity = NULL")
            conn.exec_driver_sql(f"DELETE FROM core_upgrade WHERE name = '{ENTRY}'")

        assert [entry.name for entry in data_migrations.pending(engine)] == [ENTRY]
        applied = data_migrations.run(engine, cvss=None)

        assert [entry.name for entry in applied] == [ENTRY]
        assert data_migrations.pending(engine) == []
        with engine.connect() as conn:
            rows = conn.exec_driver_sql(
                f"SELECT id, current_state, current_validity FROM {finding_table}"
            ).fetchall()
        assert {UUID(str(row[0])): (row[1], row[2]) for row in rows} == {
            refuted.id: ("false_positive", "false_positive"),
            not_affected.id: ("false_positive", "not_affected"),
            undecided.id: ("open", None),
        }


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_an_existing_store_gets_every_findings_score_from_the_fold(
    backend: str, tmp_path: Path
) -> None:
    with contract_db(backend, tmp_path) as engine:
        finding_table = "finding" if engine.dialect.name == "sqlite" else "traust.finding"
        with SqlTraustUnitOfWork(engine) as uow:
            seed = Seed(uow)
            repository = seed.repository(url="https://github.com/example/backfill-cvss")
            scored, unscored = seed.finding(repository), seed.finding(repository)
            run = seed.assessment(seed.repository_ref(repository))
            seed.occurrence(
                scored, run, severity="high", cvss_vector=HIGH, cvss_score=Decimal("7.5")
            )
            seed.occurrence(unscored, run, severity="low")
            uow.commit()
        with engine.begin() as conn:  # the store as 0007 leaves it: rows unstamped, entry pending
            conn.exec_driver_sql(f"UPDATE {finding_table} SET current_cvss_score = NULL")
            conn.exec_driver_sql(f"DELETE FROM core_upgrade WHERE name = '{CVSS_ENTRY}'")

        assert [entry.name for entry in data_migrations.pending(engine)] == [CVSS_ENTRY]
        applied = data_migrations.run(engine, cvss=None)

        assert [entry.name for entry in applied] == [CVSS_ENTRY]
        assert data_migrations.run(engine, cvss=None) == []  # applied once, a no-op after
        with engine.connect() as conn:
            rows = {
                UUID(str(row[0])): None if row[1] is None else Decimal(str(row[1]))
                for row in conn.exec_driver_sql(
                    f"SELECT id, current_cvss_score FROM {finding_table}"
                )
            }
        assert rows == {scored.id: Decimal("7.5"), unscored.id: None}

        with engine.begin() as conn:  # a crash between work and stamp re-runs the entry
            conn.exec_driver_sql(f"DELETE FROM core_upgrade WHERE name = '{CVSS_ENTRY}'")
        assert [entry.name for entry in data_migrations.run(engine, cvss=None)] == [CVSS_ENTRY]
        with engine.connect() as conn:
            again = {
                UUID(str(row[0])): None if row[1] is None else Decimal(str(row[1]))
                for row in conn.exec_driver_sql(
                    f"SELECT id, current_cvss_score FROM {finding_table}"
                )
            }
        assert again == rows


VENDOR_ENTRY = "0006_finding_current_vendor_cvss_backfill"


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_an_existing_store_restamps_every_findings_score_under_the_vendor_source(
    backend: str, tmp_path: Path
) -> None:
    from types import SimpleNamespace

    from traust_core.v1.models.cvss import (
        CvssPublisher,
        CvssScore,
        CvssSource,
        cvss_computed_score,
        severity_of,
    )
    from traust_core.v1.services.exposure import StoredPackages

    with contract_db(backend, tmp_path) as engine:
        finding_table = "finding" if engine.dialect.name == "sqlite" else "traust.finding"
        with SqlTraustUnitOfWork(engine) as uow:
            seed = Seed(uow)
            repository = seed.repository(url="https://github.com/example/backfill-vendor")
            advisory = seed.advisory()
            found = seed.finding(repository, advisory_id=advisory.id, advisory_match="confirmed")
            seed.occurrence(found, seed.assessment(seed.repository_ref(repository)), severity="low")
            uow.commit()
        vendor = CvssScore(
            source=CvssSource.VENDOR,
            version="3.1",
            vector=HIGH,
            score=cvss_computed_score(HIGH),
            document="rh-cve:CVE-2099-0101",
            publisher=CvssPublisher(name="Example Vendor", namespace="https://vendor.example"),
        )
        cvss = SimpleNamespace(
            packages=StoredPackages(),
            read=lambda uow, ids: SimpleNamespace(scores={advisory.id: (vendor,)}),
        )
        with engine.begin() as conn:  # the store before the vendor source: entry pending
            conn.exec_driver_sql(f"UPDATE {finding_table} SET current_cvss_score = NULL")
            conn.exec_driver_sql(f"DELETE FROM core_upgrade WHERE name = '{VENDOR_ENTRY}'")

        assert [entry.name for entry in data_migrations.pending(engine)] == [VENDOR_ENTRY]
        applied = data_migrations.run(engine, cvss=cvss)  # type: ignore[arg-type]

        assert [entry.name for entry in applied] == [VENDOR_ENTRY]
        with engine.connect() as conn:
            row = conn.exec_driver_sql(
                f"SELECT current_severity, current_cvss_score FROM {finding_table}"
            ).one()
        assert (row[0], Decimal(str(row[1]))) == (severity_of(HIGH), cvss_computed_score(HIGH))


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_pending_reads_a_store_without_touching_its_schema(backend: str, tmp_path: Path) -> None:
    with contract_db(backend, tmp_path) as engine:
        with engine.begin() as conn:
            conn.exec_driver_sql("DROP TABLE core_upgrade")

        assert data_migrations.pending(engine) == list(data_migrations.ENTRIES)
        with engine.connect() as conn:
            assert not sa.inspect(conn).has_table("core_upgrade")


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_an_existing_store_gets_the_report_artifacts_roles(
    backend: str, tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """0005 on a store whose report rows never kept which was which: per audit history
    (repository and component target) the earliest report artifact becomes the baseline, the
    rest the cumulative; non-report artifacts and imported (assessment-less) reports stay
    NULL; a row the deploy already knows keeps its answer."""
    with contract_db(backend, tmp_path) as engine:
        artifact_table = "artifact" if engine.dialect.name == "sqlite" else "traust.artifact"
        with SqlTraustUnitOfWork(engine) as uow:
            seed = Seed(uow)
            first_ref = seed.repository_ref(
                seed.repository(url="https://github.com/example/role-a")
            )
            second_ref = seed.repository_ref(
                seed.repository(url="https://github.com/example/role-b")
            )
            audit = seed.assessment(first_ref)
            component_a = seed.assessment(first_ref, target_purl="pkg:rpm/widget-a@1.0.0")
            component_b = seed.assessment(first_ref, target_purl="pkg:rpm/widget-b@2.0.0")
            first = seed.artifact(
                audit, kind="report", digest="sha256:a-first", uri="file:///a-first"
            )
            apart()
            second = seed.artifact(
                audit, kind="report", digest="sha256:a-second", uri="file:///a-second"
            )
            apart()
            other_repo = seed.artifact(
                seed.assessment(second_ref), kind="report", digest="sha256:b", uri="file:///b"
            )
            apart()
            # already known when the entry runs: outranking discovery never overwrites it
            stamped = seed.artifact(
                seed.assessment(first_ref),
                kind="report",
                digest="sha256:a-stamped",
                uri="file:///a-stamped",
                role="cumulative",
            )
            apart()
            late = seed.artifact(audit, kind="report", digest="sha256:a-late", uri="file:///a-late")
            apart()
            comp_a_first = seed.artifact(
                component_a, kind="report", digest="sha256:c-a1", uri="file:///c-a1"
            )
            apart()
            comp_a_second = seed.artifact(
                component_a, kind="report", digest="sha256:c-a2", uri="file:///c-a2"
            )
            apart()
            comp_b_first = seed.artifact(
                component_b, kind="report", digest="sha256:c-b1", uri="file:///c-b1"
            )
            apart()
            triage = seed.artifact(audit, kind="triage", digest="sha256:t", uri="file:///t")
            imported = seed.artifact(
                kind="report", digest="sha256:i", uri="file:///i", assessment_id=None
            )
            uow.commit()
        with engine.begin() as conn:  # the store before the entry: entry pending
            conn.exec_driver_sql(f"DELETE FROM core_upgrade WHERE name = '{ROLE_ENTRY}'")

        assert [entry.name for entry in data_migrations.pending(engine)] == [ROLE_ENTRY]
        with caplog.at_level(logging.INFO, logger="traust_core.v1.data_migrations"):
            applied = data_migrations.run(engine, cvss=None)

        assert [entry.name for entry in applied] == [ROLE_ENTRY]
        assert data_migrations.run(engine, cvss=None) == []  # applied once, a no-op after
        stamped_log = next(r for r in caplog.records if "artifact role stamped=" in r.getMessage())
        assert "stamped=7" in stamped_log.getMessage()
        with engine.connect() as conn:
            rows = {
                UUID(str(row[0])): row[1]
                for row in conn.exec_driver_sql(f"SELECT id, role FROM {artifact_table}")
            }
        assert rows == {
            first.id: "baseline",
            second.id: "cumulative",
            other_repo.id: "baseline",
            stamped.id: "cumulative",
            late.id: "cumulative",
            comp_a_first.id: "baseline",  # each component audits on its own history
            comp_a_second.id: "cumulative",
            comp_b_first.id: "baseline",  # a sibling component's first audit is a baseline
            triage.id: None,
            imported.id: None,
        }

        with engine.begin() as conn:  # a crash between work and stamp re-runs the entry
            conn.exec_driver_sql(f"DELETE FROM core_upgrade WHERE name = '{ROLE_ENTRY}'")
        with caplog.at_level(logging.INFO, logger="traust_core.v1.data_migrations"):
            assert [entry.name for entry in data_migrations.run(engine, cvss=None)] == [ROLE_ENTRY]
        replay_log = [r for r in caplog.records if "artifact role stamped=" in r.getMessage()]
        assert replay_log and "stamped=0" in replay_log[-1].getMessage()
        with engine.connect() as conn:
            again = {
                UUID(str(row[0])): row[1]
                for row in conn.exec_driver_sql(f"SELECT id, role FROM {artifact_table}")
            }
        assert again == rows


def _entries(monkeypatch: pytest.MonkeyPatch, *entries: data_migrations.DataMigration) -> None:
    monkeypatch.setattr(data_migrations, "ENTRIES", (*data_migrations.ENTRIES, *entries))


def _stamped_by_another_runner(engine: sa.Engine, cvss: object) -> None:
    with engine.begin() as conn:  # an overlapping deploy job stamped it while this one ran
        entry = data_migrations.DataMigration("9001_raced", _stamped_by_another_runner)
        conn.exec_driver_sql(data_migrations._insert(engine), (entry.name, entry.sha256))


def _missing_table(engine: sa.Engine, cvss: object) -> None:
    with engine.begin() as conn:
        conn.exec_driver_sql("UPDATE secret_named_table SET col = 1")


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_an_entry_another_runner_stamped_meanwhile_is_not_a_crash(
    backend: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with contract_db(backend, tmp_path) as engine:
        _entries(
            monkeypatch, data_migrations.DataMigration("9001_raced", _stamped_by_another_runner)
        )
        applied = data_migrations.run(engine, cvss=None)
        assert [entry.name for entry in applied] == ["9001_raced"]


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_a_failed_entry_names_itself_never_its_statement(
    backend: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with contract_db(backend, tmp_path) as engine:
        _entries(monkeypatch, data_migrations.DataMigration("9002_fails", _missing_table))
        with pytest.raises(data_migrations.DataMigrationError) as failed:
            data_migrations.run(engine, cvss=None)
        assert "9002_fails" in str(failed.value)
        assert "secret_named_table" not in str(failed.value)  # the statement stays in its cause
        assert failed.value.__cause__ is not None


@pytest.mark.integration
def test_overlapping_runners_apply_an_entry_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import threading
    import time

    ran: list[str] = []

    def slow(engine: sa.Engine, cvss: object) -> None:
        ran.append("ran")
        time.sleep(0.5)

    with contract_db("postgres", tmp_path) as engine:
        _entries(monkeypatch, data_migrations.DataMigration("9003_slow", slow))
        errors: list[BaseException] = []

        def deploy_job() -> None:
            try:
                data_migrations.run(engine, cvss=None)
            except BaseException as error:
                errors.append(error)

        jobs = [threading.Thread(target=deploy_job) for _ in range(2)]
        for job in jobs:
            job.start()
        for job in jobs:
            job.join()

        assert errors == [] and ran == ["ran"]  # the second job waited, then found it stamped


def _stamped_with_another_revision(engine: sa.Engine, cvss: object) -> None:
    with engine.begin() as conn:  # an older runner, without the lock, stamped another revision
        conn.exec_driver_sql(data_migrations._insert(engine), ("9004_revised", "0" * 64))


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_a_stamp_of_another_revision_written_meanwhile_is_refused(
    backend: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with contract_db(backend, tmp_path) as engine:
        entry = data_migrations.DataMigration("9004_revised", _stamped_with_another_revision)
        _entries(monkeypatch, entry)
        with pytest.raises(data_migrations.DataMigrationError, match="another revision"):
            data_migrations.run(engine, cvss=None)


class _CommitFailed(RuntimeError):
    pass


class _LockConnection:
    def __init__(self, failing: str, *, commit_fails: bool = False) -> None:
        self._failing = failing
        self._commit_fails = commit_fails
        self.locked = False
        self.invalidated = False

    def __enter__(self) -> _LockConnection:
        return self

    def __exit__(self, *_: object) -> None:
        return None

    def exec_driver_sql(self, statement: str) -> None:
        if self._failing and self._failing in statement:
            raise RuntimeError("SELECT pg_advisory_lock(...) on a connection that went away")
        if "pg_advisory_lock(" in statement:
            self.locked = True

    def commit(self) -> None:
        if self._commit_fails:
            raise _CommitFailed("commit failed after the lock was taken")

    def close(self) -> None:
        return None

    def invalidate(self) -> None:
        self.invalidated = True


def _postgres_like(failing: str = "", *, commit_fails: bool = False) -> sa.Engine:
    from types import SimpleNamespace

    connection = _LockConnection(failing, commit_fails=commit_fails)
    return SimpleNamespace(  # type: ignore[return-value]
        dialect=SimpleNamespace(name="postgresql"), connect=lambda: connection
    )


def test_a_runner_lock_that_cannot_be_taken_is_a_one_line_refusal() -> None:
    with (
        pytest.raises(data_migrations.DataMigrationError, match="runner lock") as refused,
        data_migrations._one_runner(_postgres_like("pg_advisory_lock(")),
    ):
        pass
    assert "pg_advisory_lock" not in str(refused.value)


def test_a_lock_statement_that_fails_ends_its_session() -> None:
    engine = _postgres_like("pg_advisory_lock(")
    with pytest.raises(data_migrations.DataMigrationError), data_migrations._one_runner(engine):
        pass
    assert engine.connect().invalidated  # never pooled holding the lock


def test_a_lock_whose_commit_fails_ends_its_session() -> None:
    engine = _postgres_like(commit_fails=True)
    connection = engine.connect()
    with (
        pytest.raises(data_migrations.DataMigrationError, match="runner lock") as refused,
        data_migrations._one_runner(engine),
    ):
        pass
    assert connection.locked  # the lock was held when its commit failed
    assert isinstance(refused.value.__cause__, _CommitFailed)
    assert connection.invalidated  # never pooled holding the lock


def test_a_failed_lock_release_never_hides_the_entrys_own_failure() -> None:
    with (
        pytest.raises(data_migrations.DataMigrationError, match="9005_entry"),
        data_migrations._one_runner(_postgres_like("pg_advisory_unlock(")),
    ):
        raise data_migrations.DataMigrationError("data migration 9005_entry failed (Error)")


def test_a_failed_lock_release_ends_the_session_instead_of_pooling_the_lock() -> None:
    engine = _postgres_like("pg_advisory_unlock(")
    with data_migrations._one_runner(engine):
        pass
    assert engine.connect().invalidated  # its close releases the lock


def test_a_database_gone_before_the_lock_is_a_one_line_refusal() -> None:
    from types import SimpleNamespace

    def gone() -> None:
        raise RuntimeError("connection refused to host db.internal")

    engine = SimpleNamespace(dialect=SimpleNamespace(name="postgresql"), connect=gone)
    with (
        pytest.raises(data_migrations.DataMigrationError, match="runner lock") as refused,
        data_migrations._one_runner(engine),  # type: ignore[arg-type]
    ):
        pass
    assert "db.internal" not in str(refused.value)


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_a_store_carrying_a_later_upgrade_than_one_it_lacks_is_refused(
    backend: str, tmp_path: Path
) -> None:
    # missing one 0012 guard yet carrying 0013's columns: the runner would replay 0013 onto
    # columns it already has, so the plan names the gap instead of half-replaying it
    from traust_core.v1.errors import StoreRefused

    with contract_db(backend, tmp_path) as engine:
        with engine.begin() as conn:
            if engine.dialect.name == "sqlite":
                conn.exec_driver_sql("DROP TRIGGER advisory_package_reject_delete")
            else:
                conn.exec_driver_sql(
                    "DROP TRIGGER advisory_package_reject_mutation ON traust.advisory_package"
                )
        with pytest.raises(StoreRefused, match=r"carries 0013_.* lacks 0012_advisory_append_only"):
            data_migrations.plan_channel(engine)


@pytest.mark.integration
@pytest.mark.skipif(not PG_URL, reason="TRAUST_TEST_DATABASE_URL not set")
def test_a_replica_only_advisory_guard_never_proves_0012(tmp_path: Path) -> None:
    # a replica-only trigger never fires for an ordinary session, so it guards nothing
    from traust_core.v1.errors import StoreRefused

    with contract_db("postgres", tmp_path) as engine:
        with engine.begin() as conn:
            conn.exec_driver_sql(
                "ALTER TABLE traust.advisory ENABLE REPLICA TRIGGER advisory_reject_mutation"
            )
        with pytest.raises(StoreRefused, match="lacks 0012_advisory_append_only"):
            data_migrations.plan_channel(engine)


def _without_0014(conn: sa.Connection, sqlite: bool) -> None:
    """A store back to its shape before 0014 (assessment_impact), 0015 (the dependency
    replacement link) and 0016 (the advisory time indexes), so the prefix walk reports the
    0012/0013 partial carriage these tests construct, not a later script."""
    schema = "" if sqlite else "traust."
    conn.exec_driver_sql(f"DROP INDEX {schema}idx_advisory_created")
    conn.exec_driver_sql(f"DROP INDEX {schema}idx_advisory_package_created")
    conn.exec_driver_sql(f"DROP TABLE {schema}assessment_impact")
    conn.exec_driver_sql(f"ALTER TABLE {schema}dependency DROP COLUMN replacement_package_id")


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_a_store_carrying_0013s_columns_without_one_of_its_guards_is_refused(
    backend: str, tmp_path: Path
) -> None:
    # 0013 is proved by its columns and every guard it adds; with the columns there it can't
    # run again, so a store missing one guard is refused, never stamped nor replayed
    from traust_core.v1.errors import StoreRefused

    with contract_db(backend, tmp_path) as engine:
        with engine.begin() as conn:
            _without_0014(conn, engine.dialect.name == "sqlite")
            if engine.dialect.name == "sqlite":
                conn.exec_driver_sql("DROP TRIGGER decision_reject_nonpositive_rowid")
            else:
                conn.exec_driver_sql("DROP TRIGGER decision_reject_delete ON traust.decision")
        with pytest.raises(StoreRefused, match="carries part of 0013_decision_rebaseline_move"):
            data_migrations.plan_channel(engine)


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_a_store_whose_decision_update_guard_is_older_than_0013_is_refused(
    backend: str, tmp_path: Path
) -> None:
    # 0013 recreates the update guard to cover the move columns: 0007's guard of the same name
    # (or, on PostgreSQL, one made replica-only) leaves moves editable, so 0013 isn't proved
    from tests.v1.conftest import _guard_as_of
    from traust_core.v1.errors import StoreRefused

    with contract_db(backend, tmp_path) as engine:
        with engine.begin() as conn:
            _without_0014(conn, engine.dialect.name == "sqlite")
            if engine.dialect.name == "sqlite":
                conn.exec_driver_sql("DROP TRIGGER decision_reject_update")
                conn.exec_driver_sql(
                    _guard_as_of("0007_decision_challenged_cvss_vector", "decision_reject_update")
                )
            else:
                conn.exec_driver_sql(
                    "ALTER TABLE traust.decision ENABLE REPLICA TRIGGER decision_reject_mutation"
                )
        with pytest.raises(StoreRefused, match="carries part of 0013_decision_rebaseline_move"):
            data_migrations.plan_channel(engine)


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_a_store_lacking_a_0012_guard_with_0013_partly_present_is_refused(
    backend: str, tmp_path: Path
) -> None:
    # 0013's columns with its older update guard, and one 0012 guard missing: replaying 0012
    # then 0013 would stop on the columns, so the refusal counts the partly present 0013
    from tests.v1.conftest import _guard_as_of
    from traust_core.v1.errors import StoreRefused

    with contract_db(backend, tmp_path) as engine:
        with engine.begin() as conn:
            if engine.dialect.name == "sqlite":
                conn.exec_driver_sql("DROP TRIGGER advisory_package_reject_delete")
                conn.exec_driver_sql("DROP TRIGGER decision_reject_update")
                conn.exec_driver_sql(
                    _guard_as_of("0007_decision_challenged_cvss_vector", "decision_reject_update")
                )
            else:
                conn.exec_driver_sql(
                    "DROP TRIGGER advisory_package_reject_mutation ON traust.advisory_package"
                )
                conn.exec_driver_sql(
                    "ALTER TABLE traust.decision DISABLE TRIGGER decision_reject_mutation"
                )
        with pytest.raises(StoreRefused, match=r"carries 0013_.* lacks 0012_advisory_append_only"):
            data_migrations.plan_channel(engine)


@pytest.mark.parametrize("backend", SQL_BACKENDS)
@pytest.mark.parametrize(
    "column",
    [
        "from_fingerprint_algo",
        "from_fingerprint",
        "to_fingerprint_algo",
        "to_fingerprint",
        "move_assessment_id",
    ],
)
def test_a_store_without_one_of_0013s_move_columns_is_refused(
    backend: str, column: str, tmp_path: Path
) -> None:
    # every other 0013 object present, one move column under another name (the guards follow
    # a rename): 0013 isn't carried whole and can't run again, so the store is refused
    from traust_core.v1.errors import StoreRefused

    with contract_db(backend, tmp_path) as engine:
        table = "decision" if engine.dialect.name == "sqlite" else "traust.decision"
        with engine.begin() as conn:
            _without_0014(conn, engine.dialect.name == "sqlite")
            conn.exec_driver_sql(f"ALTER TABLE {table} RENAME COLUMN {column} TO renamed")
        with pytest.raises(StoreRefused, match="carries part of 0013_decision_rebaseline_move"):
            data_migrations.plan_channel(engine)


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_a_store_carrying_0011_without_the_artifact_table_is_refused_not_a_traceback(
    backend: str, tmp_path: Path
) -> None:
    # 0009's role column is missing with its table, and the look past it reads 0010's guard on
    # that table: the plan names the gap instead of failing on a table that isn't there
    from traust_core.v1.errors import StoreRefused

    with contract_db(backend, tmp_path) as engine:
        table = "artifact" if engine.dialect.name == "sqlite" else "traust.artifact CASCADE"
        with engine.begin() as conn:
            conn.exec_driver_sql(f"DROP TABLE {table}")
        with pytest.raises(StoreRefused, match="lacks 0009_artifact_role"):
            data_migrations.plan_channel(engine)


@pytest.mark.integration
@pytest.mark.skipif(not PG_URL, reason="TRAUST_TEST_DATABASE_URL not set")
def test_a_postgres_store_with_part_of_0012_and_no_0013_is_refused(tmp_path: Path) -> None:
    # PostgreSQL's 0012 creates each guard unconditionally, so replaying it over a guard
    # that survived fails mid-apply: the plan names the gap instead
    from traust_core.v1.errors import StoreRefused

    with contract_db("postgres", tmp_path) as engine:
        with engine.begin() as conn:  # the store before 0013, then one 0012 guard dropped
            _without_0014(conn, sqlite=False)
            for statement in (
                "DROP TRIGGER decision_reject_delete ON traust.decision",
                "DROP TRIGGER decision_reject_mutation ON traust.decision",
                "ALTER TABLE traust.decision DROP COLUMN move_assessment_id, "
                "DROP COLUMN to_fingerprint, DROP COLUMN to_fingerprint_algo, "
                "DROP COLUMN from_fingerprint, DROP COLUMN from_fingerprint_algo",
                "DROP TRIGGER advisory_package_reject_mutation ON traust.advisory_package",
            ):
                conn.exec_driver_sql(statement)
        with pytest.raises(StoreRefused, match="carries part of 0012_advisory_append_only"):
            data_migrations.plan_channel(engine)


def test_a_sqlite_store_with_part_of_0012_and_no_0013_replays_it(tmp_path: Path) -> None:
    # SQLite's 0012 creates only the guards a store lacks, so replaying it is safe: the twin
    # of the PostgreSQL refusal, planned rather than refused
    from tests.v1.conftest import drop_since_rebaseline_move

    with contract_db("sqlite", tmp_path) as engine:
        with engine.begin() as conn:
            drop_since_rebaseline_move(conn)
            conn.exec_driver_sql("DROP TRIGGER advisory_package_reject_delete")
        plan = data_migrations.plan_channel(engine)
    assert [u.name for u in plan.verified][-1] == "0011_finding_package"
    assert [u.name for u in plan.remainder] == [
        "0012_advisory_append_only",
        "0013_decision_rebaseline_move",
        "0014_assessment_impact",
        "0015_dependency_replacement",
        "0016_advisory_created_index",
    ]


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_a_pre_channel_store_with_both_advisory_time_indexes_is_stamped_through_0016(
    backend: str, tmp_path: Path
) -> None:
    # 0016 adds no column: its two indexes are the proof the store carries it
    with contract_db(backend, tmp_path) as engine:
        plan = data_migrations.plan_channel(engine)
    assert [u.name for u in plan.verified][-1] == "0016_advisory_created_index"
    assert plan.remainder == ()


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_a_pre_channel_store_missing_one_advisory_time_index_runs_0016(
    backend: str, tmp_path: Path
) -> None:
    # one index alone never stamps 0016; its CREATE INDEX IF NOT EXISTS replays safely, so the
    # plan runs it rather than refusing the store
    with contract_db(backend, tmp_path) as engine:
        schema = "" if engine.dialect.name == "sqlite" else "traust."
        with engine.begin() as conn:
            conn.exec_driver_sql(f"DROP INDEX {schema}idx_advisory_package_created")
        plan = data_migrations.plan_channel(engine)
    assert [u.name for u in plan.verified][-1] == "0015_dependency_replacement"
    assert [u.name for u in plan.remainder] == ["0016_advisory_created_index"]


def test_a_sqlite_store_without_0013s_reused_id_guard_is_refused(tmp_path: Path) -> None:
    # without it SQLite's REPLACE removes a recorded decision whose id another statement reuses,
    # firing no delete guard: 0013 isn't carried whole and can't run again over its columns
    from traust_core.v1.errors import StoreRefused

    with contract_db("sqlite", tmp_path) as engine:
        with engine.begin() as conn:
            _without_0014(conn, engine.dialect.name == "sqlite")
            conn.exec_driver_sql("DROP TRIGGER decision_reject_reused_id")
        with pytest.raises(StoreRefused, match="carries part of 0013_decision_rebaseline_move"):
            data_migrations.plan_channel(engine)


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_an_impact_assessment_from_before_assessment_impact_gets_its_row_once(
    backend: str, tmp_path: Path
) -> None:
    """0006: an impact assessment recorded before contracts 0014 (assessment and artifact, no
    child row) gets the row its document states, the one the impact door writes today; a
    replay adds nothing."""
    from tests.v1.services.test_exposure_impact import (
        SAMPLE,
        advisory_id,
        refs,
        service,
    )
    from traust_core.v1.models.assessment import AssessmentKind
    from traust_core.v1.repositories.objects import InMemoryObjectStore
    from traust_core.v1.services.exposure import IMPACT_ASSESSOR, _impact_member

    objects = InMemoryObjectStore()
    with contract_db(backend, tmp_path) as engine:
        exposure = service(engine, objects=objects)
        [ref] = refs(engine, 1)
        assert ref.id is not None
        exposure.ingest_sbom(SAMPLE, ref.id)
        [prepared] = exposure.prepare(advisory_id(exposure), ref.id)
        doc = prepared.document("1.0.0")
        with SqlTraustUnitOfWork(engine) as uow:
            # what the door wrote before 0014: the assessment and its document only
            old, _, _ = exposure._record_document(
                uow,
                uow.repository_refs.get(ref.id),
                doc,
                AssessmentKind.IMPACT,
                IMPACT_ASSESSOR,
                "1.0.0",
                prepared.prepared_at,
            )
            uow.commit()
        assert old.id is not None

        data_migrations._assessment_impact_backfill(engine, objects)
        data_migrations._assessment_impact_backfill(engine, objects)  # replay: nothing new

        with SqlTraustUnitOfWork(engine) as uow:
            [facts] = uow.assessment_impacts.list_for_assessments([old.id])
            package = uow.packages.find("go", "google.golang.org/grpc")
            assert uow.assessment_impacts.list_for_advisory(facts.advisory_id) == [facts]
        member = _impact_member(doc)
        assert package is not None
        assert (facts.advisory_id, facts.package_id, facts.version) == (
            advisory_id(exposure),
            package.id,
            "v1.56.2",
        )
        assert (facts.classification, facts.evidence_level) == (
            member.classification,
            member.evidence.evidence_level,
        )


SEVERITY_ENTRY = "0008_severity_without_evidence_reviews"


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_the_upgrade_opens_one_review_per_pre_d16_level_and_converts_cloud_config(
    backend: str, tmp_path: Path
) -> None:
    """D16: each level a person recorded before levels were refused, in force, gets exactly one
    `severity_without_evidence` review and keeps applying (basis judgement); a restated one's
    review is on the row in force. A cloud-config audit's rubric level, recorded as its own
    decision, is read as its occurrence's reported level (basis scanner) and opens none. A
    replay adds nothing and stamps the same answers."""
    from traust_core.v1.services.findings.rating import RatingConfig, RatingPolicy
    from traust_core.v1.services.findings.views import FindingViewQuery

    with contract_db(backend, tmp_path) as engine:
        finding_table = "finding" if engine.dialect.name == "sqlite" else "traust.finding"
        with SqlTraustUnitOfWork(engine) as uow:
            seed = Seed(uow)
            repository = seed.repository(url="https://github.com/example/backfill-severity")
            ref = seed.repository_ref(repository)
            typed, restated, audited, plain, carried = (seed.finding(repository) for _ in range(5))
            seed.occurrence(typed, seed.assessment(ref), severity="low")
            legacy = seed.decision(typed, actor=HUMAN, validity=None, severity="high")
            seed.occurrence(restated, seed.assessment(ref), severity="low")
            original = seed.decision(restated, actor=HUMAN, validity=None, severity="critical")
            copy = seed.decision(
                restated,
                actor=HUMAN,
                validity="confirmed",
                severity="critical",
                restates_id=original.id,
                ticket="SEC-1",
                reason="data_error",
                rationale="the validity was misread",
            )
            audit = seed.assessment(ref, kind="cloud-config")
            seed.occurrence(audited, audit, severity="unrated")
            seed.decision(
                audited, assessment_id=audit.id, actor=None, validity="confirmed", severity="medium"
            )
            seed.occurrence(plain, seed.assessment(ref), severity="medium")
            seed.decision(plain, actor=HUMAN, validity="confirmed")
            # an older audit re-rated Checkov's high as critical; a pre-D16 restatement then
            # copied that assessor decision onto a person's row for its validity
            reaudit = seed.assessment(ref, kind="cloud-config")
            seed.occurrence(carried, reaudit, severity="high")
            rated = seed.decision(
                carried, assessment_id=reaudit.id, actor=None, validity=None, severity="critical"
            )
            seed.decision(
                carried,
                actor=HUMAN,
                validity="false_positive",
                severity="critical",
                restates_id=rated.id,
                ticket="SEC-2",
                reason="data_error",
                rationale="the check was suppressed by policy",
            )
            uow.commit()
        with engine.begin() as conn:  # the store before D16: the entry pending
            conn.exec_driver_sql(f"DELETE FROM core_upgrade WHERE name = '{SEVERITY_ENTRY}'")

        assert [entry.name for entry in data_migrations.pending(engine)] == [SEVERITY_ENTRY]
        assert [e.name for e in data_migrations.run(engine, cvss=None)] == [SEVERITY_ENTRY]

        def reviews() -> list[tuple[str, str, str]]:  # a list: a duplicate review fails
            with SqlTraustUnitOfWork(engine) as uow:
                return sorted(
                    (str(item.finding_id), str(item.decision_id), str(item.status))
                    for found in (typed, restated, audited, plain, carried)
                    for item in uow.review_items.list_for_finding(found.id)
                    if item.reason == "severity_without_evidence"
                )

        def stamped() -> dict[UUID, str | None]:
            with engine.connect() as conn:
                rows = conn.exec_driver_sql(f"SELECT id, current_severity FROM {finding_table}")
                return {UUID(str(row[0])): row[1] for row in rows}

        assert reviews() == sorted(
            [
                (str(typed.id), str(legacy.id), "pending"),
                (str(restated.id), str(copy.id), "pending"),
            ]
        )
        assert stamped() == {
            typed.id: "high",
            restated.id: "critical",
            audited.id: "medium",
            plain.id: "medium",
            carried.id: "critical",  # the audit's level, as its occurrence's
        }
        rating = RatingPolicy(RatingConfig())
        with SqlTraustUnitOfWork(engine) as uow:
            shown = {
                v.finding.id: (v.effective_severity, v.cvss.basis if v.cvss else None)
                for v in FindingViewQuery(rating).views(
                    uow, [uow.findings.get(f.id) for f in (typed, audited, carried)]
                )
            }
        assert shown == {
            typed.id: ("high", "judgement"),
            audited.id: ("medium", "scanner"),
            carried.id: ("critical", "scanner"),
        }

        before = (reviews(), stamped())
        data_migrations._severity_review_backfill(engine, None)  # replay: exact, nothing new
        assert (reviews(), stamped()) == before
        assert data_migrations.pending(engine) == []
