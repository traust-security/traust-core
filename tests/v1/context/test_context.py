import logging
from pathlib import Path

import pytest
import sqlalchemy as sa

from tests.v1.conftest import drop_since_artifact_role, drop_since_finding_package
from tests.v1.example.repository import SqlTaskUnitOfWork, metadata
from traust_core.v1 import contracts
from traust_core.v1.context import Config, Context, StoreState
from traust_core.v1.context.config import DatabaseConfig
from traust_core.v1.errors import ConfigError
from traust_core.v1.repositories import ObjectKey


def _write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "traust.yaml"
    path.write_text(text)
    return path


def test_empty_file_defaults_to_sqlite_under_home(tmp_path: Path) -> None:
    config = Config.from_file(_write(tmp_path, f"home: {tmp_path / 'home'}\n"))
    assert config.database.url is None
    assert config.record_store_url() == sa.make_url(f"sqlite:///{tmp_path / 'home' / 'traust.db'}")


def test_artifacts_live_under_home_unless_absolute(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    home = tmp_path / "home"
    assert Config(home=home).artifacts_path() == home / "artifacts"
    assert Config(home=home, artifacts={"path": "blobs"}).artifacts_path() == home / "blobs"  # type: ignore[arg-type]
    elsewhere = tmp_path / "shared"
    assert Config(home=home, artifacts={"path": str(elsewhere)}).artifacts_path() == elsewhere  # type: ignore[arg-type]
    ref = Context(Config(home=home)).object_store.put(ObjectKey.parse("triage/x.json"), b"{}")
    assert (home / "artifacts" / str(ref.key)).is_file()
    assert not (tmp_path / "artifacts").exists()


def test_database_password_comes_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    config = Config.model_validate(
        {"database": {"url": "postgresql+psycopg://traust@db/traust", "password_env": "DB_PW"}}
    )
    monkeypatch.setenv("DB_PW", "s3cret")
    assert config.database.engine_url().password == "s3cret"


def test_invalid_database_url_does_not_echo_a_credential() -> None:
    secret = "synthetic-only-never-a-real-credential"
    with pytest.raises(ConfigError) as caught:
        DatabaseConfig(url=f"invalid-url-{secret}").engine_url()
    assert secret not in str(caught.value)


def test_unknown_keys_are_rejected(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        Config.from_file(_write(tmp_path, "databse:\n  url: sqlite:///x.db\n"))


def test_unit_of_work_uses_configured_database(tmp_path: Path) -> None:
    config = Config.model_validate({"database": {"url": f"sqlite:///{tmp_path / 'x.db'}"}})
    ctx = Context(config)
    metadata.create_all(ctx.database)
    uow = ctx.unit_of_work(SqlTaskUnitOfWork)
    with uow:
        assert uow.tasks.list_by_status("queued") == []
    assert (tmp_path / "x.db").exists()


def test_recording_start_capabilities_parse_machine_assets_and_native_repositories(
    tmp_path: Path,
) -> None:
    repository_id = "271e3796-e1ac-4f25-bf81-6bac8c85e33a"
    config = Config.from_file(
        _write(
            tmp_path,
            "recording:\n"
            "  verification: [verify]\n"
            "  start:\n"
            "    - principal: machine:runner\n"
            "      assets: [verify]\n"
            f"      repository_ids: [{repository_id}]\n",
        )
    )
    (scope,) = config.recording.start
    assert scope.principal == "machine:runner"
    assert scope.assets == ("verify",)
    assert tuple(map(str, scope.repository_ids)) == (repository_id,)
    assert Config().recording.start == ()


def test_an_estate_wide_recording_start_scope_loads_from_deployment_yaml(
    tmp_path: Path,
) -> None:
    """The estate-wide flag must reach an operator's traust.yaml, not only the model: the
    schema-checked `from_file` path (contracts#149 adds the key to the schema; core's pin
    follows its merge)."""
    repository_id = "271e3796-e1ac-4f25-bf81-6bac8c85e33a"
    config = Config.from_file(
        _write(
            tmp_path,
            "recording:\n"
            "  verification: [verify]\n"
            "  start:\n"
            "    - principal: machine:runner\n"
            "      assets: [verify]\n"
            f"      repository_ids: [{repository_id}]\n"
            "      all_repositories: true\n",
        )
    )
    (scope,) = config.recording.start
    assert scope.all_repositories is True
    assert tuple(map(str, scope.repository_ids)) == (repository_id,)


@pytest.mark.parametrize(
    "scope",
    [
        {"principal": "machine:runner", "repository_ids": ["not-a-native-id"]},
        {"principal": "machine:runner", "repository_id": "unexpected-field"},
        {"principal": ""},
    ],
)
def test_recording_start_rejects_malformed_capabilities(scope: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        Config.model_validate({"recording": {"start": [scope]}})


CHANNEL = ["0001_repository_disposition", "0002_run_order_lease_generation"]


def test_a_fresh_local_store_bootstraps_with_the_channel_stamped(tmp_path: Path) -> None:
    engine = Context(Config(home=tmp_path)).database
    inspector = sa.inspect(engine)
    assert inspector.has_table("db_upgrade")
    assert "disposition" in {c["name"] for c in inspector.get_columns("repository")}
    with engine.connect() as connection:
        shipped = [upgrade.name for upgrade in contracts.shipped_db_upgrades("sqlite")]
        stamps = connection.exec_driver_sql("SELECT name FROM db_upgrade ORDER BY name").fetchall()
        assert [name for (name,) in stamps] == shipped
    again = Context(Config(home=tmp_path)).database  # re-open: nothing re-applied
    with again.connect() as connection:
        assert connection.exec_driver_sql("SELECT count(*) FROM db_upgrade").scalar_one() == len(
            shipped
        )


def test_a_fresh_store_logs_its_bootstrap_and_channel_trail(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.INFO):
        _ = Context(Config(home=tmp_path)).database

    text = " ".join(record.message for record in caplog.records)
    assert "store bootstrap fresh dialect=" in text
    assert "db channel applying dialect=" in text
    assert "db upgrade applied dialect=" in text
    assert "name=0001_repository_disposition" in text


def test_a_channel_refusal_surfaces_as_a_config_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from traust_core.v1 import contracts

    def refuse(dbapi: object, dialect: str) -> object:
        raise contracts.MigrationError("upgrade 0001_x changed after databases applied it")

    monkeypatch.setattr(contracts, "run_db_upgrades", refuse)
    with pytest.raises(ConfigError, match="upgrade channel refused this store"):
        _ = Context(Config(home=tmp_path)).database


@pytest.mark.integration
def test_a_populated_postgres_store_is_not_fresh_and_refuses_pending(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A populated configured postgres store must hit the channel's policy, not
    read as fresh (its tables live in schemas ``get_table_names()`` skips)."""
    from traust_contracts.v1.migrations import Upgrade

    from tests.v1.conftest import PG_URL, contract_db

    if not PG_URL:
        pytest.skip("TRAUST_TEST_DATABASE_URL not set")
    from traust_core.v1 import contracts
    from traust_core.v1.context.config import DatabaseConfig

    with contract_db("postgres", tmp_path) as engine:
        pending = [Upgrade("0001_future_change", "a" * 64, ("SELECT 1;",))]
        monkeypatch.setattr(contracts, "pending_db_upgrades", lambda dbapi, dialect: pending)
        configured = Config(
            home=tmp_path / "home",
            database=DatabaseConfig(url=engine.url.render_as_string(hide_password=False)),
        )
        with pytest.raises(ConfigError, match="behind the db contract"):
            _ = Context(configured).database


@pytest.mark.integration
def test_a_configured_postgres_with_foreign_public_tables_opens(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A shared configured postgres with tables in the default schema but no
    contract schemas is empty to the store, not a version-0 refusal."""
    from tests.v1.conftest import PG_URL, _fresh_postgres
    from traust_core.v1.context.config import DatabaseConfig

    if not PG_URL:
        pytest.skip("TRAUST_TEST_DATABASE_URL not set")

    with _fresh_postgres() as engine:
        with engine.begin() as connection:
            connection.exec_driver_sql("CREATE TABLE public.foreign_table (id TEXT)")
        configured = Config(
            home=tmp_path / "home",
            database=DatabaseConfig(url=engine.url.render_as_string(hide_password=False)),
        )
        _ = Context(configured).database  # opens: never bootstrapped, never refused


def test_a_store_from_before_the_channel_is_brought_on_by_a_local_open(tmp_path: Path) -> None:
    engine = Context(Config(home=tmp_path)).database  # a store the channel stamped
    with engine.begin() as connection:
        connection.exec_driver_sql("DROP TABLE db_upgrade")  # the shape before the channel
    engine.dispose()
    # A local store from before the channel is brought on by the open: what it
    # carries is stamped (verified), nothing re-runs - and the store serves.
    _ = Context(Config(home=tmp_path)).services()
    status = Context(Config(home=tmp_path)).store_status()
    assert status.state is StoreState.CURRENT and status.pending == ()


def test_a_populated_pre_role_store_is_brought_on_by_a_local_open(tmp_path: Path) -> None:
    """Direct onboarding of a populated pre-role store (not a current store with only
    the stamp removed): the verified scripts are stamped, the missing 0009 is applied
    by the runner, and the data channel stamps the historical rows — nothing stamped
    on blind trust, and the store serves."""
    from tests.v1.repositories.tables.conftest import Seed, apart
    from traust_core.v1.repositories.contract import SqlTraustUnitOfWork

    engine = Context(Config(home=tmp_path)).database  # a store the current channel stamped
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        ref = seed.repository_ref(seed.repository(url="https://github.com/example/pre-role"))
        audit = seed.assessment(ref)
        first = seed.artifact(audit, kind="report", digest="sha256:pre-a", uri="file:///pre-a")
        apart()
        late = seed.artifact(audit, kind="report", digest="sha256:pre-b", uri="file:///pre-b")
        uow.commit()
    with engine.begin() as connection:  # the shape before 0009: no role, no channel stamps
        drop_since_artifact_role(connection)
        connection.exec_driver_sql("DROP TABLE db_upgrade")
        connection.exec_driver_sql("DELETE FROM core_upgrade")
    engine.dispose()
    context = Context(Config(home=tmp_path))
    _ = context.services()
    with context.database.connect() as connection:
        columns = {row[1] for row in connection.exec_driver_sql("PRAGMA table_info(artifact)")}
        assert "role" in columns
        stamps = {row[0] for row in connection.exec_driver_sql("SELECT name FROM db_upgrade")}
        assert {f"000{n}" for n in range(1, 10)} <= {name[:4] for name in stamps}
        rows = {
            str(row[0]): row[1]
            for row in connection.exec_driver_sql("SELECT id, role FROM artifact")
        }
    assert rows[str(first.id)] == "baseline"
    assert rows[str(late.id)] == "cumulative"
    status = Context(Config(home=tmp_path)).store_status()
    assert status.state is StoreState.CURRENT and status.pending == ()


def test_a_local_store_applies_pending_upgrades_and_a_configured_one_refuses_them(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from traust_contracts.v1.migrations import Upgrade

    from traust_core.v1 import contracts

    pending = [Upgrade("0001_future_change", "a" * 64, ("SELECT 1;",))]
    applied: list[object] = []
    run = contracts.run_db_upgrades
    monkeypatch.setattr(contracts, "pending_db_upgrades", lambda dbapi, dialect: pending)
    monkeypatch.setattr(
        contracts,
        "run_db_upgrades",
        lambda dbapi, dialect: applied.append(dbapi) or run(dbapi, dialect),
    )

    _ = Context(Config(home=tmp_path)).database  # a local store: the runner applies
    assert len(applied) == 1

    store = tmp_path / "traust.db"
    configured = Config(
        home=tmp_path / "elsewhere",
        database=DatabaseConfig(url=f"sqlite:///{store}"),
    )
    with pytest.raises(ConfigError, match="behind the db contract"):
        _ = Context(configured).database
    assert len(applied) == 1  # a configured database's upgrades are its deployment's


def test_the_refusal_names_scripts_hashes_and_destructive_reasons(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from traust_contracts.v1.migrations import Upgrade

    from traust_core.v1 import contracts

    pending = [
        Upgrade("0002_add_column", "a" * 64, ("ALTER TABLE t ADD c INT;",)),
        Upgrade("0003_drop_column", "b" * 64, ("ALTER TABLE t DROP COLUMN c;",), "t.c is dead"),
    ]
    monkeypatch.setattr(contracts, "pending_db_upgrades", lambda dbapi, dialect: pending)
    _ = Context(Config(home=tmp_path)).database  # a stamped local store
    store = tmp_path / "traust.db"
    configured = Config(
        home=tmp_path / "elsewhere",
        database=DatabaseConfig(url=f"sqlite:///{store}"),
    )
    with pytest.raises(ConfigError) as excinfo:
        _ = Context(configured).database
    message = str(excinfo.value)
    assert "0002_add_column sha256:aaaaaaaaaaaa" in message
    assert "0003_drop_column sha256:bbbbbbbbbbbb" in message
    assert "[destructive: t.c is dead]" in message
    assert "Context.apply_db_upgrades()" in message


def test_pending_db_upgrades_plans_without_applying(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from traust_contracts.v1.migrations import Upgrade

    from traust_core.v1 import contracts

    _ = Context(Config(home=tmp_path)).database  # a stamped, up-to-date store
    pending = [Upgrade("0004_future", "c" * 64, ("SELECT 1;",))]
    monkeypatch.setattr(contracts, "pending_db_upgrades", lambda dbapi, dialect: pending)
    context = Context(Config(home=tmp_path))
    assert context.pending_db_upgrades() == pending  # the plan, verbatim, applied nothing


def test_the_control_surface_refuses_stores_it_cannot_plan(
    tmp_path: Path,
) -> None:
    context = Context(Config(home=tmp_path))  # home with no store at all
    with pytest.raises(ConfigError, match="the store is empty"):
        context.pending_db_upgrades()
    with pytest.raises(ConfigError, match="the store is empty"):
        context.apply_db_upgrades()


def test_the_control_surface_brings_a_pre_channel_store_on_at_the_head(tmp_path: Path) -> None:
    engine = Context(Config(home=tmp_path)).database  # a store the channel stamped
    with engine.begin() as connection:
        connection.exec_driver_sql("DROP TABLE db_upgrade")  # the shape before the channel
    engine.dispose()
    context = Context(Config(home=tmp_path))
    assert context.pending_db_upgrades() == []  # nothing pending: nothing has run yet
    stamped = context.apply_db_upgrades()  # the first apply brings it on, nothing runs
    # everything shipped, whatever the channel holds today - the test follows
    # the channel rather than naming its entries
    shipped = [upgrade.name for upgrade in contracts.shipped_db_upgrades("sqlite")]
    assert [upgrade.name for upgrade in stamped] == shipped
    assert Context(Config(home=tmp_path)).store_status().state is StoreState.CURRENT


def test_a_configured_store_from_before_the_channel_refuses_until_brought_on(
    tmp_path: Path,
) -> None:
    engine = Context(Config(home=tmp_path)).database  # a store the channel stamped
    with engine.begin() as connection:
        connection.exec_driver_sql("DROP TABLE db_upgrade")  # the shape before the channel
    engine.dispose()
    store = tmp_path / "traust.db"
    configured = Config(
        home=tmp_path / "elsewhere",
        database=DatabaseConfig(url=f"sqlite:///{store}"),
    )
    with pytest.raises(ConfigError, match="bring it on"):
        _ = Context(configured).database  # its deployment brings it on, never an open


def test_apply_db_upgrades_is_the_operators_call_not_an_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from traust_core.v1 import contracts

    calls: list[object] = []
    run = contracts.run_db_upgrades
    monkeypatch.setattr(
        contracts,
        "run_db_upgrades",
        lambda dbapi, dialect: calls.append(dialect) or run(dbapi, dialect),
    )
    context = Context(Config(home=tmp_path))
    _ = context.database  # a stamped, up-to-date store; the local open applied the channel
    assert len(calls) == 1
    applied = context.apply_db_upgrades()  # idempotent: an up-to-date store runs nothing more
    assert applied == []
    assert len(calls) == 2  # the operator's call drove the channel once more, deliberately


def test_apply_refuses_destructive_scripts_until_acknowledged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from traust_contracts.v1.migrations import Upgrade

    from traust_core.v1 import contracts

    _ = Context(Config(home=tmp_path)).database  # a stamped store
    pending = [
        Upgrade("0004_safe", "c" * 64, ("SELECT 1;",)),
        Upgrade("0005_drops", "d" * 64, ("DROP TABLE t;",), "t is gone"),
    ]
    monkeypatch.setattr(contracts, "pending_db_upgrades", lambda dbapi, dialect: pending)
    applied: list[object] = []
    monkeypatch.setattr(
        contracts,
        "run_db_upgrades",
        lambda dbapi, dialect: applied.append(dbapi) or pending,
    )
    context = Context(Config(home=tmp_path))
    with pytest.raises(ConfigError) as excinfo:
        context.apply_db_upgrades()  # unacknowledged: the destructive script refuses
    message = str(excinfo.value)
    assert "0005_drops" in message
    assert "[destructive: t is gone]" in message
    assert "allow_destructive" in message
    assert applied == []  # nothing ran

    assert context.apply_db_upgrades(allow_destructive=True) == pending  # acknowledged
    assert len(applied) == 1  # the channel ran, once


def test_store_status_reads_every_state_without_the_gate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from traust_contracts.v1.migrations import Upgrade

    from traust_core.v1 import contracts

    context = Context(Config(home=tmp_path))
    assert context.store_status().state is StoreState.EMPTY

    _ = Context(Config(home=tmp_path)).database  # a stamped, up-to-date store
    assert Context(Config(home=tmp_path)).store_status().state is StoreState.CURRENT

    pending = [Upgrade("0004_future", "c" * 64, ("SELECT 1;",))]
    monkeypatch.setattr(contracts, "pending_db_upgrades", lambda dbapi, dialect: pending)
    status = Context(Config(home=tmp_path)).store_status()
    assert status.state is StoreState.BEHIND
    assert status.pending == tuple(pending)  # the plan travels with the state


def test_a_channel_error_in_the_control_surface_is_a_config_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from traust_core.v1 import contracts

    def refuse(dbapi: object, dialect: str) -> object:
        raise contracts.MigrationError("upgrade 0001_x changed after databases applied it")

    context = Context(Config(home=tmp_path))
    _ = context.database  # a stamped store, opened before the channel is broken
    monkeypatch.setattr(contracts, "run_db_upgrades", refuse)
    with pytest.raises(ConfigError, match="upgrade channel refused this store"):
        context.apply_db_upgrades()


def test_every_registered_analyzer_runs_and_an_impact_section_is_refused(
    tmp_path: Path,
) -> None:
    # which tools exist is the project's choice: the context builds the whole arsenal,
    # readiness deciding what runs, and traust.yaml no longer names them (contracts dropped
    # the impact section, so a config still carrying one is refused, never half-read)
    from traust_core.v1.providers.analysis import IMPACT_ARSENAL

    config = Config.from_file(_write(tmp_path, f"home: {tmp_path / 'home'}\n"))
    assert {a.name for a in Context(config)._impact_analyzers()} == IMPACT_ARSENAL
    with pytest.raises(ConfigError, match="the schema does not allow"):
        Config.from_file(
            _write(tmp_path, f"home: {tmp_path / 'home'}\nimpact:\n  analyzers: [govulncheck]\n")
        )


def test_the_arsenal_names_are_the_analyzers_context_builds() -> None:
    from traust_core.v1.providers.analysis import IMPACT_ARSENAL
    from traust_core.v1.providers.impact import GovulncheckAnalyzer, SourceScanAnalyzer

    assert {GovulncheckAnalyzer.name, SourceScanAnalyzer.name} == IMPACT_ARSENAL


def test_an_interrupted_enrollment_leaves_no_stamp_table(tmp_path: Path) -> None:
    """A crash between creating the stamp table and committing the verified
    prefix must persist nothing: the next open re-enrolls from scratch instead
    of replaying DDL against objects the store already carries."""
    from tests.v1.repositories.tables.conftest import Seed, apart
    from traust_core.v1 import data_migrations
    from traust_core.v1.repositories.contract import SqlTraustUnitOfWork

    engine = Context(Config(home=tmp_path)).database  # a store the current channel stamped
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        ref = seed.repository_ref(seed.repository(url="https://github.com/example/interrupted"))
        audit = seed.assessment(ref)
        seed.artifact(audit, kind="report", digest="sha256:int-a", uri="file:///int-a")
        apart()
        seed.artifact(audit, kind="report", digest="sha256:int-b", uri="file:///int-b")
        uow.commit()
    with engine.begin() as connection:  # the shape before 0009
        drop_since_artifact_role(connection)
        connection.exec_driver_sql("DROP TABLE db_upgrade")
        connection.exec_driver_sql("DELETE FROM core_upgrade")
    engine.dispose()

    real_statements = data_migrations.contracts.stamp_table_statements

    def boom(dialect: object) -> list[str]:
        return [*real_statements(dialect), "NOT VALID SQL ON PURPOSE"]

    data_migrations.contracts.stamp_table_statements = boom  # type: ignore[method-assign]
    import sqlite3

    try:
        # the stamping's own failure, never the lookup of a table its rollback removed
        with pytest.raises(sqlite3.OperationalError, match="syntax error") as failed:
            _ = Context(Config(home=tmp_path)).database
        assert any("could not be read back" in note for note in failed.value.__notes__)
        assert "no such table" in str(failed.value.__cause__)  # the lookup, chained behind it
    finally:
        data_migrations.contracts.stamp_table_statements = real_statements  # type: ignore[method-assign]

    inspector_probe = sa.inspect(sa.create_engine(f"sqlite:///{tmp_path / 'traust.db'}"))
    assert not inspector_probe.has_table("db_upgrade")  # nothing persisted, no empty table

    _ = Context(Config(home=tmp_path)).services()  # the retry enrolls from scratch
    status = Context(Config(home=tmp_path)).store_status()
    assert status.state is StoreState.CURRENT and status.pending == ()
    with Context(Config(home=tmp_path)).database.connect() as connection:
        columns = {row[1] for row in connection.exec_driver_sql("PRAGMA table_info(artifact)")}
        assert "role" in columns


def test_an_empty_stamp_table_left_by_a_crash_is_not_read_as_enrolled(
    tmp_path: Path,
) -> None:
    """The wreck the pre-fix code could leave: db_upgrade exists but is empty.
    The open treats it as nothing-on-the-channel and enrolls normally."""
    from tests.v1.repositories.tables.conftest import Seed, apart
    from traust_core.v1.repositories.contract import SqlTraustUnitOfWork

    engine = Context(Config(home=tmp_path)).database  # a store the current channel stamped
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        ref = seed.repository_ref(seed.repository(url="https://github.com/example/crashed"))
        audit = seed.assessment(ref)
        seed.artifact(audit, kind="report", digest="sha256:crash-a", uri="file:///crash-a")
        apart()
        seed.artifact(audit, kind="report", digest="sha256:crash-b", uri="file:///crash-b")
        uow.commit()
    with engine.begin() as connection:  # the wreck: no 0009, empty bookkeeping, nothing stamped
        drop_since_artifact_role(connection)
        connection.exec_driver_sql("DELETE FROM core_upgrade")
        connection.exec_driver_sql("DELETE FROM db_upgrade")
    engine.dispose()
    _ = Context(Config(home=tmp_path)).services()
    status = Context(Config(home=tmp_path)).store_status()
    assert status.state is StoreState.CURRENT and status.pending == ()
    with Context(Config(home=tmp_path)).database.connect() as connection:
        columns = {row[1] for row in connection.exec_driver_sql("PRAGMA table_info(artifact)")}
        assert "role" in columns


def test_a_pre_channel_store_refuses_a_destructive_remainder_until_acknowledged(
    tmp_path: Path,
) -> None:
    """0009 declares destructive work; a pre-channel store's remainder is refused
    without acknowledgement — and nothing is stamped. With the acknowledgement,
    the remainder applies."""
    from tests.v1.repositories.tables.conftest import Seed, apart
    from traust_core.v1.repositories.contract import SqlTraustUnitOfWork

    engine = Context(Config(home=tmp_path)).database  # a store the current channel stamped
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        ref = seed.repository_ref(seed.repository(url="https://github.com/example/destructive"))
        audit = seed.assessment(ref)
        seed.artifact(audit, kind="report", digest="sha256:des-a", uri="file:///des-a")
        apart()
        seed.artifact(audit, kind="report", digest="sha256:des-b", uri="file:///des-b")
        uow.commit()
    with engine.begin() as connection:  # the store before 0009, not even the channel
        drop_since_artifact_role(connection)
        connection.exec_driver_sql("DROP TABLE db_upgrade")
        connection.exec_driver_sql("DELETE FROM core_upgrade")
    engine.dispose()
    context = Context(Config(home=tmp_path))
    with pytest.raises(ConfigError, match="0009_artifact_role"):
        context.apply_db_upgrades()
    probe = sa.inspect(sa.create_engine(f"sqlite:///{tmp_path / 'traust.db'}"))
    assert not probe.has_table("db_upgrade")  # the refusal wrote nothing
    assert "role" not in {c["name"] for c in probe.get_columns("artifact")}

    applied = context.apply_db_upgrades(allow_destructive=True)
    assert [upgrade.name for upgrade in applied][-8:] == [
        "0009_artifact_role",
        "0010_artifact_role_report",
        "0011_finding_package",
        "0012_advisory_append_only",
        "0013_decision_rebaseline_move",
        "0014_assessment_impact",
        "0015_dependency_replacement",
        "0016_advisory_created_index",
    ]
    status = Context(Config(home=tmp_path)).store_status()
    assert status.state is StoreState.CURRENT and status.pending == ()


def test_the_python_plan_of_a_pre_channel_store_names_what_its_first_apply_runs(
    tmp_path: Path,
) -> None:
    engine = Context(Config(home=tmp_path)).database  # a store the current channel stamped
    with engine.begin() as connection:  # the store before 0009, not even the channel
        drop_since_artifact_role(connection)
        connection.exec_driver_sql("DROP TABLE db_upgrade")
    engine.dispose()
    context = Context(Config(home=tmp_path))

    pending = context.pending_db_upgrades()

    assert [upgrade.name for upgrade in pending] == [
        "0009_artifact_role",
        "0010_artifact_role_report",
        "0011_finding_package",
        "0012_advisory_append_only",
        "0013_decision_rebaseline_move",
        "0014_assessment_impact",
        "0015_dependency_replacement",
        "0016_advisory_created_index",
    ]
    assert pending[0].destructive  # the reason is visible before the apply refuses
    assert context.channel_plan()[1] == pending  # the planner and the enrollment agree
    probe = sa.inspect(sa.create_engine(f"sqlite:///{tmp_path / 'traust.db'}"))
    assert not probe.has_table("db_upgrade")  # planning wrote nothing


@pytest.mark.parametrize(
    "statements",
    [
        pytest.param(  # a partial set: only the update guard survived
            (
                "DROP TRIGGER artifact_role_report_insert",
                "DROP TRIGGER artifact_reject_rowid_update",
            ),
            id="partial",
        ),
        pytest.param(  # every name is there, one guard on the wrong table
            (
                "DROP TRIGGER artifact_role_report_update",
                "CREATE TRIGGER artifact_role_report_update BEFORE UPDATE ON repository "
                "BEGIN SELECT 1; END",
            ),
            id="wrong-table",
        ),
    ],
)
def test_a_pre_channel_store_missing_0010s_guards_is_never_stamped_as_carrying_them(
    tmp_path: Path, statements: tuple[str, ...]
) -> None:
    # 0010 is proved on SQLite by every trigger it installs, each on artifact:
    # one name alone would stamp it while the runner never installs the rest.
    engine = Context(Config(home=tmp_path)).database  # a store the current channel stamped
    with engine.begin() as connection:
        # a store missing 0010's guards predates 0011 too: its finding package goes first
        drop_since_finding_package(connection)
        for statement in statements:
            connection.exec_driver_sql(statement)
        connection.exec_driver_sql("DROP TABLE db_upgrade")  # the shape before the channel
    engine.dispose()

    verified, remainder = Context(Config(home=tmp_path)).channel_plan()

    assert "0010_artifact_role_report" not in [upgrade.name for upgrade in verified]
    assert [upgrade.name for upgrade in remainder] == [
        "0010_artifact_role_report",
        "0011_finding_package",
        "0012_advisory_append_only",
        "0013_decision_rebaseline_move",
        "0014_assessment_impact",
        "0015_dependency_replacement",
        "0016_advisory_created_index",
    ]


def test_the_data_channel_applies_only_after_the_db_contract(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from traust_contracts.v1.migrations import Upgrade

    engine = Context(Config(home=tmp_path)).database
    with engine.begin() as connection:
        connection.exec_driver_sql(
            "DELETE FROM core_upgrade WHERE name = ?", ("0005_artifact_role_backfill",)
        )
    engine.dispose()
    context = Context(Config(home=tmp_path))
    pending = [Upgrade("0099_later", "e" * 64, ("SELECT 1;",))]
    monkeypatch.setattr(contracts, "pending_db_upgrades", lambda dbapi, dialect: pending)
    with pytest.raises(ConfigError, match="0099_later"):
        context.apply_data_migrations()
    assert [entry.name for entry in context.pending_data_migrations()] == [
        "0005_artifact_role_backfill"
    ]

    monkeypatch.setattr(contracts, "pending_db_upgrades", lambda dbapi, dialect: [])
    applied = context.apply_data_migrations()

    assert [entry.name for entry in applied] == ["0005_artifact_role_backfill"]
    assert context.pending_data_migrations() == []


def test_the_data_channel_refuses_a_store_not_yet_on_the_db_channel(tmp_path: Path) -> None:
    engine = Context(Config(home=tmp_path)).database  # every sentinel carried, nothing stamped
    with engine.begin() as connection:
        connection.exec_driver_sql("DROP TABLE db_upgrade")
        connection.exec_driver_sql(
            "DELETE FROM core_upgrade WHERE name = '0005_artifact_role_backfill'"
        )
    engine.dispose()
    context = Context(Config(home=tmp_path))
    assert context.pending_db_upgrades() == []  # nothing left to run, yet not enrolled

    with pytest.raises(ConfigError, match="apply_db_upgrades"):
        context.apply_data_migrations()
    assert [entry.name for entry in context.pending_data_migrations()] == [
        "0005_artifact_role_backfill"
    ]  # refused before any entry ran


def test_concurrent_first_opens_bootstrap_a_local_store_once(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # readyz runs in the threadpool, so two first probes open the store at once
    import threading
    import time

    from traust_core.v1 import data_migrations

    ran: list[str] = []

    def slow_backfill(engine: sa.Engine, cvss: object) -> None:
        ran.append("ran")
        time.sleep(0.2)

    entry = data_migrations.DataMigration("0099_slow_backfill", slow_backfill)
    monkeypatch.setattr(data_migrations, "ENTRIES", (*data_migrations.ENTRIES, entry))
    context = Context(Config(home=tmp_path))
    start = threading.Barrier(2)
    failures: list[BaseException] = []

    def probe() -> None:
        start.wait()
        try:
            _ = context.database
        except Exception as error:
            failures.append(error)

    probes = [threading.Thread(target=probe) for _ in range(2)]
    for thread in probes:
        thread.start()
    for thread in probes:
        thread.join()

    assert failures == []
    assert ran == ["ran"]
    assert context.pending_data_migrations() == []


def test_a_pre_channel_store_missing_one_advisory_link_guard_is_never_stamped_0012(
    tmp_path: Path,
) -> None:
    # 0012 is proved by every guard it installs, the package links' as well as the advisories';
    # the store is from before 0013, so opening it applies both and restores the guard
    from tests.v1.conftest import drop_since_rebaseline_move

    engine = Context(Config(home=tmp_path)).database  # a store the current channel stamped
    with engine.begin() as connection:
        drop_since_rebaseline_move(connection)
        connection.exec_driver_sql("DROP TRIGGER advisory_package_reject_delete")
        connection.exec_driver_sql("DROP TABLE db_upgrade")  # the shape before the channel
    engine.dispose()

    verified, remainder = Context(Config(home=tmp_path)).channel_plan()

    assert [u.name for u in verified][-1] == "0011_finding_package"
    assert [u.name for u in remainder] == [
        "0012_advisory_append_only",
        "0013_decision_rebaseline_move",
        "0014_assessment_impact",
        "0015_dependency_replacement",
        "0016_advisory_created_index",
    ]
    reopened = Context(Config(home=tmp_path)).database  # opening is the consent
    with reopened.connect() as connection:
        guards = connection.exec_driver_sql(
            "SELECT name FROM sqlite_master WHERE name = 'advisory_package_reject_delete'"
        ).scalars()
        assert list(guards) == ["advisory_package_reject_delete"]
    reopened.dispose()
