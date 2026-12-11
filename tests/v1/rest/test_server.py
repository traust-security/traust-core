from __future__ import annotations

import json
import logging
import os
import shutil
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest
import uvicorn
from fastapi import FastAPI
from pydantic import SecretStr

from tests.v1.repositories.tables.conftest import Seed
from traust_core.v1.context import Config, Context
from traust_core.v1.errors import ConfigError
from traust_core.v1.models.identity import Credential
from traust_core.v1.providers.model_catalog import RegistryModelCatalog
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.rest import server
from traust_core.v1.services.retention import (
    ArtifactRetention,
    OrphanedObjects,
    Orphans,
    Pruned,
    Sweep,
)

REGISTRY = Path(__file__).parents[2] / "fixtures" / "operations" / "model-registry.yaml"


# A store from before 0009 carries neither the role column nor 0010's triggers on it.
_BEFORE_ROLE = (
    # 0011's finding package goes first: a store before 0009 predates it too
    "DROP INDEX idx_finding_package",
    "ALTER TABLE finding DROP COLUMN fork",
    "ALTER TABLE finding DROP COLUMN distribution",
    "ALTER TABLE finding DROP COLUMN package_id",
    "DROP TRIGGER artifact_role_report_insert",
    "DROP TRIGGER artifact_role_report_update",
    "DROP TRIGGER artifact_reject_rowid_update",
    "ALTER TABLE artifact DROP COLUMN role",
)


def test_traust_server_serves_the_configured_context(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = tmp_path / "traust.yaml"
    config.write_text(f"home: {tmp_path}\n")
    ran: dict[str, Any] = {}
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: ran.update(app=app, **kw))
    server.main(["--config", str(config), "--port", "9001"])
    assert isinstance(ran["app"], FastAPI)
    assert ran["app"].state.context.config.home == tmp_path
    assert (ran["host"], ran["port"]) == ("127.0.0.1", 9001)
    assert ran["app"].state.context.advisories is not None
    logging.getLogger("traust_core.rest.access").info("server access event")
    records = (tmp_path / "logs" / "traust.log").read_text().splitlines()
    messages = [json.loads(line)["message"] for line in records]
    assert messages[0].startswith("no model-registry.yaml beside")  # spend stays unpriced
    assert messages[1:] == ["serving role all", "server access event"]


def test_traust_server_prices_spend_from_the_rate_card_beside_the_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = tmp_path / "traust.yaml"
    config.write_text(f"home: {tmp_path}\n")
    shutil.copy(REGISTRY, tmp_path / "model-registry.yaml")
    ran: dict[str, Any] = {}
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: ran.update(app=app, **kw))
    server.main(["--config", str(config), "--port", "9001"])
    context = ran["app"].state.context
    assert isinstance(context.model_catalog, RegistryModelCatalog)
    assert context.model_catalog.check().ready
    records = (tmp_path / "logs" / "traust.log").read_text().splitlines()
    assert json.loads(records[0])["message"] == (
        f"model registry (rate card) loaded from {tmp_path / 'model-registry.yaml'}"
    )


def local(tmp_path: Path, trusted: bool = True) -> Path:
    config = tmp_path / "traust.yaml"
    identity = "identity:\n  trust_local: true\n" if trusted else ""
    config.write_text(f"home: {tmp_path}\n{identity}")
    return config


@pytest.mark.parametrize(
    ("args", "kind"), [(["me@example.com"], "human"), (["runner-1", "--machine"], "machine")]
)
def test_token_mints_what_the_local_server_verifies(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], args: list[str], kind: str
) -> None:
    config = local(tmp_path)
    server.main(["--config", str(config), "token", *args])
    token = capsys.readouterr().out.strip()
    context = Context(Config.from_file(config))
    assert context.identity is not None
    principal = context.identity.authenticate(Credential(token=SecretStr(token)))
    assert (principal.identity, principal.kind) == (args[0], kind)


def test_token_refuses_a_server_that_does_not_trust_its_local_issuer(tmp_path: Path) -> None:
    with pytest.raises(SystemExit, match="trust_local"):
        server.main(["--config", str(local(tmp_path, trusted=False)), "token", "me@example.com"])


def test_token_needs_an_identity(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        server.main(["--config", str(local(tmp_path)), "token"])


def test_sweep_says_so_when_the_config_sets_no_window(tmp_path: Path) -> None:
    with pytest.raises(SystemExit, match=r"sets no retention\.artifacts window"):
        server.main(["--config", str(local(tmp_path)), "sweep"])


def test_sweep_prints_what_each_configured_kind_gave_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    config = tmp_path / "traust.yaml"
    config.write_text(
        f"home: {tmp_path}\nretention:\n  artifacts:\n    repo-liveness: 7d\n"
        "    insight-builds: 3d\n"
    )
    swept = Sweep(
        kinds=(
            Pruned(
                kind="insight-builds", window=timedelta(days=3), deleted=4, retained=1, unreadable=0
            ),
            Pruned(
                kind="repo-liveness", window=timedelta(days=7), deleted=2, retained=0, unreadable=1
            ),
        )
    )
    monkeypatch.setattr(Context, "retention", lambda self, uow: _stub(swept))

    server.main(["--config", str(config), "sweep"])

    assert capsys.readouterr().out.splitlines() == [
        "insight-builds: deleted 4 document(s) older than 3 days, 0:00:00, "
        "kept 1 still referenced, 0 unreadable",
        "repo-liveness: deleted 2 document(s) older than 7 days, 0:00:00, "
        "kept 0 still referenced, 1 unreadable",
    ]


def _stub(swept: Sweep) -> ArtifactRetention:
    return cast(ArtifactRetention, SimpleNamespace(sweep=lambda **_: swept))


def test_sweep_fails_the_command_when_a_kind_stopped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """A scheduler reads the exit status: a pass that stopped on a store failure is not success."""
    config = tmp_path / "traust.yaml"
    config.write_text(f"home: {tmp_path}\nretention:\n  artifacts:\n    repo-liveness: 7d\n")
    swept = Sweep(
        kinds=(
            Pruned(
                kind="repo-liveness",
                window=timedelta(days=7),
                deleted=3,
                retained=0,
                unreadable=0,
                stopped="RepositoryError",
            ),
        )
    )
    monkeypatch.setattr(Context, "retention", lambda self, uow: _stub(swept))

    with pytest.raises(SystemExit) as raised:
        server.main(["--config", str(config), "sweep"])

    assert raised.value.code == 1
    assert capsys.readouterr().out.strip().endswith("stopped on RepositoryError")


def test_sweep_passes_full_through_to_the_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config = tmp_path / "traust.yaml"
    config.write_text(f"home: {tmp_path}\nretention:\n  artifacts:\n    repo-liveness: 7d\n")
    asked: list[bool] = []

    def sweep(*, full: bool = False) -> Sweep:
        asked.append(full)
        return Sweep()

    monkeypatch.setattr(
        Context,
        "retention",
        lambda self, uow: cast(ArtifactRetention, SimpleNamespace(sweep=sweep)),
    )

    server.main(["--config", str(config), "sweep", "--full"])

    assert asked == [True]


@pytest.mark.parametrize(
    ("argv", "applied", "found", "status"),
    [
        (["--orphans"], False, Orphans(listed=9, orphaned=2, young=1), None),
        (["--orphans", "--apply"], True, Orphans(listed=9, orphaned=2, deleted=2), None),
        (
            ["--orphans", "--apply"],
            True,
            Orphans(listed=4, orphaned=1, stopped="RepositoryError"),
            1,
        ),
    ],
)
def test_sweep_orphans_runs_the_orphan_pass_without_a_retention_window(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    argv: list[str],
    applied: bool,
    found: Orphans,
    status: int | None,
) -> None:
    asked: list[bool] = []

    def sweep(*, apply: bool) -> Orphans:
        asked.append(apply)
        return found

    monkeypatch.setattr(
        Context, "orphans", lambda self, uow: cast(OrphanedObjects, SimpleNamespace(sweep=sweep))
    )

    if status is None:
        server.main(["--config", str(local(tmp_path)), "sweep", *argv])
    else:
        with pytest.raises(SystemExit) as raised:
            server.main(["--config", str(local(tmp_path)), "sweep", *argv])
        assert raised.value.code == status

    out = capsys.readouterr().out.strip()
    assert asked == [applied]
    assert out.startswith(
        f"listed {found.listed} artifact object(s): {found.orphaned} orphaned past 7 days, "
        f"0:00:00, {found.deleted} deleted, {found.young} still inside it"
    )
    assert out.endswith("stopped on RepositoryError") is (status is not None)


def _orphan_in(tmp_path: Path) -> tuple[Path, Path]:
    config = local(tmp_path)
    context = Context(Config.from_file(config))
    with context.unit_of_work(SqlTraustUnitOfWork) as uow:
        Seed(uow).artifact(kind="verification", uri="artifacts/verification/anchor.json")
        uow.commit()
    orphan = context.config.artifacts_path() / "artifacts" / "verification" / f"{'a' * 64}.json"
    orphan.parent.mkdir(parents=True)
    orphan.write_bytes(b"{}")
    os.utime(orphan, (0, 0))
    return config, orphan


def test_sweep_orphans_binds_then_deletes_an_old_orphan_from_the_configured_store(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config, orphan = _orphan_in(tmp_path)

    with pytest.raises(SystemExit, match="orphan sweep refused: the store is not bound"):
        server.main(["--config", str(config), "sweep", "--orphans", "--apply"])
    assert orphan.exists()

    server.main(["--config", str(config), "sweep", "--orphans", "--bind", "--apply"])

    out = capsys.readouterr().out
    assert "the store is bound to catalog" in out and "1 orphaned" in out
    assert not orphan.exists()


@pytest.mark.parametrize(
    ("argv", "error"),
    [
        (["--apply"], "belong to --orphans"),
        (["--bind"], "belong to --orphans"),
        (["--orphans", "--full"], "--full belongs to the retention pass"),
    ],
)
def test_sweep_refuses_flags_of_the_other_pass(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], argv: list[str], error: str
) -> None:
    with pytest.raises(SystemExit) as raised:
        server.main(["--config", str(local(tmp_path)), "sweep", *argv])
    assert raised.value.code == 2
    assert error in capsys.readouterr().err


def test_sweep_orphans_reports_a_store_that_fails_to_open_without_its_cause(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def unreachable(self: Context, uow: object) -> OrphanedObjects:
        try:
            raise RuntimeError("backend detail: AccessDenied for arn:aws:s3:::secret")
        except RuntimeError as e:
            raise ConfigError("S3ObjectStore: bucket 'artifacts' is not reachable") from e

    monkeypatch.setattr(Context, "orphans", unreachable)

    with pytest.raises(SystemExit) as raised:
        server.main(["--config", str(local(tmp_path)), "sweep", "--orphans"])

    assert raised.value.code == (
        "orphan sweep refused: S3ObjectStore: bucket 'artifacts' is not reachable"
    )
    assert raised.value.__cause__ is None and raised.value.__suppress_context__
    assert "backend detail" not in capsys.readouterr().err


def test_db_upgrade_plans_reports_and_exits_by_state(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from traust_contracts.v1.migrations import Upgrade

    from traust_core.v1 import contracts

    config = local(tmp_path)

    def run(args: list[str]) -> tuple[SystemExit | None, str]:
        code: SystemExit | None = None
        try:
            server.main(args)
        except SystemExit as exit_code:
            code = exit_code
        captured = capsys.readouterr()
        return getattr(code, "code", None), captured.out + captured.err

    code, out = run(["--config", str(config), "db", "upgrade"])
    assert (code, "no store yet" in out) == (0, True)

    _ = Context(Config(home=tmp_path)).database  # a stamped, up-to-date store
    code, out = run(["--config", str(config), "db", "upgrade"])
    assert (code, "up to date" in out) == (0, True)

    pending = [
        Upgrade("0004_safe", "c" * 64, ("SELECT 1;",)),
        Upgrade("0005_drops", "d" * 64, ("DROP TABLE t;",), "t is gone"),
    ]
    monkeypatch.setattr(contracts, "pending_db_upgrades", lambda dbapi, dialect: pending)
    code, out = run(["--config", str(config), "db", "upgrade"])
    assert code == 1
    assert "0005_drops" in out and "[destructive: t is gone]" in out
    assert "rerun with --apply" in out

    applied: list[object] = []
    monkeypatch.setattr(
        contracts,
        "run_db_upgrades",
        lambda dbapi, dialect: applied.append(dbapi) or pending,
    )
    code, out = run(["--config", str(config), "db", "upgrade", "--apply"])
    assert code == 1  # unacknowledged destructive work refuses
    assert "allow_destructive" in out
    assert applied == []

    code, out = run(["--config", str(config), "db", "upgrade", "--apply", "--allow-destructive"])
    assert (code, "applied 2 upgrade(s)" in out) == (0, True)
    assert len(applied) == 1


def test_allow_destructive_without_apply_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = local(tmp_path)
    with pytest.raises(SystemExit) as exit_code:
        server.main(["--config", str(config), "db", "upgrade", "--allow-destructive"])
    assert exit_code.value.code == 2  # the acknowledgement is never silently dropped
    assert "add --apply" in capsys.readouterr().err


def test_db_upgrade_brings_a_pre_channel_store_on(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    config = local(tmp_path)
    engine = Context(Config(home=tmp_path)).database  # a store the channel stamped
    with engine.begin() as connection:
        connection.exec_driver_sql("DROP TABLE db_upgrade")  # the shape before the channel
    engine.dispose()
    with pytest.raises(SystemExit) as exit_code:
        server.main(["--config", str(config), "db", "upgrade"])
    assert exit_code.value.code == 1  # plan only: the store is not on the channel yet
    out = capsys.readouterr().out
    assert "not on the channel yet" in out
    assert "0001_repository_disposition" in out  # verified done, nothing re-ran
    assert "verifies what this database carries" in out

    with pytest.raises(SystemExit) as exit_code:
        server.main(["--config", str(config), "db", "upgrade", "--apply"])
    assert exit_code.value.code == 0
    out = capsys.readouterr().out
    assert "stamped as applied (verified)" in out
    assert "0001_repository_disposition" in out  # verified done, nothing re-ran


def test_db_upgrade_refuses_an_empty_configured_database(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:

    config = tmp_path / "traust.yaml"
    config.write_text(
        f"home: {tmp_path}\ndatabase: {{ url: sqlite:///{tmp_path}/deployment.db }}\n"
    )
    with pytest.raises(SystemExit) as exit_code:
        server.main(["--config", str(config), "db", "upgrade", "--apply"])
    assert exit_code.value.code == 1  # its deployment provisions it, never this command
    assert "configured database is empty" in capsys.readouterr().out


def test_db_upgrade_reports_a_channel_refusal_without_a_traceback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from traust_core.v1 import contracts

    config = local(tmp_path)
    _ = Context(Config(home=tmp_path)).database  # a stamped store

    def refuse(dbapi: object, dialect: str) -> object:
        raise contracts.MigrationError("upgrade 0001_x changed after databases applied it")

    monkeypatch.setattr(contracts, "pending_db_upgrades", refuse)
    with pytest.raises(SystemExit) as exit_code:  # the plan itself refuses
        server.main(["--config", str(config), "db", "upgrade"])
    assert exit_code.value.code == 1
    assert "refused this store" in capsys.readouterr().err


def test_the_reports_role_runs_the_report_worker_and_no_server(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """--role reports serves no routes: it runs the report worker until stopped."""
    from traust_core.v1.services.reports import ReportWorker

    config = tmp_path / "traust.yaml"
    config.write_text(f"home: {tmp_path}\n")
    ran: dict[str, Any] = {}
    monkeypatch.setattr(uvicorn, "run", lambda *a, **kw: ran.update(uvicorn=True))
    monkeypatch.setattr(ReportWorker, "run", lambda self, stop: ran.update(worker=self))
    with pytest.raises(SystemExit) as exited:
        server.main(["--config", str(config), "--role", "reports"])
    assert exited.value.code == 0
    assert isinstance(ran["worker"], ReportWorker) and "uvicorn" not in ran


def test_the_report_context_registers_the_feeds_the_api_path_gets(tmp_path: Path) -> None:
    context = server._report_context(Config(home=tmp_path), None)
    assert context.feed_sources.names()  # a freshness report names its feed sources


def test_db_upgrade_pre_channel_destructive_remainder_needs_acknowledgement(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A store missing the role column enrolls verified: the plan lists what it
    carries and what the runner applies; --apply without --allow-destructive
    refuses and leaves the store untouched; with it, 0009 applies."""
    import sqlalchemy as sa

    config = local(tmp_path)
    engine = Context(Config(home=tmp_path)).database  # a store the current channel stamped
    with engine.begin() as connection:  # the store before 0009, not even the channel
        for statement in _BEFORE_ROLE:
            connection.exec_driver_sql(statement)
        connection.exec_driver_sql("DROP TABLE db_upgrade")
        connection.exec_driver_sql("DELETE FROM core_upgrade")
    engine.dispose()

    def run(args: list[str]) -> tuple[int | None, str]:
        code: int | None = None
        try:
            server.main(args)
        except SystemExit as exit_code:
            code = exit_code.value.code if hasattr(exit_code, "value") else exit_code.code
        captured = capsys.readouterr()
        return code, captured.out + captured.err

    code, out = run(["--config", str(config), "db", "upgrade"])
    assert code == 1
    assert "stamped as applied (verified)" in out
    assert "0001_repository_disposition" in out
    assert "applied by the runner" in out
    assert "0009_artifact_role" in out
    assert "--allow-destructive" in out

    code, out = run(["--config", str(config), "db", "upgrade", "--apply"])
    assert code == 1
    assert "allow_destructive" in out
    probe = sa.inspect(sa.create_engine(f"sqlite:///{tmp_path / 'traust.db'}"))
    assert not probe.has_table("db_upgrade")  # the refusal wrote nothing
    assert "role" not in {c["name"] for c in probe.get_columns("artifact")}

    code, out = run(["--config", str(config), "db", "upgrade", "--apply", "--allow-destructive"])
    assert code == 0
    assert "applied 3 upgrade(s)" in out
    assert "0009_artifact_role" in out
    probe = sa.inspect(sa.create_engine(f"sqlite:///{tmp_path / 'traust.db'}"))
    assert "role" in {c["name"] for c in probe.get_columns("artifact")}


def test_db_upgrade_applies_the_data_channel_a_configured_open_requires(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import sqlalchemy as sa

    engine = Context(Config(home=tmp_path / "seed")).database  # a store the channel stamped
    with engine.begin() as connection:  # current on the db contract, behind on the data channel
        connection.exec_driver_sql(
            "DELETE FROM core_upgrade WHERE name = '0005_artifact_role_backfill'"
        )
    engine.dispose()
    url = sa.make_url(str(engine.url)).render_as_string(hide_password=False)
    config = tmp_path / "traust.yaml"
    config.write_text(f"home: {tmp_path}\ndatabase: {{ url: '{url}' }}\n")
    configured = Config.from_file(config)
    with pytest.raises(ConfigError, match="data channel"):
        _ = Context(configured).database

    with pytest.raises(SystemExit) as exit_code:
        server.main(["--config", str(config), "db", "upgrade"])
    assert exit_code.value.code == 1  # pending work is never "up to date"
    out = capsys.readouterr().out
    assert "0005_artifact_role_backfill" in out and "up to date" not in out

    with pytest.raises(SystemExit) as exit_code:
        server.main(["--config", str(config), "db", "upgrade", "--apply"])
    assert exit_code.value.code == 0
    assert "applied 1 data migration(s): 0005_artifact_role_backfill" in capsys.readouterr().out
    _ = Context(Config.from_file(config)).database  # the deployment's open now accepts it


def test_db_upgrade_names_what_it_ran_when_another_open_stamped_first(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    from traust_core.v1 import data_migrations

    config = local(tmp_path)
    engine = Context(Config(home=tmp_path)).database  # a store the current channel stamped
    with engine.begin() as connection:  # the store before 0009, not even the channel
        for statement in _BEFORE_ROLE:
            connection.exec_driver_sql(statement)
        connection.exec_driver_sql("DROP TABLE db_upgrade")
    engine.dispose()
    enroll = data_migrations.bring_store_on_channel

    def another_open_stamped_first(engine: object) -> list[object]:
        enroll(engine)  # type: ignore[arg-type]
        return []  # this call's own stamping found the winner's stamps

    monkeypatch.setattr(data_migrations, "bring_store_on_channel", another_open_stamped_first)
    with pytest.raises(SystemExit) as exit_code:
        server.main(["--config", str(config), "db", "upgrade", "--apply", "--allow-destructive"])

    assert exit_code.value.code == 0
    out = capsys.readouterr().out
    assert "on the channel: 0 script(s) stamped as applied (verified): nothing" in out
    assert (
        "applied 3 upgrade(s): 0009_artifact_role, 0010_artifact_role_report, 0011_finding_package"
        in out
    )
