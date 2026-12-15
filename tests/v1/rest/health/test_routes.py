from __future__ import annotations

import inspect

import pytest
from fastapi.testclient import TestClient

from traust_core.v1.context import Context
from traust_core.v1.repositories.objects.store import ObjectKey


def test_healthz_answers_without_auth_and_carries_a_request_id(client: TestClient) -> None:
    response = client.get("/v1/healthz")
    assert (response.status_code, response.json()) == (200, {"status": "ok"})
    assert len(response.headers["X-Request-ID"]) == 32


def test_readyz_reports_ready_when_the_dependencies_answer(client: TestClient) -> None:
    response = client.get("/v1/readyz")
    assert response.status_code == 200
    assert response.json() == {
        "status": "ready",
        "checks": {"database": "ok", "migrations": "ok", "object_store": "ok"},
    }


def test_readyz_reports_unavailable_when_the_database_is_down(
    client: TestClient,
    monkeypatch,
) -> None:
    from traust_core.v1.rest.health import routes

    def boom(_ctx: object) -> None:
        raise RuntimeError("database unreachable")

    monkeypatch.setattr(routes, "_check_database", boom)
    monkeypatch.setattr(routes, "_check_migrations", lambda _ctx: None)
    response = client.get("/v1/readyz")
    assert response.status_code == 503
    body = response.json()
    assert body["status"] == "unavailable"
    assert body["checks"]["database"] == "failed"
    assert body["checks"]["migrations"] == "ok"
    assert body["checks"]["object_store"] == "ok"
    # the body never echoes the underlying error
    assert "unreachable" not in response.text


def test_readyz_reports_unavailable_when_the_object_store_is_unwritable(
    client: TestClient,
    monkeypatch,
) -> None:
    from traust_core.v1.rest.health import routes

    def boom(_ctx: object) -> None:
        raise OSError("read-only file system")

    monkeypatch.setattr(routes, "_check_object_store", boom)
    response = client.get("/v1/readyz")
    assert response.status_code == 503
    body = response.json()
    assert body["checks"]["object_store"] == "failed"
    assert body["checks"]["database"] == "ok"
    assert body["checks"]["migrations"] == "ok"


@pytest.mark.parametrize("replacement", [False, True])
def test_readyz_rejects_a_lost_local_volume(
    client: TestClient, context: Context, replacement: bool
) -> None:
    assert client.get("/v1/readyz").status_code == 200
    root = context.config.artifacts_path()
    context.object_store.put(ObjectKey.parse("sample.json"), b"stored")
    original = root.with_name("original-artifacts")
    root.rename(original)
    if replacement:
        root.mkdir()

    response = client.get("/v1/readyz")

    assert response.status_code == 503
    assert response.json()["checks"]["object_store"] == "failed"
    assert root.exists() is replacement
    if replacement:
        assert list(root.iterdir()) == []
    assert (original / "sample.json").read_bytes() == b"stored"


def test_readyz_names_the_channel_when_the_store_is_behind(
    client: TestClient,
    monkeypatch,
) -> None:
    # the blue-green diagnosis: "DB down" must read differently from
    # "DB behind the db-contract channel"
    from traust_contracts.v1.migrations import Upgrade

    upgrade = Upgrade("0002_future_change", "a" * 64, ("SELECT 1;",))
    monkeypatch.setattr(Context, "pending_db_upgrades", lambda self: [upgrade])

    response = client.get("/v1/readyz")
    assert response.status_code == 503
    body = response.json()
    assert body["checks"]["migrations"] == "failed"
    assert body["checks"]["database"] == "ok"
    assert body["checks"]["object_store"] == "ok"
    # the unauthenticated body never echoes the migration names
    assert "0002_future_change" not in response.text


def test_readyz_reports_ready_with_s3_configured(tmp_path, monkeypatch) -> None:
    # The S3 artifacts branch: artifacts_path() raises when s3 is set, so the
    # local path must never be computed — the probe goes HEAD against the
    # bucket instead. A regression here made every S3 deployment 503 forever.
    from fastapi.testclient import TestClient

    from traust_core.v1.context import ArtifactsConfig, Config
    from traust_core.v1.context.config import S3ArtifactsConfig
    from traust_core.v1.rest.app import create_app
    from traust_core.v1.services.identity import IdentityConfig

    head_calls: list[str] = []

    class FakeStore:
        def exists(self, key) -> bool:
            head_calls.append(str(key))
            return False

    artifacts = ArtifactsConfig(
        s3=S3ArtifactsConfig(
            bucket="reports",
            endpoint_url="https://s3.us-east-1.amazonaws.com",
            access_key_env="AWS_ACCESS_KEY_ID",
            secret_key_env="AWS_SECRET_ACCESS_KEY",
        )
    )
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "test")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "test")
    context = Context(
        Config(home=tmp_path, identity=IdentityConfig(trust_local=True), artifacts=artifacts)
    )
    monkeypatch.setattr(Context, "object_store", property(lambda self: FakeStore()))
    with TestClient(create_app(context), raise_server_exceptions=False) as client:
        response = client.get("/v1/readyz")
    assert response.status_code == 200
    assert response.json()["checks"]["object_store"] == "ok"
    assert head_calls == [".healthz-probe"]


def test_readyz_names_the_data_channel_when_migrations_are_pending(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from traust_core.v1.context import Context
    from traust_core.v1.data_migrations import DataMigration

    entry = DataMigration("0099_future_backfill", lambda engine, cvss: None)
    monkeypatch.setattr(Context, "pending_data_migrations", lambda self: [entry])

    response = client.get("/v1/readyz")
    assert response.status_code == 503
    body = response.json()
    assert body["checks"] == {"database": "ok", "migrations": "failed", "object_store": "ok"}
    assert "0099_future_backfill" not in response.text


def test_readyz_runs_in_the_threadpool_not_on_the_event_loop() -> None:
    from traust_core.v1.rest.health import routes

    assert not inspect.iscoroutinefunction(routes.readyz)
    assert inspect.iscoroutinefunction(routes.healthz)


def test_readyz_logs_a_pending_migration_once_without_a_traceback(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    from traust_core.v1.data_migrations import DataMigration

    entry = DataMigration("0099_future_backfill", lambda engine, cvss: None)
    monkeypatch.setattr(Context, "pending_data_migrations", lambda self: [entry])

    with caplog.at_level("WARNING", logger="traust_core.v1.rest.health.routes"):
        assert client.get("/v1/readyz").status_code == 503

    warnings = [r for r in caplog.records if r.name == "traust_core.v1.rest.health.routes"]
    assert [r.getMessage() for r in warnings] == [
        "readyz: 1 pending data migration(s): 0099_future_backfill"
    ]
    assert all(r.exc_info is None for r in warnings)


def test_readyz_tells_a_failed_migration_read_from_a_store_behind(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    import sqlalchemy as sa

    def unreadable(self: Context) -> list[object]:
        raise sa.exc.OperationalError("SELECT name, sha256 FROM core_upgrade", {}, Exception())

    monkeypatch.setattr(Context, "pending_data_migrations", unreadable)

    with caplog.at_level("WARNING", logger="traust_core.v1.rest.health.routes"):
        response = client.get("/v1/readyz")

    assert response.status_code == 503
    assert response.json()["checks"]["migrations"] == "failed"
    warnings = [r for r in caplog.records if r.name == "traust_core.v1.rest.health.routes"]
    assert [r.getMessage() for r in warnings] == [
        "readyz: could not read the migration channels (OperationalError)"
    ]
    assert all(r.exc_info is None for r in warnings)
    assert "core_upgrade" not in caplog.text


def test_readyz_logs_a_configured_store_that_refuses_to_open_without_a_traceback(
    tmp_path, caplog: pytest.LogCaptureFixture
) -> None:
    from traust_core.v1.context import Config
    from traust_core.v1.context.config import DatabaseConfig
    from traust_core.v1.rest.app import create_app
    from traust_core.v1.services.identity import IdentityConfig

    engine = Context(Config(home=tmp_path / "seed")).database  # behind on the data channel
    with engine.begin() as connection:
        connection.exec_driver_sql(
            "DELETE FROM core_upgrade WHERE name = '0005_artifact_role_backfill'"
        )
    engine.dispose()
    configured = Context(
        Config(
            home=tmp_path,
            database=DatabaseConfig(url=f"sqlite:///{tmp_path / 'seed' / 'traust.db'}"),
            identity=IdentityConfig(trust_local=True),
        )
    )
    with (
        TestClient(create_app(configured), raise_server_exceptions=False) as client,
        caplog.at_level("DEBUG", logger="traust_core.v1.rest.health.routes"),
    ):
        response = client.get("/v1/readyz")

    assert response.status_code == 503
    assert response.json()["checks"]["database"] == "failed"
    ours = [r for r in caplog.records if r.name == "traust_core.v1.rest.health.routes"]
    assert ours and not [r for r in ours if r.exc_info]  # a refusal names itself, no traceback
    refusals = [r for r in ours if "refused to open" in r.getMessage()]
    assert refusals and all(r.levelname == "DEBUG" for r in refusals)  # the open warned already


def test_readyz_warns_with_a_setup_error_nothing_has_logged(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    from traust_core.v1.errors import ConfigError

    def unconfigured(self: object) -> None:
        raise ConfigError("database.url names TRAUST_DB_PASSWORD, which is not set")

    monkeypatch.setattr(Context, "database", property(unconfigured))
    with caplog.at_level("WARNING", logger="traust_core.v1.rest.health.routes"):
        response = client.get("/v1/readyz")

    assert response.status_code == 503
    warned = [r.getMessage() for r in caplog.records if r.levelname == "WARNING"]
    assert any("TRAUST_DB_PASSWORD" in message for message in warned)
    assert not [r for r in caplog.records if r.exc_info]
