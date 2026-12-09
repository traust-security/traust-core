"""Reports as jobs over REST: a request queues a build (202) or answers with the last ready
build of the same request (200); the reports role's worker builds it; the file downloads once
ready. Object storage is the cache: the same request is the same input document, so it reuses
the same build until `refresh` asks for a new one."""

from __future__ import annotations

from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from tests.v1.repositories.tables.conftest import T0, Seed
from tests.v1.rest.conftest import bearer
from traust_core.v1.context import Context
from traust_core.v1.models.insight import ReportFormat, ViewFilter, ViewName
from traust_core.v1.models.operations import WorkerId
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.services.reports import ReportWorker

AS_OF = (T0 + timedelta(days=1)).isoformat()
HOSTILE = "<script>alert(1)</script> leaked key"


def seed_critical(context: Context) -> None:
    with SqlTraustUnitOfWork(context.database) as uow:
        seed = Seed(uow)
        ref = seed.repository_ref()
        repository = uow.repositories.get(ref.repository_id)
        finding = seed.finding(repository, title=HOSTILE)
        seed.occurrence(finding, seed.assessment(ref, occurred_at=T0), severity="critical")
        uow.commit()


def build_next(context: Context) -> None:
    """The reports role, once: claim the next report order and build it."""
    services = context.services()
    assert ReportWorker(services.ops, services.reports, WorkerId("reports-test")).run_once()


def request(client: TestClient, context: Context, **body: object):
    return client.post("/v1/reports", json=body, headers=bearer(context))


def test_a_request_queues_a_build_the_worker_makes_ready(
    context: Context, client: TestClient
) -> None:
    seed_critical(context)
    queued = request(client, context, report="executive-summary", scope={"as_of": AS_OF})
    assert queued.status_code == 202
    report = queued.json()
    assert report["status"] == "queued" and report["artifact_id"] is None
    assert (
        client.get(f"/v1/reports/{report['order_id']}/file", headers=bearer(context)).status_code
        == 409
    )

    build_next(context)

    ready = client.get(f"/v1/reports/{report['order_id']}", headers=bearer(context)).json()
    assert ready["status"] == "ready" and ready["artifact_id"] and ready["built_at"]
    file = client.get(f"/v1/reports/{report['order_id']}/file", headers=bearer(context))
    assert file.status_code == 200
    assert file.headers["content-type"].startswith("text/markdown")
    expected = context.services().insight.render(
        ViewName.EXECUTIVE_SUMMARY, ViewFilter(as_of=T0 + timedelta(days=1)), ReportFormat.MARKDOWN
    )
    assert file.text == expected.body
    assert f'filename="{expected.stem}.md"' in file.headers["content-disposition"]


def test_the_same_request_reuses_the_ready_build_until_refresh(
    context: Context, client: TestClient
) -> None:
    seed_critical(context)
    first = request(client, context, report="findings-rollup").json()
    build_next(context)

    again = request(client, context, report="findings-rollup")
    assert again.status_code == 200  # the file in object storage answers: no new build
    assert again.json()["order_id"] == first["order_id"]
    assert again.json()["status"] == "ready"

    fresh = request(client, context, report="findings-rollup", refresh=True)
    assert fresh.status_code == 202 and fresh.json()["order_id"] != first["order_id"]


def test_callers_asking_at_once_share_one_build(context: Context, client: TestClient) -> None:
    seed_critical(context)
    one = request(client, context, report="findings-rollup").json()
    two = request(client, context, report="findings-rollup", refresh=True).json()
    assert one["order_id"] == two["order_id"]  # in flight: even refresh joins it


def test_the_same_scope_in_any_order_is_the_same_request(
    context: Context, client: TestClient
) -> None:
    a, b = "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222"
    one = request(client, context, report="findings-rollup", scope={"product_ids": [a, b]})
    two = request(client, context, report="findings-rollup", scope={"product_ids": [b, a]})
    assert one.json()["order_id"] == two.json()["order_id"]


def test_an_html_report_escapes_recorded_text(context: Context, client: TestClient) -> None:
    seed_critical(context)
    report = request(
        client, context, report="executive-summary", format="html", scope={"as_of": AS_OF}
    ).json()
    build_next(context)
    body = client.get(f"/v1/reports/{report['order_id']}/file", headers=bearer(context)).text
    assert "<script>alert(1)</script>" not in body
    assert "&lt;script&gt;" in body


def test_json_is_the_view_itself(context: Context, client: TestClient) -> None:
    seed_critical(context)
    report = request(client, context, report="findings-rollup", format="json").json()
    build_next(context)
    file = client.get(f"/v1/reports/{report['order_id']}/file", headers=bearer(context))
    assert file.headers["content-type"].startswith("application/json")
    expected = context.services().insight.build(ViewName.FINDINGS_ROLLUP, ViewFilter())
    assert file.json() == expected.model_dump(mode="json")


@pytest.mark.parametrize(
    "body",
    [
        {"report": "findings-rollup", "format": "csv"},  # no export table
        {"report": "findings-rollup", "scope": {"framework": "pci-dss"}},  # not its scope
        {"report": "no-such-report"},
        {"report": "findings-rollup", "format": "pdf"},
    ],
)
def test_a_request_the_report_cannot_answer_is_refused_before_queueing(
    context: Context, client: TestClient, body: dict[str, object]
) -> None:
    assert request(client, context, **body).status_code == 422
    with SqlTraustUnitOfWork(context.database) as uow:
        queued = uow.connection.exec_driver_sql("SELECT count(*) FROM ops_run_order").scalar()
    assert queued == 0  # refused up front: nothing queued for the reports role


def test_reports_need_a_token(client: TestClient) -> None:
    assert client.post("/v1/reports", json={"report": "findings-rollup"}).status_code == 401


def test_a_build_that_fails_says_so(
    context: Context, client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = request(client, context, report="findings-rollup").json()
    services = context.services()

    def broken(*_: object, **__: object) -> None:
        raise RuntimeError("renderer down")

    monkeypatch.setattr(type(services.insight), "render", broken)
    assert ReportWorker(services.ops, services.reports, WorkerId("reports-test")).run_once()
    failed = client.get(f"/v1/reports/{report['order_id']}", headers=bearer(context)).json()
    assert failed["status"] == "failed" and failed["reason"]
    assert (
        client.get(f"/v1/reports/{report['order_id']}/file", headers=bearer(context)).status_code
        == 409
    )


def test_an_order_that_is_not_a_report_is_not_found(context: Context, client: TestClient) -> None:
    from traust_core.v1.models.operations import RunOrder

    with SqlTraustUnitOfWork(context.database) as uow:
        other = uow.run_orders.add(
            RunOrder(asset="repo_state", state="queued", priority=1, requested_by="human:x")
        )
        uow.commit()
    assert client.get(f"/v1/reports/{other.id}", headers=bearer(context)).status_code == 404


def test_a_build_the_report_refuses_fails_as_a_bad_request(
    context: Context, client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from traust_core.v1.errors import ValidationError

    report = request(client, context, report="findings-rollup").json()
    services = context.services()

    def refused(*_: object, **__: object) -> None:
        raise ValidationError("the scope names no repositories")

    monkeypatch.setattr(type(services.insight), "render", refused)
    assert ReportWorker(services.ops, services.reports, WorkerId("reports-test")).run_once()
    failed = client.get(f"/v1/reports/{report['order_id']}", headers=bearer(context)).json()
    assert failed["status"] == "failed" and failed["reason"] == "bad_request"


def test_the_worker_idles_when_nothing_is_queued_and_stops_on_request(context: Context) -> None:
    import threading

    services = context.services()
    worker = ReportWorker(services.ops, services.reports, WorkerId("reports-test"))
    assert worker.run_once() is None
    stop = threading.Event()
    stop.set()
    worker.run(stop)  # returns at once: nothing claimed, the stop already asked


def test_a_build_whose_file_is_gone_is_rebuilt(
    context: Context, client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    seed_critical(context)
    first = request(client, context, report="executive-summary", scope={"as_of": AS_OF}).json()
    build_next(context)
    services = context.services()
    monkeypatch.setattr(type(services.reports), "_built", lambda *args: None)
    again = request(client, context, report="executive-summary", scope={"as_of": AS_OF})
    assert again.status_code == 202
    assert again.json()["order_id"] != first["order_id"]


def test_a_build_whose_bytes_were_pruned_is_rebuilt(context: Context, client: TestClient) -> None:
    from traust_core.v1.repositories.objects.store import ObjectKey

    seed_critical(context)
    first = request(client, context, report="findings-rollup").json()
    build_next(context)
    ready = client.get(f"/v1/reports/{first['order_id']}", headers=bearer(context)).json()
    with SqlTraustUnitOfWork(context.database) as uow:
        uri = uow.artifacts.get(ready["artifact_id"]).uri
    context.object_store.delete(ObjectKey.parse(uri))

    again = request(client, context, report="findings-rollup")
    assert again.status_code == 202 and again.json()["order_id"] != first["order_id"]


def test_a_build_that_lost_its_manifest_joins_the_rebuild_in_flight(
    context: Context, client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from traust_core.v1.errors import NotFoundError

    seed_critical(context)
    request(client, context, report="findings-rollup")
    build_next(context)
    rebuild = request(client, context, report="findings-rollup", refresh=True).json()
    services = context.services()

    def pruned(*_: object, **__: object) -> None:
        raise NotFoundError("run manifest")

    monkeypatch.setattr(type(services.ops), "manifests_of", pruned)
    again = request(client, context, report="findings-rollup")
    assert again.status_code == 202 and again.json()["order_id"] == rebuild["order_id"]


def test_a_rebuild_in_flight_still_answers_with_the_last_ready_build(
    context: Context, client: TestClient
) -> None:
    seed_critical(context)
    first = request(client, context, report="findings-rollup").json()
    build_next(context)
    rebuild = request(client, context, report="findings-rollup", refresh=True).json()

    during = request(client, context, report="findings-rollup")
    assert during.status_code == 200
    assert during.json()["order_id"] == first["order_id"] and during.json()["status"] == "ready"

    build_next(context)
    after = request(client, context, report="findings-rollup").json()
    assert after["order_id"] == rebuild["order_id"] and after["status"] == "ready"


def test_a_failed_rebuild_keeps_serving_the_last_ready_build(
    context: Context, client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    seed_critical(context)
    first = request(client, context, report="findings-rollup").json()
    build_next(context)
    request(client, context, report="findings-rollup", refresh=True)
    services = context.services()

    def broken(*_: object, **__: object) -> None:
        raise RuntimeError("renderer down")

    monkeypatch.setattr(type(services.insight), "render", broken)
    assert ReportWorker(services.ops, services.reports, WorkerId("reports-test")).run_once()

    again = request(client, context, report="findings-rollup")
    assert again.status_code == 200 and again.json()["order_id"] == first["order_id"]


def test_a_late_report_losing_its_lease_does_not_stop_the_worker(
    context: Context,
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A lost/reclaimed lease at completion logs a warning, reports no completed order (Core
    refused the completion), and the worker keeps claiming."""
    from traust_core.v1.errors import ConflictError

    report = request(client, context, report="findings-rollup").json()
    services = context.services()
    worker = ReportWorker(services.ops, services.reports, WorkerId("reports-test"))

    def lost_lease(*_: object, **__: object) -> None:
        raise ConflictError("lease generation mismatch")

    monkeypatch.setattr(services.ops, "complete", lost_lease)
    with caplog.at_level("WARNING"):
        assert worker.run_once() is None
    assert "lost its lease before completion" in caplog.text
    assert report["order_id"] in caplog.text
    assert worker.run_once() is None  # nothing else queued: the worker idles, it doesn't stop


def _file_key(context: Context, client: TestClient, order_id: str) -> str:
    report = client.get(f"/v1/reports/{order_id}", headers=bearer(context)).json()
    with SqlTraustUnitOfWork(context.database) as uow:
        return uow.artifacts.get(report["artifact_id"]).uri


def test_a_byte_identical_rebuild_of_a_pruned_build_downloads(
    context: Context, client: TestClient
) -> None:
    from traust_core.v1.repositories.objects.store import ObjectKey

    seed_critical(context)
    summary = {"report": "executive-summary", "scope": {"as_of": AS_OF}}  # renders the same bytes
    first = request(client, context, **summary).json()
    build_next(context)
    context.object_store.delete(ObjectKey.parse(_file_key(context, client, first["order_id"])))
    rebuild = request(client, context, **summary).json()
    build_next(context)

    file = client.get(f"/v1/reports/{rebuild['order_id']}/file", headers=bearer(context))
    assert file.status_code == 200
    again = request(client, context, **summary)
    assert again.status_code == 200 and again.json()["order_id"] == rebuild["order_id"]


def test_an_older_build_with_its_file_answers_when_the_newer_lost_its_file(
    context: Context, client: TestClient
) -> None:
    from traust_core.v1.repositories.objects.store import ObjectKey

    seed_critical(context)
    older = request(client, context, report="findings-rollup").json()
    build_next(context)
    newer = request(client, context, report="findings-rollup", refresh=True).json()
    build_next(context)
    newer_key = _file_key(context, client, newer["order_id"])
    assert newer_key != _file_key(context, client, older["order_id"])
    context.object_store.delete(ObjectKey.parse(newer_key))

    again = request(client, context, report="findings-rollup")
    assert again.status_code == 200 and again.json()["order_id"] == older["order_id"]


def test_a_request_restores_an_input_whose_bytes_were_pruned(
    context: Context, client: TestClient
) -> None:
    from traust_core.v1.repositories.objects.store import ObjectKey

    seed_critical(context)
    queued = request(client, context, report="findings-rollup").json()
    inputs = list(context.object_store.list("reports/inputs/"))
    assert len(inputs) == 1
    context.object_store.delete(inputs[0])

    joined = request(client, context, report="findings-rollup")
    assert joined.status_code == 202 and joined.json()["order_id"] == queued["order_id"]
    assert context.object_store.exists(ObjectKey.parse(str(inputs[0])))
    build_next(context)
    ready = client.get(f"/v1/reports/{queued['order_id']}", headers=bearer(context)).json()
    assert ready["status"] == "ready"


def test_a_ready_build_answers_without_taking_the_inputs_lock(
    context: Context, client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from traust_core.v1.services.artifact_publishing import AssessmentLog

    seed_critical(context)
    first = request(client, context, report="findings-rollup").json()
    build_next(context)
    locked: list[str] = []
    monkeypatch.setattr(AssessmentLog, "serialize_imported", lambda _, s: locked.append(s))

    again = request(client, context, report="findings-rollup")
    assert again.status_code == 200 and again.json()["order_id"] == first["order_id"]
    assert locked == []  # store reads never hold the other callers of this input back
    request(client, context, report="findings-rollup", refresh=True)
    assert len(locked) == 1  # a build to queue still takes it


def test_the_request_door_answers_200_or_202_never_409(client: TestClient) -> None:
    responses = client.get("/openapi.json").json()["paths"]["/v1/reports"]["post"]["responses"]
    assert "409" not in responses and {"200", "202"} <= set(responses)


def test_a_ready_build_whose_input_was_pruned_still_reads(
    context: Context, client: TestClient
) -> None:
    seed_critical(context)
    first = request(client, context, report="findings-rollup").json()
    build_next(context)
    (key,) = list(context.object_store.list("reports/inputs/"))
    context.object_store.delete(key)

    again = request(client, context, report="findings-rollup")
    assert again.status_code == 200 and again.json()["order_id"] == first["order_id"]
    status = client.get(f"/v1/reports/{first['order_id']}", headers=bearer(context))
    assert status.status_code == 200 and status.json()["status"] == "ready"
    file = client.get(f"/v1/reports/{first['order_id']}/file", headers=bearer(context))
    assert file.status_code == 200


def test_a_rebuild_never_overwrites_another_renders_file(
    context: Context, client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from types import SimpleNamespace

    from traust_core.v1.repositories.objects.store import ObjectKey

    queued = request(client, context, report="findings-rollup").json()
    services = context.services()
    order = services.ops.get(queued["order_id"])

    def render(text: str) -> None:
        rendered = SimpleNamespace(body=text, stem="findings-rollup")
        monkeypatch.setattr(type(services.insight), "render", lambda *_: rendered)

    render("one")
    services.reports.build(order)  # a lease lost before completion: its file stays recorded
    render("two")
    retry = services.reports.build(order)
    render("one")
    services.reports.build(order)

    assert context.object_store.read(ObjectKey.parse(retry.uri), retry.digest) == b"two"


def test_a_rebuild_whose_order_keyed_file_holds_another_render_fails(
    context: Context, client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from types import SimpleNamespace

    from traust_core.v1.errors import IntegrityError
    from traust_core.v1.models.assessment import Artifact
    from traust_core.v1.models.integrity import sha256_hex
    from traust_core.v1.repositories.objects.store import ObjectKey

    queued = request(client, context, report="findings-rollup").json()
    services = context.services()
    order = services.ops.get(queued["order_id"])
    legacy = f"reports/{order.id}/findings-rollup.md"  # the key before files were digest-keyed
    with SqlTraustUnitOfWork(context.database) as uow:  # two renders of one order, one key
        uow.artifacts.get_or_add(Artifact(digest=sha256_hex(b"one"), kind="report", uri=legacy))
        uow.commit()
    context.object_store.put(ObjectKey.parse(legacy), b"two")
    rendered = SimpleNamespace(body="one", stem="findings-rollup")
    monkeypatch.setattr(type(services.insight), "render", lambda *_: rendered)

    with pytest.raises(IntegrityError):  # never a ready build whose download fails its digest
        services.reports.build(order)
    assert context.object_store.read(ObjectKey.parse(legacy), sha256_hex(b"two")) == b"two"


def test_a_manifest_that_fails_its_digest_is_rebuilt_not_a_conflict(
    context: Context, client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from traust_core.v1.errors import IntegrityError

    seed_critical(context)
    first = request(client, context, report="findings-rollup").json()
    build_next(context)
    services = context.services()

    def corrupt(*_: object, **__: object) -> None:
        raise IntegrityError("run manifest: sha256 mismatch")

    monkeypatch.setattr(type(services.ops), "manifests_of", corrupt)
    again = request(client, context, report="findings-rollup")
    assert again.status_code == 202 and again.json()["order_id"] != first["order_id"]


def test_a_request_reads_its_builds_manifests_in_one_batch(
    context: Context, client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from traust_core.v1.repositories.objects.store import ObjectKey

    seed_critical(context)
    orders = []
    for refresh in (False, True, True, True, True):
        orders.append(request(client, context, report="findings-rollup", refresh=refresh).json())
        build_next(context)
    keys = {_file_key(context, client, order["order_id"]) for order in orders}
    for key in keys:
        context.object_store.delete(ObjectKey.parse(key))
    services = context.services()
    real = type(services.ops).manifests_of
    read: list[object] = []

    def counted(self: object, orders: object) -> object:
        read.append(orders)
        return real(self, orders)  # type: ignore[arg-type]

    monkeypatch.setattr(type(services.ops), "manifests_of", counted)
    again = request(client, context, report="findings-rollup")

    assert again.status_code == 202
    # the newest first, then the other four in one batch: never one read per build
    assert [len(orders) for orders in read] == [1, 4]  # type: ignore[arg-type]


def test_a_cache_hit_reads_only_the_newest_builds_manifest(
    context: Context, client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    seed_critical(context)
    for refresh in (False, True, True, True, True):
        request(client, context, report="findings-rollup", refresh=refresh)
        build_next(context)
    services = context.services()
    real = type(services.ops).manifests_of
    read: list[object] = []

    def counted(self: object, orders: object) -> object:
        read.append(orders)
        return real(self, orders)  # type: ignore[arg-type]

    monkeypatch.setattr(type(services.ops), "manifests_of", counted)
    again = request(client, context, report="findings-rollup")

    assert again.status_code == 200
    assert [len(orders) for orders in read] == [1]  # type: ignore[arg-type]


def test_an_intact_build_behind_three_newer_lost_files_still_answers(
    context: Context, client: TestClient
) -> None:
    from traust_core.v1.repositories.objects.store import ObjectKey

    seed_critical(context)
    orders = []
    for refresh in (False, True, True, True):
        orders.append(request(client, context, report="findings-rollup", refresh=refresh).json())
        build_next(context)
    oldest = _file_key(context, client, orders[0]["order_id"])
    for order in orders[1:]:
        if (key := _file_key(context, client, order["order_id"])) != oldest:
            context.object_store.delete(ObjectKey.parse(key))

    again = request(client, context, report="findings-rollup")
    assert again.status_code == 200 and again.json()["order_id"] == orders[0]["order_id"]


def test_a_rebuild_whose_digest_keyed_file_was_tampered_with_fails(
    context: Context, client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from types import SimpleNamespace

    from traust_core.v1.errors import IntegrityError
    from traust_core.v1.repositories.objects.store import ObjectKey

    queued = request(client, context, report="findings-rollup").json()
    services = context.services()
    order = services.ops.get(queued["order_id"])
    rendered = SimpleNamespace(body="one", stem="findings-rollup")
    monkeypatch.setattr(type(services.insight), "render", lambda *_: rendered)
    first = services.reports.build(order)
    context.object_store.put(ObjectKey.parse(first.uri), b"tampered")

    with pytest.raises(IntegrityError):  # the uri locates the bytes; only the digest proves them
        services.reports.build(order)


def test_a_pruned_shared_key_is_rebuilt_by_the_render_that_lands_first(
    context: Context, client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from types import SimpleNamespace

    from traust_core.v1.errors import IntegrityError
    from traust_core.v1.models.assessment import Artifact
    from traust_core.v1.models.integrity import sha256_hex
    from traust_core.v1.repositories.objects.store import ObjectKey

    queued = request(client, context, report="findings-rollup").json()
    services = context.services()
    order = services.ops.get(queued["order_id"])
    legacy = f"reports/{order.id}/findings-rollup.md"  # one order's two renders, one key, pruned
    with SqlTraustUnitOfWork(context.database) as uow:
        for body in (b"one", b"two"):
            uow.artifacts.get_or_add(Artifact(digest=sha256_hex(body), kind="report", uri=legacy))
        uow.commit()

    def render(text: str) -> None:
        rendered = SimpleNamespace(body=text, stem="findings-rollup")
        monkeypatch.setattr(type(services.insight), "render", lambda *_: rendered)

    render("one")
    rebuilt = services.reports.build(order)  # still rebuildable after the prune
    assert context.object_store.read(ObjectKey.parse(legacy), rebuilt.digest) == b"one"
    render("two")
    with pytest.raises(IntegrityError):  # the key is taken: never overwritten
        services.reports.build(order)
    assert context.object_store.read(ObjectKey.parse(legacy), rebuilt.digest) == b"one"


def test_two_local_workers_restoring_one_pruned_shared_key_never_both_write(
    context: Context, client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    import threading
    from types import SimpleNamespace

    from traust_core.v1.errors import IntegrityError
    from traust_core.v1.models.assessment import Artifact
    from traust_core.v1.models.integrity import sha256_hex
    from traust_core.v1.repositories.objects.store import ObjectKey

    queued = request(client, context, report="findings-rollup").json()
    order = context.services().ops.get(queued["order_id"])
    legacy = f"reports/{order.id}/findings-rollup.md"  # one order's two renders, one key, pruned
    with SqlTraustUnitOfWork(context.database) as uow:
        for body in (b"one", b"two"):
            uow.artifacts.get_or_add(Artifact(digest=sha256_hex(body), kind="report", uri=legacy))
        uow.commit()

    def render(*_: object) -> SimpleNamespace:
        return SimpleNamespace(body=threading.current_thread().name, stem="findings-rollup")

    one_checked, two_checked = threading.Event(), threading.Event()
    real = type(context.object_store).exists

    def exists(self: object, key: ObjectKey) -> bool:
        found = real(self, key)  # type: ignore[arg-type]
        if str(key) == legacy and threading.current_thread().name == "one":
            one_checked.set()
            two_checked.wait(timeout=1)  # an unserialized "two" checks the same empty key now
        elif str(key) == legacy:
            two_checked.set()
        return found

    monkeypatch.setattr(type(context.services().insight), "render", render)
    monkeypatch.setattr(type(context.object_store), "exists", exists)
    outcomes: dict[str, object] = {}

    def worker() -> None:
        try:
            outcomes[threading.current_thread().name] = context.services().reports.build(order)
        except IntegrityError as error:
            outcomes[threading.current_thread().name] = error

    one = threading.Thread(target=worker, name="one")
    one.start()
    assert one_checked.wait(timeout=5)
    two = threading.Thread(target=worker, name="two")
    two.start()
    one.join()
    two.join()

    assert isinstance(outcomes["one"], Artifact)  # landed first: it keeps the key
    assert isinstance(outcomes["two"], IntegrityError)  # waited, then found the key taken
    assert context.object_store.read(ObjectKey.parse(legacy), sha256_hex(b"one")) == b"one"


def test_a_build_that_cannot_publish_its_file_fails_as_write_rejected(
    context: Context,
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    from traust_core.v1.errors import IntegrityError
    from traust_core.v1.services.reports import ReportService

    queued = request(client, context, report="findings-rollup").json()

    def refuse(self: object, order: object) -> None:
        raise IntegrityError("report key holds another render")

    monkeypatch.setattr(ReportService, "build", refuse)
    with caplog.at_level("WARNING"):
        build_next(context)
    report = client.get(f"/v1/reports/{queued['order_id']}", headers=bearer(context)).json()
    assert report["status"] == "failed" and report["reason"] == "write-rejected"
    assert not [r for r in caplog.records if r.exc_info]  # a refusal, not a crash


def test_a_restore_the_store_refuses_is_never_logged_as_restored(
    context: Context,
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    from traust_core.v1.errors import RepositoryError

    seed_critical(context)
    request(client, context, report="findings-rollup")
    (stored,) = list(context.object_store.list("reports/inputs/"))
    context.object_store.delete(stored)

    def full(*_: object, **__: object) -> None:
        raise RepositoryError("the volume is full")

    monkeypatch.setattr(type(context.object_store), "put", full)
    with caplog.at_level("WARNING"):
        failed = request(client, context, report="findings-rollup")
    assert failed.status_code >= 500
    assert not [r for r in caplog.records if "restored" in r.getMessage()]


def test_a_file_pruned_while_it_is_rebuilt_is_not_a_bad_request(
    context: Context, client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    from types import SimpleNamespace

    from traust_core.v1.errors import IntegrityError, NotFoundError

    queued = request(client, context, report="findings-rollup").json()
    services = context.services()
    order = services.ops.get(queued["order_id"])
    rendered = SimpleNamespace(body="one", stem="findings-rollup")
    monkeypatch.setattr(type(services.insight), "render", lambda *_: rendered)
    services.reports.build(order)
    real = type(context.object_store).read

    def pruned_meanwhile(self: object, key: object, sha256: str) -> bytes:
        if str(key).startswith("reports/") and "/inputs/" not in str(key):
            raise NotFoundError(f"object {key}")
        return real(self, key, sha256)  # type: ignore[arg-type]

    monkeypatch.setattr(type(context.object_store), "read", pruned_meanwhile)
    with pytest.raises(IntegrityError, match="left the store"):  # write-rejected, not bad_request
        services.reports.build(order)
