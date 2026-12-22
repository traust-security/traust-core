"""PR C: an advisory-backed finding counts at the selected authority's score and band, the
same on every door (views, census, rollup, trend, SARIF), through Context on SQLite and Postgres."""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import timedelta
from decimal import Decimal
from pathlib import Path
from uuid import UUID

import pydantic
import pytest
import yaml
from sqlalchemy.engine import Engine

from tests.v1.conftest import SQL_BACKENDS, contract_db
from tests.v1.repositories.tables.conftest import T0, Seed
from traust_core.v1 import contracts
from traust_core.v1.context import Config, Context
from traust_core.v1.context import context as context_module
from traust_core.v1.context.config import SHIPPED_FEEDS
from traust_core.v1.errors import ConfigError, RepositoryError
from traust_core.v1.models.artifacts import InsightBuildsArtifact
from traust_core.v1.models.assessment import Artifact
from traust_core.v1.models.cvss import (
    AdvisoryCvss,
    CvssPublisher,
    CvssScore,
    CvssSource,
    score_of,
)
from traust_core.v1.models.dependencies import AdvisoryMatch
from traust_core.v1.models.findings import FindingView
from traust_core.v1.models.insight import (
    AcceptedRisk,
    FindingsRollup,
    FindingsTrend,
    TopFinding,
    ViewFilter,
    ViewName,
)
from traust_core.v1.models.integrity import sha256_hex
from traust_core.v1.models.operations import FeedSnapshot
from traust_core.v1.models.vocabulary import Severity
from traust_core.v1.providers.clock import FixedClock
from traust_core.v1.providers.feeds import FeedSource
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.repositories.objects import ObjectKey
from traust_core.v1.services import exposure as exposure_module
from traust_core.v1.services.artifact_publishing import record_artifact
from traust_core.v1.services.exposure import ADVISORY_CVSS_FEED, AdvisoryCvssReader
from traust_core.v1.services.findings import FindingIntake, IdentityPolicy, TaxonomyPolicy
from traust_core.v1.services.insight import (
    CENSUS_VIEWS,
    _census_row,
    _revalidate,
    _sarif_result,
)

HUMAN = "human:analyst@example.com"
CVE = "CVE-2026-0101"
CRITICAL = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"  # 9.8
HIGH = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"  # 7.5
MEDIUM = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"  # 5.3


@pytest.fixture(params=SQL_BACKENDS)
def engine(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[Engine]:
    with contract_db(request.param, tmp_path) as database:
        yield database


@pytest.fixture
def context(engine: Engine, tmp_path: Path) -> Context:
    ctx = Context(Config(home=tmp_path), clock=FixedClock(T0 + timedelta(days=1)))
    ctx.__dict__["database"] = engine
    return ctx


def stated(source: CvssSource, vector: str, document: str = f"nvd:{CVE}") -> CvssScore:
    score = score_of(source, vector, document=document, scored_by=str(source))
    assert score is not None
    return score


def reported(context: Context, *, severity: str | None = None, accepted: bool = False) -> tuple:
    """One open finding naming `CVE`, its report scoring it medium (5.3)."""
    with SqlTraustUnitOfWork(context.database) as uow:
        seed = Seed(uow)
        repo = seed.repository(url="https://github.com/example-org/svc")
        advisory = seed.advisory(identifier=CVE)
        finding = seed.finding(
            repo, advisory_id=advisory.id, advisory_match=AdvisoryMatch.CONFIRMED
        )
        run = seed.assessment(seed.repository_ref(repo))
        seed.occurrence(
            finding, run, severity="medium", cvss_vector=MEDIUM, cvss_score=Decimal("5.3")
        )
        if severity is not None:
            seed.decision(finding, severity=severity, rationale="the owner re-rated it")
        if accepted:
            seed.decision(finding, validity="confirmed", resolution="risk_accepted", actor=HUMAN)
        uow.commit()
    assert advisory.id is not None and finding.id is not None
    return advisory.id, finding.id


def publish(context: Context, scores: dict[UUID, tuple[CvssScore, ...]]) -> None:
    """A daily `advisory-cvss` build, as `refresh_advisory_cvss` stores it."""
    publish_bytes(context, AdvisoryCvss(scores=scores).to_bytes())


def publish_bytes(context: Context, raw: bytes) -> None:
    """A stored `advisory-cvss` build's bytes, as they were written."""
    key = ObjectKey.parse(f"feeds/{ADVISORY_CVSS_FEED}/{sha256_hex(raw)}.json")
    ref = context.object_store.put(key, raw)
    with SqlTraustUnitOfWork(context.database) as uow:
        artifact = record_artifact(uow, Artifact(digest=ref.sha256, kind="feed", uri=str(key)))
        assert artifact.id is not None
        uow.feed_snapshots.add(
            FeedSnapshot(
                run_order_id=None, artifact_id=artifact.id, feed=ADVISORY_CVSS_FEED, retrieved_at=T0
            )
        )
        uow.commit()


def view(context: Context, finding_id: UUID) -> FindingView:
    return context.services().findings.get(finding_id)


def test_an_advisory_backed_finding_counts_at_the_selected_authority(context: Context) -> None:
    advisory_id, finding_id = reported(context)
    publish(
        context,
        {
            advisory_id: (
                stated(CvssSource.NIST, CRITICAL),
                stated(CvssSource.CNA, CRITICAL, f"cve-list:{CVE}"),
            )
        },
    )
    shown = view(context, finding_id)
    assert shown.cvss is not None and shown.cvss.selected is not None
    assert shown.effective_severity is Severity.CRITICAL  # the report said medium
    assert (shown.cvss.basis, shown.cvss.selected.source) == ("authority", CvssSource.NIST)
    assert [s.source for s in shown.cvss.authority_scores] == [CvssSource.NIST, CvssSource.CNA]
    assert (shown.cvss_score, shown.cvss_source) == (Decimal("9.8"), CvssSource.NIST)
    assert shown.cvss.score == Decimal("5.3") and not shown.cvss.conflict  # the report's own
    first = shown.first_reported_at
    assert first is not None and shown.sla_due == first + timedelta(days=30)  # critical's SLA


def test_with_no_build_the_report_scores_it_as_before(context: Context) -> None:
    _, finding_id = reported(context)
    shown = view(context, finding_id)
    assert shown.cvss is not None and shown.cvss.basis == "computed"
    assert shown.effective_severity is Severity.MEDIUM and shown.cvss.authority_scores == ()
    assert shown.cvss.selected is not None and shown.cvss.selected.source is CvssSource.SCANNER
    assert (shown.cvss_score, shown.cvss_source) == (Decimal("5.3"), CvssSource.SCANNER)


def test_a_severity_decision_stands_over_the_authority_band(context: Context) -> None:
    advisory_id, finding_id = reported(context, severity="low")
    publish(context, {advisory_id: (stated(CvssSource.NIST, CRITICAL),)})
    shown = view(context, finding_id)
    assert shown.cvss is not None and shown.cvss.selected is not None
    assert (shown.effective_severity, shown.cvss.basis) == (Severity.LOW, "judgement")
    assert shown.cvss.selected.source is CvssSource.NIST and shown.cvss_score == Decimal("9.8")


@pytest.mark.parametrize(("cna", "conflict"), [(HIGH, True), (CRITICAL, False)])
def test_same_version_authority_bands_that_differ_are_a_conflict(
    context: Context, cna: str, conflict: bool
) -> None:
    advisory_id, finding_id = reported(context)
    publish(
        context,
        {
            advisory_id: (
                stated(CvssSource.NIST, CRITICAL),
                stated(CvssSource.CNA, cna, f"cve-list:{CVE}"),
            )
        },
    )
    shown = view(context, finding_id)
    assert shown.cvss is not None and shown.cvss.conflict is conflict


def test_the_rollup_and_its_stored_census_name_the_authority_and_agree(context: Context) -> None:
    advisory_id, _ = reported(context)
    publish(context, {advisory_id: (stated(CvssSource.NIST, CRITICAL),)})
    insight = context.services().insight
    folded = insight.build(ViewName.FINDINGS_ROLLUP, ViewFilter())  # contract-checked
    insight.record_builds()
    served = insight.serve(ViewName.FINDINGS_ROLLUP, ViewFilter())
    assert served.built_at is not None  # the census path, not the fold
    for model in (folded, served.model):
        [top] = model.top  # type: ignore[attr-defined]
        assert (top.severity, top.cvss_score, top.cvss_source) == (
            Severity.CRITICAL,
            Decimal("9.8"),
            CvssSource.NIST,
        )
        assert model.total.open.critical == 1  # type: ignore[attr-defined]


def test_the_trends_accepted_register_names_the_authority(context: Context) -> None:
    advisory_id, _ = reported(context, accepted=True)
    publish(context, {advisory_id: (stated(CvssSource.NIST, CRITICAL),)})
    trend = context.services().insight.build(ViewName.FINDINGS_TREND, ViewFilter())
    [accepted] = trend.accepted  # type: ignore[attr-defined]
    assert (accepted.cvss_score, accepted.cvss_source) == (Decimal("9.8"), CvssSource.NIST)


def test_sarif_carries_the_selected_statement_and_its_source(context: Context) -> None:
    advisory_id, finding_id = reported(context)
    publish(context, {advisory_id: (stated(CvssSource.NIST, CRITICAL),)})
    result = _sarif_result(view(context, finding_id), 0)
    assert result["properties"]["traust/cvss"] == {
        "vector": CRITICAL,
        "score": "9.8",
        "source": "nist",
    }
    assert result["properties"]["security-severity"] == "9.5"  # critical's


def test_a_report_with_a_vector_and_no_score_stays_unscored(context: Context) -> None:
    with SqlTraustUnitOfWork(context.database) as uow:
        seed = Seed(uow)
        repo = seed.repository()
        finding = seed.finding(repo)
        seed.occurrence(finding, seed.assessment(seed.repository_ref(repo)), cvss_vector=CRITICAL)
        uow.commit()
    assert finding.id is not None
    shown = view(context, finding.id)
    assert shown.cvss is not None and shown.cvss.selected is None  # nothing the scanner stated
    assert (shown.cvss_score, shown.cvss_source) == (None, None)
    assert (shown.effective_severity, shown.cvss.basis) == (Severity.CRITICAL, "computed")


def test_one_sources_differing_statements_are_no_conflict(context: Context) -> None:
    advisory_id, finding_id = reported(context)
    publish(
        context,
        {
            advisory_id: (
                stated(CvssSource.NIST, CRITICAL),
                stated(CvssSource.NIST, HIGH, "nvd:CVE-2026-0102"),  # the advisory's second CVE
            )
        },
    )
    shown = view(context, finding_id)
    assert shown.cvss is not None and not shown.cvss.conflict


def test_a_store_outage_reading_the_build_leaves_findings_as_before(
    context: Context, monkeypatch: pytest.MonkeyPatch
) -> None:
    advisory_id, finding_id = reported(context)
    publish(context, {advisory_id: (stated(CvssSource.NIST, CRITICAL),)})

    def outage(*args: object) -> bytes:
        raise RepositoryError("the store is unreachable", operation="get")

    monkeypatch.setattr(exposure_module, "stored_bytes", outage)
    shown = view(context, finding_id)
    assert (shown.effective_severity, shown.cvss_score) == (Severity.MEDIUM, Decimal("5.3"))
    monkeypatch.undo()
    assert view(context, finding_id).effective_severity is Severity.CRITICAL  # never kept


def stamped(context: Context, finding_id: UUID) -> Decimal | None:
    table = "finding" if context.database.dialect.name == "sqlite" else "traust.finding"
    with context.database.connect() as conn:
        (score,) = conn.exec_driver_sql(
            f"SELECT current_cvss_score FROM {table} WHERE id = '{finding_id}'"
        ).one()
    return None if score is None else Decimal(str(score))


def restamp_advisories(context: Context, advisory_ids: list[UUID]) -> None:
    FindingIntake(
        SqlTraustUnitOfWork(context.database),
        IdentityPolicy(),
        TaxonomyPolicy(),
        cvss=AdvisoryCvssReader(context.object_store, context.advisory_cvss_cache),
    ).restamp_advisories(advisory_ids)


@pytest.mark.parametrize(
    ("build", "expected"),
    [
        (False, Decimal("5.3")),  # the report's own score, the scanner's
        (True, Decimal("9.8")),  # the selected authority's
    ],
)
def test_the_stamp_carries_the_score_the_view_counts_at(
    context: Context, build: bool, expected: Decimal | None
) -> None:
    advisory_id, finding_id = reported(context)
    if build:
        publish(context, {advisory_id: (stated(CvssSource.NIST, CRITICAL),)})
    restamp_advisories(context, [advisory_id])
    shown = view(context, finding_id)
    assert shown.cvss_score == expected
    assert stamped(context, finding_id) == expected


def test_a_score_its_vector_does_not_compute_still_stamps(context: Context) -> None:
    with SqlTraustUnitOfWork(context.database) as uow:
        seed = Seed(uow)
        repo = seed.repository(url="https://github.com/example-org/misstated")
        finding = seed.finding(repo)
        seed.occurrence(
            finding,
            seed.assessment(seed.repository_ref(repo)),
            severity="medium",
            cvss_vector=MEDIUM,
            cvss_score=Decimal("7.5"),
        )
        uow.commit()
    assert finding.id is not None
    shown = view(context, finding.id)
    assert shown.cvss_score == Decimal("7.5")  # the occurrence's own, not the vector's 5.3
    assert stamped(context, finding.id) == Decimal("7.5")


def test_an_unscored_finding_stamps_no_score(context: Context) -> None:
    with SqlTraustUnitOfWork(context.database) as uow:
        seed = Seed(uow)
        repo = seed.repository(url="https://github.com/example-org/unscored")
        finding = seed.finding(repo)
        seed.occurrence(finding, seed.assessment(seed.repository_ref(repo)), severity="low")
        uow.commit()
    assert finding.id is not None
    assert view(context, finding.id).cvss_score is None
    assert stamped(context, finding.id) is None


# ---- a vendor's statement (traust-contracts#214) ---------------------------------------------

EXAMPLE_VENDOR = CvssPublisher(name="Example Vendor PSIRT", namespace="https://vendor.example")


def _records_validate(shown: FindingView) -> None:
    """The finding's cvss block, as every view embedding Core's finding records serializes it,
    fits the finding-records contract."""
    assert shown.cvss is not None
    assert contracts.is_view_value(
        "finding-records", "finding_cvss", shown.cvss.model_dump(mode="json")
    )


def test_a_vendors_published_score_is_selected_and_its_records_fit_the_contract(
    context: Context,
) -> None:
    advisory_id, finding_id = reported(context)
    vendor = score_of(
        CvssSource.VENDOR,
        CRITICAL,
        document=f"rh-cve:{CVE}",
        scored_by=EXAMPLE_VENDOR.name,
        publisher=EXAMPLE_VENDOR,
    )
    assert vendor is not None
    publish(context, {advisory_id: (vendor,)})
    shown = view(context, finding_id)
    assert shown.cvss is not None and shown.cvss.selected is not None
    assert (shown.cvss.selected.source, shown.cvss.selected.publisher) == (
        CvssSource.VENDOR,
        EXAMPLE_VENDOR,
    )
    assert [s.publisher for s in shown.cvss.authority_scores] == [EXAMPLE_VENDOR]
    assert shown.effective_severity is Severity.CRITICAL
    _records_validate(shown)
    rollup = context.services().insight.build(ViewName.FINDINGS_ROLLUP, ViewFilter())  # checked
    [top] = rollup.top  # type: ignore[attr-defined]
    assert top.cvss_source is CvssSource.VENDOR


def test_a_build_stored_with_the_red_hat_source_reads_as_the_declared_vendor(
    context: Context,
) -> None:
    context.register_feeds()  # the shipped registry, whose vendor feed declares its publisher
    declared = context.feed_sources.get("rh-cve").publisher
    assert declared is not None
    advisory_id, finding_id = reported(context)
    legacy = {
        "source": "red-hat",  # the vendor source's value before traust-contracts#214
        "version": "3.1",
        "vector": CRITICAL,
        "score": "9.8",
        "document": f"rh-cve:{CVE}",
        "scored_by": "redhat",
        "acquired_at": None,
    }
    body = {"scores": {str(advisory_id): [legacy]}, "unreadable": []}
    publish_bytes(context, json.dumps(body, sort_keys=True, separators=(",", ":")).encode())
    shown = view(context, finding_id)
    assert shown.cvss is not None and shown.cvss.selected is not None
    assert (shown.cvss.selected.source, shown.cvss.selected.publisher) == (
        CvssSource.VENDOR,
        declared,
    )
    assert shown.effective_severity is Severity.CRITICAL
    _records_validate(shown)


def _legacy(advisory_id: UUID) -> bytes:
    """A build stored before traust-contracts#214: its vendor statement says `red-hat`."""
    statement = {
        "source": "red-hat",
        "version": "3.1",
        "vector": CRITICAL,
        "score": "9.8",
        "document": f"rh-cve:{CVE}",
        "scored_by": "redhat",
        "acquired_at": None,
    }
    body = {"scores": {str(advisory_id): [statement]}, "unreadable": []}
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()


def test_an_in_process_read_with_no_feed_registered_reads_an_older_builds_vendor(
    context: Context,
) -> None:
    advisory_id, finding_id = reported(
        context
    )  # no `register_feeds`: the shipped registry names it
    publish_bytes(context, _legacy(advisory_id))
    shown = view(context, finding_id)
    assert shown.cvss is not None and shown.cvss.selected is not None
    assert shown.cvss.selected.source is CvssSource.VENDOR
    assert shown.cvss.selected.publisher is not None
    assert shown.effective_severity is Severity.CRITICAL
    _records_validate(shown)


@pytest.mark.parametrize("name", [ViewName.FINDINGS_ROLLUP, ViewName.FINDINGS_TREND])
def test_a_stored_view_naming_the_red_hat_source_still_reads(
    context: Context, name: ViewName
) -> None:
    advisory_id, _ = reported(context, accepted=name is ViewName.FINDINGS_TREND)
    vendor = score_of(
        CvssSource.VENDOR,
        CRITICAL,
        document=f"rh-cve:{CVE}",
        scored_by=EXAMPLE_VENDOR.name,
        publisher=EXAMPLE_VENDOR,
    )
    assert vendor is not None
    publish(context, {advisory_id: (vendor,)})
    built = context.services().insight.build(name, ViewFilter())
    # the stored document as a build before traust-contracts#214 wrote it
    stored = json.loads(built.model_dump_json().replace('"vendor"', '"red-hat"'))
    assert '"red-hat"' in json.dumps(stored)
    model = FindingsRollup if name is ViewName.FINDINGS_ROLLUP else FindingsTrend
    read = _revalidate(model, stored)
    entries = read.top if isinstance(read, FindingsRollup) else read.accepted
    assert [e.cvss_source for e in entries] == [CvssSource.VENDOR]


def test_a_disabled_vendor_feed_still_names_an_older_builds_vendor(context: Context) -> None:
    # one feed registered, the vendor's not (disabled, or never registered): its registry still
    # declares the vendor's publisher
    context.feed_sources.register(
        "nvd",
        lambda: FeedSource(
            "nvd", "https://nvd.test/{ident_upper}", template="https://nvd.test/{ident_upper}",
            ident="cve", post=False, probe=None, http=None, probe_http=None,  # type: ignore[arg-type]
            clock=FixedClock(T0),
        ),
    )  # fmt: skip
    advisory_id, finding_id = reported(context)
    publish_bytes(context, _legacy(advisory_id))
    shown = view(context, finding_id)
    assert shown.cvss is not None and shown.cvss.selected is not None
    assert shown.cvss.selected.source is CvssSource.VENDOR
    assert shown.cvss.selected.publisher is not None
    _records_validate(shown)


def _registry(tmp_path: Path, name: str, **vendor: object) -> Path:
    """A copy of the shipped feeds registry whose vendor feed (`rh-cve`) has `vendor` set."""
    body = yaml.safe_load(SHIPPED_FEEDS.read_text())
    body["sources"]["rh-cve"].update(vendor)
    path = tmp_path / name
    path.write_text(yaml.safe_dump(body, sort_keys=False))
    return path


def test_a_registry_removed_after_registration_never_fails_a_finding_read(
    context: Context, tmp_path: Path
) -> None:
    registry = _registry(tmp_path, "feeds.yaml")
    context.register_feeds(registry)
    registry.unlink()  # an embedder's temporary registry, gone before the first read
    advisory_id, finding_id = reported(context)
    publish(context, {advisory_id: (stated(CvssSource.NIST, CRITICAL),)})
    shown = view(context, finding_id)
    assert shown.cvss is not None and shown.cvss.selected is not None
    assert shown.cvss.selected.source is CvssSource.NIST


def test_a_corrected_publisher_names_an_older_build_in_the_next_context(
    context: Context, engine: Engine, tmp_path: Path
) -> None:
    first = {"name": "Example Vendor PSIRT", "namespace": "https://vendor.example"}
    second = {"name": "Example Vendor Security", "namespace": "https://security.vendor.example"}
    registry = _registry(tmp_path, "feeds.yaml", access="disabled", publisher=first)
    context.register_feeds(registry)
    advisory_id, finding_id = reported(context)
    publish_bytes(context, _legacy(advisory_id))
    shown = view(context, finding_id)
    assert shown.cvss is not None and shown.cvss.selected is not None
    assert shown.cvss.selected.publisher == CvssPublisher(**first)

    _registry(tmp_path, "feeds.yaml", access="disabled", publisher=second)  # corrected in place
    corrected = Context(Config(home=tmp_path), clock=FixedClock(T0 + timedelta(days=1)))
    corrected.__dict__["database"] = engine
    corrected.register_feeds(registry)
    shown = corrected.services().findings.get(finding_id)
    assert shown.cvss is not None and shown.cvss.selected is not None
    assert shown.cvss.selected.publisher == CvssPublisher(**second)


def test_a_failed_feed_registration_leaves_the_declared_publishers_as_they_were(
    context: Context, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    before = context._vendor_publishers()
    rejected = {"name": "Rejected Vendor", "namespace": "https://rejected.example"}
    registry = _registry(tmp_path, "rejected.yaml", publisher=rejected)

    def failing(*args: object, **kwargs: object) -> object:
        raise ConfigError("a loader refuses the registry")

    monkeypatch.setattr(context_module, "load_package_sources", failing)
    with pytest.raises(ConfigError):
        context.register_feeds(registry)
    assert context._vendor_publishers() == before
    assert CvssPublisher(**rejected) not in before.values()


def test_the_declared_publishers_come_from_the_read_the_providers_came_from(
    context: Context, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = {"name": "Example Vendor PSIRT", "namespace": "https://vendor.example"}
    later = {"name": "Example Vendor Security", "namespace": "https://security.vendor.example"}
    registry = _registry(tmp_path, "feeds.yaml", access="disabled", publisher=first)
    real = context_module.load_package_sources

    def replaced_midway(*args: object, **kwargs: object) -> object:
        # the file changes after the feed sources were read, before registration finishes
        _registry(tmp_path, "feeds.yaml", access="disabled", publisher=later)
        return real(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(context_module, "load_package_sources", replaced_midway)
    context.register_feeds(registry)
    assert context._vendor_publishers()["rh-cve"] == CvssPublisher(**first)


def _vendor_score() -> CvssScore:
    vendor = score_of(
        CvssSource.VENDOR,
        CRITICAL,
        document=f"csaf:{CVE}",
        scored_by=EXAMPLE_VENDOR.name,
        publisher=EXAMPLE_VENDOR,
    )
    assert vendor is not None
    return vendor


def _entries(model: object) -> list:
    return list(model.top if isinstance(model, FindingsRollup) else model.accepted)  # type: ignore[attr-defined]


@pytest.mark.parametrize("name", [ViewName.FINDINGS_ROLLUP, ViewName.FINDINGS_TREND])
def test_the_rollup_and_trend_name_a_vendor_scores_publisher(
    context: Context, name: ViewName
) -> None:
    """Built (contract-checked) and served from the stored census, as the finding view does."""
    advisory_id, finding_id = reported(context, accepted=name is ViewName.FINDINGS_TREND)
    publish(context, {advisory_id: (_vendor_score(),)})
    insight = context.services().insight
    built = insight.build(name, ViewFilter())
    insight.record_builds()
    served = insight.serve(name, ViewFilter())
    assert served.built_at is not None  # the stored census, not the fold
    key = "top" if name is ViewName.FINDINGS_ROLLUP else "accepted"
    for model in (built, served.model):
        [entry] = _entries(model)
        assert (entry.cvss_source, entry.cvss_publisher) == (CvssSource.VENDOR, EXAMPLE_VENDOR)
        [row] = model.model_dump(mode="json")[key]
        assert row["cvss_publisher"] == EXAMPLE_VENDOR.model_dump(mode="json")
    shown = view(context, finding_id)
    assert shown.cvss is not None and shown.cvss.selected is not None
    assert shown.cvss_publisher == shown.cvss.selected.publisher == EXAMPLE_VENDOR
    assert _census_row(shown).cvss_publisher == EXAMPLE_VENDOR  # the panels' census rows


@pytest.mark.parametrize(
    ("name", "source"),
    [
        (ViewName.FINDINGS_ROLLUP, CvssSource.NIST),
        (ViewName.FINDINGS_ROLLUP, CvssSource.CNA),
        (ViewName.FINDINGS_TREND, CvssSource.NIST),
        (ViewName.FINDINGS_TREND, CvssSource.CNA),
        # the report's own medium score: only the accepted register lists a medium finding
        (ViewName.FINDINGS_TREND, None),
    ],
)
def test_an_authority_or_the_scanners_score_names_no_publisher(
    context: Context, name: ViewName, source: CvssSource | None
) -> None:
    advisory_id, _ = reported(context, accepted=name is ViewName.FINDINGS_TREND)
    if source is not None:
        publish(context, {advisory_id: (stated(source, CRITICAL),)})
    [entry] = _entries(context.services().insight.build(name, ViewFilter()))
    assert entry.cvss_source is (source or CvssSource.SCANNER)
    assert entry.cvss_publisher is None


@pytest.mark.parametrize("name", [ViewName.FINDINGS_ROLLUP, ViewName.FINDINGS_TREND])
def test_a_stored_view_from_before_the_publisher_names_its_vendor_or_is_not_served(
    context: Context, name: ViewName
) -> None:
    """A build stored before the rows carried `cvss_publisher`: a vendor's row can't name its
    vendor, so the view no longer validates and folds; another source's still reads."""
    model = FindingsRollup if name is ViewName.FINDINGS_ROLLUP else FindingsTrend
    key = "top" if name is ViewName.FINDINGS_ROLLUP else "accepted"
    advisory_id, _ = reported(context, accepted=name is ViewName.FINDINGS_TREND)
    publish(context, {advisory_id: (_vendor_score(),)})
    vendor = context.services().insight.build(name, ViewFilter()).model_dump(mode="json")
    del vendor[key][0]["cvss_publisher"]
    with pytest.raises(ValueError, match="names its publisher"):
        _revalidate(model, vendor)
    nist = json.loads(json.dumps(vendor))
    nist[key][0]["cvss_source"] = "nist"
    [entry] = _entries(_revalidate(model, nist))
    assert (entry.cvss_source, entry.cvss_publisher) == (CvssSource.NIST, None)


@pytest.mark.parametrize("row", [TopFinding, AcceptedRisk])
def test_a_rows_publisher_is_a_vendors_and_only_a_vendors(row: type) -> None:
    base = {
        "finding_id": UUID(int=1),
        "repository_url": "https://github.com/example-org/svc",
        "title": "t",
        "severity": Severity.CRITICAL,
        "cvss_score": Decimal("9.8"),
    }
    assert row(**base, cvss_source=CvssSource.VENDOR, cvss_publisher=EXAMPLE_VENDOR)
    assert row(**base, cvss_source=CvssSource.NIST).cvss_publisher is None
    with pytest.raises(pydantic.ValidationError, match="names its publisher"):
        row(**base, cvss_source=CvssSource.VENDOR)
    with pytest.raises(pydantic.ValidationError, match="names its publisher"):
        row(**base, cvss_source=CvssSource.NIST, cvss_publisher=EXAMPLE_VENDOR)
    with pytest.raises(pydantic.ValidationError, match="names its publisher"):
        row(**{**base, "cvss_score": None}, cvss_publisher=EXAMPLE_VENDOR)


@pytest.mark.parametrize("name", [ViewName.FINDINGS_ROLLUP, ViewName.FINDINGS_TREND])
def test_a_stored_census_from_before_the_publisher_folds_only_that_view(
    context: Context, name: ViewName
) -> None:
    """The stored census as a build before this change wrote it: the view whose vendor row
    names no publisher is dropped and served by the fold, naming the vendor; its siblings
    still serve from the census."""
    advisory_id, _ = reported(context, accepted=name is ViewName.FINDINGS_TREND)
    publish(context, {advisory_id: (_vendor_score(),)})
    insight = context.services().insight
    views = {n.value: insight.build(n, ViewFilter()).model_dump(mode="json") for n in CENSUS_VIEWS}
    key = "top" if name is ViewName.FINDINGS_ROLLUP else "accepted"
    del views[name.value][key][0]["cvss_publisher"]
    # as record_builds stamps it: the newest person statement folded, so nothing supersedes it
    newest = insight._decisions.newest_person_statement()  # type: ignore[union-attr]
    folded_after = None if newest is None else newest.isoformat()
    document = {"built_at": T0.isoformat(), "folded_after": folded_after, "views": views}
    insight._builds.publish_artifact(InsightBuildsArtifact.from_document(document))  # type: ignore[union-attr]
    folded = insight.serve(name, ViewFilter())
    assert folded.built_at is None  # the fold, not the stored census
    [entry] = _entries(folded.model)
    assert (entry.cvss_source, entry.cvss_publisher) == (CvssSource.VENDOR, EXAMPLE_VENDOR)
    for sibling in set(CENSUS_VIEWS) - {name}:
        assert insight.serve(sibling, ViewFilter()).built_at is not None, sibling


def test_an_administrator_lowers_a_pre_d16_level_by_vector_never_by_a_clear(
    context: Context,
) -> None:
    """D16 (owner, 2026-12-21): a clear that would lower the severity is refused; the
    administrator restates with a vector instead, which applies once an approver countersigns."""
    from traust_core.v1.errors import ValidationError
    from traust_core.v1.models.findings import RecordDecision, Restatement
    from traust_core.v1.models.identity import IdentitySource, Principal, Role
    from traust_core.v1.models.vocabulary import ActorKind

    def person(name: str, *roles: Role) -> Principal:
        return Principal(
            identity=f"{name}@example.com",
            kind=ActorKind.HUMAN,
            display=name,
            verified_by=IdentitySource.OIDC,
            roles=frozenset(roles),
        )

    admin, approver = person("admin", Role.RESTATE), person("bob")
    advisory_id, finding_id = reported(context, severity="critical")
    publish(context, {advisory_id: (stated(CvssSource.NIST, MEDIUM),)})
    assert (view(context, finding_id).effective_severity, view(context, finding_id).cvss.basis) == (
        Severity.CRITICAL,
        "judgement",
    )
    decisions = context.services().findings.decisions
    (legacy,) = decisions.list_for_finding(finding_id)
    authority = {"reason": "data_error", "ticket": "SEC-7", "rationale": "typed before D16"}
    with pytest.raises(ValidationError, match="restate with a vector"):
        decisions.restate(
            Restatement(decision_id=legacy.id, clear_severity=True, **authority), admin
        )
    lowered = MEDIUM + "/MAV:N"  # the authority's medium Base, an environmental metric stated
    override = decisions.restate(
        Restatement(
            decision_id=legacy.id,
            challenged_cvss_vector=lowered,
            approvers=(approver.identity,),
            **authority,
        ),
        admin,
    )
    shown = view(context, finding_id)  # the level holds until the approver countersigns
    assert (shown.effective_severity, shown.cvss.challenge.status) == (
        Severity.CRITICAL,
        "awaiting_signoff",
    )
    decisions.decide(
        RecordDecision(
            finding_id=finding_id,
            rationale="the restated vector holds, as reviewed",
            challenged_cvss_vector=override.challenged_cvss_vector,
        ),
        approver,
    )
    shown = view(context, finding_id)
    assert (shown.effective_severity, shown.cvss.basis) == (Severity.MEDIUM, "environmental")
