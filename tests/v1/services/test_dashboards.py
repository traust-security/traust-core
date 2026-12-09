"""The dashboard service: one metrics query over the facts, trimmed to the
caller's repositories. Correctness against a seeded estate, the access trim,
and the refusal of everything the catalog does not serve."""

from __future__ import annotations

import hashlib
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest
import sqlalchemy as sa
from sqlalchemy.engine import Engine

from tests.v1.conftest import SQL_BACKENDS, contract_db
from tests.v1.repositories.tables.conftest import T0, Seed
from tests.v1.services.findings.test_challenged_vector import (
    CORRECTED,
    NVD,
    PERSON,
    countersign_a_lowering,
)
from tests.v1.services.findings.test_triage_record import decisions
from traust_core.v1.context import Config, Context
from traust_core.v1.errors import ValidationError
from traust_core.v1.models.cvss import cvss_computed_score, severity_of
from traust_core.v1.models.dashboard import DashboardOrder, DashboardQuery, Measure, Subject
from traust_core.v1.models.findings import RecordDecision
from traust_core.v1.providers.clock import FixedClock
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.repositories.traust.findings.dashboard_facts import _facts_sql
from traust_core.v1.services.dashboards import DashboardService
from traust_core.v1.services.portfolio import PortfolioPolicy, PortfolioService

HUMAN = "human:analyst@example.com"
CRITICAL_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"  # 9.8
HIGH_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"  # 7.5
MEDIUM_VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"  # 5.3
ACCEPTED_AS_PUBLISHED = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"


def _seed(engine: Engine) -> dict[str, object]:
    with SqlTraustUnitOfWork(engine) as uow:
        s = Seed(uow)
        repo = s.repository(url="https://github.com/example-org/svc")
        other = s.repository(url="https://github.com/example-org/lib")
        audit = s.assessment(s.repository_ref(repo), occurred_at=T0)
        other_audit = s.assessment(s.repository_ref(other), occurred_at=T0)
        for severity in ("critical", "high", "medium"):
            s.occurrence(s.finding(repo, title=f"Open {severity}"), audit, severity=severity)
        resolved = s.finding(repo, title="Resolved")
        s.occurrence(resolved, audit, severity="high")
        s.decision(resolved, validity="confirmed", resolution="resolved", actor=HUMAN)
        labelled = s.finding(repo, title="Labelled")
        s.occurrence(labelled, audit, severity="low")
        s.finding_label(labelled, taxonomy="category", label="xss")
        s.occurrence(s.finding(other, title="Elsewhere"), other_audit, severity="critical")
        uow.commit()
        return {"repo": repo.id, "other": other.id}


def _seed_scores(engine: Engine) -> dict[str, object]:
    with SqlTraustUnitOfWork(engine) as uow:
        s = Seed(uow)
        repo = s.repository(url="https://github.com/example-org/scored")
        other = s.repository(url="https://github.com/example-org/scored-elsewhere")
        audit = s.assessment(s.repository_ref(repo), occurred_at=T0)
        critical = s.finding(repo, title="Critical")
        s.occurrence(
            critical,
            audit,
            severity="critical",
            cvss_vector=CRITICAL_VECTOR,
            cvss_score=Decimal("9.8"),
        )
        accepted = s.finding(repo, title="Accepted")
        s.occurrence(
            accepted, audit, severity="high", cvss_vector=HIGH_VECTOR, cvss_score=Decimal("7.5")
        )
        s.decision(accepted, validity="confirmed", resolution="risk_accepted", actor=HUMAN)
        unscored = s.finding(repo, title="Unscored")
        s.occurrence(unscored, audit, severity="low")
        other_audit = s.assessment(s.repository_ref(other), occurred_at=T0)
        elsewhere = s.finding(other, title="Elsewhere")
        s.occurrence(
            elsewhere,
            other_audit,
            severity="medium",
            cvss_vector=MEDIUM_VECTOR,
            cvss_score=Decimal("5.3"),
        )
        uow.commit()
        return {
            "repo": repo.id,
            "findings": (critical.id, accepted.id, unscored.id, elsewhere.id),
        }


def _service(engine: Engine) -> DashboardService:
    uow = SqlTraustUnitOfWork(engine)
    return DashboardService(uow, PortfolioService(uow, PortfolioPolicy()))


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_counts_by_severity_within_the_grant(backend: str, tmp_path) -> None:
    with contract_db(backend, tmp_path) as engine:
        seeded = _seed(engine)
        service = _service(engine)

        results = service.query(
            DashboardQuery(
                subject="findings",
                repository_ids=(seeded["repo"],),
                measures=("findings",),
                group_by=("severity",),
                where={"state": ("open",)},
            )
        )

        assert {(row.groups["severity"], row.measures["findings"]) for row in results.rows} == {
            ("critical", 1.0),
            ("high", 1.0),
            ("medium", 1.0),
            ("low", 1.0),
        }  # the resolved high and the other repository's critical are not open, not granted


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_the_whole_estate_needs_no_filter(backend: str, tmp_path) -> None:
    with contract_db(backend, tmp_path) as engine:
        _seed(engine)
        service = _service(engine)

        results = service.query(
            DashboardQuery(subject="findings", measures=("findings",), group_by=("state",))
        )

        assert {row.groups["state"]: row.measures["findings"] for row in results.rows} == {
            "open": 5.0,
            "resolved": 1.0,
        }


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_the_catalog_refuses_what_it_does_not_serve(backend: str, tmp_path) -> None:
    with contract_db(backend, tmp_path) as engine:
        _seed(engine)
        service = _service(engine)

        with pytest.raises(ValidationError, match="does not group by"):
            service.query(
                DashboardQuery(subject="findings", measures=("findings",), group_by=("sla_status",))
            )
        with pytest.raises(ValidationError, match="does not measure"):
            service.query(DashboardQuery(subject="findings", measures=("median_open_days",)))


@pytest.mark.parametrize("backend", SQL_BACKENDS)
@pytest.mark.parametrize(("granted", "expected"), [(("repo",), 1.0), (("repo", "other"), 2.0)])
def test_the_repositories_subject_counts_within_the_grant(
    backend: str, tmp_path, granted: tuple[str, ...], expected: float
) -> None:
    with contract_db(backend, tmp_path) as engine:
        seeded = _seed(engine)

        results = _service(engine).query(
            DashboardQuery(
                subject="repositories",
                repository_ids=tuple(seeded[name] for name in granted),
                measures=("repositories",),
            )
        )

        assert results.rows[0].measures["repositories"] == expected


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_the_repositories_subject_counts_the_whole_estate_unscoped(backend: str, tmp_path) -> None:
    with contract_db(backend, tmp_path) as engine:
        _seed(engine)

        results = _service(engine).query(
            DashboardQuery(subject="repositories", measures=("repositories",))
        )

        assert results.rows[0].measures["repositories"] == 2.0


@pytest.mark.parametrize("backend", SQL_BACKENDS)
@pytest.mark.parametrize("shape", [{"group_by": ("state",)}, {"where": {"state": ("open",)}}])
def test_the_repositories_subject_refuses_the_dimensions_it_does_not_serve(
    backend: str, tmp_path, shape: dict[str, object]
) -> None:
    with contract_db(backend, tmp_path) as engine:
        _seed(engine)

        with pytest.raises(ValidationError):
            _service(engine).query(
                DashboardQuery(subject="repositories", measures=("repositories",), **shape)
            )


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_a_where_value_is_a_bound_literal_never_sql(backend: str, tmp_path) -> None:
    with contract_db(backend, tmp_path) as engine:
        _seed(engine)
        service = _service(engine)

        results = service.query(
            DashboardQuery(
                subject="findings",
                measures=("findings",),
                where={"category": ("xss' OR '1'='1", "xss")},
            )
        )

        assert sum(row.measures["findings"] for row in results.rows) == 1.0  # only the real label


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_order_and_limit_cap_the_answer(backend: str, tmp_path) -> None:
    with contract_db(backend, tmp_path) as engine:
        _seed(engine)
        service = _service(engine)

        results = service.query(
            DashboardQuery(
                subject="findings",
                measures=("findings",),
                group_by=("severity",),
                order=({"by": "findings", "desc": True},),
                limit=2,
            )
        )

        assert len(results.rows) == 2
        counts = [row.measures["findings"] for row in results.rows]
        assert counts == sorted(counts, reverse=True)


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_an_order_key_the_query_does_not_serve_is_refused(backend: str, tmp_path) -> None:
    with contract_db(backend, tmp_path) as engine:
        _seed(engine)
        service = _service(engine)
        for order in ({"by": "median_open_days"}, {"by": "category"}):  # unserved; not grouped
            with pytest.raises(ValidationError, match="cannot order by"):
                service.query(
                    DashboardQuery(
                        subject="findings",
                        measures=("findings",),
                        group_by=("severity",),
                        order=(order,),
                    )
                )


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_the_oldest_open_age_ignores_closed_findings(backend: str, tmp_path) -> None:
    with contract_db(backend, tmp_path) as engine:
        _seed(engine)  # every seeded finding was recorded now; one is resolved
        with engine.begin() as conn:  # the resolved one becomes the oldest by far
            table = "finding" if engine.dialect.name == "sqlite" else "traust.finding"
            conn.exec_driver_sql(
                f"UPDATE {table} SET created_at = '2000-01-01T00:00:00Z' WHERE title = 'Resolved'"
            )
        results = _service(engine).query(
            DashboardQuery(subject="findings", measures=("oldest_open_age",))
        )
        age = results.rows[0].measures["oldest_open_age"]
        assert age is not None and age < 1  # days: the open ones are new; the resolved one is not


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_a_team_scoped_query_counts_the_teams_repositories(backend: str, tmp_path) -> None:
    with contract_db(backend, tmp_path) as engine:
        seeded = _seed(engine)
        with SqlTraustUnitOfWork(engine) as uow:
            team = Seed(uow).team()
            Seed(uow).ownership(repository_id=seeded["repo"], team=team)
            uow.commit()
        assert team.id is not None
        results = _service(engine).query(
            DashboardQuery(subject="findings", team_ids=(team.id,), measures=("findings",))
        )
        assert results.rows[0].measures["findings"] == 5  # the team's repository, not the estate


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_decided_keys_and_filters_are_the_same_text_on_every_engine(backend: str, tmp_path) -> None:
    with contract_db(backend, tmp_path) as engine:
        _seed(engine)  # one resolved (decided) finding, the rest undecided
        service = _service(engine)
        grouped = service.query(
            DashboardQuery(subject="findings", measures=("findings",), group_by=("decided",))
        )
        keys = {row.groups["decided"] for row in grouped.rows}
        assert keys <= {"true", "false"}  # never True/False, never 1/0
        undecided = service.query(
            DashboardQuery(
                subject="findings", measures=("findings",), where={"decided": ("false",)}
            )
        )
        # every seeded finding but the resolved one
        assert undecided.rows[0].measures["findings"] == 5


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_the_uncategorized_bucket_groups_and_filters_as_none(backend: str, tmp_path) -> None:
    with contract_db(backend, tmp_path) as engine:
        _seed(engine)  # one labelled finding, the rest uncategorized
        service = _service(engine)
        grouped = service.query(
            DashboardQuery(subject="findings", measures=("findings",), group_by=("category",))
        )
        buckets = {row.groups["category"]: row.measures["findings"] for row in grouped.rows}
        assert buckets["<none>"] == 5  # null is a state the queries carry, never an absence
        assert buckets["xss"] == 1
        only = service.query(
            DashboardQuery(
                subject="findings", measures=("findings",), where={"category": ("<none>",)}
            )
        )
        assert only.rows[0].measures["findings"] == 5


def _seed_products(engine: Engine) -> dict[str, object]:
    """Three repositories: one ships in two products, one in one, one in none."""
    with SqlTraustUnitOfWork(engine) as uow:
        s = Seed(uow)
        shared = s.repository(url="https://github.com/example-org/shared")
        alone = s.repository(url="https://github.com/example-org/alone")
        unshipped = s.repository(url="https://github.com/example-org/unshipped")
        shared_ref = s.repository_ref(shared)
        alone_ref = s.repository_ref(alone)
        unshipped_ref = s.repository_ref(unshipped)
        alpha = s.product(slug="alpha", name="Alpha")
        beta = s.product(slug="beta", name="Beta")
        alpha_release = s.release(product=alpha)
        beta_release = s.release(product=beta)
        s.component(release=alpha_release, ref=shared_ref)
        s.component(release=alpha_release, ref=alone_ref)
        s.component(release=beta_release, ref=shared_ref)
        for repository, ref, title in (
            (shared, shared_ref, "In both products"),
            (shared, shared_ref, "Also in both products"),
            (shared, shared_ref, "Third in both products"),
            (alone, alone_ref, "Only in alpha"),
            (unshipped, unshipped_ref, "In no product"),
        ):
            audit = s.assessment(ref, occurred_at=T0)
            s.occurrence(s.finding(repository, title=title), audit, severity="high")
        uow.commit()
        return {"shared": shared.id, "alone": alone.id, "unshipped": unshipped.id}


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_grouping_by_product_counts_each_products_estate(backend: str, tmp_path) -> None:
    with contract_db(backend, tmp_path) as engine:
        _seed_products(engine)
        service = _service(engine)

        results = service.query(
            DashboardQuery(subject="findings", measures=("findings",), group_by=("product",))
        )

        assert {row.groups["product"]: row.measures["findings"] for row in results.rows} == {
            "alpha": 4.0,  # the shared repository's three and alpha's own
            "beta": 3.0,  # the shared repository's three again: its estate too
            None: 1.0,  # the unshipped repository's finding groups under no product
        }


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_a_product_filter_counts_a_shared_repository_once(backend: str, tmp_path) -> None:
    with contract_db(backend, tmp_path) as engine:
        _seed_products(engine)
        service = _service(engine)

        results = service.query(
            DashboardQuery(
                subject="findings", measures=("findings",), where={"product": ("alpha", "beta")}
            )
        )

        assert results.rows[0].measures["findings"] == 4.0  # not 7: no double count


@pytest.mark.parametrize("backend", SQL_BACKENDS)
@pytest.mark.parametrize(
    "shape",
    [
        {"measures": ("cvss_sum",), "group_by": ("product",)},
        {"measures": ("cvss_sum",), "where": {"product": ("alpha",)}},
        {
            "measures": ("findings",),
            "group_by": ("product",),
            "order": (DashboardOrder(by=Measure.CVSS_SUM),),
        },
    ],
)
def test_cvss_sum_refuses_the_product_dimension(backend: str, tmp_path, shape: dict) -> None:
    with contract_db(backend, tmp_path) as engine, pytest.raises(ValidationError):
        _service(engine).query(DashboardQuery(subject="findings", **shape))


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_product_grouping_and_filtering_read_slugs(backend: str, tmp_path) -> None:
    with contract_db(backend, tmp_path) as engine:
        _seed_products(engine)
        service = _service(engine)

        both = service.query(
            DashboardQuery(
                subject="findings",
                measures=("findings",),
                group_by=("product", "severity"),
                where={"product": ("beta",)},
            )
        )

        assert [(row.groups["product"], row.groups["severity"]) for row in both.rows] == [
            ("beta", "high")
        ]
        with pytest.raises(ValidationError, match="does not group by"):
            service.query(
                DashboardQuery(
                    subject="review_items", measures=("review_items",), group_by=("product",)
                )
            )


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_the_grant_constrains_the_estate_walk_before_the_dedup(backend: str, tmp_path) -> None:
    """SQLite cannot flatten a distinct subquery on the right of a left join, so
    the grant must reach inside the estate subquery: the scoped plan walks the
    granted repositories' components by index, not the estate's."""
    with contract_db(backend, tmp_path) as engine:
        _seed_products(engine)
        explain = "EXPLAIN QUERY PLAN" if backend == "sqlite" else "EXPLAIN"
        with engine.connect() as conn:

            def plan(scoped: bool) -> str:
                statement = sa.text(
                    f"{explain} {_facts_sql(Subject.FINDINGS, True, scoped)}"
                    "SELECT count(distinct id) FROM facts"
                )
                binds: dict[str, object] = {}
                if scoped:
                    statement = statement.bindparams(
                        sa.bindparam("estate_repository_ids", expanding=True)
                    )
                    binds["estate_repository_ids"] = ["00000000-0000-4000-8000-000000000001"]
                return "\n".join(
                    str(row[-1] if backend == "sqlite" else row[0])
                    for row in conn.execute(statement, binds).all()
                )

            whole, granted = plan(False), plan(True)
        if backend == "sqlite":
            assert "SCAN c " in whole and "SEARCH rr" in granted  # the estate's walk vs the grant's
            assert "idx_repository_ref_repository" in granted  # the grant drives the lookup
            assert "SCAN c " not in granted
        else:
            # the planner may rightly seq-scan a small component table; what must
            # hold is the grant reaching the walk as a repository_id constraint
            assert "repository_id = '" in granted  # a literal constant, not a join
            assert "repository_id = '" not in whole


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_validity_separates_a_refuted_claim_from_a_not_affected_finding(
    backend: str, tmp_path: Path
) -> None:
    """Both land in the false_positive state; the stamped validity tells them apart, so an FP
    rate counts refuted claims only."""
    with contract_db(backend, tmp_path) as engine:
        seeded = _seed(engine)
        with SqlTraustUnitOfWork(engine) as uow:
            s = Seed(uow)
            repo = uow.repositories.get(seeded["repo"])
            for n, validity in enumerate(("false_positive", "not_affected", "not_affected")):
                finding = s.finding(repo, title=validity, fingerprint=f"fp-refuted-{n}")
                s.decision(finding, validity=validity, actor=HUMAN)
            uow.commit()
        service = _service(engine)

        by_validity = service.query(
            DashboardQuery(
                subject="findings",
                measures=("findings",),
                group_by=("validity",),
                where={"state": ("false_positive",)},
            )
        )
        refuted = service.query(
            DashboardQuery(
                subject="findings", measures=("findings",), where={"validity": ("false_positive",)}
            )
        )
        not_affected = service.query(
            DashboardQuery(
                subject="findings", measures=("findings",), where={"validity": ("not_affected",)}
            )
        )

        assert {row.groups["validity"]: row.measures["findings"] for row in by_validity.rows} == {
            "false_positive": 1.0,
            "not_affected": 2.0,
        }
        assert refuted.rows[0].measures["findings"] == 1.0
        assert not_affected.rows[0].measures["findings"] == 2.0


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_cvss_sum_is_the_sum_of_the_views_scores(backend: str, tmp_path) -> None:
    with contract_db(backend, tmp_path) as engine:
        seeded = _seed_scores(engine)
        context = Context(Config(home=tmp_path), clock=FixedClock(T0))
        context.__dict__["database"] = engine
        services = context.services()
        views = [services.findings.get(f) for f in seeded["findings"]]
        scored = [v for v in views if v.effective_cvss_score is not None]

        def said(**kw: Any) -> float | None:
            return (
                services.dashboards.query(
                    DashboardQuery(subject="findings", measures=("cvss_sum",), **kw)
                )
                .rows[0]
                .measures["cvss_sum"]
            )

        assert said() == pytest.approx(sum(float(v.effective_cvss_score) for v in scored))
        assert said(repository_ids=(seeded["repo"],)) == pytest.approx(
            sum(
                float(v.effective_cvss_score)
                for v in scored
                if v.finding.repository_id == seeded["repo"]
            )
        )
        assert said(where={"state": ("accepted",)}) == pytest.approx(
            sum(float(v.effective_cvss_score) for v in scored if v.state() == "accepted")
        )


@pytest.mark.parametrize("backend", SQL_BACKENDS)
def test_accepted_risk_sums_a_countersigned_lowering_at_its_effective_score(
    backend: str, tmp_path: Path
) -> None:
    """D34: Accepted Risk's `cvss_sum` counts an applied lowering's score, never the published
    one the view still serves (D20)."""
    with contract_db(backend, tmp_path) as engine:
        with SqlTraustUnitOfWork(engine) as uow:
            s = Seed(uow)
            audit = s.assessment(s.repository_ref(repository := s.repository()), occurred_at=T0)
            lowered, other = (
                s.finding(
                    repository, title=title, fingerprint=hashlib.sha256(title.encode()).hexdigest()
                )
                for title in ("Lowered", "Accepted as published")
            )
            for finding, vector in ((lowered, NVD), (other, ACCEPTED_AS_PUBLISHED)):
                s.occurrence(
                    finding,
                    audit,
                    severity=str(severity_of(vector)),
                    cvss_vector=vector,
                    cvss_score=cvss_computed_score(vector),
                )
            uow.commit()
        countersign_a_lowering(engine, audit.id, lowered)
        for finding in (lowered, other):
            decisions(engine).decide(
                RecordDecision(
                    finding_id=finding.id,
                    rationale="compensating control in place until the next release",
                    validity="confirmed",
                    resolution="risk_accepted",
                ),
                PERSON,
            )
        context = Context(Config(home=tmp_path), clock=FixedClock(T0))
        context.__dict__["database"] = engine
        services = context.services()
        shown = services.findings.get(lowered.id)

        accepted = services.dashboards.query(
            DashboardQuery(
                subject="findings",
                measures=("findings", "cvss_sum"),
                where={"state": ("accepted",)},
            )
        ).rows[0]

        published, effective = cvss_computed_score(NVD), cvss_computed_score(CORRECTED)
        assert (shown.cvss.challenge.status, shown.cvss_score, shown.effective_cvss_score) == (
            "applied",
            published,
            effective,
        )
        assert accepted.measures["findings"] == 2.0
        counted = effective + cvss_computed_score(ACCEPTED_AS_PUBLISHED)
        assert accepted.measures["cvss_sum"] == pytest.approx(float(counted))
        assert accepted.measures["cvss_sum"] != pytest.approx(
            float(published + cvss_computed_score(ACCEPTED_AS_PUBLISHED))
        )
