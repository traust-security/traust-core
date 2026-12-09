"""The data channel's backfills on a store written before core stamped current_validity,
current_cvss_score and the report artifacts' roles."""

from __future__ import annotations

import logging
from decimal import Decimal
from pathlib import Path
from uuid import UUID

import pytest
import sqlalchemy as sa

from tests.v1.conftest import SQL_BACKENDS, contract_db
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

    from traust_core.v1.models.cvss import CvssPublisher, CvssScore, CvssSource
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
            score=Decimal("7.5"),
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
        assert (row[0], Decimal(str(row[1]))) == ("high", Decimal("7.5"))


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
