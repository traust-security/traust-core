"""The data channel's backfills on a store written before core stamped current_validity
and current_cvss_score."""

from __future__ import annotations

from decimal import Decimal
from pathlib import Path
from uuid import UUID

import pytest

from tests.v1.conftest import SQL_BACKENDS, contract_db
from tests.v1.repositories.tables.conftest import Seed
from traust_core.v1 import data_migrations
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork

HUMAN = "human:analyst@example.com"
ENTRY = "0003_finding_current_validity_backfill"
CVSS_ENTRY = "0004_finding_current_cvss_backfill"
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


VENDOR_ENTRY = "0005_finding_current_vendor_cvss_backfill"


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
