"""A challenge with no eligible published Base (D2, traust-contracts#214): an Environmental
challenge stays recorded but waits (`awaiting_base`); when a Base returns, it is re-applied
on it and its direction checked again (D17, D18)."""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from pathlib import Path
from types import SimpleNamespace as NS
from uuid import UUID, uuid4

import pytest
from sqlalchemy.engine import Engine

from tests.v1.conftest import SQL_BACKENDS, contract_db
from tests.v1.repositories.tables.conftest import Seed
from tests.v1.services.findings.test_challenged_vector import (
    LOCAL,
    NVD,
    RATING,
    authority,
    folded,
    occurrence,
)
from traust_core.v1 import contracts
from traust_core.v1.models.cvss import CvssProductScope, CvssPublisher, CvssScore, CvssSource
from traust_core.v1.models.vocabulary import Severity
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.services.exposure import StoredPackages
from traust_core.v1.services.findings import challenge as challenged
from traust_core.v1.services.findings import state_history
from traust_core.v1.services.findings.cvss import selection
from traust_core.v1.services.findings.rating import finding_cvss
from traust_core.v1.services.findings.views import FindingViewQuery

VENDOR = CvssPublisher(name="Example Vendor PSIRT", namespace="https://vendor.example")


def _elsewhere() -> CvssScore:
    """A vendor's score scoped only to a product no finding here is."""
    scope = CvssProductScope.model_validate(
        {"scored": ["p"], "products": {"p": {"purl": "pkg:npm/elsewhere"}}}
    )
    return CvssScore(
        source=CvssSource.VENDOR,
        version="3.1",
        vector=NVD,
        score=authority().score,
        document="csaf:CVE-2099-0101",
        publisher=VENDOR,
        product_scope=scope,
    )


def test_an_environmental_challenge_with_no_base_waits_and_isnt_applied() -> None:
    no_vector = occurrence(None)  # the report states no vector of its own
    state = RATING.challenge_state(no_vector, folded(LOCAL, LOCAL), None, advisory=True)
    assert state is not None and state.status == challenged.AWAITING_BASE
    assert not state.applied and state.basis == "environmental"
    assert (state.vector, state.severity) == (LOCAL, Severity.HIGH)  # recorded as admitted
    label = RATING.severity_label(no_vector, folded(LOCAL, LOCAL), None, advisory=True)
    assert (label.severity, label.basis) == (Severity.HIGH, "scanner")  # its word, unscored
    assert RATING.counted_score(no_vector, None, state) is None


def test_a_base_scoped_only_to_other_products_is_no_base() -> None:
    picked = selection([_elsewhere()], None, None, reported=True, document="occurrence:1")
    assert picked.chosen is None
    state = RATING.challenge_state(occurrence(None), folded(LOCAL), picked.chosen, advisory=True)
    assert state is not None and state.status == challenged.AWAITING_BASE
    label = RATING.severity_label(occurrence(None), folded(LOCAL), picked.chosen, advisory=True)
    cvss = finding_cvss(occurrence(None), label, picked, state)
    assert cvss is not None and cvss.selected is None and len(cvss.authority_scores) == 1
    served = cvss.model_dump(mode="json")
    assert served["challenge"]["status"] == "awaiting_base"
    assert contracts.is_view_value("finding-records", "finding_cvss", served)


def test_when_a_base_returns_the_challenge_rates_on_it_again() -> None:
    lowered = RATING.challenge_state(occurrence(None), folded(LOCAL), authority(), advisory=True)
    assert lowered is not None and lowered.status == challenged.AWAITING_SIGNOFF  # D17 again
    signed = RATING.challenge_state(
        occurrence(None), folded(LOCAL, LOCAL), authority(), advisory=True
    )
    assert signed is not None and signed.applied


def test_a_corrected_base_has_no_published_base_to_wait_for() -> None:
    state = RATING.challenge_state(occurrence(None), folded(LOCAL), None, advisory=False)
    assert state is not None and state.status == challenged.APPLIED
    assert state.basis == "corrected_base"


def test_the_reports_own_vector_is_still_a_base() -> None:
    state = RATING.challenge_state(occurrence(NVD), folded(LOCAL, LOCAL), None, advisory=True)
    assert state is not None and state.applied


@pytest.fixture(params=SQL_BACKENDS)
def engine(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[Engine]:
    with contract_db(request.param, tmp_path) as eng:
        yield eng


def _challenged(engine: Engine) -> tuple[UUID, UUID]:
    """An advisory finding whose report states no vector, with an admitted, countersigned
    Environmental challenge."""
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        advisory = seed.advisory()
        reported = seed.assessment()
        finding = seed.finding(
            advisory_id=advisory.id,
            advisory_match="confirmed",
            fingerprint=hashlib.sha256(str(uuid4()).encode()).hexdigest(),
        )
        seed.occurrence(finding, reported)
        seed.decision(
            finding,
            assessment_id=reported.id,
            challenged_cvss_vector=LOCAL,
            evidence_grade="E1",
            actor=None,
        )
        uow.commit()
    assert advisory.id is not None and finding.id is not None
    return advisory.id, finding.id


def _reader(scores: dict[UUID, tuple[CvssScore, ...]]) -> NS:
    return NS(
        packages=StoredPackages(),
        read=lambda uow, ids: NS(scores={i: s for i, s in scores.items() if i in ids}),
    )


def _shown(engine: Engine, finding_id: UUID, reader: NS) -> object:
    with SqlTraustUnitOfWork(engine) as uow:
        [view] = FindingViewQuery(RATING, cvss=reader).views(  # type: ignore[arg-type]
            uow, [uow.findings.get(finding_id)]
        )
    return view


def test_a_stored_challenge_waits_while_the_base_is_gone_and_applies_when_it_returns(
    engine: Engine,
) -> None:
    advisory_id, finding_id = _challenged(engine)
    gone = _reader({advisory_id: (_elsewhere(),)})
    waiting = _shown(engine, finding_id, gone)
    assert waiting.cvss.challenge.status == "awaiting_base"  # type: ignore[attr-defined]
    assert waiting.cvss.selected is None  # type: ignore[attr-defined]
    served = waiting.cvss.model_dump(mode="json")  # type: ignore[attr-defined]
    assert contracts.is_view_value("finding-records", "finding_cvss", served)
    with SqlTraustUnitOfWork(engine) as uow:  # nothing to re-apply on: nothing recorded
        assert state_history.reapply(uow, RATING, finding_id, gone) is None  # type: ignore[arg-type]
    back = _reader({advisory_id: (authority(),)})
    returned = _shown(engine, finding_id, back)
    assert returned.cvss.challenge.status == "awaiting_signoff"  # type: ignore[attr-defined]
    assert returned.effective_severity == Severity.CRITICAL  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    "unreadable",
    ["AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:3.1/AV:N/XX:Y", "CVSS:9.9/AV:N"],
)
def test_a_report_vector_the_calculator_cant_read_is_no_base(unreadable: str) -> None:
    state = RATING.challenge_state(occurrence(unreadable), folded(LOCAL), None, advisory=True)
    assert state is not None and state.status == challenged.AWAITING_BASE
    assert challenged.published_base(None, unreadable) is None
    assert challenged.published_base(None, NVD) == NVD
    assert challenged.published_base(authority(), unreadable) == authority().vector


def test_restamping_with_an_unreadable_report_vector_and_no_authority_records_nothing(
    engine: Engine,
) -> None:
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        advisory = seed.advisory()
        reported = seed.assessment()
        finding = seed.finding(
            advisory_id=advisory.id,
            advisory_match="confirmed",
            fingerprint=hashlib.sha256(str(uuid4()).encode()).hexdigest(),
        )
        seed.occurrence(finding, reported, cvss_vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        seed.decision(
            finding,
            assessment_id=reported.id,
            challenged_cvss_vector=LOCAL,
            evidence_grade="E1",
            actor=None,
        )
        uow.commit()
    gone = _reader({})
    with SqlTraustUnitOfWork(engine) as uow:
        assert state_history.reapply(uow, RATING, finding.id, gone) is None  # type: ignore[arg-type]
    waiting = _shown(engine, finding.id, gone)
    assert waiting.cvss.challenge.status == "awaiting_base"  # type: ignore[attr-defined]
