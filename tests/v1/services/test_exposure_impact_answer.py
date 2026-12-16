"""ExposureService.impact: every tracked ref's outcome for one advisory, its gaps counted,
never silently missing (plan: impact analysis in SCI, layer 2)."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from itertools import count
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
import sqlalchemy as sa
from sqlalchemy.engine import Engine

from tests.v1.repositories.tables.conftest import Seed, apart
from tests.v1.services.findings.test_reads import service as finding_service
from tests.v1.services.test_exposure_impact import AT, Lookup, engine
from tests.v1.services.test_operations import LEASE, W1
from tests.v1.services.test_recording_authority import MovingClock
from traust_core.v1.errors import ConflictError, NotFoundError, ValidationError
from traust_core.v1.models.artifacts import (
    ImpactAnalysisArtifact,
    ManifestCoverageArtifact,
    RunManifestArtifact,
)
from traust_core.v1.models.assessment import AssessmentKind
from traust_core.v1.models.common import Provenance
from traust_core.v1.models.dependencies import (
    AdvisoryIdentifier,
    AdvisoryMatch,
    AdvisoryRecord,
    AffectedPackage,
    AffectedSpan,
    DependencyEvidenceLevel,
    DependencyVia,
    ExposureDimension,
    ExposureFilter,
    ImpactAnswer,
    ImpactClassification,
    ImpactEvidence,
    ImpactGap,
    ImpactState,
    ImpactVerdict,
    SuggestedProduct,
    Version,
)
from traust_core.v1.models.identity import IdentitySource, Principal
from traust_core.v1.models.operations import MAX_ORDER_QUERY_IDS, AssetName, OrderRequest
from traust_core.v1.models.vocabulary import (
    ActorKind,
    Ecosystem,
    ImpactGovulncheck,
    ImpactTier,
    SourceType,
)
from traust_core.v1.providers.analysis import StepResult
from traust_core.v1.providers.base import Acquisition, ProviderRegistry, Readiness, Result
from traust_core.v1.providers.clock import FixedClock
from traust_core.v1.providers.feeds import FeedProvider
from traust_core.v1.providers.product_definitions import ProductDefinitionsCache
from traust_core.v1.providers.tools import ToolRequest
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.repositories.objects import InMemoryObjectStore
from traust_core.v1.services.artifact_publishing import ArtifactPublisher, PublishSpec, PublishSpecs
from traust_core.v1.services.exposure import ExposureService, StoredPackages
from traust_core.v1.services.findings import FindingIntake, IdentityPolicy, TaxonomyPolicy
from traust_core.v1.services.operations import OpsService
from traust_core.v1.services.portfolio import Inventory, PortfolioPolicy, PortfolioService

__all__ = ["engine"]

CVE = AdvisoryIdentifier("CVE-2026-0001")
LODASH = AdvisoryRecord(
    identifier=CVE,
    source="osv",
    affected=(
        AffectedPackage(
            ecosystem=Ecosystem.NPM,
            name="lodash",
            spans=(AffectedSpan(introduced=Version("0"), fixed=Version("4.17.21")),),
        ),
    ),
)
NOTHING = AdvisoryRecord(
    identifier=AdvisoryIdentifier("CVE-2026-0002"),
    source="osv",
    unmodeled_ecosystems=("alpm",),
)
AFFECTED = json.dumps(
    {"bomFormat": "CycloneDX", "components": [{"purl": "pkg:npm/lodash@4.17.20"}]}
).encode()
FIXED = json.dumps(
    {"bomFormat": "CycloneDX", "components": [{"purl": "pkg:npm/lodash@4.17.21"}]}
).encode()
OTHER_NPM = json.dumps(
    {"bomFormat": "CycloneDX", "components": [{"purl": "pkg:npm/left-pad@1.3.0"}]}
).encode()
GO = json.dumps(
    {"bomFormat": "CycloneDX", "components": [{"purl": "pkg:golang/grpc@1.56.2"}]}
).encode()


def provenance() -> Provenance:
    return Provenance(
        run_id=uuid4(), source=SourceType("impact_report"), occurred_at=datetime.now(UTC)
    )


class Tool:
    """The SBOM tool, saying whatever the test last loaded."""

    name = "syft"

    def __init__(self) -> None:
        self.raw = AFFECTED

    def check(self) -> Readiness:
        return Readiness(ready=True, detail="")

    def acquire(self, request: ToolRequest) -> Result[bytes]:
        return Result(self.raw, Acquisition(provider="syft", acquired_at=AT, version="1.51.1"))


OPERATOR = Principal(
    identity="operator@example.com",
    kind=ActorKind("human"),
    display="operator",
    verified_by=IdentitySource.OIDC,
)


def exposure(
    engine: Engine,
    tool: Tool,
    objects: InMemoryObjectStore,
    *records: AdvisoryRecord,
    ops: OpsService | None = None,
    findings: bool = False,
    product_definitions: ProductDefinitionsCache | None = None,
    analyzers: tuple[object, ...] = (),
) -> ExposureService:
    uow = SqlTraustUnitOfWork(engine)
    return ExposureService(
        uow,
        FindingIntake(uow, IdentityPolicy(), TaxonomyPolicy(), packages=StoredPackages()),
        feeds=ProviderRegistry[FeedProvider]("feed"),
        objects=objects,
        advisories=Lookup(*(records or (LODASH,))),  # type: ignore[arg-type]
        portfolio=PortfolioService(uow, PortfolioPolicy(), product_definitions=product_definitions),
        sbom_tool=tool,  # type: ignore[arg-type]
        clock=None,
        ops=ops,
        findings=finding_service(engine) if findings else None,
        analyzers=analyzers,  # type: ignore[arg-type]
    )


def filled(
    engine: Engine,
    tool: Tool,
    objects: InMemoryObjectStore,
    *records: AdvisoryRecord,
    ops_type: type[OpsService] = OpsService,
    **ops_kw: Any,
) -> ExposureService:
    uow = SqlTraustUnitOfWork(engine)
    ops = ops_type(
        uow,
        FixedClock(AT),
        # the run manifest publishes inside the order transaction: one unit of work
        ArtifactPublisher(PublishSpecs(PublishSpec(RunManifestArtifact)), objects, uow),
        inventory=Inventory(SqlTraustUnitOfWork(engine)),
        **ops_kw,
    )
    return exposure(engine, tool, objects, *records, ops=ops)


def checkout(root: Path, *, locked: bool) -> Path:
    (root / "ui").mkdir(parents=True)
    (root / "ui" / "package.json").write_text(json.dumps({"dependencies": {"lodash": "^4"}}))
    if locked:
        (root / "ui" / "package-lock.json").write_text('{"lockfileVersion": 3}')
    return root


def ingest(
    engine: Engine,
    tool: Tool,
    objects: InMemoryObjectStore,
    ref: UUID,
    raw: bytes,
    root: Path,
    *,
    locked: bool,
) -> None:
    tool.raw = raw
    exposure(engine, tool, objects).ingest_dependencies(ref, checkout(root, locked=locked))


def default_ref(uow: SqlTraustUnitOfWork, seed: Seed, **kw: object) -> UUID:
    ref = seed.repository_ref(is_default=True, **kw)  # type: ignore[arg-type]
    uow.commit()
    assert ref.id is not None
    return ref.id


def test_every_state_over_the_tracked_fleet(engine: Engine, tmp_path: Path) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        repo = seed.repository()
        affected = default_ref(uow, seed, repository=repo)
        seed.repository_ref(repo, name="dev", sha="b" * 40)  # an attached line, never scanned
        fixed = default_ref(uow, seed)
        not_imported = default_ref(uow, seed)
        unresolved = default_ref(uow, seed)
        outside = default_ref(uow, seed)
        default_ref(uow, seed)  # never scanned: no SBOM, its line never scanned either
        unknown = default_ref(uow, seed)
        stale_repo = seed.repository()
        scanned_head = default_ref(uow, seed, repository=stale_repo)
        apart()
        default_ref(uow, seed, repository=stale_repo, sha="b" * 40)  # the head moved past its scan
        shipped = seed.repository_ref(name="release-4.16")
        product = seed.product(slug="ocp")
        seed.component(seed.release(product), shipped)
        uow.commit()
        assert shipped.id is not None

    ingest(engine, tool, objects, affected, AFFECTED, tmp_path / "a", locked=True)
    ingest(engine, tool, objects, fixed, FIXED, tmp_path / "b", locked=True)
    ingest(engine, tool, objects, not_imported, OTHER_NPM, tmp_path / "c", locked=True)
    ingest(engine, tool, objects, unresolved, OTHER_NPM, tmp_path / "d", locked=False)
    ingest(engine, tool, objects, outside, GO, tmp_path / "e", locked=True)
    ingest(engine, tool, objects, scanned_head, OTHER_NPM, tmp_path / "f", locked=True)
    ingest(engine, tool, objects, shipped.id, GO, tmp_path / "g", locked=True)
    exposure(engine, tool, objects).ingest_sbom(OTHER_NPM, unknown)

    answer = exposure(engine, tool, objects).impact(CVE)
    assert answer.ecosystems == (Ecosystem.NPM,)
    assert answer.advisory_id is not None
    by_state = {row.state: row for row in answer.branches}
    assert set(by_state) == {
        ImpactState.LIKELY_AFFECTED,
        ImpactState.VERSION_NOT_IN_RANGE,
        ImpactState.NOT_IMPORTED,
        ImpactState.UNRESOLVED_MANIFEST,
    }
    assert by_state[ImpactState.LIKELY_AFFECTED].evidence == "manifest"  # no verdict recorded
    [dep] = by_state[ImpactState.LIKELY_AFFECTED].dependencies
    assert (dep.name, dep.version, dep.vulnerable) == ("lodash", Version("4.17.20"), True)
    assert by_state[ImpactState.UNRESOLVED_MANIFEST].reason == "ui/package.json"
    assert by_state[ImpactState.NOT_IMPORTED].product_slugs == ()
    assert by_state[ImpactState.LIKELY_AFFECTED].repository_ref_id == affected

    assert answer.counts == {
        ImpactState.LIKELY_AFFECTED: 1,
        ImpactState.VERSION_NOT_IN_RANGE: 1,
        ImpactState.NOT_IMPORTED: 1,
        ImpactState.UNRESOLVED_MANIFEST: 1,
        ImpactState.NOT_IN_ECOSYSTEM: 2,  # the go-scanned default head and the shipped commit
        ImpactState.NO_SBOM: 2,  # the unscanned default head and the never-scanned dev line
        ImpactState.STALE: 1,  # the moved default head: its line's SBOM is at the earlier commit
        ImpactState.COVERAGE_UNKNOWN: 1,  # the SBOM given as a document, no scan
    }
    assert answer.complete is False
    assert answer.fixable == 3  # every tracked head without an SBOM, its line notwithstanding
    assert answer.as_of is not None


def test_a_complete_answer_names_no_gaps(engine: Engine, tmp_path: Path) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        affected = default_ref(uow, seed)
        outside = default_ref(uow, seed)
        uow.commit()
    ingest(engine, tool, objects, affected, AFFECTED, tmp_path / "a", locked=True)
    ingest(engine, tool, objects, outside, GO, tmp_path / "b", locked=True)

    answer = exposure(engine, tool, objects).impact(CVE)
    assert answer.complete is True
    assert answer.fixable == 0
    assert answer.counts == {
        ImpactState.LIKELY_AFFECTED: 1,
        ImpactState.NOT_IN_ECOSYSTEM: 1,
    }


def test_products_shipping_each_row(engine: Engine, tmp_path: Path) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        head = seed.repository_ref(is_default=True)
        uow.commit()
        assert head.id is not None
        seed.component(seed.release(seed.product(slug="ocp")), head)
        uow.commit()
    ingest(engine, tool, objects, head.id, AFFECTED, tmp_path / "a", locked=True)

    answer = exposure(engine, tool, objects).impact(CVE)
    [row] = answer.branches
    assert row.state is ImpactState.LIKELY_AFFECTED
    assert row.product_slugs == ("ocp",)


def test_a_release_keeps_its_shipped_commit_after_its_line_moves(
    engine: Engine, tmp_path: Path
) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        repo = seed.repository()
        shipped = seed.repository_ref(repo, name="release-4.16", sha="a" * 40)
        uow.commit()
        seed.component(seed.release(seed.product(slug="ocp")), shipped)
        uow.commit()
        apart()
        moved = seed.repository_ref(repo, name="release-4.16", sha="b" * 40)
        uow.commit()
    assert repo.id is not None and shipped.id is not None and moved.id is not None
    ingest(engine, tool, objects, moved.id, AFFECTED, tmp_path / "m", locked=True)

    answer = exposure(engine, tool, objects).impact(CVE)
    [group] = answer.repositories
    by_ref = {row.repository_ref_id: row for row in group.branches}
    assert by_ref[shipped.id].product_slugs == ("ocp",)
    # never scanned, and not a head its line moved past: a gap to fill, not a stale scan
    assert by_ref[shipped.id].state is ImpactState.NO_SBOM
    assert by_ref[moved.id].product_slugs == ()
    assert answer.fixable == 1
    [product] = answer.products
    [release] = product.releases
    assert release.repository_ids == (repo.id,)
    assert answer.unassigned.repository_ids == ()


def test_an_unknown_advisory_raises_and_a_uuid_answers(engine: Engine, tmp_path: Path) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    service = exposure(engine, tool, objects)
    with pytest.raises(NotFoundError):
        service.impact(AdvisoryIdentifier("CVE-0000-0000"))
    answer = service.impact(CVE)
    assert answer.advisory_id is not None
    assert service.impact(answer.advisory_id).identifier == CVE


def test_an_advisory_naming_nothing_modelled_answers_empty(engine: Engine) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    answer = exposure(engine, tool, objects, NOTHING).impact(NOTHING.identifier)
    assert answer.ecosystems == ()
    assert answer.unmodeled_ecosystems == ("alpm",)
    assert answer.branches == ()
    assert answer.counts == {}
    assert answer.complete is True


def test_no_tracked_refs_answer_empty(engine: Engine) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    answer = exposure(engine, tool, objects).impact(CVE)
    assert answer.branches == ()
    assert answer.counts == {}
    assert answer.complete is True


def test_a_repository_scoped_read_answers_only_those_repositories(
    engine: Engine, tmp_path: Path
) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        mine = seed.repository()
        yours = seed.repository()
        mine_ref = default_ref(uow, seed, repository=mine)
        default_ref(uow, seed, repository=yours)
        uow.commit()
        assert mine.id is not None

    ingest(engine, tool, objects, mine_ref, AFFECTED, tmp_path / "a", locked=True)

    answer = exposure(engine, tool, objects).impact(CVE, repository_ids=[mine.id])
    assert [g.repository_id for g in answer.repositories] == [mine.id]
    assert [b.branch for b in answer.branches] == ["main"]
    # counts recount the slice: the other repo's gap is not the caller's to learn
    assert answer.counts == {ImpactState.LIKELY_AFFECTED: 1}


def test_a_fixed_version_behind_an_unresolved_manifest_is_not_proven(
    engine: Engine, tmp_path: Path
) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        fixed = default_ref(uow, seed)
        uow.commit()
    # The SBOM holds the fixed version, but the manifest that could hold another is unresolved
    ingest(engine, tool, objects, fixed, FIXED, tmp_path / "a", locked=False)

    answer = exposure(engine, tool, objects).impact(CVE)
    by_state = {row.state: row for row in answer.branches}
    row = by_state[ImpactState.UNRESOLVED_MANIFEST]
    assert row.reason == "ui/package.json"
    [dep] = row.dependencies  # what the SBOM does say is kept as evidence
    assert (dep.name, dep.version, dep.vulnerable) == ("lodash", Version("4.17.21"), False)
    assert answer.complete is False


def test_an_unresolved_manifest_is_the_repositorys_gap(engine: Engine, tmp_path: Path) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        unlocked = default_ref(uow, Seed(uow))
    ingest(engine, tool, objects, unlocked, OTHER_NPM, tmp_path / "a", locked=False)

    answer = exposure(engine, tool, objects).impact(CVE)
    [group] = answer.repositories
    [row] = group.branches
    assert (row.state, row.gap) == (ImpactState.UNRESOLVED_MANIFEST, ImpactGap.REPOSITORY)
    assert answer.gaps == {ImpactGap.REPOSITORY: 1}


def test_an_advisory_stating_one_package_twice_keeps_every_span(
    engine: Engine, tmp_path: Path
) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    repeated = AdvisoryRecord(
        identifier=CVE,
        source="osv",
        affected=(
            AffectedPackage(
                ecosystem=Ecosystem.NPM,
                name="lodash",
                spans=(AffectedSpan(introduced=Version("0"), fixed=Version("4.17.21")),),
            ),
            AffectedPackage(  # the same package again, a different span
                ecosystem=Ecosystem.NPM,
                name="lodash",
                spans=(AffectedSpan(introduced=Version("4.18.0"), fixed=Version("4.19.0")),),
            ),
        ),
    )
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        head = default_ref(uow, seed)
    # 4.18.5 is inside the second statement's span: affected, not fixed
    raw = json.dumps(
        {"bomFormat": "CycloneDX", "components": [{"purl": "pkg:npm/lodash@4.18.5"}]}
    ).encode()
    ingest(engine, tool, objects, head, raw, tmp_path / "a", locked=True)
    answer = exposure(engine, tool, objects, repeated).impact(CVE)
    [row] = answer.branches
    assert row.state is ImpactState.LIKELY_AFFECTED


@pytest.mark.parametrize(
    ("stated", "graded"),
    [(None, None), (DependencyEvidenceLevel.SYMBOL, "symbol")],
    ids=["no stated level: ungraded", "stated symbol level"],
)
def test_a_verdict_recorded_at_the_head_upgrades_the_row(
    engine: Engine, tmp_path: Path, stated: DependencyEvidenceLevel | None, graded: str | None
) -> None:
    # A reachability verdict's grade is the document's own; none is guessed (CVSS plan D8a).
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        head = default_ref(uow, seed)
        uow.commit()
    ingest(engine, tool, objects, head, AFFECTED, tmp_path / "a", locked=True)

    service = exposure(engine, tool, objects, findings=True)
    answer = service.impact(CVE)
    assert answer.branches[0].state is ImpactState.LIKELY_AFFECTED  # the range match alone

    [prepared] = service.prepare(answer.advisory_id, head)  # type: ignore[arg-type]
    doc = prepared.model_copy(
        update={
            "evidence": prepared.evidence.model_copy(
                update={
                    "govulncheck": ImpactGovulncheck.SYMBOL_REACHABLE,
                    "evidence_level": stated,
                }
            )
        }
    ).document("4.17.20")
    service.record(head, doc, provenance())

    [row] = service.impact(CVE).branches
    assert row.state is ImpactState.AFFECTED  # reachability recorded at this exact ref
    assert row.evidence == graded


def test_a_recorded_not_observed_demotes_and_another_refs_record_does_not(
    engine: Engine, tmp_path: Path
) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        head, other = default_ref(uow, seed), default_ref(uow, seed)
        uow.commit()
    ingest(engine, tool, objects, head, AFFECTED, tmp_path / "a", locked=True)
    ingest(engine, tool, objects, other, AFFECTED, tmp_path / "b", locked=True)

    service = exposure(engine, tool, objects, findings=True)
    answer = service.impact(CVE)
    [prepared] = service.prepare(answer.advisory_id, head)  # type: ignore[arg-type]
    doc = prepared.model_copy(
        update={
            "evidence": prepared.evidence.model_copy(
                update={"govulncheck": ImpactGovulncheck.PACKAGE_IMPORTED_NOT_OBSERVED}
            )
        }
    ).document("4.17.20")
    service.record(head, doc, provenance())

    by_ref = {row.repository_ref_id: row for row in service.impact(CVE).branches}
    assert by_ref[head].state is ImpactState.NOT_OBSERVED  # govulncheck demoted it
    assert by_ref[other].state is ImpactState.LIKELY_AFFECTED  # no record at that ref


def test_a_carrier_through_a_base_image_is_held_never_not_imported(
    engine: Engine, tmp_path: Path
) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        head = default_ref(uow, seed)
        carrier_sbom = seed.sbom()
        seed.dependency(
            sbom=carrier_sbom,
            package=seed.package(ecosystem="npm", name="lodash"),
            version="4.17.20",
        )
        assert head is not None
        seed.image(digest="sha256:image-1", sbom_id=carrier_sbom.id, repository_ref_id=head)
        uow.commit()
    ingest(engine, tool, objects, head, OTHER_NPM, tmp_path / "a", locked=True)

    answer = exposure(engine, tool, objects).impact(CVE)
    [row] = answer.branches
    assert row.state is ImpactState.LIKELY_AFFECTED  # the image's hold, not a verdict
    [dep] = row.dependencies
    assert (dep.version, dep.via) == (Version("4.17.20"), DependencyVia.TRANSITIVE)


def test_an_unprotected_ecosystem_never_asserts_absence(engine: Engine, tmp_path: Path) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    # maven: still without a coverage rule (go was this example until go.mod gained one)
    maven_advisory = AdvisoryRecord(
        identifier=CVE,
        source="osv",
        affected=(
            AffectedPackage(
                ecosystem=Ecosystem.MAVEN,
                name="com.example:vulnerable",
                spans=(AffectedSpan(introduced=Version("0"), fixed=Version("2.0")),),
            ),
        ),
    )
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        head = default_ref(uow, seed)
        uow.commit()
    raw = json.dumps(
        {"bomFormat": "CycloneDX", "components": [{"purl": "pkg:maven/com.example/other@1.0"}]}
    ).encode()
    ingest(engine, tool, objects, head, raw, tmp_path / "a", locked=True)

    answer = exposure(engine, tool, objects, maven_advisory).impact(CVE)
    [row] = answer.branches
    assert row.state is ImpactState.UNDETERMINED  # syft's silence proves nothing for maven
    assert "no manifest coverage rule" in row.reason
    assert any("absence is unproven" in c for c in answer.caveats)


TWO = AdvisoryRecord(
    identifier=CVE,
    source="osv",
    affected=(
        LODASH.affected[0],
        AffectedPackage(
            ecosystem=Ecosystem.NPM,
            name="minimist",
            spans=(AffectedSpan(introduced=Version("0"), fixed=Version("1.2.6")),),
        ),
    ),
)
BOTH_IN_RANGE = json.dumps(
    {
        "bomFormat": "CycloneDX",
        "components": [{"purl": "pkg:npm/lodash@4.17.20"}, {"purl": "pkg:npm/minimist@1.2.5"}],
    }
).encode()


def _record(service: ExposureService, head: UUID, name: str, verdict: ImpactGovulncheck) -> None:
    answer = service.impact(CVE)
    for prepared in service.prepare(answer.advisory_id, head):  # type: ignore[arg-type]
        if prepared.package.name != name:
            continue
        doc = prepared.model_copy(
            update={"evidence": prepared.evidence.model_copy(update={"govulncheck": verdict})}
        ).document("4.17.20")
        service.record(head, doc, provenance())


def test_one_packages_verdict_never_clears_another_held_on_the_ref(
    engine: Engine, tmp_path: Path
) -> None:
    # D7: lodash's recorded not_observed speaks for lodash@4.17.20 only; minimist@1.2.5 is
    # held in range with no verdict, so the row stays at the manifest's likely_affected
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        head = default_ref(uow, Seed(uow))
    ingest(engine, tool, objects, head, BOTH_IN_RANGE, tmp_path / "a", locked=True)
    service = exposure(engine, tool, objects, TWO, findings=True)
    _record(service, head, "lodash", ImpactGovulncheck.PACKAGE_IMPORTED_NOT_OBSERVED)
    [row] = service.impact(CVE).branches
    assert row.state is ImpactState.LIKELY_AFFECTED
    assert {d.name for d in row.dependencies} == {"lodash", "minimist"}


def test_a_rescan_holding_another_in_range_version_drops_the_old_verdict(
    engine: Engine, tmp_path: Path
) -> None:
    # the not_observed verdict analysed 4.17.20; the ref now holds 4.17.15 (still in range)
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        head = default_ref(uow, Seed(uow))
    ingest(engine, tool, objects, head, AFFECTED, tmp_path / "a", locked=True)
    service = exposure(engine, tool, objects, findings=True)
    _record(service, head, "lodash", ImpactGovulncheck.PACKAGE_IMPORTED_NOT_OBSERVED)
    assert service.impact(CVE).branches[0].state is ImpactState.NOT_OBSERVED
    rescanned = json.dumps(
        {"bomFormat": "CycloneDX", "components": [{"purl": "pkg:npm/lodash@4.17.15"}]}
    ).encode()
    ingest(engine, tool, objects, head, rescanned, tmp_path / "b", locked=True)
    [row] = service.impact(CVE).branches
    assert row.state is ImpactState.LIKELY_AFFECTED  # never the stale verdict's not_observed


def test_a_fixed_pin_in_one_ecosystem_never_proves_an_uncovered_other_absent(
    engine: Engine, tmp_path: Path
) -> None:
    # npm-and-Maven advisory: the fixed npm pin is safe, but Maven has no manifest coverage
    # rule, so the ref's missing Maven package proves nothing and the answer is incomplete
    # (go was this example until go.mod gained a coverage rule)
    mixed = AdvisoryRecord(
        identifier=CVE,
        source="osv",
        affected=(
            LODASH.affected[0],
            AffectedPackage(
                ecosystem=Ecosystem.MAVEN,
                name="org.example:lib",
                spans=(AffectedSpan(introduced=Version("0"), fixed=Version("1.58.3")),),
            ),
        ),
    )
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        head = default_ref(uow, Seed(uow))
    ingest(engine, tool, objects, head, FIXED, tmp_path / "a", locked=True)
    answer = exposure(engine, tool, objects, mixed).impact(CVE)
    [row] = answer.branches
    assert row.state is ImpactState.UNDETERMINED and "maven" in (row.reason or "")
    assert [d.version for d in row.dependencies] == [Version("4.17.21")]
    assert answer.complete is False


PYPI = AdvisoryRecord(
    identifier=CVE,
    source="osv",
    affected=(
        AffectedPackage(
            ecosystem=Ecosystem.PYPI,
            name="requests",
            spans=(AffectedSpan(introduced=Version("0"), fixed=Version("2.32.0")),),
        ),
    ),
)
NO_REQUESTS = json.dumps(
    {"bomFormat": "CycloneDX", "components": [{"purl": "pkg:pypi/idna@3.7"}]}
).encode()


def test_a_dependency_declared_only_in_setup_py_is_never_absent(
    engine: Engine, tmp_path: Path
) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        head = default_ref(uow, Seed(uow))
    root = tmp_path / "a"
    (root / "py").mkdir(parents=True)
    (root / "py" / "setup.py").write_text(
        "from setuptools import setup\nsetup(name='x', install_requires=['requests>=2'])\n"
    )
    tool.raw = NO_REQUESTS
    exposure(engine, tool, objects).ingest_dependencies(head, root)
    answer = exposure(engine, tool, objects, PYPI).impact(CVE)
    assert ImpactState.NOT_IMPORTED not in answer.counts
    assert ImpactState.NOT_IN_ECOSYSTEM not in answer.counts
    [row] = answer.branches
    assert (row.state, row.reason) == (ImpactState.UNRESOLVED_MANIFEST, "py/setup.py")


def test_a_scan_from_a_probe_without_the_ecosystems_rules_is_coverage_unknown(
    engine: Engine, tmp_path: Path
) -> None:
    # a version-2 probe never checked setup.py / setup.cfg: PyPI is only partly covered there,
    # so a missing package reads coverage_unknown until a current probe rescans
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        head = default_ref(uow, Seed(uow))
    service = exposure(engine, tool, objects, PYPI)
    sbom = service.ingest_sbom(NO_REQUESTS, head)
    with SqlTraustUnitOfWork(engine) as uow:
        ref = uow.repository_refs.get(head)
        old = Seed(uow).assessment(
            ref,
            kind=AssessmentKind.MANIFEST_SBOM,
            assessor="traust-manifest-coverage",
            assessor_version="2",
        )
        document = ManifestCoverageArtifact.from_document(
            {
                "artifact": "manifest-coverage",
                "tool": {"name": "syft", "version": "1.51.1"},
                "assessment_id": str(old.id),
                "sbom_id": str(sbom.id),
                "unresolved": {},
            }
        )
        service._attach_document(uow, old, document)
        uow.repository_refs.update(ref.model_copy(update={"manifest_sbom_assessment_id": old.id}))
        uow.commit()
    answer = service.impact(CVE)
    assert answer.counts == {ImpactState.COVERAGE_UNKNOWN: 1}
    assert answer.complete is False


def test_the_repository_rollup_groups_branches_and_ranks_the_status(
    engine: Engine, tmp_path: Path
) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        repo = seed.repository()
        affected = default_ref(uow, seed, repository=repo)
        seed.repository_ref(repo, name="dev", sha="b" * 40)  # an attached line, never scanned
        uow.commit()

    ingest(engine, tool, objects, affected, AFFECTED, tmp_path / "a", locked=True)

    answer = exposure(engine, tool, objects).impact(CVE)
    [group] = answer.repositories
    assert group.repository_id == repo.id
    assert group.url == repo.url
    assert group.branch_count == 2
    assert group.affected_count == 1
    # a judged-dangerous branch outranks the never-scanned gap
    assert group.status is ImpactState.LIKELY_AFFECTED
    assert {b.branch for b in group.branches} == {"main", "dev"}
    assert all(b.repository_url == repo.url for b in group.branches)
    # every answer carries every rollup; no products modeled means the repo rides unassigned
    assert answer.products == ()
    assert answer.unassigned is not None
    assert answer.unassigned.repository_ids == (repo.id,)


def test_a_gap_outranks_a_proven_safe_branch_in_a_group(engine: Engine, tmp_path: Path) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        repo = seed.repository()
        fixed = default_ref(uow, seed, repository=repo)
        seed.repository_ref(repo, name="dev", sha="b" * 40)  # never scanned: a gap
        uow.commit()

    ingest(engine, tool, objects, fixed, FIXED, tmp_path / "a", locked=True)

    [group] = exposure(engine, tool, objects).impact(CVE).repositories
    # unknown is never read as safe: the gap is the repository's worst state
    assert group.status is ImpactState.NO_SBOM


def test_the_product_rollup_references_repos_by_id_and_lanes_the_unassigned(
    engine: Engine, tmp_path: Path
) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        shipped = seed.repository_ref(name="release-4.16")
        product = seed.product(slug="ocp")
        release = seed.release(product, version="4.16.0")
        seed.component(release, shipped)
        own = seed.repository_ref(is_default=True)  # no release ships this one
        uow.commit()
        assert shipped.id is not None
        assert own.id is not None

    ingest(engine, tool, objects, shipped.id, AFFECTED, tmp_path / "a", locked=True)
    ingest(engine, tool, objects, own.id, AFFECTED, tmp_path / "b", locked=True)

    answer = exposure(engine, tool, objects).impact(CVE)
    canonical = {g.repository_id: g for g in answer.repositories}
    [group] = answer.products
    assert (group.slug, group.name) == ("ocp", product.name)
    assert group.status is ImpactState.LIKELY_AFFECTED
    assert group.branch_count == 1
    assert group.affected_count == 1
    [by_release] = group.releases
    assert by_release.version == "4.16.0"
    assert by_release.status is ImpactState.LIKELY_AFFECTED
    assert by_release.branch_count == 1
    assert by_release.repository_ids == (shipped.repository_id,)
    [membership] = canonical[shipped.repository_id].products
    assert (membership.slug, membership.version) == ("ocp", "4.16.0")
    assert answer.unassigned is not None
    assert answer.unassigned.repository_ids == (own.repository_id,)
    # membership overlaps by design; the answer's counts stay per-ref
    assert answer.counts[ImpactState.LIKELY_AFFECTED] == 2


def test_releases_order_newest_first_and_the_answer_carries_aliases(
    engine: Engine, tmp_path: Path
) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        ref = seed.repository_ref(name="main")
        product = seed.product(slug="ocp")
        for version in ("4.9.0", "4.10.0", "4.16.0"):
            seed.component(seed.release(product, version=version), ref)
        uow.commit()
        assert ref.id is not None

    ingest(engine, tool, objects, ref.id, AFFECTED, tmp_path / "a", locked=True)

    aliased = AdvisoryRecord(
        identifier=CVE,
        source="osv",
        aliases=(AdvisoryIdentifier("GHSA-2026-0001"),),
        affected=LODASH.affected,
    )
    answer = exposure(engine, tool, objects, aliased).impact(CVE)
    assert answer.aliases == (AdvisoryIdentifier("GHSA-2026-0001"),)
    [group] = answer.products
    # 4.10.0 after 4.9.0: numeric order, not lexicographic
    assert [r.version for r in group.releases] == ["4.16.0", "4.10.0", "4.9.0"]


def test_release_rows_carry_their_release_id(engine: Engine, tmp_path: Path) -> None:
    # the answer's release rows name their id (also their ordering tiebreak): a client
    # never resolves a version back to one
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        ref = seed.repository_ref(name="main")
        product = seed.product(slug="ocp")
        old_release = seed.release(product, version="4.9.0")
        new_release = seed.release(product, version="4.16.0")
        seed.component(old_release, ref)
        seed.component(new_release, ref)
        uow.commit()
        assert ref.id is not None

    ingest(engine, tool, objects, ref.id, AFFECTED, tmp_path / "a", locked=True)

    [group] = exposure(engine, tool, objects).impact(CVE).products
    assert [(r.release_id, r.version) for r in group.releases] == [
        (new_release.id, "4.16.0"),
        (old_release.id, "4.9.0"),
    ]


GRPC = AdvisoryRecord(
    identifier=AdvisoryIdentifier("CVE-2026-0003"),
    source="osv",
    affected=(
        AffectedPackage(
            ecosystem=Ecosystem.GO,
            name="google.golang.org/grpc",
            spans=(AffectedSpan(introduced=Version("0"), fixed=Version("1.58.3")),),
        ),
    ),
)

X_NET = AdvisoryRecord(
    identifier=AdvisoryIdentifier("CVE-2026-0005"),
    source="osv",
    affected=(
        AffectedPackage(
            ecosystem=Ecosystem.GO,
            name="golang.org/x/net",
            spans=(AffectedSpan(introduced=Version("0"), fixed=Version("0.30.0")),),
        ),
    ),
)

BURNTSUSHI = AdvisoryRecord(
    identifier=AdvisoryIdentifier("CVE-2026-0006"),
    source="osv",
    affected=(
        AffectedPackage(
            ecosystem=Ecosystem.GO,
            name="github.com/BurntSushi/toml",
            spans=(AffectedSpan(introduced=Version("0"), fixed=Version("1.3.0")),),
        ),
    ),
)


LIB = AdvisoryRecord(
    identifier=AdvisoryIdentifier("CVE-2026-0004"),
    source="osv",
    affected=(
        AffectedPackage(
            ecosystem=Ecosystem.MAVEN,
            name="org.example:lib",
            spans=(AffectedSpan(introduced=Version("0"), fixed=Version("2.0")),),
        ),
    ),
)


class Analyzer:
    """An analysis step claiming Go, ready or not as the test says, reporting `found`."""

    name = "govulncheck"
    tier = ImpactTier.GOVULNCHECK
    ecosystems = frozenset({Ecosystem.GO})
    level = DependencyEvidenceLevel.SYMBOL
    cost = 1

    def __init__(self, found: ImpactEvidence | None = None, *, available: bool = True) -> None:
        self.found, self.available = found, available

    def ready(self) -> Readiness:
        return Readiness(ready=self.available, detail="" if self.available else "not on PATH")

    def run(self, request, symbols: tuple[str, ...]) -> StepResult:
        if self.found is None:
            return StepResult(ImpactEvidence(), None, decided=False, note="nothing observed")
        return StepResult(
            self.found,
            self.found.observed_level(),
            decided=self.found.govulncheck is not None,
            note=self.found.notes,
        )


def test_a_gap_names_what_closes_it_and_keeps_its_reason(engine: Engine, tmp_path: Path) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        scanned = default_ref(uow, seed)
        unscanned = default_ref(uow, seed)
    ingest(engine, tool, objects, scanned, OTHER_NPM, tmp_path / "a", locked=True)

    answer = exposure(engine, tool, objects, LIB).impact(LIB.identifier)
    rows = {b.repository_ref_id: b for g in answer.repositories for b in g.branches}
    # Maven has no manifest coverage rule: the scanned ref's silence is the tooling's gap, and
    # the gap-only row still says why (the reason used to be dropped)
    assert rows[scanned].state is ImpactState.UNDETERMINED
    assert rows[scanned].gap is ImpactGap.TOOL
    assert (rows[scanned].reason or "").startswith("absence unproven") and "maven" in (
        rows[scanned].reason or ""
    )
    assert rows[unscanned].state is ImpactState.NO_SBOM
    assert rows[unscanned].gap is ImpactGap.SCAN
    assert answer.gaps == {ImpactGap.TOOL: 1, ImpactGap.SCAN: 1}
    assert answer.verdict is ImpactVerdict.UNDER_INVESTIGATION  # a scan can still close one


def test_the_verdict_never_reads_not_affected_while_a_gap_stands(
    engine: Engine, tmp_path: Path
) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        fixed = default_ref(uow, seed)
        uncovered = default_ref(uow, seed)
    ingest(engine, tool, objects, fixed, FIXED, tmp_path / "a", locked=True)
    assert exposure(engine, tool, objects).impact(CVE).verdict is ImpactVerdict.UNDER_INVESTIGATION

    ingest(engine, tool, objects, uncovered, OTHER_NPM, tmp_path / "b", locked=True)
    assert exposure(engine, tool, objects).impact(CVE).verdict is ImpactVerdict.NOT_AFFECTED
    # only gaps no order closes left (Maven has no coverage rule): partial, never not affected
    assert exposure(engine, tool, objects, LIB).impact(LIB.identifier).verdict is (
        ImpactVerdict.PARTIAL
    )


def test_a_vulnerable_pin_makes_the_verdict_affected_whatever_gaps_remain(
    engine: Engine, tmp_path: Path
) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        affected = default_ref(uow, seed)
        default_ref(uow, seed)  # never scanned
    ingest(engine, tool, objects, affected, AFFECTED, tmp_path / "a", locked=True)
    answer = exposure(engine, tool, objects).impact(CVE)
    assert answer.verdict is ImpactVerdict.AFFECTED
    assert answer.gaps == {ImpactGap.SCAN: 1}


def test_nothing_tracked_is_under_investigation(engine: Engine) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    assert exposure(engine, tool, objects).impact(CVE).verdict is (
        ImpactVerdict.UNDER_INVESTIGATION
    )


def test_an_empty_scope_is_never_complete_nor_not_affected(engine: Engine) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        default_ref(uow, Seed(uow))
    service = filled(engine, tool, objects)
    # empty, or naming only repositories nothing tracks: the same answer
    for scope in ([], [uuid4()]):
        answer = service.impact(CVE, repository_ids=scope)
        assert answer.repositories == () and answer.counts == {}
        assert answer.complete is False
        assert answer.verdict is ImpactVerdict.UNDER_INVESTIGATION
        assert any("no repositories in scope" in c for c in answer.caveats)
        assert answer.manual_investigations is None  # the fleet-wide count is not the scope's


def test_an_unassigned_upstream_rides_its_own_lane_and_the_fork_names_it(
    engine: Engine, tmp_path: Path
) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        upstream = seed.repository()
        fork = seed.repository(upstream_id=upstream.id)
        loose = seed.repository()
        for repo in (upstream, fork, loose):
            seed.repository_ref(repo, is_default=True)
        uow.commit()
        seed.component(
            seed.release(seed.product(slug="ocp")), seed.repository_ref(fork, name="release-4.16")
        )
        uow.commit()
    answer = exposure(engine, tool, objects).impact(CVE)
    assert answer.unassigned is not None
    assert answer.unassigned.upstream_ids == (upstream.id,)
    assert answer.unassigned.repository_ids == (loose.id,)
    by_repo = {g.repository_id: g for g in answer.repositories}
    assert by_repo[fork.id].upstream_id == upstream.id  # type: ignore[index]
    assert by_repo[upstream.id].upstream_id is None  # type: ignore[index]


def test_a_release_pinned_to_a_default_line_says_so(engine: Engine) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        head = seed.repository_ref(is_default=True)
        branch = seed.repository_ref(name="release-4.16")
        uow.commit()
        product = seed.product(slug="ocp")
        seed.component(seed.release(product, version="4.15.0"), head)
        seed.component(seed.release(product, version="4.16.0"), branch)
        uow.commit()
    [product_group] = exposure(engine, tool, objects).impact(CVE).products
    pins = {r.version: r.pins_default_branch for r in product_group.releases}
    assert pins == {"4.16.0": False, "4.15.0": True}


def test_the_answer_names_the_tools_claiming_its_ecosystems_never_server_readiness(
    engine: Engine, tmp_path: Path
) -> None:
    # the tools run on the workers: an unready binary in the serving process says nothing
    # about what analysed a branch (its evidence grade does), so the answer never asks
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        default_ref(uow, Seed(uow))

    def read(record: AdvisoryRecord) -> ImpactAnswer:
        uow = SqlTraustUnitOfWork(engine)
        service = ExposureService(
            uow,
            FindingIntake(uow, IdentityPolicy(), TaxonomyPolicy()),
            feeds=ProviderRegistry[FeedProvider]("feed"),
            objects=objects,
            advisories=Lookup(record),  # type: ignore[arg-type]
            portfolio=PortfolioService(uow, PortfolioPolicy()),
            sbom_tool=tool,  # type: ignore[arg-type]
            clock=None,
            analyzers=(Analyzer(available=False),),  # type: ignore[arg-type]
        )
        return service.impact(record.identifier)

    go = read(GRPC)
    [status] = go.analyzers
    assert (status.name, status.ecosystems) == ("govulncheck", (Ecosystem.GO,))
    assert not any("no analysis tool" in c for c in go.caveats)  # unready here, claimed
    maven = read(LIB)  # no analyzer claims maven
    assert maven.analyzers == ()
    assert any("no analysis tool covers maven" in c for c in maven.caveats)


def go_checkout(root: Path, go_mod: str | None) -> Path:
    root.mkdir(parents=True)
    (root / "package.json").write_text("{}")
    if go_mod is not None:
        (root / "go.mod").write_text(go_mod)
    return root


def test_go_absence_is_proven_by_a_complete_go_mod_or_none_at_all(
    engine: Engine, tmp_path: Path
) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        no_go, modern, old = default_ref(uow, seed), default_ref(uow, seed), default_ref(uow, seed)
    service = exposure(engine, tool, objects, GRPC)
    tool.raw = OTHER_NPM
    service.ingest_dependencies(no_go, go_checkout(tmp_path / "a", None))
    tool.raw = json.dumps(
        {"bomFormat": "CycloneDX", "components": [{"purl": "pkg:golang/example.com/y@v1.0.0"}]}
    ).encode()
    service.ingest_dependencies(
        modern, go_checkout(tmp_path / "b", "module x\n\ngo 1.21\n\nrequire example.com/y v1.0.0\n")
    )
    service.ingest_dependencies(
        old, go_checkout(tmp_path / "c", "module x\n\ngo 1.16\n\nrequire example.com/y v1.0.0\n")
    )
    answer = exposure(engine, tool, objects, GRPC).impact(GRPC.identifier)
    rows = {b.repository_ref_id: b for g in answer.repositories for b in g.branches}
    assert rows[no_go].state is ImpactState.NOT_IN_ECOSYSTEM  # no go.mod: go isn't used
    assert rows[modern].state is ImpactState.NOT_IMPORTED  # go 1.17+: the graph is all listed
    # before go 1.17 go.mod lists direct requirements only: the repository's gap, not ours
    assert (rows[old].state, rows[old].gap) == (
        ImpactState.UNRESOLVED_MANIFEST,
        ImpactGap.REPOSITORY,
    )
    assert not any("absence is unproven" in c for c in answer.caveats)


def test_a_module_replaced_by_a_fork_reads_on_its_declared_pin(
    engine: Engine, tmp_path: Path
) -> None:
    """A go.mod replace to another module hides the declared module from the scan (syft follows
    the replace; seen live: openshift/kubernetes release-4.19 read not_imported for
    golang.org/x/net advisories while master read likely_affected on the declared module): the
    held declared pin reads in range where the replacement does not match the advisory."""
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        head = default_ref(uow, Seed(uow))
    tool.raw = json.dumps(
        {
            "bomFormat": "CycloneDX",
            "components": [{"purl": "pkg:golang/github.com/example/forked-net@v0.35.0-sec.4"}],
        }
    ).encode()
    exposure(engine, tool, objects, X_NET).ingest_dependencies(
        head,
        go_checkout(
            tmp_path / "a",
            "module github.com/example/widget\n\ngo 1.22\n\n"
            "require golang.org/x/net v0.29.0\n\n"
            "replace golang.org/x/net => github.com/example/forked-net v0.35.0-sec.4\n",
        ),
    )
    answer = exposure(engine, tool, objects, X_NET).impact(X_NET.identifier)
    [group] = answer.repositories
    [row] = group.branches
    assert row.state is ImpactState.LIKELY_AFFECTED
    [dep] = row.dependencies
    assert (dep.name, dep.version, dep.vulnerable, dep.via) == (
        "golang.org/x/net",
        Version("v0.29.0"),
        True,
        DependencyVia.DIRECT,
    )


def test_an_uppercase_module_path_reads_on_its_declared_pin(engine: Engine, tmp_path: Path) -> None:
    """The module proxy case-encodes module paths, so uppercase is legal
    (github.com/BurntSushi/toml): a grammar that drops it from both sides of the join would
    read the shipped pin absent — the exact false safe 6.1 kills."""
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        head = default_ref(uow, Seed(uow))
    tool.raw = json.dumps(
        {
            "bomFormat": "CycloneDX",
            "components": [{"purl": "pkg:golang/github.com/example/forked-toml@v1.2.3-RC2"}],
        }
    ).encode()
    exposure(engine, tool, objects, BURNTSUSHI).ingest_dependencies(
        head,
        go_checkout(
            tmp_path / "a",
            "module github.com/example/widget\n\ngo 1.22\n\n"
            "require github.com/BurntSushi/toml v1.2.3\n\n"
            "replace github.com/BurntSushi/toml => github.com/example/forked-toml v1.2.3-RC2\n",
        ),
    )
    answer = exposure(engine, tool, objects, BURNTSUSHI).impact(BURNTSUSHI.identifier)
    [group] = answer.repositories
    [row] = group.branches
    assert row.state is ImpactState.LIKELY_AFFECTED
    [dep] = row.dependencies
    assert (dep.name, dep.version, dep.vulnerable) == (
        "github.com/BurntSushi/toml",
        Version("v1.2.3"),
        True,
    )


def test_a_likely_affected_verdict_files_a_probable_finding(engine: Engine, tmp_path: Path) -> None:
    """Both positive tiers file a finding the summary can count without parsing a doc:
    affected is confirmed, the manifest-tier likely_affected is probable."""
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        head = default_ref(uow, Seed(uow))
    ingest(engine, tool, objects, head, AFFECTED, tmp_path / "a", locked=True)
    service = exposure(engine, tool, objects)
    answer = service.impact(CVE)
    [prepared] = service.prepare(answer.advisory_id, head)  # type: ignore[arg-type]
    recorded = service.record(head, prepared.document("4.17.20"), provenance())
    assert recorded.classification is ImpactClassification.LIKELY_AFFECTED

    with SqlTraustUnitOfWork(engine) as uow:
        [finding] = uow.findings.list_for_advisory(recorded.advisory_id)
    assert finding.advisory_match == AdvisoryMatch.PROBABLE


def test_a_degraded_run_names_its_gap_and_never_reads_clean(engine: Engine, tmp_path: Path) -> None:
    """etcd-io/etcd's govulncheck fails every pass (exit 4): the run used to raise, record
    nothing and leave the failure undiscoverable from the answer. The degraded analysis now
    records with its status, the row keeps the manifest's likely_affected ceiling with a
    reason naming the failure, and the head is never re-queued unchanged."""
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        head = default_ref(uow, Seed(uow))
    tool.raw = json.dumps(
        {
            "bomFormat": "CycloneDX",
            "components": [{"purl": "pkg:golang/google.golang.org/grpc@v1.56.2"}],
        }
    ).encode()
    root = go_checkout(tmp_path / "a", "module github.com/example/widget\n\ngo 1.22\n")
    degraded = Analyzer(
        ImpactEvidence(
            notes=(
                "govulncheck did not finish (exit 4); its output is not a scan result: "
                "Scanning the module: loading packages: unexpected exit status 1; "
                "reachability unobserved"
            )
        )
    )
    service = exposure(engine, tool, objects, GRPC, analyzers=(degraded,))
    service.ingest_dependencies(head, root)
    answer = service.impact(GRPC.identifier)
    [prepared] = service.prepare(answer.advisory_id, head, root)
    service.record(head, prepared.document("1"), provenance())

    [assessment] = service._log.list_of(AssessmentKind.IMPACT, [head])
    assert assessment.status == "degraded"
    [group] = service.impact(GRPC.identifier).repositories
    [row] = group.branches
    # the manifest's ceiling stands — never softened to undetermined, never clean — and the
    # reason names the reachability tier the answer rests without
    assert (row.state, row.evidence, row.gap) == (
        ImpactState.LIKELY_AFFECTED,
        DependencyEvidenceLevel.MANIFEST,
        None,
    )
    assert "did not finish (exit 4)" in (row.reason or "")
    with SqlTraustUnitOfWork(engine) as uow:
        ref = uow.repository_refs.get(head)
    assert service.evidence_due([ref.id])[head] == ()


def test_a_recorded_impact_assessment_names_the_advisory_it_examined(
    engine: Engine, tmp_path: Path
) -> None:
    """S3.1: the subject of the examination lands on the assessment row, so per-advisory
    reads query by column and never parse the corpus; a manifest scan's assessment names
    none (the store's gate keeps every other kind null)."""
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        head = default_ref(uow, Seed(uow))
    tool.raw = json.dumps(
        {
            "bomFormat": "CycloneDX",
            "components": [{"purl": "pkg:golang/google.golang.org/grpc@v1.56.2"}],
        }
    ).encode()
    root = go_checkout(tmp_path / "a", "module github.com/example/widget\n\ngo 1.22\n")
    service = exposure(engine, tool, objects, GRPC)
    service.ingest_dependencies(head, root)
    answer = service.impact(GRPC.identifier)
    [prepared] = service.prepare(answer.advisory_id, head, root)
    recorded = service.record(head, prepared.document("1"), provenance())

    [assessment] = service._log.list_of(AssessmentKind.IMPACT, [head])
    assert assessment.advisory_id == recorded.advisory_id
    with SqlTraustUnitOfWork(engine) as uow:
        [scan] = [a for a in uow.assessments.list_for_refs([head], None) if a.kind != "impact"]
        assert scan.advisory_id is None


def test_a_degraded_rows_reason_is_stripped_again_on_the_read(
    engine: Engine, tmp_path: Path
) -> None:
    """Defense in depth: whatever a recorded note carries, no control byte reaches the row
    the console renders."""
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        head = default_ref(uow, Seed(uow))
    tool.raw = json.dumps(
        {
            "bomFormat": "CycloneDX",
            "components": [{"purl": "pkg:golang/google.golang.org/grpc@v1.56.2"}],
        }
    ).encode()
    root = go_checkout(tmp_path / "a", "module github.com/example/widget\n\ngo 1.22\n")
    degraded = Analyzer(
        ImpactEvidence(
            notes=(
                "govulncheck did not finish (exit 4); its output is not a scan result: "
                "\x1b]52;c;SGVsbG8=\x07\x1b[31mred\x1b[0m \x00\x0b baked\r\n; "
                "reachability unobserved"
            )
        )
    )
    service = exposure(engine, tool, objects, GRPC, analyzers=(degraded,))
    service.ingest_dependencies(head, root)
    answer = service.impact(GRPC.identifier)
    [prepared] = service.prepare(answer.advisory_id, head, root)
    service.record(head, prepared.document("1"), provenance())
    [group] = service.impact(GRPC.identifier).repositories
    [row] = group.branches
    reason = row.reason or ""
    assert "did not finish (exit 4)" in reason and "baked" in reason
    assert not re.search(r"[\x00-\x1f\x7f]", reason)


def test_a_degraded_verdict_on_an_unorderable_pin_is_the_toolings_gap(
    engine: Engine, tmp_path: Path
) -> None:
    """A pin no range can order waits on the reachability tier alone; when that tier fails,
    the row's gap is the tooling's — a retry of the same head changes nothing — and its
    reason names the failure."""
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        head = default_ref(uow, Seed(uow))
    tool.raw = json.dumps(
        {
            "bomFormat": "CycloneDX",
            "components": [{"purl": "pkg:golang/google.golang.org/grpc@UNKNOWN"}],
        }
    ).encode()
    root = go_checkout(tmp_path / "a", "module x\n\ngo 1.21\n")
    degraded = Analyzer(
        ImpactEvidence(
            notes=(
                "govulncheck did not finish (exit 4); its output is not a scan result: "
                "loading packages failed; reachability unobserved"
            )
        )
    )
    service = exposure(engine, tool, objects, GRPC, analyzers=(degraded,))
    service.ingest_dependencies(head, root)
    answer = service.impact(GRPC.identifier)
    [prepared] = service.prepare(answer.advisory_id, head, root)
    service.record(head, prepared.document("UNKNOWN"), provenance())
    [group] = service.impact(GRPC.identifier).repositories
    [row] = group.branches
    assert (row.state, row.gap) == (ImpactState.UNDETERMINED, ImpactGap.TOOL)
    assert "did not finish (exit 4)" in (row.reason or "")


def test_a_completed_inconclusive_analysis_leaves_an_analysis_gap(
    engine: Engine, tmp_path: Path
) -> None:
    """A verdict that judged nothing while its tooling ran is an analysis's to close: the
    gap is an analysis, never the tooling's."""
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        head = default_ref(uow, Seed(uow))
    ingest(engine, tool, objects, head, AFFECTED, tmp_path / "a", locked=True)
    service = exposure(engine, tool, objects)
    recorded_inconclusive(service, head)
    [assessment] = service._log.list_of(AssessmentKind.IMPACT, [head])
    # S3.1a re-landed: a run that judged nothing records degraded (the summary's
    # undetermined bucket and the dues gate read the row), while its verdict keeps
    # the answer's shape — an analysis's gap, the reason from the document
    assert assessment.status == "degraded"
    [group] = service.impact(CVE).repositories
    [row] = group.branches
    assert (row.state, row.gap) == (ImpactState.UNDETERMINED, ImpactGap.ANALYSIS)
    assert row.reason == "recorded inconclusive"


def test_a_clean_reachability_verdict_records_completed_and_judges_the_row(
    engine: Engine, tmp_path: Path
) -> None:
    """A scan that observed its reachability answers cleanly: the assessment completes and
    the row rests on the verdict, never on the degradation paths."""
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        head = default_ref(uow, Seed(uow))
    tool.raw = json.dumps(
        {
            "bomFormat": "CycloneDX",
            "components": [{"purl": "pkg:golang/google.golang.org/grpc@v1.56.2"}],
        }
    ).encode()
    root = go_checkout(tmp_path / "a", "module github.com/example/widget\n\ngo 1.22\n")
    clean = Analyzer(ImpactEvidence(govulncheck=ImpactGovulncheck.MODULE_REQUIRED_NOT_OBSERVED))
    service = exposure(engine, tool, objects, GRPC, analyzers=(clean,))
    service.ingest_dependencies(head, root)
    answer = service.impact(GRPC.identifier)
    [prepared] = service.prepare(answer.advisory_id, head, root)
    service.record(head, prepared.document("1"), provenance())
    [assessment] = service._log.list_of(AssessmentKind.IMPACT, [head])
    assert assessment.status == "completed"
    [group] = service.impact(GRPC.identifier).repositories
    [row] = group.branches
    assert (row.state, row.gap, row.reason) == (ImpactState.NOT_OBSERVED, None, None)


def test_a_scan_from_before_the_go_rule_is_due_and_its_gap_is_a_scan(
    engine: Engine, tmp_path: Path
) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        head = default_ref(uow, Seed(uow))
    service = exposure(engine, tool, objects, GRPC)
    sbom = service.ingest_sbom(OTHER_NPM, head)
    with SqlTraustUnitOfWork(engine) as uow:
        ref = uow.repository_refs.get(head)
        old = Seed(uow).assessment(
            ref,
            kind=AssessmentKind.MANIFEST_SBOM,
            assessor="traust-manifest-coverage",
            assessor_version="3",
        )
        document = ManifestCoverageArtifact.from_document(
            {
                "artifact": "manifest-coverage",
                "tool": {"name": "syft", "version": "1.51.1"},
                "assessment_id": str(old.id),
                "sbom_id": str(sbom.id),
                "unresolved": {},
            }
        )
        service._attach_document(uow, old, document)
        uow.repository_refs.update(ref.model_copy(update={"manifest_sbom_assessment_id": old.id}))
        uow.commit()
        ref = uow.repository_refs.get(head)
    answer = service.impact(GRPC.identifier)
    [group] = answer.repositories
    [row] = group.branches
    assert (row.state, row.gap) == (ImpactState.COVERAGE_UNKNOWN, ImpactGap.SCAN)
    assert service.manifest_scan_due([ref]) == {head}
    assert answer.fixable == 1


def test_an_sbom_given_as_a_document_is_never_due_and_no_order_closes_it(
    engine: Engine, tmp_path: Path
) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        head = default_ref(uow, Seed(uow))
    service = exposure(engine, tool, objects)
    service.ingest_sbom(OTHER_NPM, head)
    with SqlTraustUnitOfWork(engine) as uow:
        ref = uow.repository_refs.get(head)
    answer = service.impact(CVE)
    [group] = answer.repositories
    [row] = group.branches
    assert (row.state, row.gap) == (ImpactState.COVERAGE_UNKNOWN, ImpactGap.TOOL)
    assert service.manifest_scan_due([ref]) == set()
    assert answer.fixable == 0


def recorded_inconclusive(service: ExposureService, head: UUID) -> None:
    """Record a verdict at the head that judges nothing (no tier spoke): the read can't use
    it, so the branch's gap is an analysis."""
    answer = service.impact(CVE)
    [prepared] = service.prepare(answer.advisory_id, head)  # type: ignore[arg-type]
    doc = prepared.model_copy(
        update={"evidence": prepared.evidence.model_copy(update={"manifest_scan": None})}
    ).document("4.17.20")
    service.record(head, doc, provenance())


def test_evidence_due_names_the_advisories_a_head_still_needs_a_verdict_for(
    engine: Engine, tmp_path: Path
) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        held, fixed, unscanned = (
            default_ref(uow, seed),
            default_ref(uow, seed),
            default_ref(uow, seed),
        )
    ingest(engine, tool, objects, held, AFFECTED, tmp_path / "a", locked=True)
    ingest(engine, tool, objects, fixed, FIXED, tmp_path / "b", locked=True)

    service = exposure(engine, tool, objects, findings=True)
    service.impact(CVE)  # the advisory is kept once read
    due = service.evidence_due([held, fixed, unscanned])  # one pass over the repository
    assert due[held] == (CVE,)  # in range on the manifest alone
    assert due[fixed] == ()  # out of range: nothing to deepen
    assert due[unscanned] == ()  # no SBOM: a scan comes first

    recorded_inconclusive(service, held)
    # the tools left this head inconclusive — the pass doesn't retry it (no retry storm);
    # what reopens such a head is order provenance: only an Investigate's order does
    assert service.evidence_due([held])[held] == ()

    [prepared] = service.prepare(service.impact(CVE).advisory_id, held)  # type: ignore[arg-type]
    doc = prepared.model_copy(
        update={
            "evidence": prepared.evidence.model_copy(
                update={"govulncheck": ImpactGovulncheck.PACKAGE_IMPORTED_NOT_OBSERVED}
            )
        }
    ).document("4.17.20")
    service.record(held, doc, provenance())
    assert service.evidence_due([held])[held] == ()  # a reachability verdict at the head: done


def test_an_unorderable_pin_is_decided_only_by_a_reachability_verdict(
    engine: Engine, tmp_path: Path
) -> None:
    # a replaced local module reads UNKNOWN: no range can order it, but govulncheck reads the
    # code, so its verdict at this head decides the pin (seen live: openshift/etcd)
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        head = default_ref(uow, Seed(uow))
    tool.raw = json.dumps(
        {
            "bomFormat": "CycloneDX",
            "components": [{"purl": "pkg:golang/google.golang.org/grpc@UNKNOWN"}],
        }
    ).encode()
    service = exposure(engine, tool, objects, GRPC, findings=True)
    service.ingest_dependencies(head, go_checkout(tmp_path / "a", "module x\n\ngo 1.21\n"))

    [group] = service.impact(GRPC.identifier).repositories
    [row] = group.branches
    assert (row.state, row.gap) == (ImpactState.UNDETERMINED, ImpactGap.ANALYSIS)
    assert service.evidence_due([head])[head] == (GRPC.identifier,)

    answer = service.impact(GRPC.identifier)
    [prepared] = service.prepare(answer.advisory_id, head)  # type: ignore[arg-type]

    def verdict(level: DependencyEvidenceLevel) -> None:
        doc = prepared.model_copy(
            update={
                "evidence": prepared.evidence.model_copy(
                    update={
                        "govulncheck": ImpactGovulncheck.MODULE_REQUIRED_NOT_OBSERVED,
                        "evidence_level": level,
                    }
                )
            }
        ).document("UNKNOWN")
        service.record(head, doc, provenance())

    verdict(DependencyEvidenceLevel.MANIFEST)  # a verdict below reachability decides nothing
    [group] = service.impact(GRPC.identifier).repositories
    assert group.branches[0].state is ImpactState.UNDETERMINED
    verdict(DependencyEvidenceLevel.SYMBOL)
    [group] = service.impact(GRPC.identifier).repositories
    [row] = group.branches
    assert (row.state, row.evidence, row.gap) == (
        ImpactState.NOT_OBSERVED,
        DependencyEvidenceLevel.SYMBOL,
        None,
    )
    assert service.evidence_due([head])[head] == ()


def registry(tmp_path: Path, document: Any) -> ProductDefinitionsCache:
    feeds = tmp_path / "feeds"
    feeds.mkdir()
    (feeds / "product_definitions.json").write_text(json.dumps(document))
    return ProductDefinitionsCache(feeds, FixedClock(AT))


def test_an_unassigned_repository_carries_the_registrys_repo_url_suggestion(
    engine: Engine, tmp_path: Path
) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    cache = registry(
        tmp_path,
        {
            "ps_products": {"widget": {"name": "Widget Product", "ps_modules": ["widget-1"]}},
            "ps_modules": {"widget-1": {"ps_update_streams": ["widget-1-default"]}},
            "ps_update_streams": {
                "widget-1-default": {
                    "managed_service_components": [
                        {"name": "widget-api", "git_repo_url": "https://github.com/acme/widgets"}
                    ]
                }
            },
        },
    )
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        shipped = seed.repository_ref(name="release-4.16")
        seed.component(seed.release(seed.product(slug="ocp")), shipped)
        unmapped = seed.repository(url="https://github.com/acme/widgets")
        seed.product(slug="widget")
        uow.commit()
        mapped = default_ref(uow, seed, repository=unmapped)
    ingest(engine, tool, objects, shipped.id, AFFECTED, tmp_path / "a", locked=True)
    ingest(engine, tool, objects, mapped, AFFECTED, tmp_path / "b", locked=True)

    answer = exposure(engine, tool, objects, product_definitions=cache).impact(CVE)
    groups = {g.repository_id: g for g in answer.repositories}
    assert groups[unmapped.id].suggested_products == (
        SuggestedProduct(slug="widget", name="Widget Product"),
    )
    assert groups[shipped.repository_id].suggested_products == ()


def test_a_slug_tier_match_is_never_a_suggested_product(engine: Engine, tmp_path: Path) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    # the registry knows a product whose slug matches the package the repository holds, but no
    # update stream ships the repository's URL: advisory only, never a suggestion
    cache = registry(
        tmp_path,
        {
            "ps_products": {"lodash": {"name": "Lodash Product", "ps_modules": []}},
            "ps_modules": {},
            "ps_update_streams": {},
        },
    )
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        ref = default_ref(uow, seed)
    ingest(engine, tool, objects, ref, AFFECTED, tmp_path / "a", locked=True)

    answer = exposure(engine, tool, objects, product_definitions=cache).impact(CVE)
    [group] = answer.repositories
    assert group.suggested_products == ()


def test_an_impact_record_after_lease_loss_is_refused(engine: Engine, tmp_path: Path) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        repo = seed.repository()
        uow.commit()
        head = default_ref(uow, seed, repository=repo)
    ingest(engine, tool, objects, head, AFFECTED, tmp_path / "a", locked=True)

    # the worker's record door and its ops share one unit of work (an order-bound transaction)
    uow = SqlTraustUnitOfWork(engine)
    clock = MovingClock(AT)
    ops = OpsService(
        uow,
        clock,
        ArtifactPublisher(PublishSpecs(PublishSpec(RunManifestArtifact)), objects, uow),
        inventory=Inventory(SqlTraustUnitOfWork(engine)),
    )
    service = ExposureService(
        uow,
        FindingIntake(uow, IdentityPolicy(), TaxonomyPolicy(), packages=StoredPackages()),
        feeds=ProviderRegistry[FeedProvider]("feed"),
        objects=objects,
        advisories=Lookup(LODASH),  # type: ignore[arg-type]
        portfolio=PortfolioService(uow, PortfolioPolicy()),
        sbom_tool=tool,  # type: ignore[arg-type]
        clock=None,
        ops=ops,
        findings=finding_service(engine),
    )
    answer = service.impact(CVE)
    assert answer.advisory_id is not None
    held = ops.start(
        OrderRequest(asset=AssetName("impact_evidence"), priority=30, repository_id=repo.id),
        OPERATOR,
        W1,
        LEASE,
    )
    [prepared] = service.prepare(answer.advisory_id, head)
    doc = prepared.document("4.17.20")

    clock.at += LEASE  # the lease dies while the worker analyses; requeue takes the order back
    assert ops.requeue_expired() == 1
    reclaimed = ops.claim(W1, LEASE, order_id=held.id)
    assert reclaimed is not None
    assert reclaimed.lease_generation == held.lease_generation + 1

    with pytest.raises(ConflictError, match="stale lease generation"):
        service.record(
            head,
            doc,
            provenance(),
            run_order_id=held.id,
            worker=W1,
            lease_generation=held.lease_generation,
        )
    with SqlTraustUnitOfWork(engine) as check:
        assert check.assessments.list_for_run_order(held.id) == []

    recorded = service.record(
        head,
        doc,
        provenance(),
        run_order_id=held.id,
        worker=W1,
        lease_generation=reclaimed.lease_generation,
    )
    assert recorded.repository_ref_id == head


def test_a_degraded_analysis_at_a_head_is_not_due_again(engine: Engine, tmp_path: Path) -> None:
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        repo = seed.repository()
        uow.commit()
        head = default_ref(uow, seed, repository=repo)
    ingest(engine, tool, objects, head, AFFECTED, tmp_path / "a", locked=True)

    service = exposure(engine, tool, objects)
    answer = service.impact(CVE)
    assert answer.advisory_id is not None
    [prepared] = service.prepare(answer.advisory_id, head)
    doc = prepared.document("4.17.20")
    payload = json.loads(doc.payload)
    payload["repos"][0]["classification"] = "not_imported"  # recorded, but the read can't use it
    with SqlTraustUnitOfWork(engine) as uow:
        degraded = Seed(uow).assessment(
            uow.repository_refs.get(head),
            kind="impact",
            status="degraded",
            assessor="impact-analysis",
            occurred_at=AT,
            advisory_id=answer.advisory_id,  # what record() writes: the gate reads the column
        )
        service._attach_document(uow, degraded, ImpactAnalysisArtifact.from_document(payload))
        uow.commit()

    # the run degraded: the pass doesn't retry this head; only an Investigate's order reopens it
    assert service.evidence_due([head])[head] == ()


def test_evidence_dues_read_count_is_constant_per_pass(engine: Engine, tmp_path: Path) -> None:
    """One batched read separates the due verdicts from the corpus: a pass over two commits
    holding three pins of two advisories costs evidence_due as many statements as one over a
    single pin (the hourly pass pays per repository pass, not per commit or link)."""
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        small, big = default_ref(uow, seed), default_ref(uow, seed)

    service = exposure(engine, tool, objects, LODASH, GRPC)
    npm_and_go = json.dumps(
        {
            "bomFormat": "CycloneDX",
            "components": [
                {"purl": "pkg:npm/lodash@4.17.20"},
                {"purl": "pkg:npm/left-pad@1.3.0"},
                {"purl": "pkg:golang/google.golang.org/grpc@1.56.2"},
            ],
        }
    ).encode()

    def tree(root: Path, npm: bool, go: bool) -> Path:
        root.mkdir(parents=True)
        if npm:
            (root / "ui").mkdir()
            (root / "ui" / "package.json").write_text(
                json.dumps({"dependencies": {"lodash": "^4"}})
            )
            (root / "ui" / "package-lock.json").write_text('{"lockfileVersion": 3}')
        if go:
            (root / "go.mod").write_text(
                "module x\n\ngo 1.21\n\nrequire google.golang.org/grpc v1.56.2\n"
            )
        return root

    tool.raw = AFFECTED
    service.ingest_dependencies(small, tree(tmp_path / "a", npm=True, go=False))
    tool.raw = npm_and_go
    service.ingest_dependencies(big, tree(tmp_path / "b", npm=True, go=True))
    service.impact(CVE)  # the advisories are kept with their package links
    service.impact(GRPC.identifier)

    counted: list[str] = []

    def read(dbapi_conn, cursor, statement, parameters, context, executemany) -> None:
        counted.append(statement)

    sa.event.listen(engine, "before_cursor_execute", read)
    try:
        counted.clear()
        assert service.evidence_due([small]) == {small: (CVE,)}
        small_count = len(counted)
        counted.clear()
        assert service.evidence_due([small, big]) == {small: (CVE,), big: (CVE, GRPC.identifier)}
        assert len(counted) == small_count
    finally:
        sa.event.remove(engine, "before_cursor_execute", read)


class Counting(Lookup):
    """The advisory lookup, counting what each pass reaches the source for."""

    def __init__(self, *records: AdvisoryRecord) -> None:
        super().__init__(*records)
        self.reads: list[str] = []

    def record(self, identifier: AdvisoryIdentifier) -> Result[AdvisoryRecord | None]:
        self.reads.append(str(identifier))
        return super().record(identifier)


def test_a_pass_reads_each_advisory_once(engine: Engine, tmp_path: Path) -> None:
    """Commits sharing an advisory cost the source one read: whatever a pass holds, each
    advisory is looked up once (memoized through the gate's alias checks), not per commit."""
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        held, other = default_ref(uow, seed), default_ref(uow, seed)
    ingest(engine, tool, objects, held, AFFECTED, tmp_path / "a", locked=True)
    ingest(engine, tool, objects, other, AFFECTED, tmp_path / "b", locked=True)

    service = exposure(engine, tool, objects)
    service._advisories = counting = Counting(LODASH)  # type: ignore[assignment]
    service.impact(CVE)  # the advisory is kept once read
    counting.reads.clear()
    assert service.evidence_due([held, other]) == {held: (CVE,), other: (CVE,)}
    assert counting.reads == [str(CVE)]


def test_the_dues_pass_answers_in_chunks_of_the_query_cap(engine: Engine, tmp_path: Path) -> None:
    """A repository pass may hold more traced commits than one bounded query names: the pass
    answers them all in chunks of MAX_ORDER_QUERY_IDS, an advisory still reaching the source
    once per call."""
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        heads = [default_ref(uow, seed) for _ in range(MAX_ORDER_QUERY_IDS + 1)]
        uow.commit()
    ingest(engine, tool, objects, heads[0], AFFECTED, tmp_path / "first", locked=True)
    ingest(engine, tool, objects, heads[-1], AFFECTED, tmp_path / "last", locked=True)

    service = exposure(engine, tool, objects)
    service._advisories = counting = Counting(LODASH)  # type: ignore[assignment]
    service.impact(CVE)  # the advisory is kept once read
    counting.reads.clear()
    due = service.evidence_due(heads)
    assert set(due) == set(heads) and len(due) == MAX_ORDER_QUERY_IDS + 1
    assert {due[heads[0]], due[heads[-1]]} == {(CVE,)}  # both chunks read the same pin
    assert set(due.values()) == {(), (CVE,)}
    assert counting.reads == [str(CVE)]


def test_a_source_disagreeing_with_itself_fails_the_pass_and_the_read(
    engine: Engine, tmp_path: Path
) -> None:
    """A source may hand back a differing copy of the record it was asked for under the same
    identifier (a stale pull-through cache entry): neither the due gate nor the answer's own
    read takes such a copy silently."""
    stale = AdvisoryRecord(identifier=CVE, source="osv-pull-through", affected=())

    class Sources(Lookup):
        """`related` names a differing copy of the record it was given."""

        def related(self, record: AdvisoryRecord) -> Result[tuple[AdvisoryRecord, ...]]:
            if record.identifier != CVE:
                return super().related(record)
            return Result((stale,), Acquisition(provider="osv", acquired_at=AT))

    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        head = default_ref(uow, seed)
    ingest(engine, tool, objects, head, AFFECTED, tmp_path / "a", locked=True)

    service = exposure(engine, tool, objects)
    service.impact(CVE)  # the advisory is kept once read
    service._advisories = Sources(LODASH)  # type: ignore[assignment]
    with pytest.raises(ValidationError, match="conflicting advisory records"):
        service.evidence_due([head])
    with pytest.raises(ValidationError, match="conflicting advisory records"):
        service.impact(CVE)


def test_the_dues_pass_refuses_differing_copies_of_one_advisory(
    engine: Engine, tmp_path: Path
) -> None:
    """The gate reads each advisory as its source states it, refusing two differing copies
    of one record like the answer's read does."""
    alias = AdvisoryIdentifier("GHSA-2026-0009")
    canonical = AdvisoryRecord(
        identifier=CVE, source="osv", aliases=(alias,), affected=LODASH.affected
    )

    class Sources(Lookup):
        """The alias's fresh record differs from the copy the canonical's relations returned."""

        def record(self, identifier: AdvisoryIdentifier) -> Result[AdvisoryRecord | None]:
            if identifier == alias:
                return Result(
                    AdvisoryRecord(identifier=alias, source="github", affected=()),
                    Acquisition(provider="osv", acquired_at=AT),
                )
            return super().record(identifier)

        def related(self, record: AdvisoryRecord) -> Result[tuple[AdvisoryRecord, ...]]:
            if record.identifier != CVE:
                return super().related(record)
            return Result(
                (AdvisoryRecord(identifier=alias, source="osv", affected=LODASH.affected),),
                Acquisition(provider="osv", acquired_at=AT),
            )

    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        head = default_ref(uow, seed)
    ingest(engine, tool, objects, head, AFFECTED, tmp_path / "a", locked=True)
    service = exposure(engine, tool, objects)
    service._advisories = Sources(canonical)  # type: ignore[assignment]
    service.impact(CVE)  # the advisory is kept once, with its alias row
    with pytest.raises(ValidationError, match="conflicting advisory records"):
        service.evidence_due([head])


def test_the_upstream_split_is_one_query_whatever_the_lane_holds(engine: Engine) -> None:
    """The forked upstreams of the unassigned lane resolve in one query, so the answer's
    cost doesn't grow with the lane."""
    tool, objects = Tool(), InMemoryObjectStore()
    service = exposure(engine, tool, objects)
    made = count()

    def lane(n: int) -> None:
        with SqlTraustUnitOfWork(engine) as uow:
            seed = Seed(uow)
            for _ in range(n):
                upstream = seed.repository(url=f"https://github.com/org/up-{next(made)}")
                fork = seed.repository(
                    upstream_id=upstream.id, url=f"https://github.com/org/fork-{next(made)}"
                )
                seed.repository_ref(upstream, is_default=True)
                seed.repository_ref(fork, is_default=True)
                uow.commit()

    def read_cost() -> int:
        counted: list[str] = []

        def read(dbapi_conn, cursor, statement, parameters, context, executemany) -> None:
            counted.append(statement)

        sa.event.listen(engine, "before_cursor_execute", read)
        try:
            service.impact(CVE)
            return len(counted)
        finally:
            sa.event.remove(engine, "before_cursor_execute", read)

    service.impact(CVE)  # keep the advisory once, so both reads start settled
    lane(2)
    small = read_cost()
    lane(3)  # three more upstreams and forks: a wider lane to split
    assert read_cost() == small


def test_release_rows_carry_their_own_answered_counts(engine: Engine, tmp_path: Path) -> None:
    """Each release row answers how many of its lines carry a judged answer, computed
    where the answer is: the console renders answered x/y, never derives it."""
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        judged = seed.repository_ref(name="release-4.16")
        gap = seed.repository_ref()  # never scanned: a line the release ships, judged nothing
        product = seed.product(slug="ocp")
        release = seed.release(product, version="4.16.0")
        seed.component(release, judged)
        seed.component(release, gap)
        uow.commit()
    ingest(engine, tool, objects, judged.id, AFFECTED, tmp_path / "a", locked=True)

    answer = exposure(engine, tool, objects, findings=True).impact(CVE)
    [group] = answer.products
    [row] = group.releases
    assert (row.version, row.branch_count, row.answered_count) == ("4.16.0", 2, 1)
    assert row.affected_count == 1


def test_a_scope_records_whole_stamped_with_its_preparation_time(
    engine: Engine, tmp_path: Path
) -> None:
    """record_scope lands one preparation as one run: every declared member, once, at the
    scope's preparation time — the run's identity the summary reads from the rows. A
    partial scope is refused with nothing recorded; a restatement changes nothing."""
    tool, objects = Tool(), InMemoryObjectStore()
    with SqlTraustUnitOfWork(engine) as uow:
        head = default_ref(uow, Seed(uow))
    ingest(engine, tool, objects, head, AFFECTED, tmp_path / "a", locked=True)
    service = exposure(engine, tool, objects, findings=True)
    answer = service.impact(CVE)
    assert answer.advisory_id is not None
    prepared = list(service.prepare(answer.advisory_id, head))
    assert prepared
    docs = [item.document("4.17.20") for item in prepared]

    with pytest.raises(ValidationError):
        service.record_scope(head, prepared, docs[:-1])
    assert service._log.list_of(AssessmentKind.IMPACT, [head]) == []

    analyses = service.record_scope(head, prepared, docs)
    assert len(analyses) == len(prepared)
    recorded = service._log.list_of(AssessmentKind.IMPACT, [head])
    assert len(recorded) == len(prepared)
    stamps = {a.occurred_at for a in recorded}
    assert len(stamps) == 1  # the run's identity: one stamp shared by its every member
    [stamp] = stamps
    assert abs((stamp - prepared[0].prepared_at).total_seconds()) < 0.002  # sqlite stores ms

    again = service.record_scope(head, prepared, docs)
    assert {a.assessment_id for a in again} == {a.assessment_id for a in analyses}
    assert len(service._log.list_of(AssessmentKind.IMPACT, [head])) == len(prepared)

    [row] = service.summary(ExposureFilter(), ExposureDimension.ADVISORY)
    assert (row.commits, row.exposed, row.affected) == (1, 1, 0)
    assert dict(row.by_classification) == {"likely_affected": 1}


def test_the_summary_names_the_advisory_by_its_cve_alias(engine: Engine, tmp_path: Path) -> None:
    """The summary's row key is the advisory's CVE alias when it has one, else the canonical
    identifier — the same rule as the answer's display_id, so the list and its drill-down
    name the same advisory the same way. A GHSA registered first stays the canonical; only
    the displayed name follows the CVE."""
    tool, objects = Tool(), InMemoryObjectStore()
    ghsa_alias = LODASH.model_copy(
        update={
            "identifier": AdvisoryIdentifier("GHSA-2026-0001-0001"),
            "aliases": (LODASH.identifier,),
        }
    )
    with SqlTraustUnitOfWork(engine) as uow:
        seed = Seed(uow)
        head, other_head = default_ref(uow, seed), default_ref(uow, seed)
    ingest(engine, tool, objects, head, AFFECTED, tmp_path / "a", locked=True)
    service = exposure(engine, tool, objects, ghsa_alias, findings=True)
    asked = service.find_advisory(ghsa_alias.identifier)
    assert asked is not None and asked.advisory_id is not None  # the GHSA is kept canonical
    prepared = list(service.prepare(asked.advisory_id, head))
    docs = [item.document("4.17.20") for item in prepared]
    service.record_scope(head, prepared, docs)

    [row] = service.summary(ExposureFilter(), ExposureDimension.ADVISORY)
    assert row.key == "CVE-2026-0001"
    assert row.commits == 1

    [bare] = service.summary(
        ExposureFilter(advisory_id=asked.advisory_id),
        ExposureDimension.ADVISORY,
    )
    assert bare.key == "CVE-2026-0001"

    without_cve = LODASH.model_copy(
        update={
            "identifier": AdvisoryIdentifier("GHSA-2026-0002-0002"),
            "aliases": (AdvisoryIdentifier("GO-2026-0002"),),
        }
    )
    other = exposure(engine, tool, objects, without_cve, findings=True)
    ingest(engine, tool, objects, other_head, AFFECTED, tmp_path / "b", locked=True)
    prepared = list(
        other.prepare(other.find_advisory(without_cve.identifier).advisory_id, other_head)
    )
    docs = [item.document("4.17.20") for item in prepared]
    other.record_scope(other_head, prepared, docs)
    rows = {r.key: r for r in other.summary(ExposureFilter(), ExposureDimension.ADVISORY)}
    assert "GHSA-2026-0002-0002" in rows  # no CVE alias: the canonical names the row
