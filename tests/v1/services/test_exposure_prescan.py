"""ExposureService.adjudicate as the CVSS plan's advisory pre-scan (step 3, D35, D50), on SQLite
and Postgres: each match's CVSS from the kept documents, its vendor statements, document gaps,
fork-lag matches and CVSS 2-only advisories. Every package, vendor and advisory is fictional."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from uuid import UUID

import pydantic
import pytest
from sqlalchemy.engine import Engine

from tests.v1.repositories.tables.conftest import Seed
from tests.v1.services.findings.test_reads import service as finding_service
from tests.v1.services.test_advisory_names import Http
from tests.v1.services.test_exposure_impact import AT, Lookup
from tests.v1.services.test_exposure_impact_answer import Tool, default_ref, engine, provenance
from traust_core.v1.errors import ServiceError
from traust_core.v1.models.code_facts import ForkEvidence, ForkLagFact, ForkUpstream
from traust_core.v1.models.cvss import CvssSource, VexStatus, cvss_computed_score
from traust_core.v1.models.dependencies import (
    AdvisoryIdentifier,
    AdvisoryRecord,
    AffectedPackage,
    AffectedSpan,
    DocumentGap,
    DocumentGapReason,
    DocumentSource,
    ImpactState,
    MatchAdjudication,
    MatchAdjudications,
    MatchOutcome,
    MatchScanner,
    ScannerMatch,
    Version,
)
from traust_core.v1.models.findings import DependencyGap
from traust_core.v1.models.vocabulary import Ecosystem, ImpactClassification, ImpactGovulncheck
from traust_core.v1.providers.base import ProviderRegistry
from traust_core.v1.providers.clock import FixedClock
from traust_core.v1.providers.feeds import FeedProvider, FeedSource
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.repositories.objects import InMemoryObjectStore, ObjectKey
from traust_core.v1.services.exposure import ExposureService, StoredPackages
from traust_core.v1.services.findings import FindingIntake, IdentityPolicy, TaxonomyPolicy
from traust_core.v1.services.portfolio import PortfolioPolicy, PortfolioService

__all__ = ["engine"]

CVE = AdvisoryIdentifier("CVE-2099-0101")
GHSA = AdvisoryIdentifier("GHSA-2222-3333-4444")
KIT = "@acme/parse-kit"
BASE = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/"
NIST, GITHUB, VENDOR = BASE + "C:H/I:H/A:H", BASE + "C:H/I:N/A:N", BASE + "C:L/I:N/A:N"
TEMPLATES = {
    "nvd": ("https://nvd.test/cves?cveId={ident_upper}", "cve"),
    "ghsa": ("https://osv.test/v1/vulns/{ident}", "ghsa"),
    "vex": ("https://vex.test/{year}/{ident_lower}.json", "cve"),
}
PARSE_KIT = AdvisoryRecord(
    identifier=CVE,
    aliases=(GHSA,),
    source="osv",
    affected=(
        AffectedPackage(
            ecosystem=Ecosystem.NPM,
            name=KIT,
            spans=(AffectedSpan(introduced=Version("2.0.0"), fixed=Version("2.3.1")),),
        ),
    ),
)
LOCKED = json.dumps(
    {"bomFormat": "CycloneDX", "components": [{"purl": "pkg:npm/%40acme/parse-kit@2.3.0"}]}
).encode()


def nvd(cve: str, *, v31: str | None = NIST, v2: tuple[str, float] | None = None) -> bytes:
    metrics: dict[str, list[object]] = {}
    if v31 is not None:
        score = float(cvss_computed_score(v31) or 0)
        data = {"version": "3.1", "vectorString": v31, "baseScore": score}
        metrics["cvssMetricV31"] = [{"source": "nvd@nist.gov", "type": "Primary", "cvssData": data}]
    if v2 is not None:
        data2 = {"version": "2.0", "vectorString": v2[0], "baseScore": v2[1]}
        metrics["cvssMetricV2"] = [{"source": "nvd@nist.gov", "type": "Primary", "cvssData": data2}]
    return json.dumps({"vulnerabilities": [{"cve": {"id": cve, "metrics": metrics}}]}).encode()


def osv(ghsa: str) -> bytes:
    severity = [{"type": "CVSS_V3", "score": GITHUB}]
    record = {"id": ghsa, "severity": severity, "database_specific": {"github_reviewed": True}}
    return json.dumps(record).encode()


def csaf(cve: str, statuses: dict[str, list[str]], *, scored: bool = True) -> bytes:
    """A fictional vendor's CSAF VEX document: @acme/parse-kit on two Example Platforms."""

    def product(pid: str, **helper: str) -> dict[str, object]:
        return {"name": pid, "product_id": pid, "product_identification_helper": helper}

    def on(platform: str) -> dict[str, object]:
        pid = f"{platform}:parse-kit"
        return {
            "category": "default_component_of",
            "full_product_name": {"name": pid, "product_id": pid},
            "product_reference": "parse-kit",
            "relates_to_product_reference": platform,
        }

    score = float(cvss_computed_score(VENDOR) or 0)
    scores = [
        {
            "cvss_v3": {"version": "3.1", "vectorString": VENDOR, "baseScore": score},
            "products": ["EXP-9:parse-kit"],
        }
    ]
    return json.dumps(
        {
            "document": {
                "category": "csaf_vex",
                "csaf_version": "2.0",
                "publisher": {
                    "category": "vendor",
                    "name": "Example Vendor PSIRT",
                    "namespace": "https://vendor.example",
                },
                "title": "parse-kit: a fictional flaw",
                "tracking": {"id": f"EXAMPLE-{cve}", "status": "final", "version": "1"},
            },
            "product_tree": {
                "branches": [
                    {
                        "category": "vendor",
                        "name": "Example Vendor",
                        "branches": [
                            {"category": "product_name", "name": "EXP-8", "product": product(
                                "EXP-8", cpe="cpe:/o:example:platform:8")},
                            {"category": "product_name", "name": "EXP-9", "product": product(
                                "EXP-9", cpe="cpe:/o:example:platform:9")},
                            {"category": "product_version", "name": "parse-kit", "product": product(
                                "parse-kit", purl="pkg:npm/%40acme/parse-kit")},
                        ],
                    }
                ],
                "relationships": [on("EXP-8"), on("EXP-9")],
            },
            "vulnerabilities": [
                {"cve": cve, "product_status": statuses, **({"scores": scores} if scored else {})}
            ],
        }
    ).encode()  # fmt: skip


def world(
    engine: Engine, tmp_path: Path, *records: AdvisoryRecord, raw: bytes = LOCKED
) -> tuple[ExposureService, UUID, Http]:
    """A commit whose lockfile pins @acme/parse-kit 2.3.0, and a service keeping documents from
    `nvd`, `ghsa` and `vex`, all answering from one `Http`."""
    http, tool, objects = Http(), Tool(), InMemoryObjectStore()
    registry: ProviderRegistry[FeedSource] = ProviderRegistry("feed-source")
    for name, (template, ident) in TEMPLATES.items():
        source = FeedSource(
            name, template, template=template, ident=ident, post=False, probe=None,
            http=http, probe_http=http,  # type: ignore[arg-type]
            clock=FixedClock(AT),
        )  # fmt: skip
        registry.register(name, lambda source=source: source)
    uow = SqlTraustUnitOfWork(engine)
    service = ExposureService(
        uow,
        FindingIntake(uow, IdentityPolicy(), TaxonomyPolicy(), packages=StoredPackages()),
        feeds=ProviderRegistry[FeedProvider]("feed"),
        objects=objects,
        advisories=Lookup(*(records or (PARSE_KIT,))),  # type: ignore[arg-type]
        portfolio=PortfolioService(uow, PortfolioPolicy()),
        sbom_tool=tool,  # type: ignore[arg-type]
        clock=None,
        findings=finding_service(engine),
        feed_sources=registry,
    )
    with SqlTraustUnitOfWork(engine) as seeding:
        head = default_ref(seeding, Seed(seeding))
    checkout = tmp_path / "widget-service"
    checkout.mkdir()
    (checkout / "package.json").write_text(json.dumps({"dependencies": {KIT: "^2"}}))
    (checkout / "package-lock.json").write_text('{"lockfileVersion": 3}')
    tool.raw = raw
    service.ingest_dependencies(head, checkout)
    return service, head, http


def serve(http: Http, *, vex: bytes | None = None, nvd_doc: bytes | None = None) -> None:
    http.answers["https://nvd.test/cves?cveId=CVE-2099-0101"] = nvd_doc or nvd(CVE)
    http.answers[f"https://osv.test/v1/vulns/{GHSA}"] = osv(GHSA)
    http.answers["https://vex.test/2099/cve-2099-0101.json"] = (
        vex if vex is not None else ServiceError("HTTP 404", status=404)
    )


def daily(service: ExposureService) -> None:
    """The daily refresh has kept something from each source, so a keep can add to it."""
    for source, identifier in (
        ("nvd", "CVE-2099-0999"),
        ("ghsa", "GHSA-9999-9999-9999"),
        ("vex", "CVE-2099-0999"),
    ):
        service.refresh_documents(source, [identifier])


def match(**over: object) -> ScannerMatch:
    values: dict[str, object] = {
        "advisory": CVE,
        "ecosystem": Ecosystem.NPM,
        "module": KIT,
        "installed_version": Version("2.3.0"),
        "scanner": MatchScanner.OSV,
        "purl": "pkg:npm/%40acme/parse-kit@2.3.0",
        "locations": ("package-lock.json",),
    }
    return ScannerMatch(**(values | over))  # type: ignore[arg-type]


def served_daily(http: Http) -> None:
    http.answers["https://nvd.test/cves?cveId=CVE-2099-0999"] = nvd("CVE-2099-0999")
    http.answers["https://osv.test/v1/vulns/GHSA-9999-9999-9999"] = osv("GHSA-9999-9999-9999")
    http.answers["https://vex.test/2099/cve-2099-0999.json"] = csaf("CVE-2099-0999", {})


def adjudicated(
    engine: Engine,
    tmp_path: Path,
    *,
    vex: bytes | None = None,
    nvd_doc: bytes | None = None,
    then: Callable[[ExposureService, UUID], None] | None = None,
) -> MatchAdjudication:
    service, head, http = world(engine, tmp_path)
    served_daily(http)
    daily(service)
    serve(http, vex=vex, nvd_doc=nvd_doc)
    if then is not None:
        then(service, head)
    [result] = service.adjudicate(
        head, [match(), match(advisory=GHSA, scanner=MatchScanner.GRYPE)]
    ).results
    return result


def test_a_match_carries_every_authoritys_statement_and_the_vendors_selected_vector(
    engine: Engine, tmp_path: Path
) -> None:
    affected = csaf(CVE, {"known_affected": ["EXP-8:parse-kit", "EXP-9:parse-kit"]})
    result = adjudicated(engine, tmp_path, vex=affected)
    assert result.scanners == (MatchScanner.OSV, MatchScanner.GRYPE)  # one correlated match
    by_source = {s.source: s.vector for s in result.cvss.authority_scores}
    assert by_source == {
        CvssSource.NIST: NIST,
        CvssSource.GHSA: GITHUB,
        CvssSource.VENDOR: VENDOR,
    }
    # the vendor's score for the finding's own package wins (D2), every statement kept
    assert result.cvss.selected is not None and result.cvss.selected.vector == VENDOR
    assert result.cvss.conflict is True and result.cvss.unscored is False
    assert [(s.product_id, s.status, s.clears) for s in result.vendor] == [
        ("EXP-8:parse-kit", VexStatus.AFFECTED, False),
        ("EXP-9:parse-kit", VexStatus.AFFECTED, False),
    ]
    assert result.vendor[0].document == "csaf:EXAMPLE-CVE-2099-0101"
    assert (result.outcome, result.unverified) == (MatchOutcome.FINDING, True)
    assert result.document_gaps == ()


def test_a_unanimous_vendor_not_affected_still_files_the_match_unverified(
    engine: Engine, tmp_path: Path
) -> None:
    clear = csaf(CVE, {"known_not_affected": ["EXP-8:parse-kit", "EXP-9:parse-kit"]})

    def reachable(service: ExposureService, head: UUID) -> None:
        known = service.find_advisory(CVE)
        assert known is not None and known.advisory_id is not None
        [prepared] = service.prepare(known.advisory_id, head)
        evidence = prepared.evidence.model_copy(
            update={"govulncheck": ImpactGovulncheck.SYMBOL_REACHABLE}
        )
        doc = prepared.model_copy(update={"evidence": evidence}).document("2.3.0")
        service.record(head, doc, provenance())

    result = adjudicated(engine, tmp_path, vex=clear, then=reachable)
    # every matching product says not affected, and the impact row says affected: under D50 a
    # vendor statement neither eliminates nor lets the row verify it, the release being unknown
    assert result.dependency.classification is ImpactClassification.AFFECTED
    assert all(s.status is VexStatus.NOT_AFFECTED and s.clears for s in result.vendor)
    assert (result.outcome, result.unverified) == (MatchOutcome.FINDING, True)
    assert "never an elimination (D50)" in result.rationale


def test_a_vendor_not_affected_never_eliminates_a_distribution_package(
    engine: Engine, tmp_path: Path
) -> None:
    rpm = AdvisoryRecord(
        identifier=CVE,
        source="osv",
        affected=(AffectedPackage(ecosystem=Ecosystem.RPM, name="libexample"),),
    )
    service, head, http = world(engine, tmp_path, rpm)
    served_daily(http)
    daily(service)
    doc = json.loads(csaf(CVE, {"known_not_affected": ["EXP-8:parse-kit", "EXP-9:parse-kit"]}))
    branch = doc["product_tree"]["branches"][0]["branches"][2]["product"]
    branch["product_identification_helper"]["purl"] = "pkg:rpm/example/libexample?arch=src"
    serve(http, vex=json.dumps(doc).encode())
    lib = match(
        ecosystem=Ecosystem.RPM,
        module="libexample",
        installed_version=Version("1:2.4.1-2.ex9"),
        purl="pkg:rpm/example/libexample@2.4.1-2.ex9?arch=x86_64&epoch=1",
    )
    [result] = service.adjudicate(head, [lib]).results
    assert [s.clears for s in result.vendor] == [True, True]
    assert (result.outcome, result.unverified) == (MatchOutcome.FINDING, True)


def test_a_read_only_run_reads_kept_documents_only_and_names_each_missing_one(
    engine: Engine, tmp_path: Path
) -> None:
    service, head, http = world(engine, tmp_path)
    serve(http)
    service.refresh_documents("nvd", [CVE])  # the daily refresh kept NIST's, nothing else
    asked = len(http.asked)
    [result] = service.adjudicate(head, [match()], read_only=True).results
    assert len(http.asked) == asked  # nothing fetched
    assert [s.source for s in result.cvss.authority_scores] == [CvssSource.NIST]
    assert [(g.source, g.identifier, g.reason) for g in result.document_gaps] == [
        ("ghsa", GHSA, DocumentGapReason.NOT_KEPT),
        ("vex", CVE, DocumentGapReason.NOT_KEPT),
    ]


def test_a_write_run_keeps_what_it_lacks_and_a_404_is_an_absence_not_a_gap(
    engine: Engine, tmp_path: Path
) -> None:
    service, head, http = world(engine, tmp_path)
    served_daily(http)
    daily(service)
    serve(http)  # vex answers 404 for the CVE: the vendor publishes nothing for it
    http.answers[f"https://osv.test/v1/vulns/{GHSA}"] = ServiceError("HTTP 503", status=503)
    [result] = service.adjudicate(head, [match(), match(advisory=GHSA)]).results
    assert service.stored_document("nvd", CVE) is not None  # kept by the pre-scan
    assert [(g.source, g.identifier, g.reason, g.error) for g in result.document_gaps] == [
        ("ghsa", GHSA, DocumentGapReason.NOT_KEPT, "HTTP 503")
    ]
    assert result.vendor == ()


def test_an_unreadable_vendor_document_is_a_gap_and_its_statements_unknown(
    engine: Engine, tmp_path: Path
) -> None:
    contradicting = csaf(
        CVE,
        {"known_affected": ["EXP-8:parse-kit"], "known_not_affected": ["EXP-8:parse-kit"]},
        scored=False,
    )
    result = adjudicated(engine, tmp_path, vex=contradicting)
    assert result.vendor == ()
    assert [(g.source, g.identifier, g.reason) for g in result.document_gaps] == [
        ("vex", CVE, DocumentGapReason.UNREADABLE)
    ]
    assert result.unverified is True


def test_a_cvss_2_only_advisory_is_unscored_and_quotes_nvds_score(
    engine: Engine, tmp_path: Path
) -> None:
    v2_only = nvd(CVE, v31=None, v2=("AV:N/AC:L/Au:N/C:P/I:P/A:P", 7.5))
    service, head, http = world(engine, tmp_path)
    served_daily(http)
    daily(service)
    http.answers["https://nvd.test/cves?cveId=CVE-2099-0101"] = v2_only
    [result] = service.adjudicate(head, [match()]).results
    assert result.cvss.selected is None and result.cvss.authority_scores == ()
    assert result.cvss.unscored is True  # filed at medium with no vector (plan step 3)
    [quote] = result.cvss.v2
    assert (quote.source, quote.vector, str(quote.score), quote.document) == (
        CvssSource.NIST,
        "AV:N/AC:L/Au:N/C:P/I:P/A:P",
        "7.5",
        "nvd:CVE-2099-0101",
    )


def test_a_fork_lag_match_is_scored_and_filed_unverified_never_eliminated(
    engine: Engine, tmp_path: Path
) -> None:
    upstream = ForkUpstream(
        identity="example.test/acme/parse-kit",
        package=KIT,
        ecosystem=Ecosystem.NPM,
        tracked_version=Version("2.3.0"),
        evidence=(ForkEvidence(file="third_party/parse-kit/package.json", line=3, quote="2.3.0"),),
        advisories=(PARSE_KIT,),
    )
    untracked = upstream.model_copy(update={"package": "@acme/other-kit", "tracked_version": None})
    fact = ForkLagFact(upstreams=(upstream, untracked), network="ok")
    matches, leads, gaps = ExposureService.scanner_inputs(fork_lag=fact)
    assert [(m.scanner, m.fork, m.locations) for m in matches] == [
        (MatchScanner.FORK_LAG, True, ("third_party/parse-kit/package.json:3",))
    ]
    assert [(lead.module, lead.reason.value) for lead in leads] == [
        ("@acme/other-kit", "no_installed_version")
    ]
    assert gaps == []
    service, head, http = world(engine, tmp_path)
    served_daily(http)
    daily(service)
    serve(http)
    [result] = service.adjudicate(head, matches).results
    assert result.dependency.fork is True
    assert (result.outcome, result.unverified, result.gap) == (
        MatchOutcome.FINDING,
        True,
        ImpactState.UNDETERMINED,
    )
    assert result.dependency.gap is None or result.dependency.gap is DependencyGap.UNDETERMINED
    assert result.cvss.selected is not None and result.cvss.selected.vector == NIST


def test_the_same_matches_give_the_same_result_whatever_order(
    engine: Engine, tmp_path: Path
) -> None:
    service, head, http = world(engine, tmp_path)
    served_daily(http)
    daily(service)
    serve(http, vex=csaf(CVE, {"known_affected": ["EXP-9:parse-kit"]}))
    pair = [match(), match(advisory=GHSA, scanner=MatchScanner.GRYPE)]
    first = service.adjudicate(head, pair).model_dump_json()
    assert service.adjudicate(head, pair[::-1]).model_dump_json() == first


@pytest.mark.parametrize("status", [404, 503])
def test_a_keep_failure_names_the_status_the_source_answered(
    engine: Engine, tmp_path: Path, status: int
) -> None:
    service, _, http = world(engine, tmp_path)
    served_daily(http)
    daily(service)
    http.answers["https://nvd.test/cves?cveId=CVE-2099-0101"] = ServiceError(
        f"HTTP {status}", status=status
    )
    [failure] = service.keep_documents("nvd", [CVE]).failed
    assert failure.status == status


@pytest.mark.parametrize(
    ("network", "failure"), [("skipped", "coverage_unknown"), ("error: HTTP 503", "error")]
)
def test_a_fork_lag_input_that_didnt_look_up_advisories_is_a_gap_never_no_matches(
    network: str, failure: str
) -> None:
    upstream = ForkUpstream(
        identity="example.test/acme/parse-kit",
        package=KIT,
        ecosystem=Ecosystem.NPM,
        tracked_version=Version("2.3.0"),
    )
    _, _, gaps = ExposureService.scanner_inputs(
        fork_lag=ForkLagFact(upstreams=(upstream,), network=network)
    )
    assert [(g.scanner, g.failure.value) for g in gaps] == [(MatchScanner.FORK_LAG, failure)]
    assert ExposureService.scanner_inputs(fork_lag=ForkLagFact(network="skipped"))[2] == []


def test_a_document_two_reads_find_unreadable_is_one_gap_with_its_error(
    engine: Engine, tmp_path: Path
) -> None:
    service, head, http = world(engine, tmp_path)
    serve(http, vex=csaf(CVE, {"known_affected": ["EXP-9:parse-kit"]}))
    service.refresh_documents("vex", [CVE])
    kept = service.stored_document("vex", CVE)
    assert kept is not None
    key = next(k for k in service._objects._blobs if kept.digest in str(k))  # type: ignore[attr-defined]
    service._objects._blobs[key] = b'{"tampered": 1}'  # type: ignore[attr-defined]
    for _ in range(3):  # any process, any hash seed: one gap, the pre-scan's own
        [result] = service.adjudicate(head, [match()], read_only=True).results
        vex_gaps = [g for g in result.document_gaps if g.source == "vex"]
        assert [(g.reason, g.error is not None) for g in vex_gaps] == [
            (DocumentGapReason.UNREADABLE, True)
        ]


def test_a_write_run_reads_an_unreadable_manifest_as_a_gap_never_an_error(
    engine: Engine, tmp_path: Path
) -> None:
    service, head, http = world(engine, tmp_path)
    served_daily(http)
    daily(service)
    serve(http)
    with SqlTraustUnitOfWork(engine) as uow:
        latest = uow.feed_snapshots.latest("nvd-documents")
        assert latest is not None
        uri = uow.artifacts.get(latest.artifact_id).uri
    service._objects.put(ObjectKey.parse(uri), b'{"tampered": 1}')  # type: ignore[attr-defined]
    [result] = service.adjudicate(head, [match()]).results
    assert [(g.source, g.reason) for g in result.document_gaps if g.source == "nvd"] == [
        ("nvd", DocumentGapReason.UNREADABLE)
    ]


def test_a_read_only_run_reads_vendor_statements_through_a_cve_alias(
    engine: Engine, tmp_path: Path
) -> None:
    by_ghsa = PARSE_KIT.model_copy(update={"identifier": GHSA, "aliases": (CVE,)})
    service, head, http = world(engine, tmp_path, by_ghsa)
    serve(http, vex=csaf(CVE, {"known_affected": ["EXP-9:parse-kit"]}))
    service.refresh_documents("vex", [CVE])
    [result] = service.adjudicate(head, [match(advisory=GHSA)], read_only=True).results
    assert [(s.product_id, s.status) for s in result.vendor] == [
        ("EXP-9:parse-kit", VexStatus.AFFECTED)
    ]


def test_an_adjudication_round_trips_through_its_own_json(engine: Engine, tmp_path: Path) -> None:
    service, head, http = world(engine, tmp_path)
    served_daily(http)
    daily(service)
    serve(http, vex=csaf(CVE, {"known_affected": ["EXP-9:parse-kit"]}))
    answer = service.adjudicate(head, [match()])
    assert MatchAdjudications.model_validate_json(answer.model_dump_json()) == answer


def test_a_held_document_whose_bytes_were_lost_is_a_gap_even_when_its_refetch_is_a_404(
    engine: Engine, tmp_path: Path
) -> None:
    service, head, http = world(engine, tmp_path)
    served_daily(http)
    daily(service)
    serve(http)
    service.refresh_documents("nvd", ["CVE-2099-0999", CVE])
    kept = service.stored_document("nvd", CVE)
    assert kept is not None
    lost = next(k for k in service._objects._blobs if kept.digest in str(k))  # type: ignore[attr-defined]
    del service._objects._blobs[lost]  # type: ignore[attr-defined]
    http.answers["https://nvd.test/cves?cveId=CVE-2099-0101"] = ServiceError("HTTP 404", status=404)
    [result] = service.adjudicate(head, [match()]).results
    assert [(g.source, g.reason) for g in result.document_gaps] == [
        (DocumentSource.NVD, DocumentGapReason.UNREADABLE)
    ]
    assert CvssSource.NIST not in {s.source for s in result.cvss.authority_scores}


def test_one_documents_statements_for_two_cves_keep_each_cves_flags(
    engine: Engine, tmp_path: Path
) -> None:
    second = AdvisoryIdentifier("CVE-2099-0102")
    both = PARSE_KIT.model_copy(update={"aliases": (GHSA, second)})
    service, head, http = world(engine, tmp_path, both)
    served_daily(http)
    daily(service)
    doc = json.loads(csaf(CVE, {"known_not_affected": ["EXP-8:parse-kit"]}, scored=False))
    first = doc["vulnerabilities"][0]
    first["flags"] = [{"label": "component_not_present", "product_ids": ["EXP-8:parse-kit"]}]
    doc["vulnerabilities"].append(
        first
        | {
            "cve": second,
            "flags": [{"label": "vulnerable_code_not_present", "product_ids": ["EXP-8:parse-kit"]}],
        }
    )
    raw = json.dumps(doc).encode()
    serve(http, vex=raw)
    http.answers["https://vex.test/2099/cve-2099-0102.json"] = raw
    [result] = service.adjudicate(head, [match()]).results
    assert sorted(s.flags for s in result.vendor) == [
        ("component_not_present",),
        ("vulnerable_code_not_present",),
    ]


def test_a_document_gap_names_one_of_the_document_sources() -> None:
    with pytest.raises(pydantic.ValidationError):
        DocumentGap(source="elsewhere", identifier=CVE, reason=DocumentGapReason.NOT_KEPT)  # type: ignore[arg-type]
