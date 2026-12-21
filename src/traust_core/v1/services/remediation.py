from __future__ import annotations

import logging
import re
from collections import Counter, defaultdict
from collections.abc import Collection, Iterator, Mapping, Sequence
from contextlib import AbstractContextManager, contextmanager, nullcontext
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol, overload
from urllib.parse import urlsplit
from uuid import UUID

import pydantic

from traust_core.v1.errors import (
    ConfigError,
    ConflictError,
    ForbiddenError,
    IntegrityError,
    NotFoundError,
    RemovedSecretError,
    ValidationError,
)
from traust_core.v1.models.analysis_results import ResultKind
from traust_core.v1.models.artifacts import (
    FleetFixArtifact,
    RemediationArtifact,
    VerificationArtifact,
)
from traust_core.v1.models.assessment import (
    ASSESSMENT_COMPLETED,
    Artifact,
    Assessment,
    AssessmentKind,
)
from traust_core.v1.models.base import Model
from traust_core.v1.models.common import (
    ArtifactRef,
    Page,
    PageRequest,
    Provenance,
    every_item,
)
from traust_core.v1.models.detection_quality import SEVERITY_ORDER
from traust_core.v1.models.findings import (
    Decision,
    FindingContext,
    FindingExternalRef,
    FindingFilter,
    FindingState,
    FindingView,
)
from traust_core.v1.models.identity import Principal
from traust_core.v1.models.integrity import sha256_hex
from traust_core.v1.models.inventory import OrgName, RepositoryRef, default_line, ref_line
from traust_core.v1.models.operations import (
    OPEN_ORDER_STATES,
    REMEDIATE_FINDING,
    AssetName,
    ConfigDigest,
    JobResult,
    OrderFilter,
    OrderReason,
    OrderRequest,
    RecordKind,
    RunOrder,
    WorkerId,
)
from traust_core.v1.models.remediation import (
    FIXED_VERDICTS,
    OVER,
    Check,
    CheckOutcome,
    EvidenceItem,
    ExternalRef,
    FindingVerdict,
    FleetFix,
    FleetFixRun,
    FleetScope,
    FleetTarget,
    Fork,
    PatchNarrative,
    PatchResult,
    ProgressReport,
    Propagation,
    PropagationEvidence,
    RemediationDraft,
    RemediationInput,
    RemediationItem,
    RepositoryCandidates,
    ScanFact,
    SweepEntry,
    Verification,
    VerificationFilter,
    VerificationInput,
    VerificationItem,
    VerifySweep,
    WorkItem,
    WorkItemFilter,
    check_verification,
    checks_status,
    furthest,
    golden_failures,
    in_scope,
    preferred_strategy,
    propagated,
    regression_candidates,
    resolution_for,
    scanner_differential,
    verdict_statement,
)
from traust_core.v1.models.values import HttpsRepoUrl
from traust_core.v1.models.vocabulary import (
    ActorKind,
    DispositionResolution,
    EvidenceGrade,
    FixStrategy,
    FleetFixMatcherKind,
    ForkHost,
    ForkVisibility,
    RefKind,
    RemediationStatus,
    Severity,
    Validity,
    VerificationVerdict,
)
from traust_core.v1.providers.checkout import NumstatRow
from traust_core.v1.providers.clock import Clock
from traust_core.v1.providers.comments import JIRA
from traust_core.v1.providers.fleet_fix import FleetFixApplier, GoldenRunner
from traust_core.v1.rendering.markdown import MarkdownRenderer, Report, Section, Table
from traust_core.v1.repositories.contract import TraustUnitOfWork
from traust_core.v1.repositories.unit_of_work import RecordingLock
from traust_core.v1.services.artifact_publishing import (
    ArtifactPublisher,
    AssessmentLog,
    StagedArtifact,
)
from traust_core.v1.services.assessment import AssessmentService
from traust_core.v1.services.exposure import ExposureService
from traust_core.v1.services.findings.service import FindingService
from traust_core.v1.services.order_binding import order_binding
from traust_core.v1.services.portfolio import Inventory, PortfolioService
from traust_core.v1.services.validation import ValidationService

if TYPE_CHECKING:
    from traust_core.v1.services.operations import OpsService

log = logging.getLogger(__name__)

REMEDIATION = AssessmentKind.REMEDIATION
# The remediation report's `fork.fix_branch` (traust-contracts remediation schema): a branch
# scheduled here becomes that field, so it must pass it as well as git's rules.
_FIX_BRANCH = re.compile(r"[A-Za-z0-9._/-]{1,200}")
ASSESSOR = "skill:remediate-finding"
FLEET_FIX = AssessmentKind.FLEET_FIX
FLEET_FIX_ASSESSOR = "skill:fleet-fix"
FLEET_FIX_ORDER = AssetName("fleet-fix")
_FLEET_FIX_CONFIG = "fleet-fix:"
_FINAL = frozenset({"merged", "abandoned"})
_READY = frozenset({"checks_passed", "revalidated_fixed", "pr_opened"})
_SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITY_ORDER)}


class RemediationConfig(Model):
    """Where fixes are pushed: the deployment's mirror org, its patch-repository name prefix
    and its own forge hosts; and the machine identity fix commits are authored under."""

    fork_org: OrgName | None = None
    private_forge_hosts: tuple[str, ...] = ()
    patch_prefix: str = pydantic.Field(default="patch-", pattern=r"^[A-Za-z0-9_][A-Za-z0-9._-]*$")
    fix_branch_prefix: str = pydantic.Field(default="fix", pattern=r"^[A-Za-z0-9._-]+$")
    committer: str = pydantic.Field(
        default="traust-remediation", pattern=r"^[a-z0-9][a-z0-9-]*-remediation$"
    )

    @pydantic.field_validator("private_forge_hosts")
    @classmethod
    def _bare_hosts(cls, hosts: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(
            h.strip().lower().removeprefix("https://").removeprefix("http://").rstrip("/")
            for h in hosts
            if h.strip()
        )


class ForkPolicy:
    """Where fixes go: the inventory's private mirror, else the fork-prefix convention in
    the fork org for GitHub, else the repository itself on the deployment's own forge; never
    a public repository."""

    def __init__(self, config: RemediationConfig, forge_hosts: Mapping[str, str]) -> None:
        self._config = config
        self._kinds = {h.lower(): k for h, k in forge_hosts.items()}

    @property
    def hosts(self) -> Mapping[str, str]:
        """The deployment's forge hosts and their kinds."""
        return dict(self._kinds)

    def resolve(self, repository_url: str, mirror_url: str | None) -> Fork:
        if mirror_url is not None:
            return self.of(_url(mirror_url), ForkVisibility.PRIVATE)
        return self.convention(repository_url)[0]

    def convention(self, repository_url: str) -> tuple[Fork, ...]:
        """The convention fallback's forks, the provisioner's candidate order: the plain
        {prefix}<name> in the fork org, then the owner-qualified {prefix}<owner>-<name> the
        provisioner takes when another upstream already holds the plain name."""
        upstream = _url(repository_url)
        if upstream.host == "github.com":
            if self._config.fork_org is None:
                raise ConfigError("remediation.fork_org is not set: no org to mirror GitHub into")
            owner, _, name = upstream.path.rpartition("/")
            candidates = (name, f"{owner}-{name}") if owner else (name,)
            prefix, org = self._config.patch_prefix, self._config.fork_org
            return tuple(
                self.of(
                    HttpsRepoUrl("github.com", f"{org}/{prefix}{c}"),
                    ForkVisibility.PRIVATE,
                )
                for c in candidates
            )
        if any(
            upstream.host == h or upstream.host.endswith(f".{h}")
            for h in self._config.private_forge_hosts
        ):
            return (self.of(upstream, ForkVisibility.INTERNAL),)
        raise NotFoundError(f"no fork for {repository_url}: not GitHub nor a private forge host")

    def is_convention_fork(self, repository_url: str, fork_url: str) -> bool:
        """Whether the URL is a convention fork of the repository: the fork org on GitHub,
        its repository name carrying the configured patch prefix — the provisioner couples
        on the prefix, not on core's exact candidate spelling."""
        upstream = _url(repository_url)
        if upstream.host != "github.com" or self._config.fork_org is None:
            return False
        try:
            fork = _url(fork_url)
        except ValidationError:
            return False
        return (
            fork.host == "github.com"
            and fork.path.split("/", 1)[0] == self._config.fork_org
            and fork.path.rsplit("/", 1)[-1].startswith(self._config.patch_prefix)
        )

    def before_convention(self, repository_url: str) -> Fork | None:
        """The fork this policy answered before the prefix convention: the bare repository
        name in the fork org, GitHub only — None where today's answer was already the old
        one's (a registered mirror, or the repository itself on a private forge)."""
        upstream = _url(repository_url)
        if upstream.host != "github.com" or self._config.fork_org is None:
            return None
        name = upstream.path.rsplit("/", 1)[-1]
        return self.of(
            HttpsRepoUrl("github.com", f"{self._config.fork_org}/{name}"), ForkVisibility.PRIVATE
        )

    @property
    def committer(self) -> str:
        """The machine identity fix commits are authored under (`<name>@localhost`)."""
        return self._config.committer

    def fix_branch(self, finding_id: UUID, title: str) -> str:
        slug = re.sub(r"[^A-Za-z0-9]+", "-", title).strip("-").lower()[:40]
        return "/".join(p for p in (self._config.fix_branch_prefix, str(finding_id), slug) if p)

    def of(self, url: HttpsRepoUrl, visibility: ForkVisibility) -> Fork:
        kind = self._kinds.get(url.host)
        return Fork(
            host=ForkHost(kind) if kind in {h.value for h in ForkHost} else ForkHost.OTHER,
            owner=OrgName(url.path.split("/", 1)[0]),
            url=url,
            visibility=visibility,
        )


def _url(raw: str) -> HttpsRepoUrl:
    return HttpsRepoUrl.parse(raw.rstrip("/"), [urlsplit(raw).hostname or ""])


class GitWorkspace(Protocol):
    """A local checkout read through git (`GitCheckout`)."""

    def reachable(self, checkout: Path, sha: str) -> bool: ...

    def head(self, checkout: Path) -> str: ...

    def diff(self, checkout: Path, anchor: str) -> str: ...

    def numstat(self, checkout: Path, anchor: str) -> list[NumstatRow]: ...

    def change_types(self, checkout: Path, anchor: str) -> dict[str, str]: ...


@dataclass(frozen=True, slots=True)
class _RemediationRecording:
    document: RemediationArtifact
    item: WorkItem
    report: StagedArtifact | ArtifactRef
    patch: StagedArtifact | None
    patch_refusal: str | None


def _recording_ops(
    ops: OpsService | None,
    uow: TraustUnitOfWork,
    findings: FindingService,
    publisher: ArtifactPublisher,
) -> OpsService:
    if ops is None:
        raise ConfigError("leased report recording requires operations authorization")
    writers = (
        ops._uow,
        publisher._uow,
        findings._uow,
        findings.decisions._uow,
        findings.intake._uow,
    )
    if any(writer is not uow for writer in writers):
        raise ConfigError("recording, finding writers and operations must share a unit of work")
    return ops


class RemediationService:
    def __init__(
        self,
        uow: TraustUnitOfWork,
        findings: FindingService,
        *,
        assessment: AssessmentService,
        clock: Clock,
        forks: ForkPolicy,
        publisher: ArtifactPublisher,
        portfolio: PortfolioService,
        exposure: ExposureService,
        ops: OpsService,
        git: GitWorkspace,
        validation: ValidationService,
        applier: FleetFixApplier | None = None,
        goldens: GoldenRunner | None = None,
        recording: OpsService | None = None,
    ) -> None:
        self._uow = uow
        self._inventory = Inventory(uow, forks.hosts)
        self._log = AssessmentLog(uow)
        self._assessment = assessment
        self._findings = findings
        self._clock = clock
        self._forks = forks
        self._publisher = publisher
        self._portfolio = portfolio
        self._exposure = exposure
        self._ops = ops
        self._git = git
        self._validation = validation
        self._applier = applier
        self._goldens = goldens
        self._recording = recording

    def open(self, finding_ids: Sequence[UUID], repository_ref_id: UUID) -> WorkItem:
        """A work item for confirmed, open findings of the commit's repository (legacy manifest
        row); the same findings again are the same work item."""
        wanted = tuple(sorted(set(finding_ids), key=str))
        if not wanted:
            raise ValidationError("a work item needs at least one finding")
        ref = self._inventory.get_ref(repository_ref_id)
        views = self._findings.list_by_ids(wanted, repository_ref_id=repository_ref_id)
        for v in views:
            if v.disposition is None or v.disposition.validity != Validity.CONFIRMED:
                raise ValidationError(f"finding {v.finding.id} is not confirmed")
            if not v.is_open():
                raise ValidationError(f"finding {v.finding.id} is closed")
        for item in self._active(ref.repository_id):
            if (item.finding_ids, item.repository_ref_id) == (wanted, repository_ref_id):
                return item
            if overlap := set(item.finding_ids) & set(wanted):
                listed = ", ".join(sorted(map(str, overlap)))
                raise ConflictError(f"work item {item.work_item_id} already covers {listed}")
        # the assessment and its candidate decisions land together: never a work item without
        # findings
        with self._uow.write() as uow:
            assessment = self._log.open(
                Assessment(
                    repository_ref_id=repository_ref_id,
                    kind=REMEDIATION,
                    status=ASSESSMENT_COMPLETED,
                    assessor=ASSESSOR,
                    assessor_version="",
                    occurred_at=self._clock.now(),
                )
            )
            assert assessment.id is not None
            self._findings.decisions.record_resolution(
                assessment.id, wanted, resolution_for(RemediationStatus("candidate")), "candidate"
            )
            uow.commit()
        self._uow.after_commit(
            lambda: log.info("work item %s opened for %d findings", assessment.id, len(wanted))
        )
        return self.get(assessment.id)

    def prepare(self, work_item_id: UUID) -> RemediationInput:
        """What the skill patches: the findings as they stand with their latest validation and
        audit suggestion, the commit, the fork and branch, and the commit's machine author."""
        item = self.get(work_item_id)
        subject = self._inventory.subject(item.repository_ref_id, work_item_id)
        views = self._findings.list_by_ids(item.finding_ids)
        # a scheduled effort pushes where its order says (fork and branch, checked at
        # scheduling), whatever the policy says since; the rest go where the policy says now
        order = self.scheduled_order(work_item_id)
        fork = item.fork or (
            self._scheduled_fork(order, subject.repository_url)
            if order is not None
            else self.resolve_fork(subject.repository_id)
        )
        self.refuse_public(str(fork.url))  # a fork that turned public since is no push target
        return RemediationInput(
            subject=subject,
            findings=FindingContext(),
            prepared_at=self._clock.now(),
            work_item=item,
            items=tuple(
                RemediationItem(
                    finding=v,
                    decisions=tuple(self._findings.history(v.finding.id)),  # type: ignore[arg-type]
                    strategy=preferred_strategy(v),
                    validation=next(iter(self._validation.attempts(v.finding.id)), None),  # type: ignore[arg-type]
                    remediation_hint=self._hint(v),
                )
                for v in views
            ),
            fork=fork,
            fix_branch=order.fork_branch
            if order is not None and order.fork_branch is not None
            else self._forks.fix_branch(views[0].finding.id, views[0].finding.title),  # type: ignore[arg-type]
            committer=self._forks.committer,
        )

    def _scheduled_fork(self, order: RunOrder, repository_url: str) -> Fork:
        """The fork a scheduled order names: the repository itself on a private forge
        (internal), else a private mirror."""
        assert order.fork_url is not None
        url = _url(order.fork_url)
        internal = str(url) == str(_url(repository_url))
        return self._forks.of(url, ForkVisibility.INTERNAL if internal else ForkVisibility.PRIVATE)

    def _hint(self, view: FindingView) -> str | None:
        """The `remediation` text of the finding's report row: the same row, chosen through
        the same intake binding, as the finding's page shows (`FindingService.report_row`);
        None when no readable report states the finding."""
        assert view.finding.id is not None
        row = self._findings.report_row(view.finding.id)
        return None if row is None or row.remediation is None else str(row.remediation)

    def assemble(
        self,
        work_item_id: UUID,
        workspace: Path,
        narrative: PatchNarrative,
        checks: Sequence[Check],
    ) -> RemediationDraft:
        """The work item's report from the workspace's commits since its commit, the agent's
        narrative and the checks, schema-checked but not recorded (`record` is the next step)."""
        if not checks:
            raise ValidationError(f"work item {work_item_id}: a report needs at least one check")
        prepared = self.prepare(work_item_id)
        subject, item = prepared.subject, prepared.work_item
        base = subject.sha
        if not self._git.reachable(workspace, base):
            raise ValidationError(f"commit {base} is not in the workspace {workspace}")
        status = narrative.status or checks_status(checks)
        rows = self._git.numstat(workspace, base)
        if not rows and status != "abandoned":
            raise ValidationError(f"workspace {workspace}: nothing committed since {base}")
        # An abandoned item (already fixed upstream) has no patch: the schema still wants a row.
        rows = rows or [NumstatRow("(no changes)", 0, 0)]
        changes = self._git.change_types(workspace, base)
        diff = self._git.diff(workspace, base)
        diff_bytes = (diff if diff.endswith("\n") else diff + "\n").encode()
        findings = [_source_finding(i) for i in prepared.items]
        passed = sum(c.outcome == CheckOutcome.PASS for c in checks)
        patch: dict[str, Any] = {
            "strategy": narrative.strategy,
            "rationale": narrative.rationale,
            "behaviour_change": narrative.behaviour_change,
            "files_changed": [
                {
                    "path": r.path,
                    "change_type": changes.get(r.path, "modified"),
                    "additions": r.added,
                    "deletions": r.deleted,
                }
                for r in rows
            ],
            "diffstat": {
                "files": len(rows),
                "additions": sum(r.added for r in rows),
                "deletions": sum(r.deleted for r in rows),
            },
            "diff_path": f"{work_item_id}-patch.diff",
            "diff_sha256": sha256_hex(diff_bytes),
            "tests_added": list(narrative.tests_added),
        }
        if narrative.residual_risk:
            patch["residual_risk"] = narrative.residual_risk
        metadata: dict[str, Any] = {
            "date": self._clock.now().date().isoformat(),
            "harness_version": narrative.harness_version,
            "logical_product": narrative.logical_product,
            "repository": subject.repository_url,
            "audited_commit": base,
        }
        if item.tracker is not None and item.tracker.system == JIRA:
            metadata["jira_keys"] = [item.tracker.ref]
        doc: dict[str, Any] = {
            "title": f"{subject.repository_url.rstrip('/').rsplit('/', 1)[-1]} — automated "
            f"remediation for {findings[0]['title']}",
            "metadata": metadata,
            "source_findings": findings,
            "fork": {
                "url": str(prepared.fork.url),
                "host": prepared.fork.host,
                "visibility": prepared.fork.visibility,
                "upstream_remote": subject.repository_url,
                "base_ref": base,
                "base_commit": base,
                "fix_branch": prepared.fix_branch,
                "fix_commit": self._git.head(workspace),
            },
            "patch": patch,
            "checks": [c.model_dump(mode="json", exclude_none=True) for c in checks],
            "summary": {
                "status": status,
                "checks_passed": passed,
                "checks_total": len(checks),
                "findings_addressed": len(findings),
                "ready_for_review": status in _READY,
            },
        }
        if narrative.evidence:
            doc["evidence"] = [
                e.model_dump(mode="json", exclude_none=True) for e in narrative.evidence
            ]
        if narrative.notes:
            doc["notes"] = narrative.notes
        log.info("work item %s: report assembled, %d files, %s", work_item_id, len(rows), status)
        return RemediationDraft(report=RemediationArtifact.from_document(doc), diff=diff_bytes)

    def candidates(self, product_id: UUID) -> list[RepositoryCandidates]:
        """Each repository the product ships with confirmed, open findings no open work item
        covers yet: worst severity first, then most findings, then by URL."""
        shipped: defaultdict[UUID, list[UUID]] = defaultdict(list)
        for ref in self._portfolio.list_product_refs(product_id):
            shipped[ref.repository_id].append(ref.id)  # type: ignore[arg-type]
        found = []
        for repository_id, ref_ids in shipped.items():
            covered = {f for i in self._active(repository_id) for f in i.finding_ids}
            views = sorted(
                (
                    v
                    for v in self._findings.all(
                        FindingFilter(
                            repository_id=repository_id, validity=Validity.CONFIRMED, open=True
                        )
                    )
                    if v.finding.id not in covered
                ),
                key=lambda v: (_rank(v), str(v.finding.id)),
            )
            if views:
                found.append(
                    RepositoryCandidates(
                        repository_id=repository_id,
                        url=self._inventory.get_repository(repository_id).url,
                        repository_ref_ids=tuple(ref_ids),
                        findings=tuple(views),
                    )
                )
        return sorted(
            found,
            key=lambda c: (_rank(c.findings[0]), -len(c.findings), c.url),
        )

    def scheduled_order(self, work_item_id: UUID) -> RunOrder | None:
        """The order that scheduled the work item's effort, when scheduling vouches for its
        fork facts; None for an item opened by hand or by an order it doesn't."""
        order = self._ops.order_for_work_item(work_item_id)
        if order is None or order.repository_id is None:
            return None
        return order if self.vouched(order) else None

    def policy_fork(self, repository_id: UUID) -> Fork | None:
        """The repository's remediation fork, or None when the policy can no longer name one
        (a fork org or forge host unset since): its orders are then unvouched, not an error."""
        try:
            return self.resolve_fork(repository_id)
        except (ConfigError, NotFoundError, ValidationError) as e:
            log.warning("repository %s: remediation fork unresolved: %s", repository_id, e)
            return None

    def vouched(self, order: RunOrder, forks: dict[UUID, Fork | None] | None = None) -> bool:
        """Whether scheduling vouches for the order's fork facts: its scheduling stamp
        (contracts#130), or, for an order from before the stamp, today's fork policy — or
        the bare name that policy answered before the prefix convention — read once per
        repository into `forks` when given."""
        if (
            order.fork_scheduled_at is not None
            and order.fork_url is not None
            and order.fork_branch is not None
        ):
            return True
        if order.repository_id is None:
            return False
        cache = {} if forks is None else forks
        if order.repository_id not in cache:
            cache[order.repository_id] = self.policy_fork(order.repository_id)
        if self.vouches(order, cache[order.repository_id]):
            return True
        return self._vouched_before_convention(order)

    def _vouched_before_convention(self, order: RunOrder) -> bool:
        """Whether an unstamped order names the bare fork the policy answered before the
        prefix convention: an era's door-set facts stay vouched across the change — the
        bare name is computed from the repository, never read off the order, and a fork the
        inventory has since proven another upstream's never vouches."""
        if order.fork_url is None or order.fork_branch is None:
            return False
        assert order.repository_id is not None
        repository = self._inventory.get_repository(order.repository_id)
        fork = self._forks.before_convention(repository.url)
        if fork is None or order.fork_url != str(fork.url):
            return False
        if self._foreign(order.fork_url, order.repository_id):
            return False
        try:
            check_fix_branch(order.fork_branch)
        except ValidationError:
            return False
        return True

    @staticmethod
    def vouches(order: RunOrder, fork: Fork | None) -> bool:
        """Whether an unstamped order's fork facts are what scheduling would set today: the
        repository's remediation fork and a fix branch (the generic orders door once took
        unchecked ones)."""
        if fork is None or order.fork_url is None or order.fork_branch is None:
            return False
        if order.fork_url != str(fork.url):
            return False
        try:
            check_fix_branch(order.fork_branch)
        except ValidationError:
            return False
        return True

    def resolve_fork(self, repository_id: UUID) -> Fork:
        fork = self.resolve_forks(repository_id)[0]
        self.refuse_public(str(fork.url))
        return fork

    def resolve_forks(self, repository_id: UUID) -> tuple[Fork, ...]:
        """The repository's remediation forks, the first the policy's answer: the inventory's
        registered mirror alone when one exists (authoritative), else the naming convention's
        candidates minus any the inventory knows as another upstream's mirror — the
        provisioner picks between what remains on GitHub. A public occupant of the plain
        name is exactly when the provisioner falls back to the owner-qualified one, so the
        public refusal is the caller's, on the target it chose."""
        repository = self._inventory.get_repository(repository_id)
        mirror = self._inventory.private_mirror(repository_id)
        if mirror is not None:
            return (self._forks.resolve(repository.url, mirror.url),)
        assert repository.id is not None
        forks = tuple(
            fork
            for fork in self._forks.convention(repository.url)
            if not self._foreign(str(fork.url), repository.id)
        )
        if not forks:
            raise NotFoundError(
                f"no fork for {repository.url}: every convention name belongs to another upstream"
            )
        return forks

    def accepts_fork(self, repository_id: UUID, fork_url: str) -> bool:
        """Whether the scheduling door accepts the URL as the repository's remediation fork:
        the registered mirror exactly (authoritative), or a private forge's repository
        itself exactly, else — the GitHub convention — any fork-shaped URL: the fork org on
        GitHub, its name carrying the configured patch prefix (the provisioner couples on
        the prefix, not on core's candidate spelling), and never one the inventory knows as
        another upstream's mirror."""
        repository = self._inventory.get_repository(repository_id)
        mirror = self._inventory.private_mirror(repository_id)
        if mirror is None and _url(repository.url).host == "github.com":
            return self._forks.is_convention_fork(repository.url, fork_url) and not self._foreign(
                fork_url, repository_id
            )
        fork = self._forks.resolve(repository.url, None if mirror is None else mirror.url)
        return fork_url == str(fork.url)

    def _foreign(self, fork_url: str, repository_id: UUID) -> bool:
        """Whether the inventory's word rules the URL out as this repository's fork: a
        repository it knows that is not provably this one's mirror — another upstream's, or
        a registration without provenance — is never a push target; one the inventory does
        not know is the provisioner's creation to own (the provenance backfill is what lets
        a known registration prove itself)."""
        known = self._inventory.find_repository(fork_url)
        return known is not None and known.upstream_id != repository_id

    def refuse_public(self, fork_url: str) -> None:
        """The policy names where a fix goes; the forge's word on visibility, as the inventory
        records it, overrides that label: a public repository never takes an unpublished fix."""
        known = self._inventory.find_repository(fork_url)
        if known is not None and known.public:
            raise ValidationError(f"{fork_url} is a public repository: a fix never goes there")

    def record_progress(
        self, work_item_id: UUID, status: RemediationStatus, *, rationale: str | None = None
    ) -> WorkItem:
        """Move the work item to `status` (forward only); the same status again is a no-op.
        A remediation scheduled on the item follows it, in the same transaction."""
        item = self.get(work_item_id)
        self._record_progress(item, status, rationale=rationale)
        return self.get(work_item_id)

    def _record_progress(
        self,
        item: WorkItem,
        status: RemediationStatus,
        artifact_id: UUID | None = None,
        *,
        replay: bool = False,
        rationale: str | None = None,
    ) -> RemediationStatus:
        with self._uow.write() as uow:
            self._findings.lock_findings(item.finding_ids)
            current = item.model_copy(
                update={
                    "status": furthest(
                        d.reason
                        for d in self._findings.decisions.for_assessments((item.work_item_id,))
                        if d.reason
                    )
                }
            )
            if current.status == status or (
                replay
                and (current.status in _FINAL or furthest((current.status, status)) != status)
            ):
                return current.status
            current.advance(status)
            views = self._findings.list_by_ids(
                item.finding_ids, repository_ref_id=item.repository_ref_id
            )
            resolutions: dict[UUID, DispositionResolution | None] = {}
            for view in views:
                assert view.finding.id is not None
                resolutions[view.finding.id] = resolution_for(status) if view.is_open() else None
            self._findings.decisions.record_resolution(
                item.work_item_id,
                item.finding_ids,
                None,
                status,
                artifact_id,
                resolutions=resolutions,
                rationales=None
                if rationale is None
                else {finding_id: rationale for finding_id in item.finding_ids},
            )
            uow.commit()
        self._uow.after_commit(
            lambda: log.info("work item %s: %s -> %s", item.work_item_id, current.status, status)
        )
        return status

    def record_outcome(
        self, work_item_id: UUID, outcome: ProgressReport, principal: Principal
    ) -> WorkItem:
        """End an attempt from outside a run, where a run's report cannot say it: a PR merged
        upstream (the commit it merged as) or abandoned. A verified person may say it, or a
        machine granted remediation recording on the item's repository — filing happens
        outside order leases, so no lease is bound."""
        # before the read: a caller refused here learns nothing about whether the item exists
        self._ops.authorize_recorder(REMEDIATE_FINDING, principal)
        item = self.get(work_item_id)
        repository_id = self._inventory.get_ref(item.repository_ref_id).repository_id
        self._ops.authorize_write(REMEDIATE_FINDING, repository_id, principal)
        with self._uow.write() as uow:
            # a concurrent report for the item waits here, then sees this outcome
            self._findings.lock_findings(item.finding_ids)
            moved = self.record_progress(work_item_id, outcome.status, rationale=outcome.rationale)
            uow.commit()
        return moved

    def record_pull_request(
        self, work_item_id: UUID, tracker: ExternalRef, principal: Principal
    ) -> WorkItem:
        """Attach an actual PR to this attempt and advance it atomically. A verified person
        may record it, or a ServiceAccount granted remediation recording on the item's
        repository — the filing loop records the PRs it opens, outside any order lease
        (the outcome door's shape)."""
        # before the read: a caller refused here learns nothing about whether the item exists
        self._ops.authorize_recorder(REMEDIATE_FINDING, principal)
        item = self.get(work_item_id)
        repository_id = self._inventory.get_ref(item.repository_ref_id).repository_id
        self._ops.authorize_write(REMEDIATE_FINDING, repository_id, principal)
        if not tracker.system.strip():
            raise ValidationError("pull request system must not be blank")
        _url(tracker.ref)
        with self._uow.write() as uow:
            item = self.get(work_item_id)
            self._findings.lock_findings(item.finding_ids)
            item = self.get(work_item_id)
            links = self._findings.records.external_refs_for_assessments((work_item_id,))
            if links:
                if any((link.system, link.ref) != (tracker.system, tracker.ref) for link in links):
                    raise ConflictError(f"work item {work_item_id} already names another PR")
                return item
            item.advance(RemediationStatus.PR_OPENED)
            for finding_id in item.finding_ids:
                self._findings.records.link_external(
                    finding_id, tracker.system, tracker.ref, assessment_id=work_item_id
                )
            self.record_progress(work_item_id, RemediationStatus.PR_OPENED)
            uow.commit()
        return self.get(work_item_id)

    def record_evidence(self, work_item_id: UUID, evidence: EvidenceItem) -> WorkItem:
        """Evidence before the report: it has no home yet, so it travels in the report."""
        self.get(work_item_id)
        # NEED(remediation-evidence): an artifact's kind is a contracts schema id and
        # patch_evidence has none; until it does, evidence is built by mutation_evidence /
        # property_evidence and recorded with the report (`record`).
        raise ConfigError(
            "NEED(remediation-evidence): no contracts schema holds evidence before the report; "
            f"record {evidence.kind} evidence in work item {work_item_id}'s remediation report"
        )

    def record_order(
        self,
        doc: RemediationArtifact,
        provenance: Provenance,
        run_order_id: UUID,
        principal: Principal,
        *,
        lease_generation: int,
        diff: bytes | None = None,
    ) -> WorkItem:
        """Record a leased remediation run, bound to its repository and any named work item."""

        ops = _recording_ops(self._recording, self._uow, self._findings, self._publisher)
        doc = RemediationArtifact.parse(doc.payload)
        repository = self._inventory.find_repository(doc.metadata.repository)
        if repository is None or repository.id is None:
            raise NotFoundError(f"repository {doc.metadata.repository}")
        with ops.recording(
            order_id=run_order_id,
            principal=principal,
            kind=RecordKind.REMEDIATION,
            repository_id=repository.id,
            provenance=provenance,
            lease_generation=lease_generation,
        ) as order:
            # NEED(contracts: remediation recording section): the door shares the triage
            # allowlist until contracts lands a remediation section, so the allowlist alone
            # would admit a triage order's lease here; only a remediation order records.
            if order.asset != REMEDIATE_FINDING:
                raise ForbiddenError(
                    f"order {run_order_id}: remediation recording requires a"
                    f" {REMEDIATE_FINDING} order, not {order.asset}"
                )
            wanted = tuple(
                sorted({_finding_id(s.finding_ref) for s in doc.source_findings}, key=str)
            )
            covered = {view.finding.repository_id for view in self._findings.list_by_ids(wanted)}
            # A report over several repositories is record()'s payload refusal; one repository
            # other than the lease's is this order trying to write outside its scope.
            if len(covered) == 1 and repository.id not in covered:
                raise ForbiddenError(
                    f"order {run_order_id}: remediation report covers findings of another"
                    " repository"
                )
        staged = self._stage_remediation(
            doc, provenance, order.work_item_id, diff, run_order_id=run_order_id
        )
        with ops.recording(
            order_id=run_order_id,
            principal=principal,
            kind=RecordKind.REMEDIATION,
            repository_id=repository.id,
            provenance=provenance,
            lease_generation=lease_generation,
        ) as current:
            if (current.asset, current.work_item_id) != (order.asset, order.work_item_id):
                raise ConflictError(
                    f"order {run_order_id}: remediation scope changed during upload"
                )
            return self._record_remediation(
                staged, order.id if order.work_item_id is not None else None
            )

    @overload
    def record(
        self,
        doc: RemediationArtifact,
        provenance: Provenance,
        *,
        work_item_id: UUID | None = None,
        diff: bytes | None = None,
    ) -> WorkItem: ...
    @overload
    def record(self, doc: FleetFixArtifact, provenance: Provenance) -> FleetFix: ...
    def record(
        self,
        doc: RemediationArtifact | FleetFixArtifact,
        provenance: Provenance,
        *,
        work_item_id: UUID | None = None,
        diff: bytes | None = None,
    ) -> WorkItem | FleetFix:
        """Record a local report on its work item, or publish a fleet-fix spec."""
        if isinstance(doc, FleetFixArtifact):
            if diff is not None:
                raise ValidationError("fleet-fix specs do not take remediation patch bytes")
            return self._record_fleet_fix(doc, provenance)
        staged = self._stage_remediation(doc, provenance, work_item_id, diff, run_order_id=None)
        return self._record_remediation(staged, None)

    def _stage_remediation(
        self,
        doc: RemediationArtifact,
        provenance: Provenance,
        work_item_id: UUID | None,
        diff: bytes | None,
        *,
        run_order_id: UUID | None,
    ) -> _RemediationRecording:
        doc = RemediationArtifact.parse(doc.payload)
        if doc.fork.visibility == ForkVisibility.PUBLIC:
            raise ValidationError("remediation report pushes to a public fork")
        if doc.pull_request is not None and doc.pull_request.target == "upstream":
            raise ValidationError("remediation report opens an upstream PR: disclosure is manual")
        wanted = tuple(sorted({_finding_id(s.finding_ref) for s in doc.source_findings}, key=str))
        status = RemediationStatus(doc.summary.status)
        digest = sha256_hex(doc.payload)
        item = self._reported_item(wanted, digest, work_item_id)
        if item.reported_by is not None and item.reported_by != run_order_id:
            raise ConflictError(
                f"work item {item.work_item_id}: report belongs to order {item.reported_by}"
            )
        pushed_to = str(_url(doc.fork.url))
        self.refuse_public(pushed_to)
        # a scheduled fix is pushed where it was scheduled: its commit is what verification of
        # that branch later revalidates
        order = self._ops.order_for_work_item(item.work_item_id)
        if order is not None and (order.fork_url or order.fork_branch):
            # an order's fork facts bind its report; ones scheduling can't vouch for bind
            # nothing, so a new report is refused rather than attached unchecked (one already
            # attached still finishes its resolution)
            if item.report is None and not self.vouched(order):
                raise ValidationError(
                    f"work item {item.work_item_id}'s order names a fork scheduling can't "
                    "vouch for: reschedule the fix"
                )
            if (pushed_to, doc.fork.fix_branch) != (order.fork_url, order.fork_branch):
                raise ValidationError(
                    f"remediation report pushes to {pushed_to} {doc.fork.fix_branch}, not the "
                    f"scheduled {order.fork_url} {order.fork_branch}"
                )
        if item.report is None:
            item.advance(status)
        if provenance.artifact is not None:
            published = self._publisher.metadata(provenance.artifact.id)
            if published.kind != RemediationArtifact.schema:
                raise IntegrityError(f"artifact {published.id} is not a remediation document")
            if published.digest != digest:
                raise IntegrityError(
                    f"artifact {published.id}: doc digest {digest} != published {published.digest}"
                )
        if run_order_id is not None:
            self._findings.decisions.require_order_ledger()
        patch, refusal = None, None
        if diff is not None:
            try:
                patch = self._publisher.stage_companion(doc, ResultKind.REMEDIATION_PATCH, diff)
            except RemovedSecretError as error:
                refusal = "; ".join(issue.message for issue in error.issues)
        report = item.report or provenance.artifact or self._publisher.stage(doc)
        return _RemediationRecording(doc, item, report, patch, refusal)

    def _record_remediation(
        self, staged: _RemediationRecording, run_order_id: UUID | None
    ) -> WorkItem:
        doc, item = staged.document, staged.item
        status = RemediationStatus(doc.summary.status)
        digest = sha256_hex(doc.payload)
        if item.report is not None:  # recorded before; finish a run that stopped part-way
            with self._uow.write() as uow:
                self._findings.lock_findings(item.finding_ids)
                if staged.patch is not None or staged.patch_refusal is not None:
                    patch = self._record_patch(staged)
                    if patch is not None:
                        self._log.attach(item.work_item_id, patch.id, patch.digest, run_order_id)
                self._record_progress(item, status, item.report.id, replay=True)
                uow.commit()
            return self.get(item.work_item_id).model_copy(
                update={"patch_refusal": staged.patch_refusal}
            )
        with self._uow.write() as uow:
            self._findings.lock_findings(item.finding_ids)
            held = self._log.documents([self._log.get(item.work_item_id)], (doc.schema,))
            if any(
                row.run_order_id is not None and row.run_order_id != run_order_id for _, row in held
            ):
                raise ConflictError(
                    f"work item {item.work_item_id}: report belongs to another order"
                )
            if any(row.digest != digest for _, row in held):
                raise ConflictError(f"work item {item.work_item_id} already holds another report")
            patch = self._record_patch(staged)
            published = (
                self._publisher.publish_staged(staged.report).artifact_id
                if isinstance(staged.report, StagedArtifact)
                else staged.report.id
            )
            report = self._log.attach(
                item.work_item_id, published, digest, run_order_id, document=doc
            )
            if patch is not None:
                self._log.attach(item.work_item_id, patch.id, patch.digest, run_order_id)
            for key in doc.metadata.jira_keys:
                for finding_id in item.finding_ids:
                    self._findings.records.link_external(finding_id, JIRA, key)
            effective_status = self._record_progress(item, status, report.id, replay=True)
            uow.commit()
        self._uow.after_commit(
            lambda: log.info(
                "work item %s: report %s, %s", item.work_item_id, report.id, effective_status
            )
        )
        return self.get(item.work_item_id).model_copy(
            update={"patch_refusal": staged.patch_refusal}
        )

    def _record_patch(self, staged: _RemediationRecording) -> ArtifactRef | None:
        if staged.patch_refusal is not None:
            self._uow.after_commit(
                lambda: log.warning(
                    "work item %s: patch not retained digest=%s; secret gate found secrets "
                    "only in removed/context lines: %s",
                    staged.item.work_item_id,
                    staged.document.patch.diff_sha256,
                    staged.patch_refusal,
                )
            )
        return None if staged.patch is None else self._publisher.record_companion(staged.patch)

    def _record_fleet_fix(self, doc: FleetFixArtifact, provenance: Provenance) -> FleetFix:
        """A transform spec whose golden tests pass, published; the same spec again is the same
        fleet fix."""
        line, goldens = doc.matcher.kind == "pinned_ref_line", self._goldens
        if not line and goldens is None:
            raise ConfigError(
                f"NEED(engine: ast-grep golden runner): fleet fix {doc.id} is {doc.matcher.kind}; "
                "core runs only pinned_ref_line golden tests"
            )
        run = None if line else (lambda t: goldens.after(doc, t.file, t.before))
        if failures := golden_failures(doc, provenance.occurred_at.date().isoformat(), run):
            raise ValidationError(f"fleet fix {doc.id}: golden test failed: {'; '.join(failures)}")
        published = provenance.artifact or self._publisher.publish_ref(doc)
        if published.digest != sha256_hex(doc.payload):
            raise IntegrityError(f"fleet fix {doc.id}: provenance artifact is other bytes")
        return _fleet_fix(doc, published)

    def get_fleet_fix(self, fleet_fix_id: UUID) -> FleetFix:
        """A recorded fleet fix by id; NotFoundError if none, IntegrityError if another kind."""
        doc = self._publisher.read(fleet_fix_id, FleetFixArtifact)
        return _fleet_fix(
            doc, ArtifactRef(id=fleet_fix_id, name=doc.name, digest=sha256_hex(doc.payload))
        )

    def fleet_targets(self, scope: FleetScope) -> list[FleetTarget]:
        """The repositories a fleet fix targets, widest product reach first; a repository
        unknown to the inventory is a NotFoundError, never dropped."""
        if scope.cwe is not None:
            found = {
                v.finding.repository_id: f"open finding with {scope.cwe}"
                for v in self._findings.list_by_cwe(scope.cwe)
                if v.is_open()
            }
        elif scope.package_id is not None:
            found = {
                self._inventory.get_ref(
                    ref_id
                ).repository_id: f"depends on package {scope.package_id}"
                for ref_id in self._exposure.dependents(scope.package_id)
            }
        else:
            found = dict.fromkeys(scope.repository_ids, "named")
        targets = [self._target(repository_id, why) for repository_id, why in found.items()]
        return sorted(targets, key=lambda t: (-t.product_reach, t.url))

    def _target(self, repository_id: UUID, evidence: str) -> FleetTarget:
        repository = self._inventory.get_repository(repository_id)
        products = {
            p.id
            for ref in self._inventory.list_refs(repository_id)
            for p in self._portfolio.list_products_shipping(ref.id)  # type: ignore[arg-type]
        }
        return FleetTarget(
            repository_id=repository_id,
            url=repository.url,
            product_reach=len(products),
            evidence=evidence,
            owner_teams=tuple(t.name for t in self._portfolio.list_owners(repository_id)),
        )

    def apply_fleet_fix(
        self,
        fleet_fix_id: UUID,
        target_id: UUID,
        approval_id: UUID,
        *,
        worker: WorkerId,
        lease_generation: int,
    ) -> PatchResult:
        """Apply a recorded spec to the target repository's default-branch head, under the
        approved run order the engine is executing, through the engine's applier (diffs only);
        recorded as a `fleet_fix` assessment of that commit holding the spec."""
        guard = order_binding(
            self._ops, self._uow, approval_id, target_id, worker, lease_generation
        )
        fix = self.get_fleet_fix(fleet_fix_id)
        manifest = self._ops.manifest(approval_id)
        if _fleet_fix_of(manifest.config) != fleet_fix_id:
            raise ForbiddenError(f"run order {approval_id} is not for fleet fix {fleet_fix_id}")
        if manifest.approval is None or not manifest.approval.approver.startswith(
            f"{ActorKind.HUMAN}:"
        ):
            raise ForbiddenError(f"run order {approval_id} has no human approval")
        if self._applier is None:
            raise ConfigError("NEED(engine: fleet-fix applier): no FleetFixApplier registered")
        repository = self._inventory.get_repository(target_id)
        ref = self._portfolio.default_ref(target_id)
        if ref is None or ref.id is None:
            raise NotFoundError(f"repository {target_id} has no observed default-branch head")
        doc = self._publisher.read(fleet_fix_id, FleetFixArtifact)
        diff = self._applier.apply(doc, repository.url, ref.sha)
        if outside := [f for f in diff.files_changed if not in_scope(doc.matcher.file_glob, f)]:
            raise IntegrityError(
                f"fleet fix {doc.id} changed files outside its file_glob: {outside}"
            )
        limit = doc.guards.max_files_changed
        if limit and len(diff.files_changed) > limit:
            raise ValidationError(
                f"guard: {len(diff.files_changed)} files changed exceeds max_files_changed={limit}"
            )
        with guard:
            recorded = self._log.find_recorded(
                [ref.id], FLEET_FIX, FleetFixArtifact.schema, fix.artifact.digest
            )
            if recorded:
                assessment = recorded[0][0]
            else:
                assessment, _ = self._log.add(
                    Assessment(
                        repository_ref_id=ref.id,
                        kind=FLEET_FIX,
                        status=ASSESSMENT_COMPLETED,
                        assessor=FLEET_FIX_ASSESSOR,
                        assessor_version="",
                        occurred_at=self._clock.now(),
                    ),
                    fleet_fix_id,
                    fix.artifact.digest,
                    document=doc,
                )
        assert assessment.id is not None
        if not recorded:
            self._uow.after_commit(
                lambda: log.info(
                    "fleet fix %s on ref %s: %d files, %d unresolved",
                    fleet_fix_id,
                    ref.id,
                    len(diff.files_changed),
                    len(diff.unresolved),
                )
            )
        return PatchResult(
            **diff.model_dump(),
            fleet_fix_id=fleet_fix_id,
            repository_ref_id=ref.id,
            assessment_id=assessment.id,
        )

    def submit_fleet_fix(
        self, fleet_fix_id: UUID, repository_ids: Sequence[UUID], principal: Principal
    ) -> list[RunOrder]:
        """One fleet-fix order per target, held for a person's approval and ranked widest product
        reach first; a target's open order for this fix is returned as it is."""
        if not repository_ids:
            raise ValidationError(f"fleet fix {fleet_fix_id}: submit needs at least one target")
        fix = self.get_fleet_fix(fleet_fix_id)
        config = ConfigDigest(
            name=_FLEET_FIX_CONFIG + fix.spec_id,
            digest=fix.artifact.digest,
            artifact_id=fleet_fix_id,
        )
        targets = self.fleet_targets(FleetScope(repository_ids=tuple(repository_ids)))
        orders = []
        created = 0
        for rank, target in enumerate(targets):
            wanted = OrderFilter(
                states=OPEN_ORDER_STATES, asset=FLEET_FIX_ORDER, repository_id=target.repository_id
            )
            if open_ := self._ops.list(wanted, PageRequest(limit=1)).items:
                assert open_[0].id is not None
                if _fleet_fix_of(self._ops.manifest(open_[0].id).config) != fleet_fix_id:
                    raise ConflictError(
                        f"{target.url} has open fleet-fix order {open_[0].id} for another fix"
                    )
                orders.append(open_[0])
                continue
            request = OrderRequest(
                asset=FLEET_FIX_ORDER, priority=rank, repository_id=target.repository_id
            )
            planned = self._ops.plan(request, principal, (config,))
            assert planned.id is not None
            orders.append(self._ops.request_approval(planned.id))
            created += 1
        if created:
            self._uow.after_commit(
                lambda: log.info(
                    "fleet fix %s: %d orders actor_kind=%s", fleet_fix_id, created, principal.kind
                )
            )
        return orders

    def approve_fleet_fix(self, order_id: UUID, principal: Principal) -> RunOrder:
        """Approve one fleet-fix order (a person, or a machine the config granted); other
        orders are refused."""
        order = self._ops.get(order_id)
        if order.asset != FLEET_FIX_ORDER:
            raise ForbiddenError(f"order {order_id} is {order.asset}, not a fleet-fix order")
        return self._ops.approve(order_id, principal)

    def claim_fleet_fix(self, worker: WorkerId, lease_for: timedelta) -> FleetFixRun | None:
        """Lease the next approved fleet-fix order, apply its spec (diff only) and finish the
        order; None when none is queued. A refusal finishes the order, then is raised."""
        order = self._ops.claim(worker, lease_for, (FLEET_FIX_ORDER,))
        if order is None:
            return None
        assert order.id is not None and order.repository_id is not None
        try:
            fix_id = _fleet_fix_of(self._ops.manifest(order.id).config)
            if fix_id is None:
                raise IntegrityError(f"order {order.id}: its run manifest names no fleet fix")
            patch = self.apply_fleet_fix(
                fix_id,
                order.repository_id,
                order.id,
                worker=worker,
                lease_generation=order.lease_generation,
            )
        except Exception as error:
            self._ops.complete(
                order.id, worker, _refusal(error), lease_generation=order.lease_generation
            )
            raise
        done = self._ops.complete(
            order.id, worker, JobResult.succeeded(), lease_generation=order.lease_generation
        )
        return FleetFixRun(order=done, patch=patch)

    def get(self, work_item_id: UUID) -> WorkItem:
        with self._uow:
            assessment = self._log.get(work_item_id)
            if assessment.kind != REMEDIATION:
                raise NotFoundError(f"work item {work_item_id}")
            repository_id = self._inventory.get_ref(assessment.repository_ref_id).repository_id
            items = self._items(repository_id, [assessment])
        if not items:
            # an assessment can exist with no recorded decisions (a crash between
            # open()'s commits) — that is not found, not an unpacking error
            raise NotFoundError(
                f"work item {work_item_id}: its findings were never recorded — nothing to work on"
            )
        return items[0]

    def next_pending(self, filter: WorkItemFilter) -> WorkItem | None:
        """The repository's oldest work item still a candidate, with no report yet."""
        return next(
            (
                i
                for i in self._items(filter.repository_id)
                if i.status == "candidate" and not i.is_done()
            ),
            None,
        )

    def list(self, filter: WorkItemFilter, page: PageRequest) -> Page[WorkItem]:
        """The repository's work items oldest first, optionally at one status."""
        after = page.position()
        items = [
            i
            for i in self._items(filter.repository_id)
            if (filter.status is None or i.status == filter.status)
            and (after is None or (i.opened_at, str(i.work_item_id)) > (after[0], str(after[1])))
        ]
        return Page.of(items[: page.limit + 1], page.limit, lambda i: (i.opened_at, i.work_item_id))

    def _active(self, repository_id: UUID) -> list[WorkItem]:
        return [i for i in self._items(repository_id) if i.status not in OVER and not i.is_done()]

    def items_of(self, repository_id: UUID) -> list[WorkItem]:
        """Every work item of the repository, oldest first: the fold a scheduling listing
        reads once per repository."""
        return self._items(repository_id)

    def fixed_on(
        self, repository_ref_ids: Sequence[UUID], fix_branch: str, fix_sha: str
    ) -> list[WorkItem]:
        """The work items opened on these commits whose recorded fix is `fix_branch` at
        `fix_sha`; only their own decisions and reports are read."""
        with self._uow:
            opened = self._log.list_of(REMEDIATION, repository_ref_ids)
            said: defaultdict[UUID, list[Decision]] = defaultdict(list)
            for d in self._findings.decisions.for_assessments({a.id for a in opened}):  # type: ignore[misc]
                said[d.assessment_id].append(d)  # type: ignore[index]
            items = self._assemble(opened, said)
        return [
            i
            for i in items
            if i.fix_branch == fix_branch and i.fix_commit and fix_sha.startswith(i.fix_commit)
        ]

    def items_in(self, repository_ids: Collection[UUID]) -> dict[UUID, list[WorkItem]]:
        """Every work item of these repositories, oldest first, keyed by repository id: the
        batched `items_of` — one query per table over the whole set, never one listing per
        repository."""
        if not repository_ids:
            return {}
        refs = {r.id: r.repository_id for r in self._inventory.list_refs_of(repository_ids) if r.id}
        # The whole history, cursor page by cursor page (the collection
        # listing's own discipline; the fold assembles across pages).
        assessments = list(
            every_item(
                lambda page: self._assessment.list_for_repositories(
                    repository_ids, REMEDIATION, page
                )
            )
        )
        if not assessments:
            return {}
        said: defaultdict[UUID, list[Decision]] = defaultdict(list)
        for d in self._findings.decisions.for_assessments(
            {a.id for a in assessments}  # type: ignore[arg-type]
        ):
            said[d.assessment_id].append(d)  # type: ignore[index]
        grouped: defaultdict[UUID, list[WorkItem]] = defaultdict(list)
        for item in self._assemble(assessments, said):
            grouped[refs[item.repository_ref_id]].append(item)
        return grouped

    def covering(self, repository_id: UUID, finding_ids: Collection[UUID]) -> list[WorkItem]:
        """The repository's work items that cover any of these findings: scheduling's
        idempotency and overlap checks, and the newer-effort rule of the revalidation fold."""
        wanted = set(finding_ids)
        return [i for i in self._items(repository_id) if wanted.intersection(i.finding_ids)]

    def _reported_item(
        self, wanted: tuple[UUID, ...], digest: str, work_item_id: UUID | None
    ) -> WorkItem:
        views = self._findings.list_by_ids(wanted)
        if len({v.finding.repository_id for v in views}) != 1:
            raise ValidationError("remediation report covers findings of several repositories")
        same = [i for i in self._items(views[0].finding.repository_id) if i.finding_ids == wanted]
        if work_item_id is not None:
            same = [i for i in same if i.work_item_id == work_item_id]
            if not same:
                raise ValidationError(f"work item {work_item_id} is not for exactly these findings")
        if done := [i for i in same if i.report is not None and i.report.digest == digest]:
            return done[0]
        # a failed attempt and its retry both await a report: only the run's own work item
        # tells them apart, never a guess
        open_ = [i for i in same if i.status not in _FINAL and not i.is_done()]
        if len(open_) != 1:
            listed = ", ".join(map(str, wanted))
            name = " (name the work item)" if len(open_) > 1 else ""
            raise ValidationError(f"no single open work item for findings {listed}{name}")
        return open_[0]

    def items_for(self, work_item_ids: Collection[UUID]) -> list[WorkItem]:
        """These work items, oldest first (the scheduling fold's bulk read): one query per
        table, decisions through the assessment index."""
        if not work_item_ids:
            return []
        with self._uow:
            assessments = [
                a for a in self._log.list_by_ids(set(work_item_ids)) if a.kind == REMEDIATION
            ]
            if not assessments:
                return []
            said: defaultdict[UUID, list[Decision]] = defaultdict(list)
            for d in self._findings.decisions.for_assessments({a.id for a in assessments}):  # type: ignore[arg-type]
                said[d.assessment_id].append(d)  # type: ignore[index]
            return self._assemble(assessments, said)

    def _items(
        self, repository_id: UUID, assessments: Collection[Assessment] | None = None
    ) -> list[WorkItem]:
        """Work items of the repository (or just `assessments`), oldest first: one query per
        table, then each report document read once."""
        with self._uow:
            if assessments is None:
                assessments = self._assessment.list_for_repository(repository_id, REMEDIATION)
            ids = {a.id for a in assessments}
            if not ids:
                return []
            said: defaultdict[UUID, list[Decision]] = defaultdict(list)
            for d in self._findings.decisions.for_repository(repository_id):
                if d.assessment_id in ids:
                    said[d.assessment_id].append(d)
            return self._assemble(assessments, said)

    def _assemble(
        self, assessments: Collection[Assessment], said: Mapping[UUID, list[Decision]]
    ) -> list[WorkItem]:
        """Work items from their assessments and decisions, oldest first; each report document
        read once."""
        with self._uow:
            documents = self._log.documents(
                assessments, (RemediationArtifact.schema, ResultKind.REMEDIATION_PATCH)
            )
            reports = {
                r.assessment_id: r for _, r in documents if r.kind == RemediationArtifact.schema
            }
            patches = {
                r.assessment_id: r for _, r in documents if r.kind == ResultKind.REMEDIATION_PATCH
            }
            linked = {d.finding_id for ds in said.values() for d in ds}
            earliest_first = self._findings.records.external_refs(linked, JIRA)
            tickets = {t.finding_id: t for t in reversed(earliest_first) if t.assessment_id is None}
            trackers = {
                link.assessment_id: ExternalRef(system=link.system, ref=link.ref)
                for link in self._findings.records.external_refs_for_assessments(
                    {a.id for a in assessments if a.id is not None}
                )
            }
        items = []
        for a in sorted(assessments, key=lambda a: (a.occurred_at, str(a.id))):
            decisions = said[a.id]  # type: ignore[index]
            if not decisions:
                continue  # an attempt whose findings were never recorded: nothing to work on
            covered = tuple(sorted({d.finding_id for d in decisions}, key=str))
            status = furthest(d.reason for d in decisions if d.reason)
            ticket = next((tickets[f] for f in covered if f in tickets), None)
            item = self._item(a, covered, status, reports.get(a.id), ticket)
            if patch := patches.get(a.id):
                item = item.model_copy(
                    update={"patch": ArtifactRef(id=patch.id, name=patch.kind, digest=patch.digest)}
                )
            if a.id in trackers:
                item = item.model_copy(update={"tracker": trackers[a.id]})
            items.append(item)
        return items

    def _item(
        self,
        assessment: Assessment,
        finding_ids: tuple[UUID, ...],
        status: RemediationStatus,
        report: Artifact | None,
        ticket: FindingExternalRef | None,
    ) -> WorkItem:
        assert assessment.id is not None
        item = WorkItem(
            work_item_id=assessment.id,
            repository_ref_id=assessment.repository_ref_id,
            finding_ids=finding_ids,
            status=status,
            opened_at=assessment.occurred_at,
            tracker=None if ticket is None else ExternalRef(system=ticket.system, ref=ticket.ref),
        )
        if report is None:
            return item
        assert report.id is not None
        doc = self._publisher.read(report.id, RemediationArtifact)
        return item.model_copy(
            update={
                "reported_by": report.run_order_id,
                "strategy": FixStrategy(doc.patch.strategy),
                "fork": self._forks.of(_url(doc.fork.url), ForkVisibility(doc.fork.visibility)),
                "evidence": tuple(
                    EvidenceItem.model_validate(
                        {
                            k: v
                            for k in EvidenceItem.model_fields
                            if (v := getattr(e, k)) is not None
                        }
                    )
                    for e in doc.evidence
                ),
                "report": ArtifactRef(id=report.id, name=doc.name, digest=report.digest),
                "fix_branch": doc.fork.fix_branch,
                "fix_commit": doc.fork.fix_commit,
            }
        )


def _fleet_fix_of(config: Sequence[ConfigDigest]) -> UUID | None:
    return next((c.artifact_id for c in config if c.name.startswith(_FLEET_FIX_CONFIG)), None)


def _refusal(error: Exception) -> JobResult:
    if isinstance(error, NotFoundError):
        return JobResult.refused(OrderReason.NOT_FOUND)
    if isinstance(error, (ValidationError, IntegrityError, ForbiddenError, ConfigError)):
        return JobResult.refused(OrderReason.BAD_REQUEST)
    return JobResult.failed(OrderReason.RUNNER_CRASHED)


def _fleet_fix(doc: FleetFixArtifact, artifact: ArtifactRef) -> FleetFix:
    return FleetFix(
        fleet_fix_id=artifact.id,
        spec_id=doc.id,
        pattern_ref=doc.pattern_ref,
        matcher=FleetFixMatcherKind(doc.matcher.kind),
        artifact=artifact,
    )


def _rank(view: FindingView) -> int:
    # unrated (None) sorts last — an OSS Checkov finding without a severity statement
    # ranks below informational, never crashes the candidates door
    return _SEVERITY_RANK.get(view.effective_severity, len(_SEVERITY_RANK))


def _source_finding(item: RemediationItem) -> dict[str, Any]:
    """A finding as the report's `source_findings[]` states it; the schema's required CWE and
    location get placeholders a reviewer sees (Phase 5b), logged."""
    view, finding = item.finding, item.finding.finding
    if not view.cwes or not view.locations:
        log.warning("finding %s has no CWE or location: placeholder in its report", finding.id)
    return {
        "finding_ref": str(finding.id),
        "title": finding.title,
        "severity": view.effective_severity,
        "cwes": list(view.cwes) or ["CWE-0"],
        "locations": [
            {"path": loc.path, "lines": f"{loc.line_start}-{loc.line_end or loc.line_start}"}
            if loc.line_start
            else {"path": loc.path}
            for loc in view.locations
        ]
        or [{"path": "(unknown)"}],
        "validation_verdict": item.validation.verdict if item.validation else "not_validated",
    }


def _verdict_order(verification: Assessment) -> tuple[datetime, datetime, UUID]:
    """When a verification happened, then when it was recorded, then its id. Nothing stored
    orders two verifications recorded in the same tick, so the id is an arbitrary but fixed
    tie-break: the result never turns on the verdict's text."""
    assert verification.created_at is not None and verification.id is not None
    return verification.occurred_at, verification.created_at, verification.id


def _finding_id(ref: str) -> UUID:
    try:
        return UUID(ref)
    except ValueError:
        raise ValidationError(f"finding_ref {ref!r} is not a finding id from prepare") from None


VERIFICATION = AssessmentKind.VERIFICATION
_PAST_REVALIDATION = frozenset({"merged", "abandoned"})
VERIFY_ASSESSOR = "skill:verify-remediation"
# Classifier plan import table: execution-proven evidence without a grade is E1, so a
# verdict outranks ungraded progress and tracker statements, as legacy's source tiers did.
VERIFIED_GRADE = EvidenceGrade.E1
RATIONALE_CAP = 500
_CLAIMS = frozenset(
    {"forked", "patched", "checks_passed", "revalidated_fixed", "pr_opened", "merged"}
)


class VerificationService:
    """Re-checks a remediation on a patched commit: a `verification` assessment of that commit,
    its report, and one decision per finding through the findings' own decision door."""

    def __init__(
        self,
        uow: TraustUnitOfWork,
        findings: FindingService,
        remediation: RemediationService,
        exposure: ExposureService,
        *,
        assessment: AssessmentService,
        portfolio: PortfolioService,
        clock: Clock,
        publisher: ArtifactPublisher,
        recording: OpsService | None = None,
    ) -> None:
        self._uow = uow
        self._inventory = Inventory(uow, portfolio.inventory.hosts)
        self._log = AssessmentLog(uow)
        self._assessment = assessment
        self._portfolio = portfolio
        self._findings = findings
        self._remediation = remediation
        self._exposure = exposure
        self._clock = clock
        self._publisher = publisher
        self._recording = recording

    def prepare(self, work_item_id: UUID) -> VerificationInput:
        """What the skill re-checks: the work item's findings and their history, the repository
        as it stood when the item was opened, and the verifications already recorded."""
        item = self._remediation.get(work_item_id)
        subject = self._inventory.subject(item.repository_ref_id, work_item_id)
        wanted = set(item.finding_ids)
        return VerificationInput(
            subject=subject,
            findings=FindingContext(
                baseline=tuple(self._findings.baseline(subject.repository_id, item.opened_at))
            ),
            prepared_at=self._clock.now(),
            work_item=item,
            items=tuple(
                VerificationItem(
                    finding=v,
                    decisions=tuple(self._findings.history(v.finding.id)),  # type: ignore[arg-type]
                )
                for v in self._findings.list_by_ids(item.finding_ids)
            ),
            verifications=tuple(
                v
                for v in self._verifications(subject.repository_id)
                if wanted & {f.finding_id for f in v.verdicts}
            ),
        )

    def differential(self, work_item_id: UUID, repository_ref_id: UUID) -> EvidenceItem:
        """`differential_of` with the work item's findings, its own commit as the base."""
        item = self._remediation.get(work_item_id)
        return self.differential_of(item.finding_ids, item.repository_ref_id, repository_ref_id)

    def differential_of(
        self, finding_ids: Sequence[UUID], base_ref_id: UUID, repository_ref_id: UUID
    ) -> EvidenceItem:
        """The scanner that backed the findings on the caller's base commit, recorded again on the
        patched commit (`AssessmentService.record_scan`), compared fact by fact."""
        if not finding_ids:
            raise ValidationError("a differential needs at least one finding")
        with self._uow:
            base = self._inventory.get_ref(base_ref_id)
            patched = self._inventory.get_ref(repository_ref_id)
            if patched.repository_id != base.repository_id:
                raise ValidationError(f"commit {patched.id} is not in the base commit's repository")
            if patched.sha == base.sha:
                raise ValidationError(f"commit {patched.sha} is the base's own commit")
            scans = {a.id: a for a in self._log.list_of(None, [base.id]) if _scanned(a)}  # type: ignore[list-item]
            backing = [
                o
                for o in self._findings.occurrences(finding_ids=finding_ids)
                if o.assessment_id in scans
            ]
            if not backing:
                return scanner_differential("scanner", (), None, None, base.sha, "")
            scan = max((scans[o.assessment_id] for o in backing), key=lambda a: a.occurred_at)
            spans = self._findings.locations([o.id for o in backing])  # type: ignore[misc]
            rules = {o.id: o.rule for o in backing}
            selectors = {(rules[s.occurrence_id], s.path) for s in spans} | {
                (o.rule, None)
                for o in backing
                if o.rule and o.id not in {s.occurrence_id for s in spans}
            }
            again = [
                a
                for a in self._log.list_of(None, [patched.id])  # type: ignore[list-item]
                if _scanned(a) and a.assessor == scan.assessor
            ]
            rescan = max(again, key=lambda a: a.occurred_at) if again else None
            facts = {a.id: self._facts(a.id) for a in (scan, rescan) if a is not None}  # type: ignore[misc, arg-type]
        tool = f"{scan.assessor} {scan.assessor_version}".strip()
        return scanner_differential(
            tool,
            selectors,
            facts[scan.id],
            None if rescan is None else facts[rescan.id],
            base.sha,
            f"assessment {scan.id}",
        )

    def _facts(self, assessment_id: UUID) -> list[ScanFact]:
        occurrences = self._findings.occurrences(assessment_id=assessment_id)
        rules = {o.id: o.rule for o in occurrences}
        spans = self._findings.locations(list(rules)) if rules else []  # type: ignore[arg-type]
        located = {s.occurrence_id for s in spans}
        return [
            ScanFact(rule=rules[s.occurrence_id], path=s.path, line=s.line_start) for s in spans
        ] + [ScanFact(rule=o.rule, path="") for o in occurrences if o.id not in located]

    def propagation(self, work_item_id: UUID, component_id: UUID) -> Propagation:
        """Whether the component's commit consumes the fix for the work item's advisories: the
        versions it carries (`ExposureService.consumes_fix`), each judged by the advisory."""
        item = self._remediation.get(work_item_id)
        component = self._inventory.get_component(component_id)
        advisories = dict.fromkeys(
            v.finding.advisory_id
            for v in self._findings.list_by_ids(item.finding_ids)
            if v.finding.advisory_id
        )
        if not advisories:
            raise ValidationError(f"work item {work_item_id} fixes no advisory: nothing propagates")
        evidence = []
        for advisory_id in advisories:
            identifier = self._exposure.get_advisory(advisory_id).identifier
            record = self._exposure.find_advisory(identifier)
            if record is None:
                raise NotFoundError(f"advisory {identifier}: its source no longer states it")
            for package in record.affected:
                fixed = package.fixed_in(None)
                if fixed is None:
                    raise NotFoundError(f"{identifier} states no fixed version of {package.name}")
                uptake = self._exposure.consumes_fix(
                    component.repository_ref_id, package.ecosystem, package.name, fixed
                )
                evidence.append(PropagationEvidence.of(package, fixed, uptake))
        return Propagation(
            work_item_id=work_item_id,
            component_id=component_id,
            status=propagated(evidence),
            evidence=tuple(evidence),
        )

    def record_order(
        self,
        doc: VerificationArtifact,
        provenance: Provenance,
        run_order_id: UUID,
        principal: Principal,
        *,
        lease_generation: int,
    ) -> Verification:
        ops = _recording_ops(self._recording, self._uow, self._findings, self._publisher)
        doc = VerificationArtifact.parse(doc.payload)
        repository = self._inventory.find_repository(doc.metadata.repository)
        if repository is None or repository.id is None:
            raise NotFoundError(f"repository {doc.metadata.repository}")
        ops.check_recording(
            run_order_id,
            principal,
            RecordKind.VERIFICATION,
            repository.id,
            provenance,
            lease_generation=lease_generation,
        )
        guard = ops.recording(
            run_order_id,
            principal,
            RecordKind.VERIFICATION,
            repository.id,
            provenance,
            lease_generation=lease_generation,
        )
        work_item_id = ops.get(run_order_id).work_item_id
        return self._record(doc, provenance, run_order_id, guard, work_item_id)

    def record(self, doc: VerificationArtifact, provenance: Provenance) -> Verification:
        """Record a local verification report and its findings and verdicts atomically."""
        return self._record(doc, provenance, None, nullcontext())

    def _record(
        self,
        doc: VerificationArtifact,
        provenance: Provenance,
        run_order_id: UUID | None,
        guard: AbstractContextManager[object],
        work_item_id: UUID | None = None,
    ) -> Verification:
        if warnings := check_verification(doc):
            log.warning("verification report has %d warnings", len(warnings))
        meta = doc.metadata
        occurred_at = provenance.occurred_at
        if occurred_at.tzinfo is None:  # UTC on every store, as the SQLite binder reads it
            occurred_at = occurred_at.replace(tzinfo=UTC)
        if meta.fix_repository:
            raise ValidationError(
                "metadata.fix_repository: record a cross-repo fix per finding (cross_repo), on "
                "the finding's own repository"
            )
        verdicts = {_finding_id(f.original_id): f for f in doc.verified_findings}
        views = self._findings.list_by_ids(list(verdicts))
        if len(repositories := {v.finding.repository_id for v in views}) != 1:
            raise ValidationError("verification report covers findings of several repositories")
        (repository_id,) = repositories
        digest = sha256_hex(doc.payload)
        with self._uow:
            named = self._inventory.find_repository(meta.repository)
            if named is None or named.id != repository_id:
                raise ValidationError(f"{meta.repository} is not the findings' repository")
            ref = self._inventory.find_ref(repository_id, meta.patched_commit, meta.patched_ref)

        def recorded() -> list[tuple[Assessment, Artifact]]:
            return self._log.find_recorded(
                [ref.id],  # type: ignore[list-item]
                VERIFICATION,
                VerificationArtifact.schema,
                digest,
            )

        staged = None
        if not recorded():
            if run_order_id is not None:
                self._findings.decisions.require_order_ledger()
            if provenance.artifact is None:
                staged = self._publisher.stage(doc)
        said: defaultdict[tuple[Any, ...], list[UUID]] = defaultdict(list)
        for finding_id, f in verdicts.items():
            propagation = f.cross_repo.propagation if f.cross_repo else None
            said[(*verdict_statement(f.verdict, propagation), f.verdict)].append(finding_id)
        rationales = {
            i: " ".join(f.evidence.explanation.split())[:RATIONALE_CAP] for i, f in verdicts.items()
        }
        with self._filing(), guard, self._uow.write() as uow:
            # under the write lock: a delivery of the same report may have landed meanwhile
            if found := recorded():
                assessment, report = found[0]
                if assessment.run_order_id != run_order_id:
                    raise ConflictError(
                        f"verification assessment {assessment.id} belongs to order "
                        f"{assessment.run_order_id}, not {run_order_id}"
                    )
                if assessment.run_order_id is not None:
                    self._findings.decisions.require_order_ledger()
                    assert assessment.id is not None
                    return self._recorded_verification(repository_id, assessment.id)
            else:
                if staged is not None:
                    published = self._publisher.publish_staged(staged).artifact_id
                else:
                    assert provenance.artifact is not None  # recorded assessments are never removed
                    published = provenance.artifact.id
                assessment, report = self._log.add(
                    Assessment(
                        repository_ref_id=ref.id,  # type: ignore[arg-type]
                        run_order_id=run_order_id,
                        kind=VERIFICATION,
                        status=ASSESSMENT_COMPLETED,
                        assessor=VERIFY_ASSESSOR,
                        assessor_version=meta.harness_version,
                        baseline_assessment_id=self._audit_of(
                            list(verdicts),
                            meta.original_commit,
                            ref,
                            self._fixed_work_refs(
                                list(verdicts), doc, ref, work_item_id, occurred_at
                            ),
                        ),
                        occurred_at=occurred_at,
                    ),
                    published,
                    digest,
                    document=doc,
                )
            assert assessment.id is not None and report.id is not None
            if doc.regressions:
                self._findings.intake.accept(
                    assessment.id, regression_candidates(doc, repository_id)
                )
            for (validity, resolution, verdict), finding_ids in said.items():
                self._findings.decisions.record_resolution(
                    assessment.id,
                    finding_ids,
                    resolution,
                    verdict,
                    report.id,
                    validity=validity,
                    fixed_repository_ref_id=ref.id if verdict in FIXED_VERDICTS else None,
                    rationales=rationales,
                    evidence_grade=VERIFIED_GRADE,
                )
            uow.commit()
        if not found:
            self._uow.after_commit(
                lambda: log.info(
                    "verification %s: %d verdicts on ref %s", assessment.id, len(verdicts), ref.id
                )
            )
        return self._recorded_verification(repository_id, assessment.id)

    @contextmanager
    def _filing(self) -> Iterator[None]:
        """A verification's transaction: its regressions are findings intake takes in, so the
        recording lock, shared, comes first (before the order's lock); it commits what the body
        wrote once the order's guard has closed."""
        with self._uow.write(RecordingLock.SHARED) as uow:
            yield
            uow.commit()

    def _recorded_verification(self, repository_id: UUID, assessment_id: UUID) -> Verification:
        for verification in self._verifications(repository_id):
            if verification.verification_id == assessment_id:
                return verification
        raise IntegrityError(f"verification assessment {assessment_id} lacks its recorded result")

    def _fixed_work_refs(
        self,
        finding_ids: Sequence[UUID],
        doc: VerificationArtifact,
        patched: RepositoryRef,
        work_item_id: UUID | None,
        occurred_at: datetime,
    ) -> list[RepositoryRef]:
        """The commits of the work items whose fix the report verified (only the order's own,
        when it names one): opened by then on its original commit (on its original ref, when it
        states one), their recorded fix branch and commit its patched ref and commit, all on one
        line and together covering every verified finding."""
        meta = doc.metadata
        if patched.name is None:
            return []
        at = [
            r
            for r in self._inventory.list_refs(patched.repository_id, meta.original_commit)
            if meta.ref is None or r.name == meta.ref
        ]
        if not at:
            return []
        wanted = set(finding_ids)
        refs = {r.id: r for r in at}
        covered: defaultdict[str | UUID, set[UUID]] = defaultdict(set)
        for i in self._remediation.fixed_on(list(refs), patched.name, patched.sha):  # type: ignore[arg-type]
            if (
                wanted & set(i.finding_ids)
                and work_item_id in (None, i.work_item_id)
                and i.opened_at <= occurred_at
            ):
                ref = refs[i.repository_ref_id]
                covered[ref.name or i.repository_ref_id].update(i.finding_ids)
        if len(covered) > 1:
            log.warning("work items on several lines are fixed by %s", patched.sha)
        if len(covered) != 1:
            return []
        ((line, ids),) = covered.items()
        return [r for r in at if (r.name or r.id) == line] if wanted <= ids else []

    def _audit_of(
        self,
        finding_ids: Sequence[UUID],
        original_commit: str,
        patched: RepositoryRef,
        audited: Sequence[RepositoryRef] = (),
    ) -> UUID | None:
        """The original audit on the line of the work item the report verified, else on the
        verified line; never another line at the same SHA."""
        runs = self._log.list_by_ids(
            {o.assessment_id for o in self._findings.occurrences(finding_ids=finding_ids)}
        )
        refs = {
            r.id: r for r in self._inventory.list_refs_by_ids({a.repository_ref_id for a in runs})
        }

        def on_line(ref: RepositoryRef, line: RepositoryRef) -> bool:
            return ref.id == line.id or (line.name is not None and ref.name == line.name)

        for lines in (audited, [patched]):
            audits = [
                a
                for a in runs
                if refs[a.repository_ref_id].sha == original_commit
                and any(on_line(refs[a.repository_ref_id], line) for line in lines)
            ]
            found = {refs[a.repository_ref_id].name or a.repository_ref_id for a in audits}
            if len(found) == 1:
                return max(audits, key=lambda a: a.occurred_at).id
            if found:
                log.warning("the verified work items' audits of %s span lines", original_commit)
        log.warning(
            "no recorded run of %s on line %s reported the verified findings",
            original_commit,
            patched.name,
        )
        return None

    def list(self, filter: VerificationFilter, page: PageRequest) -> Page[Verification]:
        """The repository's verifications oldest first, optionally those of one work item."""
        after = page.position()
        found = [
            v
            for v in self._verifications(filter.repository_id)
            if (filter.work_item_id is None or filter.work_item_id in v.work_item_ids)
            and (
                after is None or (v.verified_at, str(v.verification_id)) > (after[0], str(after[1]))
            )
        ]
        return Page.of(
            found[: page.limit + 1], page.limit, lambda v: (v.verified_at, v.verification_id)
        )

    def sweep(self, repository_ids: Sequence[UUID], include_branches: bool = False) -> VerifySweep:
        """Sweep observed default heads, optionally including registered branch tips."""
        entries = []
        for repository_id in dict.fromkeys(repository_ids):
            refs = self._inventory.list_refs(repository_id)
            head = self._portfolio.default_ref(repository_id)
            entries.append(self._sweep_entry(repository_id, head, refs))
            if include_branches:
                default = default_line(refs)
                branches: dict[str, RepositoryRef] = {}
                for ref in sorted(refs, key=lambda r: (r.created_at, str(r.id))):
                    if ref.kind == RefKind.BRANCH and ref.name and ref.id not in default:
                        branches[ref.name] = ref
                by_id = {r.id: r for r in refs}
                observed = set()
                for assessment in sorted(
                    self._assessment.list_for_repository(repository_id, AssessmentKind.REPO_STATE),
                    key=lambda a: (a.occurred_at, str(a.id)),
                ):
                    ref = by_id[assessment.repository_ref_id]
                    if (
                        ref.kind == RefKind.BRANCH
                        and ref.name in branches
                        and assessment.status == ASSESSMENT_COMPLETED
                    ):
                        branches[ref.name] = ref
                        observed.add(ref.name)
                completed = (
                    {v.verification_id for v in self._verifications(repository_id)}
                    if branches
                    else set()
                )
                entries.extend(
                    self._sweep_entry(
                        repository_id,
                        ref,
                        refs,
                        completed,
                        branch=True,
                        observed=ref.name in observed,
                    )
                    for _, ref in sorted(branches.items())
                )
        return VerifySweep.of(entries)

    def work_item_covered(
        self,
        repository_id: UUID,
        order_id: UUID,
        work_item_id: UUID,
        verification_ids: Collection[UUID],
    ) -> set[UUID]:
        """Completed verifications from `order_id` covering every finding on a bound patched work
        item at its fix commit."""
        prepared = self.prepare(work_item_id)
        item = prepared.work_item
        if prepared.subject.repository_id != repository_id or not (item.fork and item.fix_commit):
            raise ValidationError("verification order has no bound patched work item")
        wanted = set(verification_ids)
        runs = {
            a.id
            for a in self._assessment.list_for_order(order_id)
            if a.id in wanted and a.run_order_id == order_id and a.status == ASSESSMENT_COMPLETED
        }
        return {
            v.verification_id
            for v in prepared.verifications
            if v.verification_id in runs
            and bool(item.finding_ids)
            and set(item.finding_ids) <= {verdict.finding_id for verdict in v.verdicts}
            and (
                (ref := self._inventory.get_ref(v.repository_ref_id)).repository_id == repository_id
                and ref.sha == item.fix_commit
            )
        }

    def sweep_covered(
        self,
        repository_id: UUID,
        verification_ids: Collection[UUID],
        *,
        order_id: UUID | None = None,
    ) -> bool:
        """Whether `verification_ids` cover every finding selected on the repository's default line.

        Excludes newly discovered regressions whose occurrences originate exclusively from those
        verification runs.
        """
        wanted = set(verification_ids)
        if not wanted:
            return False
        with self._uow:
            candidates = (
                self._assessment.list_for_order(order_id)
                if order_id is not None
                else self._assessment.list_for_repository(
                    repository_id, AssessmentKind.VERIFICATION
                )
            )
            runs = [
                a
                for a in candidates
                if a.id in wanted
                and (order_id is None or a.run_order_id == order_id)
                and a.status == ASSESSMENT_COMPLETED
            ]
            head = self._portfolio.default_ref(repository_id)
            if not runs or {a.id for a in runs} != wanted or head is None or head.id is None:
                return False
            expected = {
                view.finding.id
                for view in self._findings.on_ref(head.id)
                if view.finding.id is not None
            }
            recorded = {a.id for a in runs}
            covered: set[UUID] = set()
            regressions: set[UUID] = set()
            current_runs: set[UUID] = set()
            for v in self._verifications(repository_id):
                if v.verification_id not in recorded:
                    continue
                ref = self._inventory.get_ref(v.repository_ref_id)
                if (ref.repository_id, ref.name, ref.kind, ref.sha) == (
                    repository_id,
                    head.name,
                    head.kind,
                    head.sha,
                ):
                    current_runs.add(v.verification_id)
                    covered.update(verdict.finding_id for verdict in v.verdicts)
                    regressions.update(v.regression_ids)
            if regressions:
                origins: dict[UUID, set[UUID]] = {}
                for occurrence in self._findings.occurrences(finding_ids=regressions):
                    origins.setdefault(occurrence.finding_id, set()).add(occurrence.assessment_id)
                expected -= {
                    finding
                    for finding in regressions
                    if origins.get(finding) and origins[finding] <= current_runs
                }
            latest = self._portfolio.default_ref(repository_id)
            return (
                latest is not None
                and (latest.id, latest.sha) == (head.id, head.sha)
                and bool(expected)
                and expected <= covered
            )

    def sweep_markdown(self, sweep: VerifySweep) -> str:
        """Human-readable companion of the same classified sweep, not a second state store."""
        entries = (*sweep.queued, *sweep.skipped)
        repositories = {
            r.id: r.url
            for r in self._inventory.list_repositories({e.repository_id for e in entries})
        }
        tiers = Counter(str(e.tier) for e in sweep.queued)
        report = Report(
            title="Remediation verification worklist",
            generated_at=self._clock.now(),
            sections=(
                Section(
                    heading="Summary",
                    body=f"{len(sweep.queued)} queued; {len(sweep.skipped)} skipped. "
                    "Routing is not verification evidence; no work-item status is changed.",
                    table=Table(
                        columns=("Tier", "Targets"),
                        rows=tuple((tier, str(tiers[tier])) for tier in ("T1", "T2", "T3", "T4")),
                    ),
                ),
                Section(
                    heading="Targets",
                    table=Table(
                        columns=(
                            "Tier / skip",
                            "Repository",
                            "Ref",
                            "Head source",
                            "Pinned SHA",
                            "Head SHA",
                            "Open",
                            "Critical",
                            "High",
                            "Claims",
                            "Archived",
                        ),
                        rows=tuple(
                            (
                                str(e.tier or e.skip),
                                repositories[e.repository_id],
                                e.ref_name or "(default)",
                                e.head_source,
                                e.pinned_sha or "unknown",
                                e.head_sha or "unobserved",
                                str(e.open_findings),
                                str(e.criticals),
                                str(e.highs),
                                str(e.claims),
                                "unknown" if e.archived is None else str(e.archived).lower(),
                            )
                            for e in entries
                        ),
                    ),
                ),
            ),
            sources=("Registered inventory, completed assessments and finding decisions",),
        )
        return MarkdownRenderer().render(report).decode()

    def _sweep_entry(
        self,
        repository_id: UUID,
        head: RepositoryRef | None,
        refs: Sequence[RepositoryRef],
        verified_ids: Collection[UUID] | None = None,
        *,
        branch: bool = False,
        observed: bool = False,
    ) -> SweepEntry:
        """A default entry weighs every line's evidence and every verification run that stated
        a verdict; a branch entry only its own line's, and only `verified_ids`."""
        with self._uow:
            repository = self._inventory.get_repository(repository_id)
            shas = {r.id: r.sha for r in refs}
            line = ref_line(head, refs) if branch and head else None
            views = self._findings.on_ref(head.id) if branch and head else None
            findings = (
                {v.finding.id for v in views}
                if views is not None
                else self._findings.records.ids_for_repository(repository_id)
            )
            reported = {o.assessment_id for o in self._findings.occurrences(finding_ids=findings)}
            decided = self._findings.decisions.for_repository(repository_id)
            judged = self._assessment.list_for_repository(repository_id)
            counts = (
                Counter(
                    v.effective_severity
                    for v in views
                    if v.state() == FindingState.OPEN and v.effective_severity
                )
                if views is not None
                else self._findings.open_by_severity(repository_id)
            )
        by_id = {a.id: a for a in judged}

        def on_line(assessment: Assessment) -> bool:
            baseline = by_id.get(assessment.baseline_assessment_id) or assessment
            return not line or baseline.repository_ref_id in line

        kinds = {a.id: a.kind for a in judged}
        if verified_ids is None:
            stated = {d.assessment_id for d in decided}
            verified_ids = {a.id for a in judged if a.kind == VERIFICATION and a.id in stated}
        verified = [a for a in judged if a.id in verified_ids and on_line(a)]
        pinned = max(
            (a for a in judged if (a.id in reported or a.id in verified_ids) and on_line(a)),
            key=lambda a: a.occurred_at,
            default=None,
        )
        latest: dict[UUID, Decision] = {}
        for d in decided:
            assessment = by_id.get(d.assessment_id)
            if d.finding_id not in findings or (assessment is not None and not on_line(assessment)):
                continue
            if d.resolution is not None or kinds.get(d.assessment_id) == VERIFICATION:
                latest[d.finding_id] = d
        return SweepEntry(
            repository_id=repository_id,
            repository_ref_id=None if head is None else head.id,
            ref_name=None if head is None else head.name,
            head_source=("observed_branch" if observed else "registered_branch")
            if branch
            else "observed_default",
            head_sha=None if head is None else head.sha,
            pinned_sha=None if pinned is None else shas[pinned.repository_ref_id],
            verified_at_head=head is not None
            and any(shas[a.repository_ref_id] == head.sha for a in verified),
            open_findings=counts.total(),
            criticals=counts[Severity.CRITICAL],
            highs=counts[Severity.HIGH],
            claims=sum(
                kinds.get(d.assessment_id) == REMEDIATION and d.reason in _CLAIMS
                for d in latest.values()
            ),
            archived=repository.archived,
        )

    def revalidated_verdicts(
        self, item: WorkItem, fork_branch: str | None, scheduled_at: datetime | None
    ) -> list[RemediationStatus]:
        """The effort's revalidation verdicts, folded at read from the verification decisions
        and ordered as their verifications happened — the rules the removed scheduled row's
        status sync applied. A verification of this fix branch at the work item's recorded fix
        commit counts; each covered finding stands at its latest verdict so far, this report's
        or another's: fixed only when every covered finding verified fixed, still vulnerable
        when any verified one isn't, nothing while some are unverified and the rest fixed.
        Merged or abandoned efforts are past revalidation."""
        if (
            fork_branch is None
            or scheduled_at is None
            or item.fix_commit is None
            or item.report is None
            or item.status in _PAST_REVALIDATION
        ):
            return []
        # only verifications recorded once the effort was scheduled can revalidate it (both
        # record times): an earlier check of the same commit was never about this effort, while
        # one recorded before a late or retried report still checks this effort's fix
        refs = self._inventory.list_refs_by_ids({item.repository_ref_id})
        if not refs:
            return []
        history = {f: self._findings.history(f) for f in item.finding_ids}
        candidates = [
            a
            for a in self._log.list_by_ids(
                {d.assessment_id for ds in history.values() for d in ds if d.assessment_id}
            )
            if a.kind == VERIFICATION
            and a.repository_ref_id is not None
            and a.created_at is not None
            and a.created_at >= scheduled_at
        ]
        patched = {
            r.id: r
            for r in self._inventory.list_refs_by_ids({a.repository_ref_id for a in candidates})  # type: ignore[arg-type]
        }
        runs = {
            a.id: _verdict_order(a)
            for a in candidates
            if (ref := patched.get(a.repository_ref_id)) is not None  # type: ignore[arg-type]
            and ref.name == fork_branch
            and ref.sha.startswith(item.fix_commit)
        }
        if not runs:
            return []
        said = {
            f: [
                (runs[d.assessment_id], str(d.reason))
                for d in decisions
                if d.assessment_id in runs and d.reason
            ]
            for f, decisions in history.items()
        }

        def latest_so_far(
            pairs: list[tuple[tuple[datetime, datetime, UUID], str]],
            moment: tuple[datetime, datetime, UUID],
        ) -> str | None:
            # the first verdict at the greatest order not past the moment: an equal-time tie
            # never turns on the verdict text (the max() _verified_on used)
            best: tuple[tuple[datetime, datetime, UUID], str] | None = None
            for order, verdict in pairs:
                if order <= moment and (best is None or order > best[0]):
                    best = (order, verdict)
            return None if best is None else best[1]

        verdicts: list[RemediationStatus] = []
        for moment in sorted(set(runs.values())):
            latest = {
                f: verdict
                for f, pairs in said.items()
                if (verdict := latest_so_far(pairs, moment)) is not None
            }
            if not latest:
                continue
            fixed = [v in FIXED_VERDICTS for v in latest.values()]
            if not all(fixed):
                verdicts.append(RemediationStatus("revalidated_still_vulnerable"))
            elif len(fixed) == len(item.finding_ids):
                verdicts.append(RemediationStatus("revalidated_fixed"))
        return verdicts

    def _verifications(self, repository_id: UUID) -> list[Verification]:
        """The repository's verifications oldest first: one query per table."""
        with self._uow:
            runs = self._assessment.list_for_repository(repository_id, VERIFICATION)
            ids = {a.id for a in runs}
            if not ids:
                return []
            said: defaultdict[UUID, set[UUID]] = defaultdict(set)
            for d in self._findings.decisions.for_repository(repository_id):
                if d.assessment_id in ids:
                    said[d.assessment_id].add(d.finding_id)
            reports = {
                r.assessment_id: r
                for _, r in self._log.documents(runs, (VerificationArtifact.schema,))
            }
            regressions = {
                i: tuple(
                    dict.fromkeys(o.finding_id for o in self._findings.occurrences(assessment_id=i))
                )
                for i in ids  # type: ignore[misc]
            }
        items = list(
            every_item(
                lambda p: self._remediation.list(WorkItemFilter(repository_id=repository_id), p)
            )
        )
        verifications = []
        for a in sorted(runs, key=lambda a: (a.occurred_at, str(a.id))):
            report = reports.get(a.id)  # type: ignore[arg-type]
            if report is None or not said[a.id]:  # type: ignore[index]
                continue  # a run that stopped before its report or verdicts: re-record finishes it
            doc = self._publisher.read(report.id, VerificationArtifact)  # type: ignore[arg-type]
            verdicts = {
                _finding_id(f.original_id): VerificationVerdict(f.verdict)
                for f in doc.verified_findings
                if _finding_id(f.original_id) in said[a.id]  # type: ignore[index]
            }
            verifications.append(
                Verification(
                    verification_id=a.id,  # type: ignore[arg-type]
                    repository_ref_id=a.repository_ref_id,
                    verified_at=a.occurred_at,
                    verdicts=tuple(
                        FindingVerdict(finding_id=f, verdict=VerificationVerdict(v))
                        for f, v in sorted(verdicts.items(), key=lambda kv: str(kv[0]))
                    ),
                    work_item_ids=tuple(
                        i.work_item_id
                        for i in items
                        if set(i.finding_ids) & verdicts.keys() and i.opened_at <= a.occurred_at
                    ),
                    regression_ids=regressions[a.id],  # type: ignore[index]
                    artifact=ArtifactRef(
                        id=report.id,  # type: ignore[arg-type]
                        name=VerificationArtifact.name,
                        digest=report.digest,
                    ),
                )
            )
        return verifications


def _scanned(assessment: Assessment) -> bool:
    return assessment.kind == AssessmentKind.SCANNER and assessment.status == ASSESSMENT_COMPLETED


def check_fix_branch(name: str) -> None:
    """Reject what `git check-ref-format --branch` rejects, and what the remediation report's
    `fork.fix_branch` pattern does."""
    parts = name.split("/")
    bad = (
        not _FIX_BRANCH.fullmatch(name)
        or name == "@"
        or name.startswith("-")
        or ".." in name
        or name.endswith(".")
        # per component: not empty (no leading, trailing or doubled /), no leading dot,
        # no .lock ending
        or any(not p or p.startswith(".") or p.endswith(".lock") for p in parts)
    )
    if bad:
        raise ValidationError(f"fork_branch is not a branch name: {name!r}")
