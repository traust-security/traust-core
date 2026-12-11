from __future__ import annotations

from enum import StrEnum
from typing import TYPE_CHECKING

from traust_core.v1 import contracts
from traust_core.v1.errors import ConfigError

# Closed vocabularies owned by traust-contracts; type checkers see StrEnum.
if TYPE_CHECKING:
    ActorKind = StrEnum
    AdrDeclaredStatus = StrEnum
    AliasMatchedBy = StrEnum
    AssessmentKind = StrEnum
    AuditProfile = StrEnum
    BelowRangeVerdict = StrEnum
    DependencyGap = StrEnum
    BenchmarkTargetEmbargo = StrEnum
    BenchmarkTargetEvidenceKind = StrEnum
    BenchmarkTargetInjectionClass = StrEnum
    BenchmarkTargetProvenance = StrEnum
    BudgetEnforcement = StrEnum
    ChainSeverity = StrEnum
    CloudProvider = StrEnum
    ComparisonStatus = StrEnum
    ComplianceAssertionOperator = StrEnum
    ComplianceControlClassification = StrEnum
    ComplianceEvidenceKind = StrEnum
    ComplianceFramework = StrEnum
    ComplianceTargetKind = StrEnum
    ComplianceTargetResolvesVia = StrEnum
    ComplianceVerdict = StrEnum
    ComplianceVerdictSource = StrEnum
    ComponentTargetStrategy = StrEnum
    CrossRepoPropagation = StrEnum
    DependencyEvidenceLevel = StrEnum
    DecisionReason = StrEnum
    DivergenceReason = StrEnum
    DispositionAssurance = StrEnum
    DispositionEmbargo = StrEnum
    DispositionResolution = StrEnum
    DocVarianceDisposition = StrEnum
    DocVarianceKind = StrEnum
    Ecosystem = StrEnum
    EntryPointKind = StrEnum
    EvidenceGrade = StrEnum
    FindingKind = StrEnum
    FixStrategy = StrEnum
    FleetFixMatcherKind = StrEnum
    ForkHost = StrEnum
    ForkVisibility = StrEnum
    ImpactBinaryLinkedLibrary = StrEnum
    ImpactBinaryStringScan = StrEnum
    ImpactBinarySymbolScan = StrEnum
    ImpactClassification = StrEnum
    ImpactGovulncheck = StrEnum
    ImpactManifestScan = StrEnum
    ImpactSbomScan = StrEnum
    ImpactSourceImportScan = StrEnum
    ImpactSymbolUsageScan = StrEnum
    ImpactTier = StrEnum
    InterfaceComplexity = StrEnum
    IsolationDimension = StrEnum
    IsolationPosture = StrEnum
    LivenessStatus = StrEnum
    ManifestCoverageReason = StrEnum
    MitigationEffort = StrEnum
    OwaspImpactBasis = StrEnum
    OwaspLlmCategory = StrEnum
    OwnershipClass = StrEnum
    PatchEvidenceKind = StrEnum
    PeachBoundaryType = StrEnum
    PqcBlastRadius = StrEnum
    PqcClassification = StrEnum
    PqcDominantProvenance = StrEnum
    PqcPathClass = StrEnum
    PqcReadinessBucket = StrEnum
    PqcRemediationCategory = StrEnum
    PqcVendorClass = StrEnum
    PqcVendorStatus = StrEnum
    RefKind = StrEnum
    RemediationEffort = StrEnum
    RemediationStatus = StrEnum
    RestatementReason = StrEnum
    ReviewItemStatus = StrEnum
    ReviewReason = StrEnum
    RiskRatingBand = StrEnum
    ScannerSeverity = StrEnum
    ScopeBindingMode = StrEnum
    Severity = StrEnum
    SlaClockStart = StrEnum
    SourceChannel = StrEnum
    SourceType = StrEnum
    TenancyProfile = StrEnum
    ThreatActor = StrEnum
    ThreatImpact = StrEnum
    ThreatLikelihood = StrEnum
    ThreatStatus = StrEnum
    ValidationAdapterKind = StrEnum
    ValidationApprovalMode = StrEnum
    ValidationTechnique = StrEnum
    ValidationVerdict = StrEnum
    Validity = StrEnum
    Verdict = StrEnum
    VerificationVerdict = StrEnum
else:
    ActorKind = contracts.enum("actor-kind")
    AdrDeclaredStatus = contracts.enum("adr-declared-status")
    AliasMatchedBy = contracts.enum("alias-matched-by")
    AssessmentKind = contracts.enum("assessment-kind")
    AuditProfile = contracts.enum("audit-profile")
    BelowRangeVerdict = contracts.enum("below-range-verdict")
    BenchmarkTargetEmbargo = contracts.enum("benchmark-target-embargo")
    BenchmarkTargetEvidenceKind = contracts.enum("benchmark-target-evidence-kind")
    BenchmarkTargetInjectionClass = contracts.enum("benchmark-target-injection-class")
    BenchmarkTargetProvenance = contracts.enum("benchmark-target-provenance")
    BudgetEnforcement = contracts.enum("budget-enforcement")
    ChainSeverity = contracts.enum("chain-severity")
    CloudProvider = contracts.enum("cloud-provider")
    ComparisonStatus = contracts.enum("comparison-status")
    ComplianceAssertionOperator = contracts.enum("compliance-assertion-operator")
    ComplianceControlClassification = contracts.enum("compliance-control-classification")
    ComplianceEvidenceKind = contracts.enum("compliance-evidence-kind")
    ComplianceFramework = contracts.enum("compliance-framework")
    ComplianceTargetKind = contracts.enum("compliance-target-kind")
    ComplianceTargetResolvesVia = contracts.enum("compliance-target-resolves-via")
    ComplianceVerdict = contracts.enum("compliance-verdict")
    ComplianceVerdictSource = contracts.enum("compliance-verdict-source")
    ComponentTargetStrategy = contracts.enum("component-target-strategy")
    CrossRepoPropagation = contracts.enum("cross-repo-propagation")
    DecisionReason = contracts.enum("decision-reason")
    DivergenceReason = contracts.enum("divergence-reason")
    DependencyEvidenceLevel = contracts.enum("dependency-evidence-level")
    DispositionAssurance = contracts.enum("disposition-assurance")
    DispositionEmbargo = contracts.enum("disposition-embargo")
    DispositionResolution = contracts.enum("disposition-resolution")
    DocVarianceDisposition = contracts.enum("doc-variance-disposition")
    DocVarianceKind = contracts.enum("doc-variance-kind")
    Ecosystem = contracts.enum("ecosystem")
    EntryPointKind = contracts.enum("entry-point-kind")
    EvidenceGrade = contracts.enum("evidence-grade")
    FindingKind = contracts.enum("finding-kind")
    FixStrategy = contracts.enum("fix-strategy")
    FleetFixMatcherKind = contracts.enum("fleet-fix-matcher-kind")
    ForkHost = contracts.enum("fork-host")
    ForkVisibility = contracts.enum("fork-visibility")
    ImpactBinaryLinkedLibrary = contracts.enum("impact-evidence-binary-linked-library")
    ImpactBinaryStringScan = contracts.enum("impact-evidence-binary-string-scan")
    ImpactBinarySymbolScan = contracts.enum("impact-evidence-binary-symbol-scan")
    ImpactClassification = contracts.enum("impact-classification")
    ImpactGovulncheck = contracts.enum("impact-evidence-govulncheck")
    ImpactManifestScan = contracts.enum("impact-evidence-manifest-scan")
    ImpactSbomScan = contracts.enum("impact-evidence-sbom-scan")
    ImpactSourceImportScan = contracts.enum("impact-evidence-source-import-scan")
    ImpactSymbolUsageScan = contracts.enum("impact-evidence-symbol-usage-scan")
    ImpactTier = contracts.enum("impact-tier")
    InterfaceComplexity = contracts.enum("interface-complexity")
    IsolationDimension = contracts.enum("isolation-dimension")
    IsolationPosture = contracts.enum("isolation-posture")
    LivenessStatus = contracts.enum("liveness-status")
    ManifestCoverageReason = contracts.enum("manifest-coverage-reason")
    MitigationEffort = contracts.enum("mitigation-effort")
    OwaspImpactBasis = contracts.enum("owasp-impact-basis")
    OwaspLlmCategory = contracts.enum("owasp-llm-category")
    OwnershipClass = contracts.enum("ownership")
    PatchEvidenceKind = contracts.enum("patch-evidence-kind")
    PeachBoundaryType = contracts.enum("peach-boundary-type")
    PqcBlastRadius = contracts.enum("pqc-blast-radius")
    PqcClassification = contracts.enum("pqc-classification")
    PqcDominantProvenance = contracts.enum("pqc-dominant-provenance")
    PqcPathClass = contracts.enum("pqc-path-class")
    PqcReadinessBucket = contracts.enum("pqc-readiness-bucket")
    PqcRemediationCategory = contracts.enum("pqc-remediation-category")
    PqcVendorClass = contracts.enum("pqc-vendor-class")
    PqcVendorStatus = contracts.enum("pqc-vendor-status")
    RefKind = contracts.enum("ref-kind")
    RemediationEffort = contracts.enum("remediation-effort")
    RemediationStatus = contracts.enum("remediation-status")
    RestatementReason = contracts.enum("restatement-reason")
    ReviewItemStatus = contracts.enum("review-item-status")
    ReviewReason = contracts.enum("review-reason")
    RiskRatingBand = contracts.enum("risk-rating-band")
    ScannerSeverity = contracts.enum("scanner-severity")
    ScopeBindingMode = contracts.enum("scope-binding-mode")
    Severity = contracts.enum("severity")
    SlaClockStart = contracts.enum("sla-clock-start")
    SourceChannel = contracts.enum("source-channel")
    SourceType = contracts.enum("source-type")
    TenancyProfile = contracts.enum("tenancy-profile")
    ThreatActor = contracts.enum("threat-actor")
    ThreatImpact = contracts.enum("threat-impact")
    ThreatLikelihood = contracts.enum("threat-likelihood")
    ThreatStatus = contracts.enum("threat-status")
    ValidationAdapterKind = contracts.enum("validation-adapter")
    ValidationApprovalMode = contracts.enum("validation-approval-mode")
    ValidationTechnique = contracts.enum("validation-technique")
    ValidationVerdict = contracts.enum("validation-verdict")
    Validity = contracts.enum("validity")
    Verdict = contracts.enum("verdict")
    VerificationVerdict = contracts.enum("verification-verdict")


def _dependency_gap() -> type[StrEnum]:
    """The below-range verdicts the report contract admits as a dependency's `gap`: its own
    named enum, so the spec offers exactly the values a row can state. A value the contract
    admits that is no verdict refuses to load, never narrowing the enum silently."""
    from enum import StrEnum

    block = contracts.schema("report")["$defs"]["finding"]["properties"]["dependency"]
    admitted = block["properties"]["gap"]["enum"]
    missing = set(admitted) - {v.value for v in BelowRangeVerdict}
    if missing:
        raise ConfigError(
            f"traust-contracts report dependency.gap admits {sorted(missing)!r}, which "
            "below-range-verdict does not list"
        )
    return StrEnum("DependencyGap", {v.name: v.value for v in BelowRangeVerdict if v in admitted})


if not TYPE_CHECKING:
    DependencyGap = _dependency_gap()
