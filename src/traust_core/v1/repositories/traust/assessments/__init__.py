"""3a · Assessments - what was examined. One repository per table."""

from __future__ import annotations

from contextlib import AbstractContextManager
from typing import TYPE_CHECKING, Protocol, Self

from traust_core.v1.repositories.traust.assessments.artifact import (
    ARTIFACT,
    ArtifactRepository,
    SqlArtifactRepository,
)
from traust_core.v1.repositories.traust.assessments.assessment import (
    ASSESSMENT,
    AssessmentRepository,
    SqlAssessmentRepository,
)
from traust_core.v1.repositories.traust.assessments.impact import (
    ASSESSMENT_IMPACT,
    AssessmentImpactRepository,
    SqlAssessmentImpactRepository,
)
from traust_core.v1.repositories.traust.assessments.location import (
    LOCATION,
    LocationRepository,
    SqlLocationRepository,
)
from traust_core.v1.repositories.traust.assessments.occurrence import (
    OCCURRENCE,
    OccurrenceRepository,
    SqlOccurrenceRepository,
)
from traust_core.v1.repositories.unit_of_work import RecordingLock, UnitOfWork

if TYPE_CHECKING:
    from traust_core.v1.repositories.contract import AssessmentReads, ImpactReads

TABLES = (ASSESSMENT, ASSESSMENT_IMPACT, ARTIFACT, OCCURRENCE, LOCATION)


class AssessmentsUnitOfWork(UnitOfWork, Protocol):
    def write(self, lock: RecordingLock | None = None) -> AbstractContextManager[Self]: ...
    def in_memory(self) -> bool: ...
    def store_identity(self) -> str: ...
    def identified(self) -> AbstractContextManager[tuple[Self, str]]: ...
    def file_backed(self) -> bool: ...

    assessments: AssessmentRepository
    assessment_impacts: AssessmentImpactRepository
    assessment_reads: AssessmentReads
    impact_reads: ImpactReads
    artifacts: ArtifactRepository
    occurrences: OccurrenceRepository
    locations: LocationRepository


__all__ = [
    "TABLES",
    "ArtifactRepository",
    "AssessmentImpactRepository",
    "AssessmentRepository",
    "AssessmentsUnitOfWork",
    "LocationRepository",
    "OccurrenceRepository",
    "SqlArtifactRepository",
    "SqlAssessmentImpactRepository",
    "SqlAssessmentRepository",
    "SqlLocationRepository",
    "SqlOccurrenceRepository",
]
