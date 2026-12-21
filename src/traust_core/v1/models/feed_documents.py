"""A feed source's kept documents: the daily manifest naming each identifier's stored document."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence

import pydantic
from pydantic import AwareDatetime, Field, computed_field

from traust_core.v1.errors import ServiceError, ValidationError
from traust_core.v1.models.base import Model

_DIGEST = r"^[0-9a-f]{64}$"


class FeedDocument(Model):
    """One identifier's document in a manifest: its bytes' sha256 and when it was fetched."""

    digest: str = Field(pattern=_DIGEST)
    acquired_at: AwareDatetime


class FeedDocumentManifest(Model):
    """A source's documents on one refresh, by identifier; the bytes sit in the object store."""

    source: str = Field(min_length=1)
    documents: Mapping[str, FeedDocument]

    def to_bytes(self) -> bytes:
        # canonical: identical manifests are identical bytes, whatever the identifier order
        body = self.model_dump(mode="json")
        return json.dumps(body, sort_keys=True, separators=(",", ":")).encode()

    @classmethod
    def from_bytes(cls, raw: bytes) -> FeedDocumentManifest:
        try:
            return cls.model_validate_json(raw)
        except pydantic.ValidationError as e:
            problems = e.error_count()
            raise ValidationError(f"not a feed document manifest ({problems} problem(s))") from e


class DocumentFailure(Model):
    identifier: str
    error: str
    status: int | None = None  # the source's HTTP status, when it answered one


class DocumentRefresh(Model):
    """A refresh's outcome per identifier: fetched now, failed, or withdrawn by its source (a
    vendor's VEX document answered 404, dropped); `carried` names the failed ones whose last
    manifest's document was kept instead."""

    source: str
    fetched: tuple[str, ...]
    failed: tuple[DocumentFailure, ...]
    carried: tuple[str, ...]
    withdrawn: tuple[str, ...] = ()


class AdvisoryDocumentsRefresh(Model):
    """One source's part of the advisory document refresh: how many identifiers it was asked
    for, and its refresh, or why the whole source failed (`error`)."""

    source: str
    requested: int
    refresh: DocumentRefresh | None = None
    error: str | None = None

    @computed_field  # type: ignore[prop-decorator]
    @property
    def ok(self) -> bool:
        """Whether this source refreshed (or had nothing to refresh)."""
        return self.error is None


class AdvisoryCvssNotBuilt(ServiceError):
    """The documents refreshed (`outcomes`, each source's) but ranking them failed on the store;
    the last CVSS build stays served."""

    def __init__(self, message: str, outcomes: Sequence[AdvisoryDocumentsRefresh]) -> None:
        super().__init__(message, operation="advisory-cvss build")
        self.outcomes = tuple(outcomes)


class StoredDocument(Model):
    source: str
    identifier: str
    digest: str = Field(pattern=_DIGEST)
    acquired_at: AwareDatetime
    data: bytes
