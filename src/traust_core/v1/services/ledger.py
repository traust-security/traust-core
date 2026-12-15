from __future__ import annotations

import json
import logging
from dataclasses import replace
from enum import StrEnum
from pathlib import Path
from time import perf_counter
from typing import Any
from uuid import UUID

from traust_ledger.integrity import (
    LEAF_FORMAT_CURRENT,
    CosignBackend,
    IntegrityFinding,
    Severity,
    SigningConfig,
    canonical_event_bytes,
    compute_frontier,
    extend_frontier,
    frontier_root,
    sign_if_configured,
    verify_merkle_integrity,
    verify_merkle_signature,
)

from traust_core.v1.errors import (
    ForbiddenError,
    IntegrityError,
    NotFoundError,
    ServiceError,
    ValidationError,
)
from traust_core.v1.models.artifacts import FindingsLayerArtifact
from traust_core.v1.models.base import Model
from traust_core.v1.models.common import Cursor, Page, PageRequest
from traust_core.v1.models.findings import MOVE_FIELDS, Decision
from traust_core.v1.models.identity import Principal, Role
from traust_core.v1.models.ledger import (
    AppendReceipt,
    Checkpoint,
    DocumentVerification,
    Event,
    IntegrityCheck,
    IntegrityProblem,
    Layer,
    Signing,
    VerifyResult,
)
from traust_core.v1.repositories.traust_ledger import LedgerUnitOfWork

log = logging.getLogger(__name__)

AUDIT_BATCH = 1000
_SIGNATURE = ("merkle_root_signature", "merkle_signature_format")
_MERKLE = (
    "merkle_root",
    "merkle_epoch",
    "merkle_size",
    "merkle_root_signature",
    "merkle_signing_method",
    "merkle_signature_format",
)


class _LedgerOperation(StrEnum):
    APPEND = "append"
    AUDIT = "audit"
    CHECKPOINT = "checkpoint"
    SEAL = "seal"
    VERIFY = "verify"


class _LedgerOutcome(StrEnum):
    COMMITTED = "committed"
    DEGRADED = "degraded"
    INVALID = "invalid"
    VERIFIED = "verified"


def _verification_outcome(errors: int, warnings: int) -> _LedgerOutcome:
    return (
        _LedgerOutcome.INVALID
        if errors
        else _LedgerOutcome.DEGRADED
        if warnings
        else _LedgerOutcome.VERIFIED
    )


def _log_outcome(
    operation: _LedgerOperation,
    outcome: _LedgerOutcome,
    duration_ms: float,
    *,
    level: int = logging.INFO,
    **fields: object,
) -> None:
    details = " ".join(f"{name}={value}" for name, value in fields.items())
    log.log(
        level,
        "ledger %s outcome=%s %s duration_ms=%.1f",
        operation,
        outcome,
        details,
        duration_ms,
        extra={
            "operation": f"ledger.{operation}",
            "outcome": outcome,
            "duration_ms": duration_ms,
            **fields,
        },
    )


class LedgerConfig(Model):
    """The `ledger:` config section. Keypair (cosign) signing; no key means layers stay unsigned."""

    key_path: Path | None = None
    public_key_path: Path | None = None
    previous_public_key_path: Path | None = (
        None  # during a key rotation: old signatures still verify
    )
    required: bool = False


class LedgerService:
    """Append proof in the decision writer's transaction; seal batches before commit."""

    def __init__(self, uow: LedgerUnitOfWork, config: LedgerConfig) -> None:
        self._uow = uow
        key = None if config.key_path is None else str(config.key_path)
        self._signing = SigningConfig(method="keypair", key_path=key)
        keys = (config.public_key_path, config.previous_public_key_path)
        self._public_keys = tuple(str(k) for k in keys if k is not None)
        self.config = config

    @staticmethod
    def require_order_config(config: LedgerConfig | None, *, signed: bool) -> None:
        if config is None:
            raise ServiceError("ledger: order-bound decision recording requires a ledger")
        if signed or config.required:
            LedgerService.check_signing(config)

    @staticmethod
    def check_signing(config: LedgerConfig | None) -> None:
        """Sign and verify an in-memory probe with the current pair; no ledger rows are touched."""
        if config is None or config.key_path is None or not config.key_path.is_file():
            raise ServiceError("ledger: set ledger.key_path to a readable local cosign private key")
        public = config.public_key_path
        if public is None or not public.is_file():
            raise ServiceError("ledger: set ledger.public_key_path to the matching public key")
        if not config.required:
            raise ServiceError("ledger: set ledger.required: true for signed decision recording")
        signer = CosignBackend()
        if not signer.available():
            raise ServiceError("ledger: cosign not found on PATH -- install cosign")
        # This payload contains no deployment data, even if the signer is misconfigured.
        document: dict[str, Any] = {
            "events": [],
            "metadata": {"merkle_root": "0" * 64, "leaf_format": LEAF_FORMAT_CURRENT},
        }
        attempt = sign_if_configured(
            document, SigningConfig(method="keypair", key_path=str(config.key_path))
        )
        if attempt.status != Signing.SIGNED:
            raise ServiceError(
                "ledger: cosign could not sign -- check ledger.key_path and COSIGN_PASSWORD"
            )
        if verify_merkle_signature(document, str(public), backend=signer, required=True):
            raise ServiceError(
                "ledger: cosign could not verify -- check ledger.public_key_path matches "
                "ledger.key_path"
            )

    @staticmethod
    def verify_document(
        document: FindingsLayerArtifact, *, public_key_path: Path
    ) -> DocumentVerification:
        """Verify a historical layer's stored events and require its public-key signature."""
        layer = json.loads(document.payload)
        signer = CosignBackend()
        merkle = verify_merkle_integrity(layer)
        if layer["metadata"].get("merkle_root_signature") and not signer.available():
            signature = [
                IntegrityFinding(Severity.ERROR, "cosign is unavailable; cannot verify signature")
            ]
        else:
            signature = verify_merkle_signature(
                layer, str(public_key_path), backend=signer, required=True
            )
        issues = [
            (issue.severity, IntegrityProblem(check=check, message=issue.message))
            for check, findings in (
                (IntegrityCheck.MERKLE, merkle),
                (IntegrityCheck.SIGNATURE, signature),
            )
            for issue in findings
        ]
        return DocumentVerification(
            errors=tuple(problem for severity, problem in issues if severity is Severity.ERROR),
            warnings=tuple(problem for severity, problem in issues if severity is Severity.WARNING),
        )

    def append_decision(
        self, decision: Decision, repository_id: UUID, *, sign: bool = True
    ) -> AppendReceipt:
        """Append the decision's event, growing the tree from its stored frontier.

        Earlier events are never reread, so an edit made to them stays a mismatch for `verify`
        instead of being folded into the new root. sign=False leaves the root for `seal`, when a
        caller appends several decisions in a row (a triage record).
        """
        started = perf_counter()
        if decision.id is None:
            raise ValidationError("ledger: append a saved decision")
        with self._uow:
            layer = self._uow.layers.find_for_update(repository_id) or self._uow.layers.add(
                Layer(repository_id=repository_id, merkle_signing_method=self._signing.method)
            )
            assert layer.id is not None
            event = self._uow.events.find_by_decision(decision.id)
            if event is not None:  # already proved: a retry changes nothing
                return AppendReceipt(
                    event=event, checkpoint=Checkpoint(layer=layer, signing=_signed(layer))
                )
            frontier, size = self._frontier(layer)
            if self._uow.events.last_seq(layer.id) != (size - 1 if size else None):
                raise IntegrityError(f"ledger layer {layer.id}: its size and its events disagree")
            dumped = decision.model_dump(mode="json")
            if dumped.get("challenged_cvss_vector") is None:  # unchallenged bytes never move
                dumped.pop("challenged_cvss_vector", None)
            for field in MOVE_FIELDS:  # a decision recording no move: its bytes never move
                if dumped.get(field) is None:
                    dumped.pop(field, None)
            payload = canonical_event_bytes(dumped)
            event = self._uow.events.add(
                Event(layer_id=layer.id, decision_id=decision.id, seq=size, event_payload=payload)
            )
            frontier = extend_frontier(frontier, size, canonical_event_bytes(json.loads(payload)))
            grown = layer.model_copy(
                update={
                    "merkle_root": frontier_root(frontier).hex(),
                    "merkle_size": size + 1,
                    "merkle_epoch": 0,
                    "merkle_frontier": ",".join(h.hex() for h in frontier),
                    "merkle_root_signature": None,
                    "merkle_signature_format": None,
                }
            )
            stale = layer.merkle_root_signature is not None
            checkpoint = self._sign(grown, stale) if sign else self._unsigned(grown, stale)
            self._uow.commit()
        duration_ms = (perf_counter() - started) * 1000
        degraded = checkpoint.signing is Signing.FAILED
        self._uow.after_commit(
            lambda: _log_outcome(
                _LedgerOperation.APPEND,
                _LedgerOutcome.DEGRADED if degraded else _LedgerOutcome.COMMITTED,
                duration_ms,
                level=logging.WARNING if degraded else logging.INFO,
                repository_id=str(repository_id),
                decision_id=str(decision.id),
                layer_id=str(checkpoint.layer.id),
                status=str(checkpoint.signing),
                count=1,
            )
        )
        return AppendReceipt(event=event, checkpoint=checkpoint)

    def seal(self, repository_id: UUID) -> Checkpoint:
        """Sign the repository layer's current root, after appends made with sign=False."""
        started = perf_counter()
        with self._uow:
            layer = self._uow.layers.find_for_update(repository_id)
            if layer is None:
                raise NotFoundError(f"ledger layer for repository {repository_id}")
            if layer.merkle_root_signature is not None:
                return Checkpoint(layer=layer, signing=Signing.SIGNED)
            checkpoint = self._sign(layer, stale=False)
            self._uow.commit()
        duration_ms = (perf_counter() - started) * 1000
        level = logging.INFO if checkpoint.signing is Signing.SIGNED else logging.WARNING
        outcome = (
            _LedgerOutcome.COMMITTED
            if checkpoint.signing is Signing.SIGNED
            else _LedgerOutcome.DEGRADED
        )
        self._uow.after_commit(
            lambda: _log_outcome(
                _LedgerOperation.SEAL,
                outcome,
                duration_ms,
                level=level,
                repository_id=str(repository_id),
                layer_id=str(checkpoint.layer.id),
                status=str(checkpoint.signing),
                count=checkpoint.layer.merkle_size,
            )
        )
        return checkpoint

    def require_signable(self) -> None:
        """Refuse up front when signing is required but no key is configured (nothing written)."""
        key = self._signing.key_path
        if self.config.required and not (key and Path(key).is_file()):
            raise ServiceError(f"ledger: not signed: signing is required but no key is at {key}")

    def layers(self, repository_id: UUID) -> list[Layer]:
        """A repository's layers: the repository's own, then one per line."""
        with self._uow:
            return self._uow.layers.list_for_repository(repository_id)

    def audit(self) -> list[VerifyResult]:
        """Verify every layer: an edit to stored events changes no layer row, so each is read."""
        started = perf_counter()
        results: list[VerifyResult] = []
        after: UUID | None = None
        while True:
            with self._uow:
                batch = self._uow.layers.list_after(after, AUDIT_BATCH)
            ids = [layer.id for layer in batch if layer.id is not None]
            results += [self._verify(layer_id) for layer_id in ids]
            if len(batch) < AUDIT_BATCH:
                errors = sum(len(result.errors) for result in results)
                warnings = sum(len(result.warnings) for result in results)
                outcome = _verification_outcome(errors, warnings)
                _log_outcome(
                    _LedgerOperation.AUDIT,
                    outcome,
                    (perf_counter() - started) * 1000,
                    level=logging.INFO if outcome is _LedgerOutcome.VERIFIED else logging.WARNING,
                    count=len(results),
                    errors=errors,
                    warnings=warnings,
                )
                return results
            after = ids[-1]

    def layer(self, layer_id: UUID) -> Layer:
        with self._uow:
            return self._uow.layers.get(layer_id)

    def events(self, layer_id: UUID, page: PageRequest) -> Page[Event]:
        """A layer's events in `seq` order; the cursor is the last `seq` returned."""
        after = None
        if page.cursor is not None:
            if not page.cursor.isdigit():
                raise ValidationError(f"ledger events: cursor {page.cursor!r} is not a seq")
            after = int(page.cursor)
        with self._uow:
            self._uow.layers.get(layer_id)
            found = self._uow.events.page_for_layer(layer_id, after, page.limit + 1)
        items, more = found[: page.limit], len(found) > page.limit
        return Page(items=tuple(items), next=Cursor(str(items[-1].seq)) if more else None)

    def checkpoint(self, repository_id: UUID, principal: Principal) -> Checkpoint:
        """Restamp and sign the repository layer, e.g. once a signing key is configured."""
        started = perf_counter()
        if not principal.has_role(Role.ADMIN):
            raise ForbiddenError(f"{principal.ref}: a ledger checkpoint is an admin's")
        with self._uow:
            layer = self._uow.layers.find_for_update(repository_id)
            if layer is None:
                raise NotFoundError(f"ledger layer for repository {repository_id}")
            document = self._document(layer)
            # a missing signature is fine: adding one is what a checkpoint is for
            self._refuse_unless_intact(layer, self._issues(document, required=False))
            frontier = compute_frontier([canonical_event_bytes(e) for e in document["events"]])
            refreshed = layer.model_copy(
                update={"merkle_frontier": ",".join(h.hex() for h in frontier) or None}
            )
            checkpoint = self._sign(refreshed, stale=False)
            self._uow.commit()
        duration_ms = (perf_counter() - started) * 1000
        level = logging.INFO if checkpoint.signing is Signing.SIGNED else logging.WARNING
        outcome = (
            _LedgerOutcome.COMMITTED
            if checkpoint.signing is Signing.SIGNED
            else _LedgerOutcome.DEGRADED
        )
        self._uow.after_commit(
            lambda: _log_outcome(
                _LedgerOperation.CHECKPOINT,
                outcome,
                duration_ms,
                level=level,
                repository_id=str(repository_id),
                layer_id=str(checkpoint.layer.id),
                status=str(checkpoint.signing),
                count=checkpoint.layer.merkle_size,
            )
        )
        return checkpoint

    def verify(self, layer_id: UUID) -> VerifyResult:
        """Recompute the layer's root from its stored events and check the signature."""
        started = perf_counter()
        result = self._verify(layer_id)
        outcome = _verification_outcome(len(result.errors), len(result.warnings))
        _log_outcome(
            _LedgerOperation.VERIFY,
            outcome,
            (perf_counter() - started) * 1000,
            level=logging.INFO if outcome is _LedgerOutcome.VERIFIED else logging.WARNING,
            layer_id=str(layer_id),
            count=1,
            errors=len(result.errors),
            warnings=len(result.warnings),
        )
        return result

    def _verify(self, layer_id: UUID) -> VerifyResult:
        with self._uow:
            document = self._document(self._uow.layers.get(layer_id))
        issues = self._issues(document, required=self.config.required)
        return VerifyResult(
            layer_id=layer_id,
            errors=tuple(i.message for i in issues if i.severity is Severity.ERROR),
            warnings=tuple(i.message for i in issues if i.severity is not Severity.ERROR),
        )

    def require_intact(self, repository_id: UUID) -> None:
        """Hold the layer lock while admitting a judgement against its verified history."""
        with self._uow:
            layer = self._uow.layers.find_for_update(repository_id)
            if layer is not None:
                document = self._document(layer)
                self._refuse_unless_intact(
                    layer, self._issues(document, required=self.config.required)
                )
                if layer.merkle_frontier is None and document["events"]:
                    frontier = compute_frontier(
                        [canonical_event_bytes(event) for event in document["events"]]
                    )
                    self._uow.layers.update(
                        layer.model_copy(
                            update={"merkle_frontier": ",".join(h.hex() for h in frontier)}
                        )
                    )

    @staticmethod
    def _refuse_unless_intact(layer: Layer, issues: list[IntegrityFinding]) -> None:
        """Never restamp or sign over a layer that doesn't verify: that would launder the edit."""
        problems = [i.message for i in issues if i.severity is Severity.ERROR]
        if problems:
            raise IntegrityError(
                f"ledger layer {layer.id} does not verify, so it won't be re-signed: "
                + "; ".join(problems)
            )

    def _issues(self, document: dict[str, Any], *, required: bool) -> list[IntegrityFinding]:
        """Root against events, then the signature against any configured public key."""
        integrity = verify_merkle_integrity(document)
        tries = [
            verify_merkle_signature(document, key, required=required)
            for key in self._public_keys or (None,)
        ]
        passing = next((t for t in tries if all(i.severity is not Severity.ERROR for i in t)), None)
        return [*integrity, *(tries[0] if passing is None else passing)]

    def _frontier(self, layer: Layer) -> tuple[tuple[bytes, ...], int]:
        """The stored frontier, checked against the root; computed once for an older layer."""
        if layer.merkle_epoch not in (None, 0):
            raise IntegrityError(
                f"ledger layer {layer.id} has a pre-epoch prefix; core appends to epoch 0"
            )
        if layer.merkle_frontier is None:
            document = self._document(layer)
            if not document["events"]:
                return (), 0
            self._refuse_unless_intact(layer, verify_merkle_integrity(document))
            events = [canonical_event_bytes(e) for e in document["events"]]
            return compute_frontier(events), len(events)
        try:
            frontier = tuple(bytes.fromhex(h) for h in layer.merkle_frontier.split(","))
        except ValueError as error:
            raise IntegrityError(f"ledger layer {layer.id}: invalid frontier") from error
        size = layer.merkle_size or 0
        if len(frontier) != size.bit_count() or frontier_root(frontier).hex() != layer.merkle_root:
            raise IntegrityError(f"ledger layer {layer.id}: its frontier and root disagree")
        return frontier, size

    def _sign(self, layer: Layer, stale: bool) -> Checkpoint:
        meta = {k: v for k in _MERKLE if (v := getattr(layer, k)) is not None}
        document = {"events": [], "metadata": {**meta, "leaf_format": LEAF_FORMAT_CURRENT}}
        attempt = sign_if_configured(document, self._signing)
        if stale and attempt.status != Signing.SIGNED:
            attempt = replace(attempt, stale_signature_dropped=True)
        signing = Signing(attempt.status)
        if self.config.required and signing is not Signing.SIGNED:
            raise ServiceError(f"ledger: layer {layer.id} not signed ({signing})")
        signed = {k: document["metadata"].get(k) for k in _SIGNATURE}
        saved = self._uow.layers.update(layer.model_copy(update=signed))
        return Checkpoint(layer=saved, signing=signing, warning=attempt.warning())

    def _unsigned(self, layer: Layer, stale: bool) -> Checkpoint:
        warning = "the previous root's signature no longer applies; seal to sign" if stale else None
        saved = self._uow.layers.update(layer)
        return Checkpoint(layer=saved, signing=Signing.UNCONFIGURED, warning=warning)

    def _document(self, layer: Layer) -> dict[str, Any]:
        assert layer.id is not None
        meta = {k: v for k in _MERKLE if (v := getattr(layer, k)) is not None}
        meta["leaf_format"] = LEAF_FORMAT_CURRENT  # the only format core writes; not a column
        try:
            events = [
                json.loads(e.event_payload) for e in self._uow.events.list_for_layer(layer.id)
            ]
        except ValueError as error:
            raise IntegrityError(f"ledger layer {layer.id}: invalid event payload") from error
        return {"events": events, "metadata": meta}


def _signed(layer: Layer) -> Signing:
    return Signing.SIGNED if layer.merkle_root_signature else Signing.UNCONFIGURED
