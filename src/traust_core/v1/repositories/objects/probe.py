"""The readiness probe's object-store check: the repositories layer owns the stores,
so the REST layer asks here rather than branching inline (the layering rule, the same
one the database probe follows)."""

from __future__ import annotations

from traust_core.v1.repositories.objects.store import LocalObjectStore, ObjectKey, ObjectStore

PROBE_KEY = ObjectKey.parse(".healthz-probe")


def object_store_answers(store: ObjectStore) -> None:
    """Check local writes through the bound store; check remote reachability without writing."""
    if isinstance(store, LocalObjectStore):
        store.probe_writable()
    else:
        store.exists(PROBE_KEY)
