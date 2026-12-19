from __future__ import annotations

import csv
import gzip
import io
import json
import logging
import re
import zlib
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from pathlib import PurePosixPath
from typing import Any, Protocol
from urllib.parse import urlencode, urlsplit

from traust_core.v1.errors import ConfigError, ServiceError, ValidationError
from traust_core.v1.models.base import Dto
from traust_core.v1.models.cvss import CvssPublisher
from traust_core.v1.models.dependencies import (
    AdvisoryHits,
    AdvisoryIdentifier,
    AdvisoryRecord,
    Package,
    PackageVersion,
)
from traust_core.v1.models.values import GitSha
from traust_core.v1.models.vocabulary import Ecosystem
from traust_core.v1.providers.base import Acquisition, Readiness, Result
from traust_core.v1.providers.clock import Clock
from traust_core.v1.providers.http import HttpFetcher, is_header_name, is_header_value

log = logging.getLogger(__name__)
_THROTTLED = (403, 429)  # a keyless rate limit answers either

# The last snapshot's bytes, read only by a feed that builds on it.
Previous = Callable[[], bytes | None]


class FeedStatus(Dto):
    name: str
    fetched_at: datetime | None = None
    max_age: timedelta
    last_error: str | None = None
    refresh: str | None = None  # what refreshes it when stale; None: fetching the feed itself

    def stale(self, now: datetime) -> bool:
        return self.fetched_at is None or now - self.fetched_at > self.max_age


class FeedProvider(Protocol):
    """Fetches one feed's bytes; snapshots and staleness belong to feed_snapshot."""

    name: str
    filename: str
    max_age: timedelta

    def check(self) -> Readiness: ...

    def fetch(self, previous: Previous = lambda: None) -> Result[bytes]:
        """The feed's next payload; an incremental feed builds it onto ``previous()``."""
        ...


class HttpFileFeed:
    """A feed published as one file at a URL (EPSS, KEV)."""

    def __init__(
        self,
        name: str,
        url: str,
        filename: str,
        max_age: timedelta,
        *,
        http: HttpFetcher,
        clock: Clock,
    ) -> None:
        self.name = name
        self.url = url
        self.filename = filename
        self.max_age = max_age
        self._http = http
        self._clock = clock

    def check(self) -> Readiness:
        return Readiness(ready=True)

    def fetch(self, previous: Previous = lambda: None) -> Result[bytes]:
        data = self._http.get(self.url)
        acquisition = Acquisition(
            provider=self.name, acquired_at=self._clock.now(), source=self.url
        )
        return Result(data, acquisition)


@dataclass(frozen=True, slots=True)
class Paging:
    page_param: str
    per_page: int
    since_param: str
    watermark_field: str
    backfill_from: str
    key: str
    project: tuple[str, ...] = ()


# A backfill of the whole window is ~12 pages; more means the endpoint stopped paging.
MAX_PAGES = 60


class PagedJsonFeed:
    """A date-windowed JSON list (Red Hat CVEs): fetches what published since the newest record
    already held and merges it onto ``previous``, keyed by ``paging.key``, newest wins."""

    def __init__(
        self,
        name: str,
        url: str,
        filename: str,
        max_age: timedelta,
        paging: Paging,
        *,
        http: HttpFetcher,
        clock: Clock,
    ) -> None:
        self.name = name
        self.url = url
        self.filename = filename
        self.max_age = max_age
        self.paging = paging
        self._http = http
        self._clock = clock

    def check(self) -> Readiness:
        return Readiness(ready=True)

    def fetch(self, previous: Previous = lambda: None) -> Result[bytes]:
        held = {r.get(self.paging.key): r for r in _records(previous() or b"[]", self.filename)}
        since = max(
            (str(r.get(self.paging.watermark_field) or "")[:10] for r in held.values()),
            default="",
        )
        since = since or self.paging.backfill_from
        fetched = list(self._pages(since))
        added = sum(1 for r in fetched if r.get(self.paging.key) not in held)
        held.update((r.get(self.paging.key), r) for r in fetched)
        records = [held[k] for k in sorted(k for k in held if k)]
        log.info(
            "feed: %d fetched, %d new, %d held",
            len(fetched),
            added,
            len(records),
        )
        data = (json.dumps(records, indent=1) + "\n").encode()
        acquisition = Acquisition(
            provider=self.name, acquired_at=self._clock.now(), source=self.url
        )
        return Result(data, acquisition)

    def _pages(self, since: str) -> Iterator[dict[str, Any]]:
        p = self.paging
        for page in range(1, MAX_PAGES + 1):
            query = urlencode({p.page_param: page, "per_page": p.per_page, p.since_param: since})
            batch = _records(self._http.get(f"{self.url}?{query}"), self.filename)
            yield from ({k: r.get(k) for k in p.project} if p.project else r for r in batch)
            if len(batch) < p.per_page:
                return
        raise ValidationError(f"{self.name}: more than {MAX_PAGES} pages since {since}")


def epss_scores(raw: bytes) -> dict[str, tuple[float, float]]:
    """CVE -> (score, percentile) from the EPSS CSV (gzip, a `#model_version` line first)."""
    rows = csv.reader(io.StringIO(gzip.decompress(raw).decode("utf-8", "replace")))
    scores: dict[str, tuple[float, float]] = {}
    for row in rows:
        if len(row) < 3 or row[0].startswith("#") or row[0] == "cve":
            continue
        try:
            scores[row[0]] = (float(row[1]), float(row[2]))
        except ValueError:
            continue
    return scores


def kev_entries(raw: bytes) -> dict[str, tuple[date | None, bool]]:
    """CVE -> (date added, known ransomware use) from the CISA KEV catalog."""
    try:
        return {
            v["cveID"]: (
                date.fromisoformat(v["dateAdded"]) if v.get("dateAdded") else None,
                str(v.get("knownRansomwareCampaignUse", "")).lower() == "known",
            )
            for v in json.loads(raw).get("vulnerabilities") or []
            if v.get("cveID")
        }
    except (ValueError, AttributeError, TypeError) as e:
        raise ValidationError(f"kev: malformed catalog: {e}") from e


def depsdev_direct(raw: bytes) -> list[tuple[str, str]]:
    """(name, version) of each direct dependency in a deps.dev `:dependencies` graph."""
    try:
        nodes = json.loads(raw).get("nodes") or []
        return [
            (n["versionKey"]["name"], n["versionKey"]["version"])
            for n in nodes
            if n.get("relation") == "DIRECT"
            and (n.get("versionKey") or {}).get("name")
            and n["versionKey"].get("version")
        ]
    except (ValueError, AttributeError, TypeError, KeyError) as e:
        raise ValidationError(f"deps.dev: malformed dependency graph: {e}") from e


class PublishedCve(Dto):
    """One vendor CVE record: Red Hat's `bugzilla_description` is "component: title"."""

    identifier: AdvisoryIdentifier
    published: date
    component: str | None
    title: str
    severity: str | None = None
    cwes: tuple[str, ...] = ()


def rh_cve_records(raw: bytes) -> list[PublishedCve]:
    """The rh-cve feed's records with an id and a publication date."""
    published = []
    for record in _records(raw, "rh_cve.json"):
        cve, public = record.get("CVE"), str(record.get("public_date") or "")[:10]
        if not cve or not public:
            continue
        component, _, title = str(record.get("bugzilla_description") or "").partition(":")
        if not title:
            component, title = "", component
        component, title = component.strip(), title.strip()
        # The convention repeats the component; drop the echo.
        if component and title.lower().startswith(f"{component.lower()}:"):
            title = title[len(component) + 1 :].strip()
        try:
            day = date.fromisoformat(public)
        except ValueError as e:
            raise ValidationError(f"rh-cve: {cve} has a malformed public_date: {e}") from e
        published.append(
            PublishedCve(
                identifier=AdvisoryIdentifier(cve),
                published=day,
                component=component or None,
                title=title,
                severity=record.get("severity"),
                cwes=tuple(dict.fromkeys(re.findall(r"CWE-\d+", str(record.get("CWE") or "")))),
            )
        )
    return published


def _records(raw: bytes, filename: str) -> list[dict[str, Any]]:
    try:
        records = json.loads(raw)
    except ValueError as e:
        raise ValidationError(f"{filename}: corrupt payload: {e}") from e
    if not isinstance(records, list) or not all(isinstance(r, dict) for r in records):
        raise ValidationError(f"{filename}: expected a JSON list of records")
    return records


# The identifier kinds a source's `ident` names; an identifier fills a URL, so it is checked first.
_IDENTS = {
    "cve": re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE),
    "rhsa": re.compile(r"RH[SBE]A-\d{4}[:_]\d{4,}", re.IGNORECASE),
    # GitHub's id alphabet, as OSV serves it (case-sensitive): GHSA-xxxx-xxxx-xxxx
    "ghsa": re.compile(r"GHSA(-[23456789cfghjmpqrvwx]{4}){3}"),
    # OSV's own record ids core reads (GHSA ids are `ghsa`'s), as OSV spells them
    "osv": re.compile(r"(?:CVE|MAL|PYSEC|GO|RUSTSEC|OSV)-[A-Za-z0-9][A-Za-z0-9-]{0,63}"),
    "repo": re.compile(r"[A-Za-z0-9.-]+/[A-Za-z0-9._-]+/[A-Za-z0-9._-]+"),
}
_YEAR = re.compile(r"(?<!\d)(19|20)\d{2}(?!\d)")


def fill_template(template: str, identifier: str) -> str:
    """A source's URL for one identifier; the placeholders are lexical, nothing is evaluated."""
    year = m.group(0) if (m := _YEAR.search(identifier)) else ""
    try:
        return template.format(
            ident=identifier,
            ident_lower=identifier.lower(),
            ident_upper=identifier.upper(),
            ident_lower_us=identifier.lower().replace(":", "_"),
            year=year,
        )
    except (KeyError, IndexError, ValueError) as e:
        raise ConfigError(f"{template}: unknown placeholder {e}") from e


# The most a per-identifier document may be, unless its source declares more: the largest
# measured (2026-11-17) were Red Hat VEX documents of 2-4 MB; NVD records are ~100 KB.
DOCUMENT_BYTES = 32 * 1024 * 1024


@dataclass(frozen=True, slots=True)
class ApiKey:
    """A source's API key and the header it travels in, from the deployment's config (traust.yaml
    `feeds.api_keys`). Sent only to the source's own URL, never onto a redirect; never in a URL,
    a log line, an error or a repr."""

    header: str
    value: str = field(repr=False)

    @classmethod
    def parse(cls, header: str, value: str) -> ApiKey:
        """A key from the deployment's config: the header must be an HTTP header name and the
        value non-empty visible ASCII, or a ConfigError that never carries the value."""
        return cls(header, value)

    def __post_init__(self) -> None:
        # the checks run on every construction, parse or direct, so no caller can build a key
        # that can't be sent; the messages never carry the value
        if not is_header_name(self.header):
            raise ConfigError("the API key's header is not an HTTP header name")
        if not is_header_value(self.value):
            # nor the header: a token-shaped key pasted as the header name would pass its check
            raise ConfigError("the API key holds no usable header value (visible ASCII only)")

    def headers(self) -> dict[str, str]:
        return {self.header: self.value}


@dataclass(frozen=True, slots=True)
class Probe:
    """A known-good request: an identifier (None: the source's URL as published), and for a
    package query its ecosystem."""

    identifier: str | None
    ecosystem: str | None = None


def _port(url: str) -> int | None:
    try:
        return urlsplit(url).port
    except ValueError:  # malformed: the registry refuses it, but never crash a message on it
        return None


def _host(url: str) -> str:
    """A URL's host (and a non-default port) for a message: never its userinfo."""
    host = urlsplit(url).hostname or ""
    port = _port(url)
    return f"{host}:{port}" if port is not None and port != 443 else host


class FeedSource:
    """A registered source queried per identifier (NVD, Red Hat CSAF and VEX documents, OSV,
    deps.dev, Scorecard): its documents on demand, and its declared probe for liveness."""

    def __init__(
        self,
        name: str,
        url: str,
        *,
        template: str | None,
        ident: str | None,
        post: bool,
        probe: Probe | None,
        http: HttpFetcher,
        probe_http: HttpFetcher,
        clock: Clock,
        api_key: ApiKey | None = None,
        keyless: str | None = None,
        max_bytes: int = DOCUMENT_BYTES,
        max_age: timedelta = timedelta(hours=24),
        publisher: CvssPublisher | None = None,
    ) -> None:
        if max_bytes < 1:
            raise ConfigError(f"{name}: a document size cap is at least one byte")
        self.name = name
        self.publisher = publisher  # who publishes its CVSS statements, when a vendor
        self._max_bytes = max_bytes
        self.max_age = max_age  # how old its kept documents may be (`max_age_hours`)
        self.url = url
        self.template = template
        self._ident = _IDENTS.get(ident or "")
        self._post = post
        self._probe = probe
        self._http = http
        self._probe_http = probe_http
        self._clock = clock
        if api_key is not None and post:
            raise ConfigError(f"{name}: an API key travels on a GET source only")
        self._api_key = api_key
        self._keyless = None if api_key is not None else keyless

    def _throttled(self, e: ServiceError) -> ServiceError | None:
        """A keyless refusal of a source that takes a key, worded as the rate limit it most
        likely is (keyless limits answer 403 or 429), or None for any other error."""
        if self._keyless is None or e.status not in _THROTTLED:
            return None
        return ServiceError(
            f"{e} ({self.name} was {self._keyless}: most likely its keyless rate limit, which "
            f"an API key raises)",
            status=e.status,
            operation=e.operation,
            target_hash=e.target_hash,
        )

    def _get(self, http: HttpFetcher, url: str, *, keyed: bool, limit: int | None = None) -> bytes:
        """A GET, carrying the source's API key only when `keyed` (a URL `_resolve` built from
        the per-identifier template, so on the template's own host) and the deployment gives
        one: a secret header, sent to this URL only. Any other request is exactly as before."""
        bound = {} if limit is None else {"limit": limit}
        if self._api_key is None or not keyed:
            try:
                return http.get(url, **bound)
            except ServiceError as e:
                if keyed and (throttled := self._throttled(e)) is not None:
                    raise throttled from e
                raise
        try:
            return http.get(url, secret_headers=self._api_key.headers(), **bound)
        except ServiceError as e:
            if e.status is not None and 400 <= e.status < 500 and e.status != 429:
                # a revoked, mistyped or wrongly synced key is refused like a bad URL: say so
                raise ServiceError(
                    f"{e} (the request carried {self.name}'s API key, which a redirect drops: "
                    f"a wrong or revoked key is refused this way, so check "
                    f"feeds.api_keys.{self.name}, then the source's URL)",
                    status=e.status,
                    operation=e.operation,
                    target_hash=e.target_hash,
                ) from e
            raise

    def _probe_url(self, probe: Probe) -> tuple[str, bool]:
        """The probe's URL, and whether it carries the key: only a per-identifier one built from
        the template does. The source's URL as published (`ident: none`) goes keyless, even on
        the template's host, since it may be another endpoint (a whole-file feed)."""
        if probe.identifier is None:
            return self.url, False
        return self._resolve(probe.identifier), True

    def check(self) -> Readiness:
        """Send the probe: an HTTP refusal means the registry and the service disagree, an
        unreachable host means liveness is undetermined."""
        probe = self._probe
        if probe is None:
            return Readiness(ready=True, detail="no probe declared; liveness unchecked")
        host = _host(self.url)
        probed: str | None = None  # the GET's URL; a POST probe goes to the source's URL
        keyed = False
        try:
            if self._post:
                body = {"package": {"name": probe.identifier, "ecosystem": probe.ecosystem}}
                self._probe_http.post_json(self.url, body)
            else:
                probed, keyed = self._probe_url(probe)
                self._get(self._probe_http, probed, keyed=keyed)
        except (ConfigError, ValidationError) as e:
            return Readiness(ready=False, detail=f"probe URL could not be built: {e}")
        except ServiceError as e:
            if keyed and self._keyless is not None and e.status in _THROTTLED:
                # host and status only, never the probe URL: `_get` already explained the error
                return Readiness(
                    ready=False,
                    detail=f"{_host(probed or self.url)} answered HTTP {e.status} to the probe "
                    f"({self.name} was {self._keyless}): most likely its keyless rate limit, "
                    "which an API key raises",
                )
            if e.status is not None and 400 <= e.status < 500 and e.status != 429:
                if probed is not None and keyed and self._api_key is not None:
                    return Readiness(
                        ready=False,
                        detail=f"{_host(probed)} refused the probe (HTTP {e.status}), which "
                        f"carried {self.name}'s API key unless a redirect dropped it: check the "
                        f"key (feeds.api_keys.{self.name}) first, then the source's URL in the "
                        "feeds registry",
                    )
                return Readiness(
                    ready=False,
                    detail=f"{host} answered HTTP {e.status} for the declared probe "
                    f"({probe.identifier}): the registry and the service disagree about this "
                    "endpoint; correct its URL in the feeds registry",
                )
            return Readiness(
                ready=False, detail=f"could not reach {host} ({e}): liveness undetermined"
            )
        return Readiness(ready=True, detail=f"{host} answered the probe")

    def document(self, identifier: str) -> Result[bytes]:
        """The source's document for one identifier, as it serves it now; one over the source's
        size cap is refused (`ValidationError`, a bad answer) before it is read whole."""
        url = self._resolve(identifier)
        acquisition = Acquisition(provider=self.name, acquired_at=self._clock.now(), source=url)
        return Result(self._get(self._http, url, keyed=True, limit=self._max_bytes), acquisition)

    def _resolve(self, identifier: str) -> str:
        if self.template is None:
            raise ValidationError(f"{self.name} serves no per-identifier documents")
        if self._ident is not None and not self._ident.fullmatch(identifier):
            raise ValidationError(f"{self.name}: {identifier!r} is not its kind of identifier")
        url = fill_template(self.template, identifier)
        allowed = urlsplit(self.template).netloc
        if (parts := urlsplit(url)).scheme != "https" or parts.netloc != allowed:
            raise ValidationError(f"{self.name}: {url} is not on its registered host {allowed}")
        return url


class AdvisoryLookup(Protocol):
    name: str
    ecosystems: frozenset[Ecosystem]  # what `affecting` can answer
    supports_commit_queries: bool

    def check(self) -> Readiness: ...

    def record(self, identifier: AdvisoryIdentifier) -> Result[AdvisoryRecord | None]: ...

    def related(self, record: AdvisoryRecord) -> Result[tuple[AdvisoryRecord, ...]]: ...

    def for_commit(self, commit: GitSha) -> Result[tuple[AdvisoryRecord, ...]]: ...

    def affecting(self, queries: Sequence[PackageVersion]) -> Result[AdvisoryHits]: ...

    def naming(self, packages: Sequence[Package]) -> Result[AdvisoryHits]: ...


def validate_payload(raw: bytes, filename: str) -> None:
    """Raise ValidationError when ``raw`` doesn't decode as ``filename``'s type.

    For feeds that publish no checksum, "corrupt" means "not well-formed gzip /
    JSON / UTF-8 CSV", so a garbage 200 never replaces a good cached copy.
    """
    suffixes = PurePosixPath(filename).suffixes
    try:
        if suffixes[-1:] == [".gz"]:
            raw = gzip.decompress(raw)
            suffixes = suffixes[:-1]
        if suffixes[-1:] == [".json"]:
            json.loads(raw)
        elif suffixes[-1:] == [".csv"]:
            raw.decode("utf-8")
    except (OSError, EOFError, ValueError, zlib.error) as e:
        raise ValidationError(f"{filename}: corrupt payload: {e}") from e
    if not raw:  # after decompression: an empty gzip body is an empty payload
        raise ValidationError(f"{filename}: empty payload")
