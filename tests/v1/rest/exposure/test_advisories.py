from __future__ import annotations

import base64
import json
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from fastapi.testclient import TestClient

from tests.v1.repositories.tables.conftest import Seed
from tests.v1.rest.conftest import bearer, same_as_in_process
from traust_core.v1.context import Context
from traust_core.v1.errors import ServiceError
from traust_core.v1.models.dependencies import AdvisoryIdentifier, AdvisoryRecord
from traust_core.v1.providers.base import Acquisition, Result
from traust_core.v1.providers.clock import FixedClock
from traust_core.v1.providers.feeds import FeedSource
from traust_core.v1.providers.osv import parse_osv
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork


def seed_advisory(context: Context):
    with SqlTraustUnitOfWork(context.database) as uow:
        s = Seed(uow)
        advisory = s.advisory()
        package = s.package()
        s.advisory_package(advisory, package)
        uow.commit()
    return advisory


def test_get_an_advisory_and_an_unknown_id(context: Context, client: TestClient) -> None:
    advisory = seed_advisory(context)
    one = client.get(f"/v1/advisories/{advisory.id}", headers=bearer(context))
    same_as_in_process(one.json(), context.services().exposure.get_advisory(advisory.id))
    assert client.get(f"/v1/advisories/{uuid4()}", headers=bearer(context)).status_code == 404


def test_an_advisorys_packages_and_blast_radius(context: Context, client: TestClient) -> None:
    advisory = seed_advisory(context)
    svc = context.services().exposure
    pkgs = client.get(f"/v1/advisories/{advisory.id}/packages", headers=bearer(context)).json()
    assert pkgs == [p.model_dump(mode="json") for p in svc.packages_affected(advisory.id)]
    hit = client.get(f"/v1/advisories/{advisory.id}/affected", headers=bearer(context)).json()
    assert hit == [a.model_dump(mode="json") for a in svc.affected(advisory.id)]


def test_advisory_reads_need_a_token(context: Context, client: TestClient) -> None:
    advisory = seed_advisory(context)
    assert client.get(f"/v1/advisories/{advisory.id}").status_code == 401


AT = datetime(2026, 11, 3, tzinfo=UTC)


class Lookup:
    name = "osv"

    def __init__(self, *records: AdvisoryRecord) -> None:
        self.records = {r.identifier: r for r in records}

    def record(self, identifier: AdvisoryIdentifier) -> Result[AdvisoryRecord | None]:
        found = self.records.get(identifier)
        return Result(found, Acquisition(provider="osv", acquired_at=AT))

    def related(self, record: AdvisoryRecord) -> Result[tuple[AdvisoryRecord, ...]]:
        names = {record.identifier, *record.aliases}
        related = tuple(
            other
            for other in self.records.values()
            if other != record and names.intersection((other.identifier, *other.aliases))
        )
        return Result(related, Acquisition(provider="osv", acquired_at=AT))


def osv(identifier: str) -> AdvisoryRecord:
    raw = (Path(__file__).parents[3] / f"fixtures/dependencies/osv-{identifier}.json").read_bytes()
    return parse_osv(raw, f"https://osv.test/v1/vulns/{identifier}")


def test_find_an_advisory_by_a_cve_then_its_blast_radius(
    context: Context, client: TestClient
) -> None:
    ids = ("CVE-2023-39325", "GO-2023-2102", "GHSA-4374-p667-p6c8")
    context.advisories = Lookup(*map(osv, ids))  # type: ignore[assignment]
    found = client.get(
        "/v1/advisories", params={"identifier": "CVE-2023-39325"}, headers=bearer(context)
    )
    assert found.status_code == 200
    body = found.json()
    in_process = context.services().exposure.find_advisory(AdvisoryIdentifier("CVE-2023-39325"))
    assert in_process is not None
    same_as_in_process(body, in_process)
    assert {p["name"] for p in body["affected"]} == {"stdlib", "golang.org/x/net"}
    radius = client.get(f"/v1/advisories/{body['advisory_id']}/affected", headers=bearer(context))
    assert radius.status_code == 200


def test_find_an_advisory_unknown_malformed_or_without_a_token(
    context: Context, client: TestClient
) -> None:
    context.advisories = Lookup()  # type: ignore[assignment]
    url, auth = "/v1/advisories", bearer(context)
    assert client.get(url, params={"identifier": "CVE-2099-0001"}, headers=auth).status_code == 404
    assert client.get(url, params={"identifier": "../vulns/x"}, headers=auth).status_code == 422
    assert client.get(url, headers=auth).status_code == 422
    assert client.get(url, params={"identifier": "CVE-2099-0001"}).status_code == 401


class ForgeReplay:
    """A ForgeApi double answering GitHub's commit and contents reads from one recorded fix
    commit (tests/fixtures/dependencies/fix_commits); any other read is a 404."""

    def __init__(self, case: str) -> None:
        doc = json.loads(
            (
                Path(__file__).parents[3] / f"fixtures/dependencies/fix_commits/{case}.json"
            ).read_text()
        )
        repo = doc["url"].split("github.com/")[1].split("/commit/")[0]
        files = [{"filename": f["filename"], "patch": f["patch"]} for f in doc["files"]]
        self.answers: dict[str, object] = {
            f"repos/{repo}/commits/{sha}": {
                "sha": doc["sha"],
                "parents": [{"sha": p} for p in doc["parents"]],
                "files": files,
            }
            for sha in (doc["sha"], doc["sha"][:7])
        }
        for key, text in doc["contents"].items():
            sha, path = key.split("/", 1)
            content = base64.b64encode(text.encode()).decode()
            self.answers[f"repos/{repo}/contents/{path}?ref={sha}"] = {
                "type": "file",
                "encoding": "base64",
                "content": content,
            }

    def find(self, host: str, endpoint: str, headers: object = None) -> object | None:
        return self.answers.get(endpoint)

    def get(self, host: str, endpoint: str, headers: object = None) -> object:
        if endpoint not in self.answers:
            raise ServiceError(f"{endpoint}: HTTP 404", status=404)
        return self.answers[endpoint]


class KeptHttp:
    """Serves the kept-document fetches of one test: OSV records by id, else a 404."""

    def __init__(self, documents: dict[str, bytes]) -> None:
        self.documents = documents

    def get(self, url: str, headers: object = None, **_: object) -> bytes:
        identifier = url.rsplit("/", 1)[-1]
        if identifier not in self.documents:
            raise ServiceError("HTTP 404", status=404)
        return self.documents[identifier]


def keep(context: Context, documents: dict[str, bytes]) -> None:
    """Register the `ghsa` and `osv-record` sources and keep these records, as the daily
    document refresh does: the symbols read finds them kept, never fetching."""
    http, template = KeptHttp(documents), "https://osv.test/v1/vulns/{ident}"
    for name, ident in (("ghsa", "ghsa"), ("osv-record", "osv")):
        source = FeedSource(
            name, template, template=template, ident=ident, post=False, probe=None,
            http=http, probe_http=http,  # type: ignore[arg-type]
            clock=FixedClock(AT),
        )  # fmt: skip
        context.feed_sources.register(name, lambda source=source: source)
    ghsas = [i for i in documents if i.startswith("GHSA-")]
    others = [i for i in documents if i not in ghsas]
    for name, ids in (("ghsa", ghsas), ("osv-record", others)):
        if ids:
            context.services().exposure.refresh_documents(name, ids)


def fixture(identifier: str) -> bytes:
    return (Path(__file__).parents[3] / f"fixtures/dependencies/osv-{identifier}.json").read_bytes()


def test_an_advisorys_symbols_read_its_fix_commit_through_the_forge(
    context: Context, client: TestClient
) -> None:
    context.advisories = Lookup(osv("GHSA-j8r2-6x86-q33q"))  # type: ignore[assignment]
    context.forge_api = ForgeReplay("requests-CVE-2023-32681")  # type: ignore[assignment]
    keep(context, {"GHSA-j8r2-6x86-q33q": fixture("GHSA-j8r2-6x86-q33q")})
    record = context.services().exposure.find_advisory(AdvisoryIdentifier("GHSA-j8r2-6x86-q33q"))
    assert record is not None and record.advisory_id is not None
    url = f"/v1/advisories/{record.advisory_id}/symbols"
    answer = client.get(url, headers=bearer(context))
    assert answer.status_code == 200
    same_as_in_process(
        answer.json(), context.services().exposure.resolve_symbols(record.advisory_id)
    )
    assert [(s["symbol"], s["source"]) for s in answer.json()["symbols"]] == [
        ("requests.sessions.SessionRedirectMixin.rebuild_proxies", "fix_commit")
    ]


def test_an_advisorys_published_symbols_unknown_id_and_no_token(
    context: Context, client: TestClient
) -> None:
    context.advisories = Lookup(osv("RUSTSEC-2021-0003"))  # type: ignore[assignment]
    keep(context, {"RUSTSEC-2021-0003": fixture("RUSTSEC-2021-0003")})
    record = context.services().exposure.find_advisory(AdvisoryIdentifier("RUSTSEC-2021-0003"))
    assert record is not None and record.advisory_id is not None
    url = f"/v1/advisories/{record.advisory_id}/symbols"
    answer = client.get(url, headers=bearer(context)).json()
    assert (answer["status"], [s["symbol"] for s in answer["symbols"]]) == (
        "resolved",
        ["smallvec::SmallVec::insert_many"],
    )
    missing = client.get(f"/v1/advisories/{uuid4()}/symbols", headers=bearer(context))
    assert missing.status_code == 404
    assert missing.headers["content-type"].startswith("application/problem+json")
    assert client.get(url).status_code == 401


def test_including_fix_commits_reads_them_beside_the_published_symbols(
    context: Context, client: TestClient
) -> None:
    forge = ForgeReplay("smallvec-RUSTSEC-2021-0003")
    fix = "https://github.com/servo/rust-smallvec/commit/9998ba0694a6b51aa6604748b00b6a98f0a0039e"
    rustsec = osv("RUSTSEC-2021-0003")
    record = rustsec.model_copy(update={"references": (*rustsec.references, fix)})
    context.advisories = Lookup(record)  # type: ignore[assignment]
    context.forge_api = forge  # type: ignore[assignment]
    kept = json.loads(fixture("RUSTSEC-2021-0003"))
    kept["references"].append({"type": "FIX", "url": fix})
    keep(context, {"RUSTSEC-2021-0003": json.dumps(kept).encode()})
    found = context.services().exposure.find_advisory(AdvisoryIdentifier("RUSTSEC-2021-0003"))
    assert found is not None and found.advisory_id is not None
    url, auth = f"/v1/advisories/{found.advisory_id}/symbols", bearer(context)
    both = client.get(url, params={"include_fix_commits": "true"}, headers=auth)
    in_process = context.services().exposure.resolve_symbols(
        found.advisory_id, include_fix_commits=True
    )
    same_as_in_process(both.json(), in_process)
    assert [(s["symbol"], s["source"], s["side"]) for s in both.json()["symbols"]] == [
        ("smallvec::SmallVec::insert_many", "published", None),
        ("SmallVec::insert_many", "fix_commit", "old"),
        ("SmallVec::insert_many", "fix_commit", "new"),
    ]
    published = client.get(url, headers=auth).json()
    assert [s["source"] for s in published["symbols"]] == ["published"]
