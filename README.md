# traust-core

The shared Python base for traust: one clear place to read and write each kind of data, so scripts stop opening their own database connections, building their own paths, writing their own JSON and running their own subprocesses. Python callers (traust, traust-engine) use it in-process; other languages (the Go SDK, SCI) will reach the same services through the REST API served from here (resource/ID routes, request IDs, OpenAPI generated from the core models).

All modules live under `traust_core.v1` (see [Versioning](#versioning)).

| API | Module | Use it for | Instead of |
|---|---|---|---|
| **Contracts** | `contracts` | the pinned traust-contracts dependency, read as data: `validate(name, doc)` (exact JSON Schema gate), `schema_errors(name, doc)` (every violation as path and message), `risk_rating` (the contracts' OWASP Risk Rating arithmetic: `rate`, `problems`), `validate_config(name, doc)` (the `config/v1` gate: packs, policies), `schema()`, `schema_dir()` / `schema_path(name)` (the artifact schema files), `enum_values()`, `normalize_enum(name, value)` (registry read view), `is_view_value(view, definition, value)` (whether a value read from outside fits one of a view schema's `$defs`), `database_ddl(dialect)` (every namespace, bootstrap order) | skills remembering to run `reporting validate` |
| **Errors** | `errors` | the exception hierarchy every layer raises (`ValidationError`, `NotFoundError`, …) | ad hoc exceptions |
| **Models** | `models` | one model per contract table, grouped by section — `inventory`, `dependencies`, `assessment`, `findings`, `operations`, `ledger` (fields = columns) — next to that section's service types; `base` (`Model` strict, `Dto` tolerant, `Entity` with a database-generated UUIDv4 id, `AppendOnly` for tables that are never updated), `values` (`HttpsRepoUrl`, `GitSha`, `CveId`, `ImageReference` (an image pinned by digest), `to_rfc3339` / `TimestampError`: the contracts' one RFC 3339 rule), `integrity` | dicts passed between scripts |
| **Validation rules** | `models.validation` | `ValidationScope.permits(action, target, as_of=…)`, `ValidationPlan.requires_approval()`, `ValidationAttempt.soundness()` — pure scope, approval and refutation rules | duplicated harness scope and soundness rules |
| **CVSS sources** | `models.cvss`, `services.findings.cvss`, `models.feed_documents`, `services.exposure` | the per-source documents kept daily (`exposure.refresh_documents`: one manifest snapshot per source, a failed fetch keeping the last document; `exposure.stored_document` reads one back, digest-checked); `exposure.advisory_names` is the batched door every advisory join goes through (canonical name plus aliases, CVEs split out), and `exposure.refresh_advisory_documents` keeps every linked advisory's documents, then ranks their scores into the daily `advisory-cvss` build that every finding view reads (`exposure.AdvisoryCvssReader`); each advisory source's CVSS from its stored document (`cve_list_scores`, `nvd_scores`, `osv_scores`, `rh_cve_scores`, `csaf_scores`, `scanner_score`; `score_of` refuses a malformed vector, a version that disagrees with it, a score outside 0–10 or one its vector doesn't compute; FIRST's 3.x and 4.0 formulas through the `cvss` library), and the one a finding shows: `effective(scores, package)` takes a vendor's score scoped to a product that is the finding's own package first (the highest when several match), else ranks NIST > GitHub-reviewed GHSA > CNA > ADP > vendor > scanner among the statements scoped to no product, takes a source's 3.1 before its 3.0, and a 4.0 score only when no source has a 3.x one (the highest-ranked eligible 4.0 shown alongside) | `AdvisoryRecord.cvss_score`, which reads only one feed's 3.x vectors |
| **Validation recording** | `services.validation`, `models.validation` | `record_order(doc, provenance, bindings, run_order_id, principal, lease_generation=…)` binds machine reports to a live order lease; trusted-local `record(doc, provenance, bindings)` and `evidence(artifact_id)` retain their existing semantics | re-running probes, interpreting source labels as database IDs |
| **Artifacts** | `models.artifacts` | the `ArtifactDocument` base + `SchemaView` (fields from the installed schema, `doc.findings[0].verdict`, unknown names raise) and the named documents (`TriageArtifact`, `SecurityAuditArtifact`, …, `Verdict`, `Severity`) | `json.load` + `.get("key")` |
| **Artifact publishing** | `services.artifact_publishing` | `ctx.artifact_publisher(specs).publish(name, raw)` or `.publish_artifact(artifact)`: exact gate → content-addressed objects → an artifact UUID on SQLite and Postgres; `get(artifact_id)` verifies the persisted digest; `list_for_assessment(id, kind=…)` reads metadata | writing `analysis-results` files by hand or optional indexing |
| **Artifact retention** | `services.retention`, `context.config` | `retention.artifacts` in traust.yaml names how long each artifact kind's bytes are kept (`repo-liveness: 7d`, `insight-builds: 3d`; the pack duration vocabulary, 30m/24h/7d). `ctx.retention(uow)` gives `ArtifactRetention.prune(kind)` / `.sweep()`, which delete the expired imported documents' bytes from the object store and keep their rows (the artifact table rejects UPDATE and DELETE, so the metadata door still answers and the content door answers 404); assessment-held documents, rows whose bytes a surviving row still references, and every kind the config does not name are left alone. `traust-server sweep` runs the pass once (`--full` re-walks a kind from its oldest expired row) and exits nonzero when a kind stopped; the pass leaves its cursor in the object store, so a kind's already-pruned history is never re-walked; a pruned document's row reads as absent to `latest_imported`, so the kind's next publication starts a fresh chain. The cadence that calls it belongs to the pack, not to core. `ctx.orphans(uow).sweep()` (`OrphanedObjects`) is the orphan count: staged artifact bytes no `artifact` row locates (`artifacts/<schema>/<digest>.json`, and beside it a recorded companion or a recorded security audit's Markdown, `<digest>-security-audit.md`, which recording holds as its own row; a row locates a key by its `uri`: the key itself, or an absolute location the store says is its own (`Locates.key_at`: this root, or this bucket and prefix), never by its digest, which only verifies the bytes at the row's own location), left when a recording rolled back after staging, counted as orphaned once older than `ORPHAN_GRACE` (7 days) by the store's own write time (`WriteTimes.written_at`, on the local and S3 stores) and as young before that; other rendered companions (which never get a row, and may never use a recorded companion's kind), other prefixes and nested or hand-placed names are left out. **This release only counts them; deleting them is a follow-up.** The count reports whether the store is bound to this database's engine identity (`bind()`; `repositories.sql.store_identity`, an opaque string no row carries, written to the store's marker `state/orphans/catalog.json` as `{"identity": ...}`): on PostgreSQL `postgresql:<system_identifier>:<oid>`, the cluster's `pg_control_system()` identifier with `pg_database.oid` of `current_database()` (the OID alone repeats across clusters); on SQLite `sqlite:<st_dev>:<st_ino>:<path>`, the main database file SQLite opened (read through the connection), resolved, with its device and inode. A `pg_dump` restore, a `CREATE DATABASE ... TEMPLATE` clone and a copied or restored SQLite file each get a new identity, so they never inherit the original's store: their bind is refused until someone re-binds deliberately, and their count reports the store unbound. Either value unreadable (a role denied it, a managed platform answering NULL) refuses the bind with a bounded reason (the SQLSTATE, never the server's text), never a partial identity; a count still runs, unbound. A relative SQLite path has no identity (it names whatever file the working directory holds when a connection opens), so its bind is refused. The marker is created only where none is, so racing binds never both win, and a store bound to another identity is taken over only with `bind(rebind=True)`, a deliberate handoff. A physical copy of a PostgreSQL cluster (a volume snapshot, a promoted replica, point-in-time recovery) keeps the identity and is the same database. The count reads the identity and the rows together, on one scope of their own (on SQLite a new connection from the engine's own settings and creator, never a pooled one that could outlive a replacement of its file), once, after walking the store, so bytes a row named while the walk ran aren't counted. A SQLite file that is gone stops the count; a path holding a control character has no identity. A marker naming anything but an identity core writes is unreadable, never echoed. A store or database failure mid-count raises `IncompletePass` (`found` holds what it counted, `stopped` the failure's type) instead of returning a result. The pass is for durable stores: it refuses any SQLite store that isn't plainly durable (`:memory:`, a single-connection pool, or in URI mode anything but a file on the platform's default locking VFS with no other option: a decoded `:memory:` filename, `memdb`, `nolock`, `mode`, `cache`, `unix-dotfile`, ...) before opening any scope. `traust-server sweep --orphans` counts them, `--bind` binds the store first, `--rebind` takes it over deliberately; there is no `--apply`. A refusal or store failure fails the command with its reason | a cadence's snapshots growing the store forever; bytes a rolled-back recording staged |
| **Code facts** | `services.code_facts`, `models.code_facts`, `providers.crypto`, `providers.crypto_image`, `providers.crypto_cluster`, `providers.route_guards`, `providers.route_ownership`, `providers.django_routes`, `providers.python_guards`, `providers.express_routes`, `providers.java_routes`, `providers.go_routes`, `providers.python_ownership`, `providers.express_ownership`, `providers.ruby_ownership`, `providers.rust_ownership`, `providers.go_ownership`, `providers.syntax`, `providers.grpc_guards`, `providers.llm_app`, `providers.config_matrix`, `providers.sanitizers`, `providers.fork_lag`, `providers.priv_profile`, `providers.tree`, `models.elf_formats`, `models.crypto_formats` | `ctx.services().code_facts.collect/list/symbols/language_stats` over the latest `tool_scan` assessment's `CodeFactsArtifact`; measured LoC, exact symbol filters and snapshot-bound pagination. `code_facts.enumerate(kind, ToolRequest)` runs a deterministic `FactEnumerator` over a checkout (`CryptoProbe`: toolchains, images, policies a checkout configures; the secure-code pre-scans `RouteGuardMatrix` (Go's net/http, gorilla/mux, chi, gin, echo and fiber routers through their groups, mounts and the places they are served, a guard credited only where it surely runs (`providers.go_routes`); Django and DRF through each urlconf's `include()` chain and routers (`providers.django_routes`), Flask with its blueprint and API prefixes, FastAPI, aiohttp; a Django, DRF or Flask guard counts only when it is a known auth library guard that no checkout definition shadows, never checkout decorators, mixins, permission classes or hooks (`providers.python_guards`); Express, Spring, JAX-RS and Go parsed with tree-sitter grammars loaded by `providers.syntax`), `GrpcGuardMatrix` (Go gRPC servers, their interceptors, the services registered on them and their methods), `LlmAppDetector` (whether a checkout is an LLM, agent or MCP application and which files use it, from imports, direct manifest declarations and prompt templates), `ConfigMatrix`, `SanitizerDiscovery` and `ForkDetector`, over `providers.tree`'s symlink-safe file walk); `code_facts.route_guards(ToolRequest, resolve_handlers=)` places handlers through the symbol index; route rows carry `ownership` on authenticated id routes (`providers.route_ownership`: scoped, checked, caller-blind, unchecked, none, unknown or n/a, with the spans behind it; caller-blind and unchecked rows are judged; filled for Spring and JAX-RS from each handler's path variables, caller, lookups by id, checks and one same-repository hop, for FastAPI (`providers.python_ownership`) from the handler and the dependencies handed a path id, for Express (`providers.express_ownership`) from the handler, the checkout middleware in its chain and the functions it calls, and for Rails (`providers.ruby_ownership`) from the action, its `before_action` callbacks, models, Pundit policies and the CanCanCan `Ability`, and for axum and actix-web (`providers.rust_ownership`, which judges the handler's reads by id but never credits a route as protected) from the handler, its auth extractors and one same-crate hop, through sqlx, diesel, sea-orm and in-memory stores, and for Go (`providers.go_ownership`, which judges a read by the path id alone and credits nothing) from the handler the route matrix resolved and one checkout call deep); `code_facts.grpc_guards(ToolRequest)` is the gRPC service x interceptor matrix; `code_facts.coverage(ToolRequest, repository_ref_id=)` compares the repository's latest threat-model entry points (`assessment.threat_model_entry_points`) and what the pre-scans detected against the pre-scan for each entry-point kind, as covered, uncovered or unexplained; `code_facts.llm_app(ToolRequest)` is the LLM-application detection that gates the LLM review; `code_facts.priv_profile(ToolRequest, repo)` is the operator privilege profile (`PrivProfiler`: SCC requests, securityContexts, namespaces and install modes, every RBAC rule, and the shipped RBAC no `+kubebuilder:rbac` marker declares) as the contract `PrivProfileArtifact`; `code_facts.fork_lag(ToolRequest, offline=)` adds each tracked upstream version's advisories (`exposure.package_advisories`), a failed read being the result's `network` error; `code_facts.crypto(ref_id, ToolRequest)` adds the crypto packages of the ref's ingested manifest SBOM (`services.crypto_packages.CryptoPackagePolicy` over `exposure.dependencies`; `NoManifestSbomError` when none was ingested). `code_facts.image_crypto(digest, ImageRequest)` is the image tier (podman/docker inspect, create and `cp` through `ProcessRunner`, never running the image; DT_NEEDED from `models.elf_formats`) plus the crypto packages of the image's SBOM (`exposure.image_dependencies`; `NoImageSbomError`); `code_facts.cluster_crypto(ClusterRequest, ValidationScope)` is the cluster tier (`oc exec`, `openssl s_client` parsed by `models.crypto_formats`), every exec namespace gated by `ValidationScope.decide(k8s, exec)` and logged. Nothing is recorded: the facts are re-derivable from the commit | source scans at read time, a side symbol database, byte-based LoC estimates, `traust_engine.adapters.crypto_probe`, `crypto_audit` image/cluster tiers, `_util/elf.py` (linked libraries), traust secure-code-audit `enumerate_route_guards.py`, `traust_engine.adapters.llm_app`, `expand_config_matrix.py`, `probe_sanitizers.py` discovery, `run_fork_advisory_lag.py`, operator-priv-profile `build_priv_profile.py` |
| **Detection quality** | `services.detection_quality`, `services.rule_mining`, `models.detection_quality`, `models.rule_mining`, `models.validation_benchmark`, `providers.rule_drafts` | `ctx.services().detection_quality`: `record(BenchmarkTargetArtifact, provenance)` stores the recall-benchmark answer key (newest version scored; duplicate ids and held-out seeded targets refused); `run_benchmark({target_id: [assessment_id, rerun_id]})` scores each `benchmark_audit` report with the match ladder (fingerprint → advisory id + path → CWE + path ≥ 0.5 → near miss), injection canaries and rerun stability, `score_reports({target_id: [report, rerun]}, auditor_version)` scores unrecorded reports (canary runs on local repositories) the same way, derived on demand and storing nothing; `scorecards(BenchmarkFilter)` scores every recorded benchmark audit per auditor version; `BenchmarkRun.scorecard()` cuts recall by CWE/severity/provenance/language/split; `screen_injection(artifact_id)` flags obeyed-injection shapes in an audit report; `mine_rules(RulePack)` clusters confirmed findings by (primary CWE, language) against a pack, with per-rule precision from `occurrence.rule` and the calibration worklist; `regression_pairs(RegressionPairFilter)` gives each confirmed finding a decision recorded fixed on a later commit its files on the commit last reported and on the fix commit (read at the forge; nothing stored), the fixtures of a regression-rule draft; `sweep_cards(CardDeck.parse(doc).cards, ToolRequest)` runs each semantic precedent card's code-facts enumerator over a checkout and returns the rows its predicate matches as triage candidates (cards that are prose, not recipes, are rejected by `CardDeck.parse` with every reason); the class-generalization sweep: `sweep_collect(force)` classifies every confirmed finding rule-expressible or not (with why) into (CWE, language) classes, `sweep_drafts()` stages a candidate rule per class no pack rule or held draft covers, `sweep_rule(RuleSweepRequest)` runs one authored rule over the repositories with a completed secure-code audit on their default line (resumable per repository), `emit_sweep(rule, force)` turns the hits into triage candidates (never findings) with a summary, each stage's state kept in the object store; `propose_rule(RuleProposal)` is the gate for a rule inference proposes for an uncovered shape (`models.rule_checks`: one well-formed rule, no catch-all pattern or path glob, no backreference, lookbehind or nested quantifier, its `ruleid:`/`ok:` examples firing exactly, and a capped hit count on the checkout); an admitted proposal is staged as a draft for the same calibrate-and-sweep path; `stage_regression_drafts(filter, skip_existing)` stages `regression_pairs` as drafts; `rule_lane(RuleLaneRequest)` runs the weekly rule-mining lane (mine → collect/draft → regression drafts → delta against the previous run, Stage-A gate reachability per watched pack, allowlisted-rule precision) with `RuleLane.exit_code` 0 quiet, 1 attention, 2 failed; drafts are written to the adopter's `locations.rule_drafts` by `providers.rule_drafts.RuleDraftDirectory` (`ctx.register_rule_drafts(root)`); the validation-lane benchmark: `benchmark_worklist(ValidationBenchmark)` (claims, validity unanswered), `score_benchmark(bench, run, variant, report)` onto `benchmark_scorecard()`, `benchmark_trigger(ToolRequest, since)` | `recall-benchmark/{match_benchmark,screen_injection}.py`, `traust_engine.sweep.{mining,engine,rule_lane,benchmark,calibration}`, traust `ops/compile_precedent_cards.py`, mine-ledger `emit_rule_drafts.py` |
| **Tool runs and audits** | `services.assessment`, `models.cloud_config`, `services.cloud_config` | `assessment.run_tools(checkout, [CHECKOV])` over `ctx.tools` (every tool ready first); `CloudConfigFacts.of(CheckovScan)` turns Checkov output into cited facts, fact ids, gaps and a snapshot id; `assessment.check_audit(doc)` then `record_audit(doc, ref, provenance)`: the report gate, a `cloud-config` assessment (degraded with gaps), every finding it states and its judgment on each as a decision (`FindingDecisions.record_assessed`) | `run_checkov.py`'s normalizer, gap register and `--validate-report` |
| **Table repositories** | `repositories.traust.*`, `repositories.traust_ops`, `repositories.traust_ledger`, `repositories.contract` | one repository per contract table (`uow.findings.find_by_fingerprint(...)`, `uow.run_orders.claim(...)`); `SqlTraustUnitOfWork(engine)` opens all 33 on one connection — one transaction across sections | `sqlite3.connect`, inline SQL, per-script tables |
| **Product definitions** | `models.product_definitions`, `providers.product_definitions`, `services.portfolio` | `ctx.product_lookup.resolve_products(ctx.product_definitions(cache_dir).read(), mappings, packages=, repo_urls=, product_ids=)` (never opens the record store; `ctx.services().portfolio.resolve_products` is the same answer; `mappings` is the recorded product map, `portfolio.product_mappings()`, recorded with `portfolio.record_product_map(doc, provenance)`): ownership context from the cached product-definitions registry, a candidate generator never an owner: match tier (mapped > repo-url > advisory slug > none), the contact ladder (only `private_tracker_cc` is embargo-cleared; non-kerberos values dropped and recorded), the lifecycle window on the clock's day; a missing or malformed cache is `unavailable`, never no-match. Serialise with `model_dump(mode="json", exclude_unset=True)` | `traust_engine.registry.products`, `registry/feeds.py` (reads) |
| **Repository observation** | `providers.forge`, `services.observation`, `services.portfolio` | `ctx.repository_observation()` records forge facts as repo-state assessments; `PortfolioService.default_ref()` resolves the current head from the latest completed default-branch observation, including when a branch returns to an earlier SHA; without one, work needing the current head requires observation first. `RepoStateQuery.repo_state()` derives exposure from component membership, repository visibility and upstream, plus risk tier and freshness from current domain data | forge scraping or adopter designation config inside Core |
| **Records (pattern)** | `repositories.sql`, `repositories.tables` | `TableSpec` (columns once) + `TableFactory` (Postgres schemas or SQLite `ops_`/`ledger_` prefixes, by engine) + `SqlTableRepository` (`add`/`get`/`update`) on SQLAlchemy Core; sqlite or Postgres by URL. `record_columns()` (mutable: UUIDv4 id + `created_at` + `updated_at`) / `append_only_columns()` (UUIDv4 id + `created_at`, no `updated_at`) + `_insert_record`/`_update_record`, database-generated via `RETURNING`; `updated_at` kept by the contracts touch trigger, SQLite `uuid()` registered by `create_database_engine` | `sqlite3.connect`, inline SQL, client-minted ids/timestamps |
| **Object store** | `repositories.objects.store` | `ObjectStore.put/get/delete/list/ready` raw bytes by key, digest-verified (local dir, or `repositories.objects.s3.S3ObjectStore` with the `[s3]` extra, selected with `artifacts.s3` in `traust.yaml` or injected as `Context(config, object_store=...)`). Delete is silent on a missing key. A running local store pins the directory identity and checks it on each operation; stop processes using the volume before unmounting or replacing it. The S3 policy needs prefix-scoped `s3:ListBucket`, Get and Put. For `retention.artifacts` on AWS, use an unversioned general-purpose bucket and credentials in the bucket-owning account with `s3:DeleteObject` and bucket-level `s3:GetBucketVersioning`. Core's sweep cannot be used with directory buckets or S3-compatible backends that don't support the versioning check. Disable and drain sweeps before enabling versioning: a delete marker stops a sweep without counting that deletion, but the sweep does not undo the marker. Ordinary reads and writes do not require `s3:GetBucketVersioning`. Bucket loss raises `RepositoryError` (`ConfigError` at startup); a missing-key 403 is checked by scoped listing, while denied existing keys remain failures. Custom HTTP endpoints are allowed only for loopback (`localhost`, `127/8`, `::1`); remote endpoints require HTTPS | `write_text`, `json.dump` |
| **REST API** | `rest` (`traust-core[rest]`) | `traust-server` / `create_app(context)`: routes only, one package per domain (`rest.ledger`, …, listed in `rest.domains`), shared plumbing in `rest.common`; bearer token → `Principal` (`Caller`), one unit of work per request (`CoreServices`), typed errors → problem+json, `X-Request-ID` / `traceparent` on every response and access-log line; OpenAPI from `make api-check`. Nothing else in core imports it | a REST service per repo, each with its own auth, errors and config |
| **Model registry routing** | `rest.registry`, `providers.model_catalog` | Authenticated `GET /v1/registry/resolve?role=…&tier=…` → `RoleRouting`: the role's resolved model, the provider section listing it and that provider's `ConnectionConfig` (type, `base_url`, harness, `CredentialConfig`; `supported: false` while the SCI worker cannot serve the type — gemini today) — the same `resolve_routing` in-process callers get; unknown role 404, unresolvable 422 | each executor parsing the registry's connection blocks and re-implementing the default routing |
| **Explicit recording starts** | `rest.ops`, `services.operations` | `POST /v1/orders/start`: `StartRecordingRequest` (`order`, `lease_seconds`) → `OpsService.start_recording` → existing `OpsService.start` → native leased `RunOrder`; verified machine identity and server-owned principal/asset/repository capabilities, no request-supplied worker | a second queue, machine approval, caller-promised recording permissions |
| **Authored secure-code records** | `rest.assessments`, `services.assessment` | `POST /v1/assessment-records`: `AssessmentRecordRequest` → `AssessmentService.record_secure_code` → exact canonical report, native assessment/artifact IDs and unjudged `IntakeResult` from existing finding intake | scanner relabeling, report-authored validity decisions, changing plain `record` |
| **Assessment intake bindings** | `rest.assessments`, `services.assessment`, `services.findings.decisions` | Authenticated `GET /v1/assessments/{assessment_id}/intake` → mapping-only `AssessmentIntakeBindings`; digest-verified secure-code report labels or triage row labels resolve only through their owner and assessment/baseline occurrence scope | receipt-trusted UUIDs, manufactured creation history, source-title matching |
| **Latest recorded assessment** | `rest.assessments`, `services.assessment` | Authenticated `GET /v1/repositories/{repository_id}/assessments/latest?kind=…` → `AssessmentService.latest_recorded` → one typed `Assessment`: newest completed or degraded result across all refs and kind aliases; required kind, 404 for no match or unknown repository | consumer-side assessment-history walks, pending or failed results replacing recorded evidence |
| **Exact finding identity read** | `rest.findings`, `services.findings` | Authenticated `GET /v1/repositories/{repository_id}/findings/by-fingerprint?fingerprint=…&fingerprint_algo=…` → `FindingService.get_by_fingerprint` → typed `FindingView`; opaque exact fingerprint required, algorithm optional; 404 for an absent match or unknown repository, 409 when an omitted algorithm is ambiguous | consumer-side finding-history walks, title/ordinal matches, silently picking one algorithm |
| **Artifact reads** | `rest.artifacts`, `services.artifact_publishing` | Authenticated `GET /v1/artifacts/{artifact_id}` → native `Artifact` metadata; `GET /v1/artifacts/{artifact_id}/content` → digest-verified original bytes through `ArtifactPublisher.metadata` / `payload` | consumer report reserialization, obsolete SDK schema revalidation, direct object/database access |
| **Verification records** | `rest.remediation` | `POST /v1/verification-records`: exact UTF-8 report text, native `Provenance`, and `run_order_id` → `VerificationService.record_order` → native `Verification`; a verified machine must own a live lease for the report repository and a server-allowed verification asset | event envelopes, caller-supplied actor/signer, human countersigns |
| **Remediation records** | `rest.remediation`, `services.remediation` | `POST /v1/remediation-records`: exact report bytes, provenance and a live `remediate_finding` lease; the order's named work item scopes recording and replay | accepting a different attempt or a triage lease as remediation authority |
| **Validation report REST** | `rest.validation` | `POST /v1/validation-records` → `services.validation.record_order`; live leased `run_order_id`, exact report text, `Provenance`, native `ValidationRecordInput` bindings → `ValidationRecordResult` | source-label lookups, route-owned authorization or verdict rules, human decision commands |
| **Reporting** | `services.reporting`, `providers.report_files` | `ctx.reporting` (the same instance as `ctx.services().reporting`; it never opens the record store, so file-only callers use it) over a report document the caller holds, nothing stored: `validate(payload, XArtifact)` → contract `Issue`s; `validate_reports(path, strict=, schema=)` → a `ReportValidation` (errors, warnings) per report file at `path` (a directory sweeps its .json files; the schema comes from each file name unless a contract schema is named): the contract schema, then the family's content checks (`services.reporting.checks`: counts against findings, canonical ids, `metadata.repository` (a container audit's image pinned by digest, any other audit's repository URL), dispositions, review surfaces, OWASP threat ratings; for reports and vuln-findings dated from `checks.SEVERITY_EVIDENCE_SINCE`, `check_severity_evidence`: each severity is `severity_of` its own vector, an `advisory_backed` finding carries `dependency`, a classification has its `impact_artifact`, a filed `version_not_in_range` / `not_imported` match carries `dependency.gap`, and `metadata.additional.precision_gates` is present; for audits dated from `checks.CANONICAL_WRITE_SINCE`, `check_canonical_write`: what the record door refuses, a finding no location anchors (`identity.require_anchor`, intake's rule) and a legacy effort label (the contract's `effort`), and from `checks.HARNESS_VERSION_SINCE` (the score check's date, `SEVERITY_EVIDENCE_SINCE`) a missing or malformed `metadata.additional.harness_version`, which the version-gated checks read) and, with `strict`, the audit-report warnings; `check(doc)` runs the same checks on a report Core is about to record; `lint(doc, files=None)` runs every core `Lint` registered for the type; `render(doc, RenderFormat.MARKDOWN \| HTML)` (triage in both; security reports and threat models as Markdown: `services.reporting.report_markdown`, `services.reporting.threat_model`); `lint_threat_models(paths, strict=)` lints THREAT_MODEL.md prose (`threat_model.lint_threat_model`, OWASP cells via `services.reporting.threat_rating`; ATT&CK and ATLAS ids against the registered catalogs, which the pack always pins; without them the door raises naming the register doors); `lost_sections(existing, rendered)` (the render guard); `sarif_reports(root)` is the SARIF sweep's report selection; `sarif(doc)` for report and cloud-config audits (`SarifExport.report`, `locations.sarif_tool_uri` as `informationUri`). `ctx.services().redaction.redact(payload)` scrubs secrets (`RedactionPolicy`; `scan(text)` finds them without redacting) | `traust_engine.reporting` (`validate`, `lint`, `render`, `sarif`), `_util/redact.py` |
| **Rendering** | `rendering` | `Report` → `MarkdownRenderer` → `publish()`; `markdown_table()`; `markdown_text()` escapes a structured cell as plain text (no HTML, links or inline formatting) | 18 copies of `render_md` |
| **Detection-quality and compliance renderers** | `rendering.benchmark`, `rendering.compliance`, `rendering.compliance_precision` | `benchmark_markdown(run)` (scoring a runs dir; recorded scorecards are the `benchmark-scorecards` view) and `compliance_precision_markdown(calibration)` render typed results with untrusted cells escaped; `rendering.compliance.assessment_report(document)` → `ComplianceService.render_assessment(document)` Markdown bytes | consumer-owned report renderers |
| **Compliance field precision** | `models.insight`, `services.insight` | `insight.publish(ViewName.COMPLIANCE_PRECISION, ViewFilter(framework=…, precision_gate=…))`: native calibration under `calibration`, with shared Markdown/HTML and a packaged view schema | standalone Markdown helpers or consumer-owned precision calculations |
| **Secret detection** | `models.redaction` | `SecretDetector.publication_rules()` / `evidence_rules()` yield ordered `SecretRule`s whose `spans(text)` return exact `SecretSpan(tag, start, end)` offsets; `RedactionPolicy` publishes through the same catalog, so it is the one owner of secret patterns | a consumer-owned credential regex table |
| **Verification worklists** | `services.remediation`, `models.remediation`, `services.findings` | `verification.sweep(repository_ids, include_branches=False)` keeps repository/ref identity, branch head source and line-specific counts; `sweep_markdown(sweep)` renders the same queue; `findings.on_ref(repository_ref_id)` folds resolution on that ref's line | a second worklist store |
| **PQC worklist** | `services.pqc`, `models.pqc`, `services.insight` | `pqc.worklist(PqcFilter(...), chokepoints=(...))` owns the existing per-repository selection, ordering and routes; `insight.publish(ViewName.PQC_WORKLIST, ViewFilter(...))` adds the contracts-owned model and shared human rendering | client-side sweep ranking or consumer-owned report formatting |
| **Inventory export** | `services.portfolio`, `models.inventory`, `services.insight` | `portfolio.inventory_export(max_records=…)` composes current ownership, shipping products and cached product-definition contacts; `insight.publish(ViewName.INVENTORY_EXPORT, ViewFilter())` returns the canonical model and shared Markdown/HTML/CSV | client-side per-repository joins or consumer-owned inventory renderers |
| **Historical report signatures** | `services.reporting`, `services.ledger`, `models.ledger` | `validate_reports(..., signing_pubkey=Path(...))` requires a historical layer document's Merkle tree and public-key signature through `LedgerService.verify_document`; `ReportValidation.integrity` holds the typed `DocumentVerification` | trusting an unsigned layer |
| **Jobs** | `models.operations`, `services.operations` | `Materializer.materialize(AssetRequest) -> JobResult` (succeeded · degraded · refused · failed): the seam traust-engine calls; `Router` for continuous-ops `route()` | each CLI inventing its own exit codes |
| **Providers** | `providers` | the outside world: `base` (`Provider`, `Readiness`, `Provenance`, registry), `tools`, `sources`, `feeds` (`FeedProvider`, `HttpFileFeed` for single-file feeds, `validate_payload`), `http` (`HttpFetcher` + `RetryPolicy`, the outbound HTTP path), `correlation` (`correlation_scope`: scoped request/order/run IDs passed to HTTP and subprocesses), `depsdev` (`DepsDevResolver`: deps.dev graphs and default versions through the feeds registry's `deps_dev` source, answers cached a day in the object store; `ctx.deps_dev`), `process` (`ProcessRunner`, the only subprocess path), `report_files` (`ReportFiles`: the report files a caller names on disk), `clock`, `model_catalog` (`ctx.model_catalog`: list prices and cost, plus roles: `list_roles()`, `resolve_role(role, tier)` (never below the floor), `resolve_routing(role, tier)` (the model plus its provider section and that provider's connection — wire type, `base_url`, harness, credential source — the default, the Anthropic wire and the environment's credential, when the section declares none; an unroutable connection, or a model id two provider sections list, refuses the config load), `validate()`, `stamp(role, model)` for a report's `model_routing`), `transcripts` (`ctx.session_transcripts.source(workspace, skills)`: Claude Code transcripts as a `SpendSource` for `SpendService.collect` and `usage_summary`, each request's skill inferred from the session's signals) | ad hoc `subprocess`/`git`/fetch code, 22 private `run` wrappers |
| **Tools** | `providers.tools`, `providers.tools.toolchain`, `providers.tools.safe_exec`, `providers.tools.elf`, `providers.tools.adapter`, `providers.tools.fleet_fix`, `providers.tools.compliance_sources`, `providers.tools.detection_quality`, `providers.tools.opengrep`, `providers.tools.osv_manifests`, `context.tools` | `ctx.register_toolchain(external_tools, safe_exec_profiles)` reads both files on first use; `ctx.toolchain` (`Toolchain`: `external-tools.yaml`'s `ToolPin`s, `version`, `database`, `populate`, `check` / `preflight` and `preflight_failures`, `freeze_env` / `freeze_flags`) probes only the pinned binaries; `ctx.safe_exec` (`SafeExec`: the deployment's profiles, `validate_argv`, `vet_command_string`, `run`, `run_segments` through `ProcessRunner`, pipelines with no shell); `ElfAnalyzer` (header, linked libraries through `models.elf_formats`, byte patterns); `AdapterTool` wraps a scanner adapter's `scan()` as a `ToolProvider`, and core's scanners are registered by name from `context.tools.scanner_tools`, each one's floor the pin of its binary. `ctx.register_fleet_fix()` (`GitFleetFixApplier`: https-only clone, `git ls-remote`, ast-grep, diffs; also the golden runner), `ctx.register_compliance_sources()` (`GithubAdrSource`, `RedHatDocSource`) and `ctx.register_detection_quality(pack_version, canary_sources, canary_repos)` (`OpengrepRulePacks` over the pack `ctx.register_rule_pack(pack, allowlist)` registered and the `rule-pack-allowlist` supplements cloned under `providers.tools.opengrep`'s cache, read on first use; `GitCanaryMaterializer`; `OpengrepRuleSweep`, one rule over many checkouts, shallow https clones through `GitCheckout.clone`) set the non-scanner providers; rule packs and allowlists stay pack config passed by path; `osv_manifests` holds the osv scan's lockfile and manifest readers (only `providers/tools/osv*` reads them: the portfolio SBOM is syft's) | `traust_engine.toolchain`, `_util/safe_exec.py`, `_util/elf.py`, `adapters/tools.py`, `adapters/{fleet_fix,compliance_sources,detection_quality}.py`, `portfolio/parsers.py` (for osv), `depsdev/` |
| **Tool reports** | `context.tool_reports` | the documents `traust adapters <tool>` and `traust util elf` write, one function per tool, each on the binary and timeout the caller passes: `opengrep_report`, `govulncheck_report`, `gitleaks_report`, `yara_report`, `k8s_hardening_report`, `joern_report`, `osv_report` / `osv_sbom_report` (OSV API through `ctx.advisories` and `ctx.deps_dev`, or offline osv-scanner), `elf_report`; `populatable_tools`, `toolchain_failures`, `tool_stamp` for `traust admin toolchain`. Interim: the tool execution API reshapes them | traust-engine `adapters/*` CLI entry points (`_execute_opengrep_scan`, `_run_govulncheck`, `_run_gitleaks`, `_execute_yara_scan`, `checkov.Scanner`, `_run_joern_scan`, `osv.scan_api` / `run_scanner`, `osv_sbom.*`), `_util/elf.py` |
| **Code scanners** | `providers.tools.opengrep`, `providers.tools.govulncheck`, `providers.tools.joern` | registered as the `opengrep`, `govulncheck` and `joern` tools; each `scan()` returns an `AdapterResultArtifact` built by `adapter.adapter_result`. `ctx.register_rule_pack(pack, allowlist=None)` names the opengrep rule pack and the `rule-pack-allowlist.yaml` enabling its supplemental packs per rule (`ctx.rule_pack`, `ctx.rule_pack_supplements`; security content stays pack config, passed by path); `opengrep.execute_scan` is the full facts report (rules with pins and licenses, `supplemental_packs.applied`, the allowlist, coverage by language), `context.tools.load_rule_allowlist` parses `--rule-allow`; scanner process failures raise `errors.ScannerError` with `ScannerFailure` reason, exit code or timeout, never private native output. `govulncheck.run_govulncheck` runs under the `go-scan` safe-exec profile and `parse_stream` gives one candidate per OSV at its most specific reachability; `joern.run_scan` is the call-site facts document over a `SymbolQuery` (`with_soundness` states the evidence asymmetry) | `traust_engine.adapters.{opengrep,govulncheck,joern}` |
| **Opengrep rule quality** | `providers.tools.opengrep_quality`, `models.rule_mining.RuleQualityReport` | `context.tool_reports.opengrep_quality_report(ctx, paths)` runs native `opengrep validate` (or, when `feeds.osv_access: air-gapped`, `opengrep scan --strict` over an empty directory plus local rule lints) and `opengrep test --json --strict` over a private rule/fixture snapshot, requires positive and negative cases for every rule, rejects missing tests and mismatched results, and opens no record store. Every Opengrep scan consumes only checked snapshots; invalid enabled supplements fail closed. A rule sweep validates once before repository iteration and reuses only that operation's snapshot; resumable results carry its rule/fixture digest, and obsolete or rule-level failures cannot suppress rescans. Independent invocations always revalidate mutable inputs; there is no global quality cache | treating zero exit status or zero executed tests as proof; claiming fixture matching proves application exploitability |
| **Optional Opengrep rules** | `models.rule_checks`, `providers.tools.opengrep_additions` | `context.tool_reports.intake_opengrep_rules(ctx, sources, destination, *, pack=None, timeout=300, binary="opengrep")` captures local files/directories or pinned HTTPS sources privately, applies shared static/collision policy, and runs native `validate` (or, when `feeds.osv_access: air-gapped`, `scan --strict` over an empty directory plus local rule lints) plus `test --json --strict` over the complete captured pack. Ordinary fixtures run as one batch; directory fixtures use explicit single-target checks, and every required check must pass. Only success atomically publishes the captured rules, paired fixtures and attribution into a new destination (`admitted`, `destination`, `quality_checks`, `content_digest`); refusals publish nothing and existing packs are never overwritten. Publication requires macOS/Linux atomic no-replace rename support and fails typed if unavailable. Multiple inputs are isolated under `source-0`, `source-1`, etc.; VCS metadata is omitted and links/special inputs are refused. Admission is not calibration or exploitability proof. Set `locations.opengrep_adopter_rules` to the published directory to add its checked rules to both facts reports and the registered `opengrep` tool used by assessments, alongside the baseline and enabled supplements. Direct callers use `opengrep.scan(..., additive=(str(published_directory),))`; explicit `rules=` replaces the baseline and cannot be combined with `additive=`. Every invocation re-vets its inputs. Facts reports retain baseline facts and degrade on optional-rule refusal; registered artifact scans instead raise a sanitized `ScannerError` when coverage is degraded or native rules are skipped. Language-inapplicable optional rules are normal skips, not failures. Origin stays in facts only. | replacing the baseline with optional rules; treating admission as calibration or exploitability proof; CI-dependent or model-only admission |
| **IaC, secrets, malware scanners** | `providers.tools.cloud_config`, `providers.tools.k8s_hardening`, `providers.tools.gitleaks`, `providers.tools.yara` | registered tools `checkov` (`CheckovProvider`: the pinned Checkov, offline, as `CloudConfigFacts`), `gitleaks` / `gitleaks-history` (`Gitleaks`: secret-free candidates over the rules `locations.gitleaks_config` names) and `yara` (`Yara`: known-malware-family facts over a pinned rule pack); `k8s_hardening.Scanner` (the KHS-* manifest checks and tenancy signals); `adapter_result` builds any adapter's `AdapterResultArtifact` | traust-engine `adapters/cloud_config.py`, `checkov.py`, `gitleaks.py`, `yara.py`, `_contract_bridge.py` |
| **Deps and SBOM scanners** | `providers.tools.osv`, `providers.tools.osv_sbom`, `providers.tools.grype` | registered by `scanner_tools`: `grype` over a checkout or SBOM path, database frozen by default; `osv`, a checkout's declared packages looked up through `ctx.advisories` with coverage reported, `osv.scan_api(..., resolver=ctx.deps_dev)` for the full candidates document; `osv_sbom`, an image's syft JSON language packages not installed by an OS package, with `mark_grype_duplicates` / `grype_os_installed_matches` and the air-gapped osv-scanner path; each reads its own output into the adjudicator's `ScannerMatch`es (an installed version from a lockfile or SBOM) and `MatchLead`s (anything short of one, never dropped): `osv.candidate_matches` (the candidates `osv` and `osv_sbom` write), `grype.scanner_matches` (each match through `grype.match_parts`, the reader `parse_matches`, `mark_grype_duplicates` and `grype_os_installed_matches` share, its package from `Purl`) and `govulncheck.candidate_matches` (`parse_stream`'s candidates); a supplied output missing its list is refused (`adapter.listed`); an OSV run that didn't scan (`status: failed`) is refused by `osv.candidate_matches` and named by `osv.scan_failure`, which `ExposureService.scanner_inputs` turns into a `coverage_unknown` `ScannerGap` beside the other scanners' matches (`scanner_matches` keeps its two values and refuses it), carried by `adjudicate` as `MatchAdjudications.coverage_gaps`; CVSS through `models.dependencies.cvss_base_score` | `adapters/{osv,osv_sbom,grype}.py`, `osv/` (client: reuses `providers.osv`) |
| **Config + Context** | `context`, `context.documents` (the YAML codec: `yaml_documents`, `yaml_documents_with_lines`, `yaml_text`, passed to providers, which don't import yaml), `context.preflight` | one `traust.yaml`; `Context` builds everything ([ledger and identity sections](docs/configuration.md)). The deployment config home: `resolve_config_home(explicit)` (`$TRAUST_CONFIG_HOME`, else `~/.traust/config` when it exists), `config_path(name)` (`DeploymentConfigMissing` naming the file and its template), `optional_config_path(name)`, `config_completeness_audit()` (`(errors, warnings)` for `install_traust --doctor`). `Context.preflight(requirements)` (`context.preflight`): one readiness door the engine's start gate, the platform doors and `traust doctor` call — a `Requirement` (`models.operations`, the pack schema's `requires:` vocabulary: tools, config keys, recorded facts, feed sources, secrets) is checked against `Toolchain.preflight`, the traust.yaml keys `Config.provided` records, the recorded facts, the enabled feed sources, the environment and the config home audit, raising `PreflightError` with every gap and its fix; `schema_dir()` / `schema_path(name)` / `validate_config(name, document)` and the ops types consumers annotate with (`OpsService`, `SpendService`, `FeedQuery`, `Router`, `Clock`) re-exported for consumers | `os.environ`, scattered config files, `traust_contracts.config` |

Optional rule sources have bounded discovery, capture and staging budgets.
Native vetting shares a deadline and process-call allowance; failed batches are
isolated by bisection. Inapplicable languages are skipped, not degraded failures.
Target parse warnings preserve healthy matches and remain visible in report errors.
An admission refusal returns `admitted: false` without publishing; it is not success.

Repository authority reads stay server-owned:
`GET /v1/repositories/{repository_id}/refs/current-default` (OpenAPI
`get_current_default_ref`, generated client `GetCurrentDefaultRef`) returns the
exact `RepositoryRef` chosen by `PortfolioService.current_default_ref`, or 404.
Immutable historical default flags do not independently identify the current head:
the existing observation/default-naming order chooses its ID and SHA.

The latest-recorded assessment read joins repository ownership in SQL and returns
at most one assessment without loading or binding the repository's ref history.
Algorithm-free fingerprint reads use the contracts-owned
`(repository_id, fingerprint)` index, retaining exact opaque identity and ambiguity
across algorithms. The index is part of the static bootstrap schema; existing
databases require the separately designed upgrade feature.

`POST /v1/remediations/{work_item_id}/pull-request` (`record_remediation_pull_request`,
generated `RecordRemediationPullRequest`) accepts an `ExternalRef` (`system`, actual
HTTPS PR URL in `ref`) and returns `WorkItem`. A verified person records this
manual action; machine and unverified identities are refused. The attempt's
tracker and `pr_opened` progress commit together. Replaying the same PR is a no-op,
including after merge; a different PR conflicts. Finding-wide Jira tickets retain
their existing semantics, while PR trackers are scoped by assessment ID and never
spread to other attempts over the same findings. Immutable worker reports are not
rewritten. Historical links remain unscoped. Core validates pairing on tracker
inserts and scope changes and keeps finding repository identity immutable;
the schema retains one guard for repository-ref moves.

`POST /v1/remediations/{work_item_id}/progress` (`record_remediation_progress`,
generated `RecordRemediationProgress`) accepts a `ProgressReport` (`status`:
`merged` or `abandoned`, the merge commit as `merge_sha`, who ended it as `actor`)
and returns the moved `WorkItem` — the write path for a PR-filing loop that learns
of a merge or close outside any order lease. A verified person, or a machine
granted `remediate_finding` on the repository in `recording.start`, may call it
(`OpsService.authorize_write`, the same grant the scheduling door reads);
unverified and ungranted identities are refused. A run's own statuses still come
from its report. The ending decisions carry the merge SHA and actor as their
rationale; replays are no-ops, and a status the forward-only state machine refuses
answers 409.

## Remediation patch retention

`RemediationService.record(report, provenance, diff=draft.diff)` and the order-bound
`record_order(..., diff=...)` retain the exact patch as a companion artifact.
REST runners send optional UTF-8 `diff` text with `POST /v1/remediation-records`.
The publisher derives its expected digest from the validated report's
`patch.diff_sha256`; an absent declaration, invalid text, secrets in added
lines and digest mismatches refuse the call before publication. Secrets only in
removed/context lines mean the patch is **not retained but the report is still
recorded**. That recording response has `WorkItem.patch: null` and a non-null
`patch_refusal` naming the secret categories, never the secret values. The reason
is response-only: report-only calls and subsequent get/list reads return
`patch_refusal: null`; resending the refused diff returns the reason again.
Retained patch and report references attach to the same assessment without adding
tables. `WorkItem.patch` carries the artifact ID for authenticated
`GET /v1/artifacts/{artifact_id}/content` reads.

Patch and report uploads are staged before acquiring write intent or findings locks.
The locked transaction rechecks the held report and records artifact rows, attachments
and ticket links together. Runner leases are checked before staging and again under
lock before recording. A conflict or rollback can leave unreferenced content-addressed
objects, but no losing artifact metadata; retrying the same bytes is idempotent.

**Rendering exception — pending human review (XWING-2355); no human sign-off yet.**
Only producer-generated git patches
for `RemediationArtifact`, stored as `ResultKind.REMEDIATION_PATCH` through
`ArtifactPublisher.publish_companion`, are exempt from rendering over the validated
primary model. The report contains the patch's digest and path, not its contents,
so a renderer cannot reconstruct the patch. The exception covers only UTF-8 text
whose SHA-256 matches the validated report's `patch.diff_sha256`; existing secret
checks remain mandatory and accepted bytes are unchanged. All other companions
must be rendered from the validated primary model. This is not general precedent;
any approval must name the reviewer and link to the approving review or ticket.

Report-only callers remain supported (`patch` is null). Replaying the same report
with its patch backfills those bytes without changing later progress or resolution;
historical patches cannot be recovered from a producer-local `diff_path` alone.
Merged progress does not prove a finding fixed: that remains a resolution decision.

## Historical reads and reporting correctness

The `/v1/insights/*` HTTP routes are **removed** (with `/v1/findings/count` and
`/v1/findings/summaries`): dashboards are `POST /v1/dashboards:query` and the views are
requested as report jobs — see [Dashboards and reports](#dashboards-and-reports). The
`InsightService` views below remain, as the report builders those jobs run.

The native consumer doors above remain owned by their existing services and models.
The remaining correctness changes are:

- `AssessmentService.latest(..., as_of=)` selects the latest measurement at or before an
  inclusive cutoff using the existing assessment index. `PortfolioService.default_ref(s)`
  and `CodeFactsService.collect` / `language_stats` accept the same historical cutoff.
- `ViewName.LOC` selects both the observed default head and its measurement at `ViewFilter.as_of`.
  `compare_as_of` must precede that time; changes count only repositories measured at both
  points, not newly measured coverage. Unknown measurements remain null. An explicit positive
  `first_party_divisor` produces a labelled estimate, not a measurement.
- Executive language grouping respects the requested historical cutoff. Historical PQC
  remains explicitly unavailable; no current readiness is substituted.
- Verification baselines require the original commit and affirmative line identity:
  the line of the work item whose fix the report verified (the leased order's own, when it
  names one; opened by the verification on the original commit and on the report's original
  `ref` when stated; its recorded fix branch and commit the report's patched ref and commit;
  covering every verified finding), else the patched ref's own line: the same recorded ref,
  or a matching non-null ref name. A fix verified on
  an unmerged fix branch therefore resolves the audited line, with `fixed_repository_ref_id`
  naming the fix branch, and never a sibling line. Null names alone do not
  establish ancestry. Without a matching audit, the baseline remains unset; assessed
  resolutions stay bound to their recorded refs, including unnamed refs, rather than
  becoming line-free decisions that can close main. Exact replay retains its baseline.
  A person's resolution is admitted against the verdicts on the line reads place them on.
- Container image provenance is escaped as literal text inside authored report bodies.
  Stored provenance is unchanged, and container selection retains the existing
  `assessment_id` / `report_stem` contract.
- Triage rendering loads its report-only view on demand to avoid the findings/insight
  initialization cycle.
- `services.artifacts` resolves every named document through the shared artifact catalog,
  including PQC facts published by the native prescan. Role aliases retain their common
  schema type; integrity checks and domain-scoped publication permissions remain unchanged.
- `ViewName.CRITICAL_MISSES` is a global, on-demand view of
  `DetectionQualityService.critical_misses(window)`. Use `ctx.services().insight.build`,
  `report` or `publish` with `ViewFilter(window=TimeWindow(start=…, end=…))`;
  boundaries must be timezone-aware and increasing, with an inclusive start and exclusive end,
  and the window cannot exceed 31 days. Scope filters and `as_of` are refused because
  dispositions are current, not historical.
  The model retains the existing `CriticalMiss` rows under `window` / `misses`, validated by
  `contracts.validate_view("critical-misses", document)` against the separately packaged
  `contracts.view_schema("critical-misses")`, not an artifact schema or stored projection.
  Shared Markdown/HTML renderers retain IDs, assessment provenance, reason and unknown validity;
  `area_reported` requires adjudication and is not a confirmed miss or hit. Empty results do not
  establish coverage or a miss rate. Publishing writes neither database rows nor object bytes.
  Implicit all-view refreshes omit this global-only view when the requested scope is
  incompatible; explicit requests still fail rather than dropping filters. Refresh without
  a window retains the current-month fallback. Explicit windows are accepted only by views
  that consume them, including optional-window trends.
  Critical-misses publication uses a cumulative 10,000-input-record budget across window
  assessments and related history/finding reads, enforced with bounded SQL fetches. Overflow
  fails with no partial report and asks callers to narrow the window; direct legacy producer
  calls remain unchanged unless `max_records` is supplied. This bounds materialized rows,
  not database scan/sort work or individual row byte size.
  The same registry is available at
  `GET /v1/insights/critical-misses?window_start=…&window_end=…`; both boundaries are required
  together. View-schema validation exposes a recursive JSON type without a model-layer
  dependency in the contracts facade.
- `ViewName.INVENTORY_EXPORT` is a global, on-demand inventory view. Its schema-valid
  `{rows: [...]}` wrapper preserves the eight existing human-label columns and raw JSON
  values. Repositories retain newest-first `(created_at, id)` registration order; current
  owners and shipping products retain their existing sort/deduplication rules.
  Contacts are optional product-definition candidates from `locations.feeds_cache` and the
  recorded product map, never ownership declarations or disclosure authority. Unknown URL
  parts and unestablished contacts remain `None` internally; explicit JSON serializers retain
  the legacy blank strings and empty contact arrays. Human/CSV cells show `—` for unknowns,
  while known empty values remain empty. Neither state establishes no accountable party.
  Malformed optional freshness metadata leaves valid definitions usable with unknown freshness;
  malformed consumed registry shapes become unavailable without dropping registered inventory
  or swallowing quota errors. Pydantic 2.11 is the minimum for default alias serialization.
  Product/team/history and other nondefault filters are refused rather than ignored.
  Implicit refresh omits this view; explicit publication and authenticated
  `GET /v1/insights/inventory-export` remain available. Reads share a 10,000-record workload
  budget across inventory, related rows, recorded mappings and per-repository definition/contact
  resolution. Shared registry indexing does not consume the export allowance; unrelated registry
  entries cannot exhaust it. Overflow is `ValidationError` (HTTP 422), never a partial inventory.
  Larger workloads can use `portfolio.inventory_export(max_records=…)` directly; the global view
  and HTTP route retain the default allowance. This budget does not bound shared cache loading
  or indexing, individual row/file byte size, or database query-planning work.
  Building and publishing do not fetch feeds, scan, write SQL rows or write object bytes.
  CSV uses the shared one-line, formula-neutralizing renderer; JSON retains original text.
- **Reports on demand:** `GET /v1/insights/{name}/report?format=markdown|html|csv` renders
  any insight with the same scope query and contract check as `GET /v1/insights/{name}`
  (`InsightService.render`), built now (never a stored census build), rendered only in the
  format asked for (`ReportFormat`) and returned as one file named by `Content-Disposition`;
  nothing is stored. `csv` is for an insight with an export table (`inventory-export`,
  `privileges`); others refuse it with a 422 before the view is built. Both routes take
  `executive_panel` (repeatable: `attack`, `pqc`, `isolation`, `iac`) for the executive
  summary's optional panels; any other view refuses it (422), so a panel never silently
  bypasses the stored census.
- Registering a default SLA policy defers file loading and validation until an SLA view
  actually needs the default. Recorded policies take precedence without reading the default;
  unrelated census builds do not depend on its file. Explicit per-run policies are still
  validated at registration, and an unusable default remains an error when SLA output needs it.
- The census insight views (`findings-rollup`, `coverage`, `remediation-index`,
  `findings-trend`) are now also **stored builds** (performance-lane wave (d),
  foundry#56): `InsightService.record_builds()` folds the four once at the GLOBAL scope
  and publishes them as one `insight-builds` artifact (contracts
  `artifacts_schema/v1/insight-builds.schema.json`, the SLA-policy imported-document
  pattern); the dashboards lane's fast `insight_builds` pack asset runs it at a 5-15
  minute cadence. `InsightService.serve()` — the door behind `GET /v1/insights/{name}` —
  serves the newest build for an unscoped read and folds on demand for a scoped filter,
  `?refresh`, a view the census does not carry, the first request before any build, a
  build whose maximum qualifying statement recording time advanced past its pre-fold
  watermark, and a build older than the 30-minute serving bound. Backdated claimed
  moments do not hide newer recording times. This invalidation is not a commit-ordered
  snapshot guarantee. The stored build is the GLOBAL census: one build serves every
  scope. Permission data never rides the document; each caller's authorization filters it,
  exactly as the on-demand fold's consumers always have. The artifact row's creation is
  the build's publication moment and serving-age bound. The document's required
  `built_at` records each completed cadence observation separately, so unchanged or
  returning view content cannot reuse an older publication when the build clock advances.
  The parse is once per publication through the Context's `ParsedBuilds`, keyed by
  artifact row id; unreadable builds fold until the next publication.
  `idx_decision_nonmachine_recorded` serves the freshness lookup over non-machine
  actor statements, conservatively including legacy/unknown spellings. This does
  not grant those actors human authority; assessment-backed and canonical `machine:`
  statements remain excluded. Existing databases need the reviewed additive index
  bootstrap before expecting an indexed freshness lookup; no historical rows are rewritten.
  The response carries `X-Traust-View-Built-At` (the publication moment) when served
  from a build.
- `ViewName.FINDINGS_ROLLUP` is now validated by
  `contracts.validate_view("findings-rollup", document)` against the packaged
  `contracts.view_schema("findings-rollup")` before `build` returns, so every door
  (`build`, `report`, `publish`, `refresh`, `GET /v1/insights/findings-rollup`) serves only
  contract-valid output; a nonconforming model is a `DocumentError`, never a silently drifted
  response. The model and its scoping are unchanged. The executive summary's embedded `rollup`
  comes from `_rollup` directly and is not checked until that view has its own schema.
  `cvss_score` serializes as the shortest fixed-point decimal string on every backend
  (`models.insight.canonical_decimal`: `0`, `7.5`, `10`; trailing zeros only, never rounded),
  where SQLite reads `0.0` back as `0E-10` and `7.5` as `7.5000000000`; the rollup and trend
  reports render the same form.
- `ViewName.FINDINGS_TREND` is validated the same way, by
  `contracts.validate_view("findings-trend", document)` in `build`; `compose` is the unchecked
  model for the scoreboard, which reads only the last point. A risk index is null (unknown)
  when any standing finding has neither a CVSS score nor a severity, and a metric unknown in
  the compared buckets has no direction rather than failing the view. The accepted-risk
  register keeps an unrated finding (`severity` null, ranked last, rendered `unrated`), and a
  CVSS score of 0 ranks above an unscored one.
  Unmeasured cells in the trend report render as `—`. `ViewFilter.as_of` and `compare_as_of`
  are timezone-aware (`AwareDatetime`); a naive datetime is refused, since every view echoes
  `as_of` as an RFC 3339 date-time.
- `ViewName.COVERAGE` is validated by `contracts.validate_view("coverage", document)` before
  `build` returns. Its gap figures come from the latest default-line secure-code audits as
  currently recorded (`AssessmentService.coverage` takes no `as_of`), while the population is
  read as of the filter's `as_of`. An unknown gap item count renders as `—`.
- `ViewName.REMEDIATION_INDEX` is validated by
  `contracts.validate_view("remediation-index", document)` before `build` returns; an unforked
  or unreported work item's fork and fix branch render as `—`.
- `ViewName.CENSUS` is validated by `contracts.validate_view("census", document)` before
  `build` returns. An unrated finding counts in the cuts' and layers' `unrated` severity
  (it was dropped before: the fold keys it by `str(None)`, which the severity mapping skipped).
- `ViewName.ATTACK_COVERAGE` is validated by
  `contracts.validate_view("attack-coverage", document)` before `build` returns, Navigator layer
  included; the executive summary embeds the validated view.
- `ViewName.THREAT_REGISTER` is validated by
  `contracts.validate_view("threat-register", document)` before `build` returns; the executive
  summary's isolation panel embeds the validated view.
- `ViewName.EXECUTIVE_SUMMARY` is validated by
  `contracts.validate_view("executive-summary", document)` before `build` returns. Its contract
  composes the component views by `$ref`, so the view validator resolves references through a
  registry of every view schema by `$id` (on top of the artifact schemas). The scoreboard
  reads only part of the summary and calls `compose`, the summary before its check.
- `ViewName.COMPLIANCE` is validated by `contracts.validate_view("compliance", document)` before
  `build` returns. It reads posture as it stands (current declarations, newest assessments), so
  it refuses an `as_of` (422) rather than serve current posture as historical.
- `ViewName.INSECURE_PATTERNS` is validated by
  `contracts.validate_view("insecure-patterns", document)` before `build` returns.
- A view Core built outside its own contract raises `ViewContractError` (a `DocumentError`):
  over REST it is a 500, logged with its source, with a generic detail; a caller's invalid
  request stays a 422.
- `ViewName.PRIVILEGES` is validated by `contracts.validate_view("privileges", document)` before
  `build` returns.
- `ViewName.DEPENDENCY_REACH` is validated by
  `contracts.validate_view("dependency-reach", document)` before `build` returns.
- `ViewName.VALIDATION_FUZZ` is validated by
  `contracts.validate_view("validation-fuzz", document)` before `build` returns.
- `ViewName.CONTAINER_FINDINGS` is validated by
  `contracts.validate_view("container-findings", document)` before `build` returns; its finding
  records are the shared `finding-records` definitions.
- `ViewName.PQC` is validated by `contracts.validate_view("pqc", document)` before `build`
  returns. It reads readiness as it stands, so it refuses an `as_of` (422), as compliance does.
- `ViewName.PQC_VENDORS` is validated by `contracts.validate_view("pqc-vendors", document)`
  before `build` returns, on its by-alias dump (the wire shape, where a claim's class is
  `class`). It reads the latest claims and manifests, so it refuses an `as_of` and a product
  or team scope (422).
- `ViewName.FRESHNESS` is validated by `contracts.validate_view("freshness", document)` before
  `build` returns; its coverage is the coverage view's definition, resolved through the view
  registry.
- `ViewName.EXPOSURE` is validated by `contracts.validate_view("exposure", document)` before
  `build` returns, and carries its `as_of` (the filter's, else the clock's, read once for all
  three cuts); the executive summary's exposure panel uses the same row.
- `ViewName.SPEND` is validated by `contracts.validate_view("spend", document)` before `build`
  returns; its rollups are the shared `spend-records` definitions.
- `ViewName.SLA` is validated by `contracts.validate_view("sla", document)` before `build`
  returns. A median days-to-resolve can be negative when a finding was resolved before its
  clock started (filed after the fix); the contract allows it. An unrated escalation's
  severity renders as `—`.
- `ViewName.PQC_PORTFOLIO` is validated by `contracts.validate_view("pqc-portfolio", document)`
  before `build` returns; the executive summary embeds the validated view.
- `ViewName.LOC` is validated by `contracts.validate_view("loc", document)` before `build`
  returns; its first-party divisor and estimate are decimal strings, exponent form included.
- `ViewName.PROGRAM` is validated by `contracts.validate_view("program", document)` before
  `build` returns; its spend rollups are the shared `spend-records` definitions.
- `ViewName.SCOREBOARD` is validated by `contracts.validate_view("scoreboard", document)`
  before `build` returns. It still composes the summary, trend and register unchecked, so
  drift in a field it never reads cannot fail it; drift in one it carries (the trend's latest
  point) does.
- `ViewName.COMPLIANCE_PRECISION` wraps the existing
  `DetectionQualityService.calibrate_compliance` result under `calibration`. Its packaged
  view schema reuses the canonical compliance-assessment framework vocabulary through
  the local artifact-schema registry, without network resolution or persisted artifacts.
  `ViewFilter.framework` is required; optional `precision_gate` is finite and between zero
  and one, defaulting to the producer's existing gate. Only this view consumes those
  parameters; unsupported scope, historical and time-window filters are refused.
  Implicit refresh skips it without a framework and selects only compatible views when
  calibration parameters are supplied. The existing REST registry accepts `framework`
  and `precision_gate` query parameters.
  Counts retain the producer's distinct-document digest deduplication, automatic
  not-satisfied firings and attributed human dismissals. Precision at or below the gate
  flags a check for review, never automatic demotion. No assessments or no firings is
  unmeasured, not zero or perfect precision; field precision is not evaluator calibration
  or coverage. Publishing changes neither database rows nor object bytes.

- `ViewName.BENCHMARK_SCORECARDS` is a global, on-demand view of
  `DetectionQualityService.scorecards`: one recall scorecard per eligible auditor version,
  scored against one snapshot of the newest answer key. Unadmitted and held-out-only cohorts
  are omitted; held-out targets remain available only through release scoring. An empty view
  means no eligible scorecards, not necessarily no recorded audits. The view takes no filters
  and is excluded from implicit refresh; explicit publication remains available.
  Reads share a 10,000-materialized-input-record budget across the answer key, audit
  history, artifact metadata reads and report findings. Matching, rerun comparisons and
  per-version scoring reuse those inputs without charging them again. Each actual related
  metadata read still counts; this is not a byte-size or scoring-iteration limit. Overflow
  raises `ValidationError` (HTTP 422), never a partial scorecard.
  The model is validated by `contracts.validate_view("benchmark-scorecards", …)`. The report
  renders strict recall, near misses (adjudication items, never detections), injection and
  stability; unmeasured cells show `—`, never 0. No recorded answer key is `NotFoundError`.
  `scorecards(filter, max_records=…)` offers the same cumulative bound to direct callers.
  Its optional auditor-version predicate is applied in SQL before assessment rows consume
  the budget, so unrelated versions cannot exhaust a selected cohort's allowance. Overflow
  advice names this direct service; it does not imply that the global view accepts filters.
  Scoring unrecorded runs stays `DetectionQualityService.score_reports`, a door, not a view.

## CVSS from advisory feeds

An advisory-backed finding (a dependency, image or SBOM finding tied to a CVE or GHSA) can be
scored by several sources. `models.cvss` reads each source's scores from its stored document,
and `services.findings.cvss.effective` picks the one the finding shows (`reason: precedence`
either way):

1. **A vendor's own score for its own product (D2).** A vendor's CSAF VEX score is scoped to the
   products it lists (`CvssScore.product_scope`: the scored product ids and every product their
   relationships reach, each with its purl, CPE and relationship). It applies when a scored
   product, or what it is a component of through `product_reference` (never the platform end),
   has a package URL naming the package URL identity the finding is filed against (D33,
   `FindingPackage`, from `finding.package_id` and `finding.distribution`): a purl type of the
   finding's ecosystem, its canonical name (any namespace that is part of it included) and, for
   a distribution package (rpm, deb, apk), its distribution as the namespace; a distro finding
   with no distribution matches nothing. Qualifiers (an architecture, a distro release, a
   classifier) are never matched. Names compare
   casefolded only for case-insensitive purl types (`github`, `githubactions`, `npm`, `pypi`,
   `oci`, `apk`, `nuget`); a Maven artifact keeps its case (`Purl.names`, the one comparison
   intake uses too). Unversioned purls match. A scope indexes its packages, and which products
   are made of which, once (`CvssProductScope.packages`, `scored_of`): a lookup walks up from
   the products naming the package, and the index lives and goes with the stored build. With several matches, the highest matching vendor score, 3.x before 4.0. A CPE
   names a platform and never matches a package; choosing among matches by the finding's
   platform waits for Core to record one (`NEED(cvss-platform)`).
2. **Otherwise the normal order,** among the statements scoped to no product: the first source
   in this order with a usable CVSS 3.x score wins. A score scoped only to other products is kept
   (`EffectiveCvss.scores`) but never selected; `EffectiveCvss.eligible` holds the statements
   that could be.

A finding's view shows a vendor score's scope narrowed to what bears on it (traust-contracts#214,
`CvssMatchedScope`): the scored products that matched its package (`matched`), every product
they name, and how many products the score covers (`scored_count`). A score that matched nothing
carries its count alone. The whole scope stays in the stored `advisory-cvss` build; a reader that
re-selects (the container findings view) reads that build (`FindingService.authority`), never a
view's statements.

| Rank | Source (`CvssSource`) | Read from (`models.cvss`) | How it is recognised |
|---|---|---|---|
| 1 | NIST (`nist`) | NVD API 2.0 CVE record (`nvd_scores`) | the `Primary` metric from `nvd@nist.gov` |
| 2 | GitHub (`ghsa`) | OSV record (`osv_scores`) | a `GHSA-` record with `github_reviewed: true`; OSV's copy of a CVE record ranks nowhere (it can drop the CNA's scores) |
| 3 | CNA (`cna`) | the CVE List record from cve.org (`cve_list_scores`); NVD's copy as a backup | the record's `cna` container, named by its `shortName`; an NVD `Secondary` metric from the record's own `sourceIdentifier` |
| 4 | ADP (`adp`), e.g. CISA Vulnrichment, Red Hat's SADP | the CVE List record; NVD's copy as a backup | each `adp` container, by name; any other NVD `Secondary` metric (one from `nvd@nist.gov` ranks nowhere) |
| 5 | A vendor (`vendor`), named by `publisher` (name and namespace, as CSAF's `document.publisher` names one); an `advisory-cvss` build stored before the rename reads its `red-hat` statements as `vendor` with the publisher their feed declares (none declared: left out, its documents listed unreadable) | a vendor's CVE-wide record (`rh_cve_scores`, named by the publisher its feed declares in `feeds.yaml`), and CSAF VEX documents (`csaf_scores`, the `vex` feed, named by their own `document.publisher` and scoped to their products) | `cvss3`; `vulnerabilities[].scores[].cvss_v3` with `scores[].products` resolved through `product_tree` |
| 6 | Scanner (`scanner`) | the occurrence (`scanner_score`) | the vector the scanner reported |

- **Version.** Within the winning source, its CVSS 3.1 score, else its 3.0 score. Any source's
  3.x score beats every 4.0 score. Only when no source has a 3.x score does a 4.0 score set it,
  taken in the same source order. The highest-ranked 4.0 score is also shown alongside
  (`EffectiveCvss.v4`). CVSS 2 is not read.
- **Ties.** Two scores from the same source and version: the higher one.
- **Conflict.** `conflicting` compares the eligible statements only, and tells vendors apart by
  their publisher's namespace: one vendor's two scores for two products are no conflict.
- **CSAF documents.** `csaf_scores` reads CSAF 2.0 `scores` (3.x) and CSAF 2.1 `metrics`
  (3.x and 4.0), 2.0 `purl` and 2.1 `purls`, 2.0 `relationships` and 2.1 `product_paths`. A
  product's `purls` are alternatives, each matched (`CvssScopedProduct.alternatives`; a view
  shows the one a finding matched, else the first); CSAF lets them differ only in qualifiers,
  so a product listing another package, distribution, version or subpath beside its own makes
  the document unreadable. A path is shown by its first step, its
  component the beginning product; its later nodes are kept in the build (`path`), never
  matched, and left out of a view, whose products are exactly what its relationships reach.
  Repeated definitions listing the same `purls` keep each one. A 2.1 metric is the vendor's
  when it names no `source`, or one of the document's `self` references, the publisher's
  namespace, or a URL under it (same scheme and host, the namespace's path segments a prefix;
  a dot segment, plain or encoded, is never under it); another party's is quoted and left out,
  logged by count. Every `self` reference is checked before any metric is attributed, each URL
as the contract checks a publisher's namespace (RFC 3986). A score listing no
  product, a malformed publisher (its namespace must be an absolute URI), metric source or
  `self` reference, a malformed relationship, an undefined reference, a cycle, or an in-scope
  purl or CPE outside the contract's patterns makes the document unreadable; refusals name the
  CVE asked for, never the document's own strings. Every definition of an id (CSAF forbids
  two, vendor documents have them) is checked before they are merged, and several name one
  package only when one of their purls is covered by every other (the least qualified,
  versions dropped); purls no one covers, such as two architectures, name none, so the product
  never matches rather than matching wider. Each product is resolved once.
- **Vendor statuses (CVSS plan step 3, D8).** `csaf_statuses` reads a CSAF document's
  `product_status` for one CVE, per product: `known_not_affected` (with the flag labels set on
  it, directly or through a `product_groups` entry), `fixed` and `first_fixed`, the three
  affected categories, and `under_investigation`; `recommended` is no status. A product in two
  of CSAF's exclusive groups (affected, not affected, fixed, under investigation: CSAF test
  6.1.6) makes the statuses unreadable, and the listed products resolve through the product
  tree as a score's do, with the same refusals. Statuses are parsed apart from scores, so a
  status a document gets wrong never costs it its scores. `exposure.vex_status(advisory,
  package, installed)` reads the kept `vex` documents of the advisory's stored CVE names (a GHSA
  through its stored CVE aliases; nothing is fetched or looked up) and returns each status
  whose product is the finding's package by its package URL identity (D33), with whether it
  clears the installed version on that product (`VexStatement.clears`); a document whose
  statuses can't be read is named in `VexReading.unreadable`, never read as stating none.
  Not affected clears (a versioned product only its own version), affected and under
  investigation don't, a fix clears only at or before the installed version, and a product
  URL's version that can't be read (two epochs that disagree), that the product's several
  definitions disagree on (merging them drops it), or that differs between two package URLs
  reaching the same listed product, is undecided. Telling the
  finding's platform from the vendor's other platforms is `NEED(cvss-platform)`; an
  elimination over several matching products is the caller's rule (D35 Q3: every one must
  clear). A fixed RPM compares by rpm's own EVR order (`Evr`,
  `rpmvercmp`; the epoch from the version or the package URL's `epoch` qualifier), never by
  `version_key`'s leading numbers, which still order ranges. A missing epoch or release that
  could decide it, a deb or apk fix (no comparator), differing PEP 440 epochs or local
  versions (compared as PEP 440 normalizes them), or a version
  `version_key` can't tell apart from the fix is undecided (`None`), never a clearance.
- **A stored build from before `vendor`.** The `advisory-cvss` build reads a statement's old
  `red-hat` source as `vendor`, named by the publisher its document source declares; with none
  declared it is left out and the build reads stale (`unreadable`) until the next rebuild. Data
  channel `0006` restamps every finding's current answer under the vendor selection.
- **A challenge with no Base.** When no eligible published Base remains (nothing selected and no
  vector of the report's own), an Environmental challenge stays recorded with status
  `awaiting_base`, not applied; when a Base returns it is re-applied on it (D18) and its
  direction checked again (D17).
- **Trust.** `score_of` refuses rather than guesses. It refuses:
  - a key or value outside FIRST's CVSS 3.0/3.1 or 4.0 metric tables, or a missing base metric;
  - a 4.0 vector whose metrics are out of the spec's order;
  - a version that disagrees with the vector, or a repeated metric;
  - a stated score outside 0–10, or anything but a plain decimal;
  - a stated score that isn't exactly what its vector computes, 3.x or 4.0.
  A score is always the one its vector computes: FIRST's formulas for 3.0 (with its own
  rounding), 3.1 and 4.0, from Red Hat Product Security's `cvss` library (LGPLv3+, pinned
  exactly; only `models.cvss` imports it). A source that states a vector without a score,
  as OSV's GHSA records often do for 4.0, gets the computed one. The 4.0 score is over the whole
  vector, threat and supplemental metrics included, as CNAs and NVD state it.
- **Shape.** Each parser takes the stored document's bytes and validates them into a typed shape;
  a document that doesn't fit it, including a present score block without its vector, is a
  `ValidationError`, never a silently missing score.
- **Provenance.** Every statement is kept, once each (`EffectiveCvss.scores`, in ranking order):
  source, version, vector, score, the document it came from (`cve-list:CVE-…`, `nvd:CVE-…`,
  `osv:GHSA-…`, `rh-cve:CVE-…`, `csaf:…`), who scored it, a vendor's `publisher` and the
  `product_scope` a CSAF score is for, so a reader sees what every
  source said. A CNA or ADP score that both the CVE List and NVD carry appears once per
  document; ranking is unaffected, since both are the same source.
- **Unscored.** No usable 3.x or 4.0 score anywhere is `None`, never 0.

**A finding's package (D28, D33, D37).** Intake records a dependency finding's package from the
report's or scan's `finding.dependency` block (contracts `0011`), through the package door
(`StoredPackages.file`, wired from `AdvisoryCvssReader.packages`; intake with no door refuses a
package filing): `finding.package_id` (the one `package` row for its ecosystem and canonical
name, added when none exists), `finding.distribution` (a distro package's purl namespace, in
lower case; no purl is stored) and `finding.fork` (`dependency.fork`; absent means an import).
The package is recorded whether or not the advisory is stored, when the block names its
ecosystem, the stored advisory settles it, or (when it doesn't) the purl's own type names it.
A purl that doesn't parse or names another package than the filing's is refused, and so is a
fork whose block names no ecosystem and no purl of a known one, whatever the store settles.
Package names keep the case the report spells (`Purl.names` casefolds only to compare, for the
case-insensitive purl types). A later filing fills in a package the first didn't state, never
replacing one; a finding filed before `0011` gains its package only when a report files it
again (no backfill). Recording checks the purl; reading a recorded report back never does.

- **Identity.** A distro package (`rpm`, `deb`, `apk`) is one distribution's: its exposure key
  adds the distribution its purl names, then a fork's marker, each only when set, so another
  distribution's package of the same name, or a fork of the package, is another finding, and a
  filing stating no purl is neither's. The path recipe (when the advisory isn't stored) adds
  them the same way. A `|` in a package name is escaped, so no name reads as a marker. An import's and an undistributed finding's fingerprints never move
  (`ALGO_VERSION` stays `v3`), and a producer's stamp on a fork or distro row may be the recipe
  without the marker or distribution (`FindingIntake.stamps`); the row is filed under its own.
- **Re-key on first claim (D37).** A distro finding filed by its exposure before Core recorded a
  finding's package (no package, no distribution) is the first distribution's to claim, once
  per intake: recording moves it to that distribution's key (`FindingRepository.rekey`, a
  compare-and-set on its fingerprint and on its having no package), the move recorded as
  Core's `baseline_rewrite` with the claiming audit, as a settled rebaseline is. So a later
  filing stating no package URL is its own finding, and the first report's rows still bind the
  moved finding through the recorded `from`. A claim that loses a race, a bare filing a claim
  re-keyed after it looked the finding up, and a claim that would be dated before a report
  that admitted the finding, are refused to retry. A path finding with no package recorded is
  never claimed (it may be a code finding at the same path and weakness): a distro row there
  is held as its rebaseline move. The check before recording keys a claim as recording does.
- **Older reports.** A row its own identity names no finding for falls back to its key as a
  Core before package identity keyed it (no distribution, no fork marker), only onto a finding
  no row of the report names by its own identity: a row held for review beside its sibling
  then binds nothing. Two findings there bind none, as on any read naming two. The doors
  (`intake_bindings`, a finding's page row) read rows through the stored advisories as the
  store held them at the audit (D31's row read, below).
- **The rebaseline ladder** never proposes a fork as an import's move, nor one distribution's
  package as another's, nor a distribution's package as a row stating none (a finding with no
  distribution may take one). A held move names its exact row (`move_key`: label and
  identity), so another row sharing its label is still admitted, and settling admits the held
  row itself. A settled move onto a distribution's identity records that distribution on the
  finding; a held row naming another package than the finding's (a module stating no
  ecosystem is read in the finding's), or (once the finding has one) another distribution,
  settles as its own finding.
- **Correlation.** The adjudicator groups scanner matches by (ecosystem, name, distribution,
  fork marker, installed version), the distribution read from the package URL a tool states
  (lower case), cites every tool and location, and carries the purl and fork marker to the
  dependency block, only when the purl names the matched package. A package or distribution is
  never inferred from a bare advisory id. An impact analysis reads the imported package of no
  distribution, so it neither eliminates nor verifies a fork's or a distribution's match, which
  stays undecided and never cites the import's finding or evidence.
- **Views.** The finding views and the REST `Finding` leave the three columns out (the
  contracts views don't carry them); a prepared triage item carries the marker as
  `TriageItem.fork`.

A finding's own audit-authored vector (a code finding) is not ranked against feeds; only
advisory-backed findings take the feed-ranked score. No view reads the ranking yet: the
findings views are to resolve the effective score when read, so existing findings gain feed
scores without a rescan.

### Kept documents

`exposure.refresh_documents(source, identifiers, run_order_id)` keeps
a registered source's document for each identifier: `cve-list` (CVE Services API), `nvd`, `ghsa`
(OSV's record by GHSA id), `rh-cve` (a vendor's per-CVE record) and `vex` (a vendor's CSAF VEX
document per CVE; one stating other CVEs too is read for the one asked). One refresh is one
manifest (`models.feed_documents.FeedDocumentManifest`: each identifier's sha256 and fetch time)
recorded as a `feed` artifact plus a `feed_snapshot` named `<source>-documents`; the documents sit
in the object store at `feeds/<source>/documents/<sha256>.json`, one copy per distinct document.

- **Exactly what was asked.** The manifest names only the identifiers given (CVE and Red Hat
  advisory ids in upper case); one not asked for again drops out. Asking for none is a
  `ValidationError`.
- **Fetch time.** A document's `acquired_at` is when its content was first fetched; an unchanged
  refresh is the same manifest, so it is one artifact however many days it is confirmed.
- **A failed fetch keeps the last document.** Its entry carries over from the previous manifest
  (`DocumentRefresh.carried`) while the store still holds it; a failed identifier with nothing to
  carry has no entry. Every failure is logged and reported in `DocumentRefresh.failed`. A `vex`
  document the last manifest held and the source now answers 404 for is withdrawn, never
  carried: it drops out (`DocumentRefresh.withdrawn`, logged once its manifest is recorded).
  That needs another document the source served in the same refresh to be one the build reads
  whole (it states its own record, and every score parses and is the one its vector computes;
  read only when a held document is gone);
  otherwise the 404s may be a fault, and are failures that keep the last documents. A 404 for
  a document never held is a failure, never a withdrawal.
- **An outage writes nothing.** When no document was fetched at all, the refresh raises
  `ServiceError` and the last snapshot stays the latest. An unreadable last manifest stops the
  refresh too: carrying forward needs it, so a person acts.
- **Only JSON objects.** A document that isn't one is a failure, never stored.
- **Retries.** A retry in the same run order that kept the same documents adds no snapshot, nor
  does a late retry of an order a newer one superseded. The checks run after the manifest's
  artifact insert, which serializes writers, so concurrent refreshes see each other. A new
  snapshot always sorts after the last one, even when the clock stepped back.

- **Freshness.** Once a source has a kept manifest, `exposure.feed_statuses()` lists it as
  `<source>-documents` with the source's `max_age_hours` (default 24), so the freshness view
  (`feeds:<source>-documents`) flags a document refresh that stopped working. A source never
  refreshed isn't listed: before the first refresh, a failed run shows only as a degraded order.
  Freshness is per source, not per document: one advisory whose fetch keeps failing while the
  others succeed leaves the row fresh, and shows as each run's degraded `error` count and log.

`exposure.keep_documents(source, identifiers)` adds documents to the source's latest manifest
for advisories no finding names yet (the CVSS plan's step 3 pre-scan, Q1), so they can be read
back with `stored_document` the same day:

- **Additive.** It fetches only the identifiers the manifest doesn't hold (or whose bytes the
  store lost) and writes the held entries plus the new ones; it never drops or replaces a held
  document, and never withdraws one (a 404 is a failure); a held document fetched again
  unchanged keeps its first fetch time. Nothing fetched writes nothing, and each failure is
  named in `DocumentRefresh.failed`. A source with no manifest yet is refused (`NotFoundError`):
  a first manifest would read fresh before the daily refresh ever ran.
- **Never shrinks the daily build.** Calling `refresh_documents` with a subset would write a
  manifest of only that subset, and the `advisory-cvss` build would score nothing else until the
  next daily refresh. The daily refresh still keeps exactly the linked identifiers, so a kept
  document no finding names by then drops out.
- **Merged onto the latest.** The new manifest is recorded only while the snapshot it was merged
  onto is still the latest (checked after the artifact insert, which serializes writers); when a
  refresh landed in between, it merges onto that one instead, up to three times, then raises.
- **No false freshness.** Its snapshot is stamped just after the one it merged onto, so a keep
  never makes `<source>-documents` look refreshed: a daily refresh that stopped working still
  goes stale. It is recorded under that snapshot's run order, so a retry of the refresh still
  recognises the latest snapshot as its own.

`exposure.stored_document(source, identifier)` reads the latest manifest's document back,
checked against its digest (`IntegrityError` on a mismatch); `None` when the manifest doesn't
name it. Reads never fetch.

### Advisory names: the one door for every advisory join

Core keeps the first name it saw for a vulnerability as its canonical advisory, so a finding's
advisory can be `GHSA-…` or `GO-…` with its CVE only an alias. EPSS, KEV, NVD and the CVE List
are all keyed by CVE, so a join on the canonical name would find nothing for a CVE that has data.
`exposure.advisory_names(finding_ids)` is therefore the door every advisory join goes through:
each finding's `AdvisoryNames` (`models.dependencies`), the canonical name first, then every alias,
with `cves` (upper case) and `ghsas` (GitHub's spelling) split out. It reads the findings, their
advisories, any canonical advisory that read didn't include, then the aliases: at most four batched
reads for any number of findings. A finding that names no advisory is absent.

`exposure.refresh_advisory_documents(run_order_id)` keeps the documents for every advisory any
finding names, resolved, false-positive and risk-accepted ones included, so their detail keeps its
scores and a reopened finding already has them. CVE ids go to `cve-list`, `nvd` and `rh-cve`, and
GHSA ids to `ghsa`. A source that isn't registered (or is `access: disabled`) is skipped. A source
that fails keeps its last manifest and says why (`AdvisoryDocumentsRefresh.ok` false, with its
`error`); the others still refresh. When every source asked fails, the refresh raises
`ServiceError` naming each one's reason, so an outage never reads as a finished refresh. A
failure's text never carries a URL's credentials or query string.

### The daily CVSS build

After the documents, the refresh ranks what they state (`exposure.refresh_advisory_cvss`, also
callable on its own): for each linked advisory, every authority's scores from its CVEs' `cve-list`,
`nvd` and `rh-cve` documents and its GHSAs' `ghsa` document, in `effective`'s order, each with its
document and fetch time. One build (`models.cvss.AdvisoryCvss`, keyed by canonical advisory and
by every advisory id a finding names, so a view reads it with no advisory lookup) is a
`feed` artifact plus a `feed_snapshot` named `advisory-cvss`, with the documents' retry rules; an
unchanged day is the same bytes, so one artifact. Views read this build, never the documents.

- **Only when a source is registered.** With none, the refresh builds nothing and
  `refresh_advisory_cvss` raises `ConfigError`.
- **An unreadable document scores nothing.** A kept document that doesn't parse, that the store
  lost, or that is another record's or names none (a source can answer one id with another's
  record, NVD with an empty reply; every document must name the record asked for, scored or not) is named in `AdvisoryCvss.unreadable`
  and logged; the rest still score. So is a source with names to score that has kept no documents yet
  (`<source>-documents`).
- **A store failure keeps the documents' outcome.** When the build itself fails on the store,
  the document refresh raises `AdvisoryCvssNotBuilt` (a `ServiceError`) carrying each source's
  outcome (`outcomes`); the documents are kept and the last build stays served.
- **Reads.** `exposure.AdvisoryCvssReader` (and `exposure.advisory_cvss(advisory_ids)`) returns
  `AdvisoryCvssRead`: each asked advisory's ranked scores and `built_at`. An advisory no
  authority scored, or that no finding named when it was built, is absent; before the first
  build, `built_at` is None. It reads the latest snapshot (and, once per publication, its
  artifact); the build is parsed once per publication by the Context's `advisory_cvss_cache`,
  which outlives the per-request services. An unreadable build is logged, read as
  `unreadable`, and remembered until the next one; a store failure reading it is logged and
  never kept, so the next read retries (the read runs outside the cache's lock). Inside
  `FindingService.shared()` (a composed build), the reader pins which build it reads, so every
  load counts at one.
- **Freshness.** Once built, `feed_statuses()` lists `advisory-cvss` with the shortest document
  source's `max_age_hours`, its refresh being the document refresh. It is as old as its oldest
  source's documents, so a source that stopped refreshing makes it stale; an unreadable build, or
  one missing a source's documents, has no fresh time and says why (`last_error`); drift-watch
  shows it stale with that reason.

### The score and severity a finding counts at

Every finding view reads the build (`exposure.AdvisoryCvssReader`, through `FindingFacts`), so the views, the census, the rollup, the trend, the SLA, sorting, the risk
index and SARIF all count the same score. For a reported finding, `selection` ranks every
authority's statement for its advisory together with the latest report's own vector (the
scanner's) by `effective`'s order.

- **The cvss block.** `FindingCvss` keeps the report's `score`, `vector` and computed
  `severity`, and adds `authority_scores` (every authority's statement, ranked, each with its
  FIRST band), `selected` (the one chosen, `reason: precedence`; the scanner's only when its
  report stated a score its vector computes) and `conflict` (two different authorities' scored
  statements of one 3.x version in different bands).
- **The effective severity.** When an authority's statement is selected, the finding counts at
  its band (`basis: authority`), unless a pre-D16 level stands (`judgement`, D20); otherwise
  the order is as before: the computed band of the report's vector, a pre-D16 level, the
  scanner's word, unrated. An applied challenged vector comes first (D13, D17).
- **No severity without evidence (D16).** No decision records a severity level: the decide door
  (`RecordDecision`, REST `DecisionBody`) and a restatement take none (a body naming one is a
  422), and every decision write (`state_history.record`) refuses one. A cloud-config audit's
  rubric level is its occurrence's reported level (`scanner`); an older audit's level, recorded
  as its own decision, is read the same way, whatever Checkov said and even when a restatement
  carried it onto a person's row. A validation's level-only `severity_validation.proposal`
  changes nothing and opens no review. A level a person recorded before D16 keeps applying as
  `judgement` and has one `severity_without_evidence` review (data channel `0008` opens them and
  restamps every finding). It holds until its replacement applies; the review settles then, and a
  settled level no longer counts in any read (the views, the census, the stamp):
  - an administrator's restatement carrying `challenged_cvss_vector` (an override, shaped as a
    challenge of the published Base and scored by the calculator) or `clear_severity` (only that
    level goes; validity and resolution stay). A clear is allowed only when it raises the band or
    leaves it unchanged (leaving the finding unrated counts as a lowering); it applies at once. To
    lower, an administrator restates with a vector: a raise applies at once, a lowering waits for
    one of the restatement's approvers to countersign that vector at the decide door, and the
    restatement must name one.
    A restatement for another field carries the level, and the review, to the new row;
  - a machine lane's challenged vector, when it applies.
- **The score.** `FindingView.cvss_score` is the selected statement's score, else the report's;
  `cvss_source` says who stated it, null exactly when the score is. `sla_due` (with its CVSS
  floor), sorting, the risk index (today's scores in every bucket), the rollup's top findings
  (`cvss_source`), the trend's accepted register (`cvss_source`), the SLA profile and SARIF's
  `traust/cvss` (with its `source`) read it.
- **No build, no change.** Before the first build, or while the latest is unreadable, nothing
  is authority-selected and every finding counts as it did before.

**Set an NVD API key.** This refresh asks NVD for every linked CVE every day. Without a key NVD
allows about 5 requests per 30 seconds, so a few thousand CVEs take hours. A key is free
(https://nvd.nist.gov/developers/request-an-api-key) and raises the limit to 50 per 30 seconds.
Name the variable holding it in `traust.yaml` (`feeds.api_keys: {nvd: NVD_API_KEY}`), never the
key itself.

## Repository checkouts

Use `ctx.checkouts` to acquire a pinned commit and release its workspace when finished.
Mirror checkouts and refreshes fetch a missing requested commit directly, including commits
retained only by PR/MR refs, without caching the whole review-ref namespace. GitHub and
GitHub Enterprise use HTTP Basic token authentication for Git; REST authentication is separate.

Eviction skips in-flight acquisitions and registered worktrees. Refresh does not reset the
last-checkout idle clock. Local-origin checkouts and history reads accept full SHA-1 and
SHA-256 commit IDs, under the deployment's existing process policy.

Eviction discovery stops at bare-mirror roots, so refs such as `release.git` are never treated
as cache entries.

## Operational logging

`traust-server` calls `Context.configure_logging()` before serving. Embedded callers call it
once at their own entry point; repeated calls do not add handlers. Core logs use the configured
outputs: stderr and a rotating file under `Config.home` by default. Select only stderr when a
platform collector owns shipping and retention. The default level is INFO, including the REST
access logger. For example, in the core config YAML:

```yaml
logging:
  outputs: [stderr, file]
  level: INFO
  levels:
    traust_core.rest.access: INFO
  format: json # or text
  file: logs/traust.log
  max_bytes: 10000000
  backups: 5
```

REST requests bind a validated `X-Request-ID` (or `traceparent` ID) for access, error and
provider events. Background entry points owned by traust or traust-engine must bind
`correlation_scope(request_id, order_id=..., run_id=...)` themselves; Core passes the scoped
request ID to outbound HTTP and to `ProcessRunner` as `TRAUST_REQUEST_ID`.

## Validation rules

`ValidationAction(kind, verb)` describes a scope operation; `ValidationTarget` supplies its
context, namespace, resource, name, image, artifact ID or URL. `ValidationActionKind` covers
Kubernetes, container, WASM, browser, credential and inventory operations; it is distinct
from the contracts-owned execution-adapter vocabulary on `ValidationPlan.adapter`.

`ValidationScope.permits(action, target, as_of=date)` evaluates expiry, off-limits rules,
control-plane locks and positive grants. The caller supplies the date from `Clock` and
resolves WASM artifacts to UUIDs before evaluating scope. Binding `modes` retain their
constituent modes; credential and inventory grants require `explicit`. Cluster
`explicit_namespaces` contain only explicit engagement grants, never inline or inferred ones.
Browser verbs come from the first target whose origin matches the concrete URL.

`ValidationPlan.requires_approval()` is true for `interactive`, false for `auto` and
`dry-run`. It answers the human-review requirement, not permission to execute.

`ValidationAttempt.soundness()` returns `SoundnessResult(verdict, flag)` without changing
the attempt. `ValidationProbe` projects only the needed observations: verdict, verb,
transcript, positive-control outcomes and differential discrimination. The caller supplies
deployment-failure observations and the required `controls_required` / `differential_required`
inputs (legacy report thresholds: 0.177.0 / 0.178.0). Producer-stamped flags are preserved;
unsound refutations become `inconclusive`. At finding level, one sound refuting probe can
sustain a refutation unless a deployment, control or differential gate invalidates it.

Trusted in-process callers may use
`ctx.services().validation.record(ValidationArtifact.parse(raw), provenance, bindings)`.
Remote runners use `record_order(doc, provenance, bindings, run_order_id, principal, lease_generation=…)`,
the same protected service entry point as REST. Supply real `Provenance`
(`run_id`, `source=SourceType.VALIDATION_REPORT`, `occurred_at`) from the producing order;
recording does not invent a run, timestamp or execution plan, or execute live probes.
The binding JSON shape is:

```json
{
  "sources": [{
    "source_report": "audit.json",
    "assessment_id": "<existing-source-assessment-uuid>",
    "artifact_id": "<existing-source-artifact-uuid>",
    "findings": [{"source_id": "F001", "finding_id": "<existing-finding-uuid>"}]
  }],
  "policy": "current",
  "target_attestation": {"attested": true},
  "install_failed": false
}
```

Parse that object with `ValidationRecordInput.model_validate(...)`. `sources` binds report
labels to real assessed artifacts; `findings` maps source-local labels to real findings
with occurrences in that source assessment. Labels are never reinterpreted as UUIDs or
walked as filesystem paths. Recording checks the source artifact's assessment, baseline,
repository and, where present, report/triage/threat-model labels and fingerprints.
`install_failure` optionally retains the supplied deployment-failure explanation.
`target_attestation.attested` must be a boolean; the full attestation's extra fields survive.

`ValidationRecordingPolicy.CURRENT` (`"current"`) is the strict default: target attestation,
positive controls, differential discrimination and confirmed evidence-grade gates all apply,
even for a reset producer version such as `0.34.3`. Only explicit `HISTORICAL` (`"historical"`)
uses the old numeric release-triplet cutoffs: attestation `0.176.0`, controls `0.177.0`,
differential `0.178.0`, confirmed-grade gate `0.179.0`. Valid prerelease/snapshot/build
suffixes do not lower those gates (`0.179.0-rc.1` still requires a grade). Malformed
semantic versions are rejected in either mode; E3 confirmations still require review.

`ValidationRecordResult` returns `assessment_ids`, `artifact_ids`, `evidence_artifact_ids`
and per-finding outcomes with their decision/review IDs. `ValidationRecordingEvidence`
retains `format_version=1`, `source_report`, the report digest, provenance, bindings and policy
outcomes in assessment-owned `artifact` rows of kind `validation-recording`; the raw report
keeps kind `validation`. Findings link to that evidence with `finding_external_ref` system
`traust.validation` and ref `traust:artifact:<evidence-id>#finding=<finding-id>`.
Read it with `ctx.services().validation.evidence(evidence_artifact_id)`, not by parsing a URI.
`FindingDecisions.record_validation` remains the decision owner; evidence-only outcomes do
not invent neutral decisions or new occurrences that could change severity or locations.

`ValidationRecords` owns the shared evidence reader used by validation and precedent lookup.
It verifies retained report and companion digests and reuses the recording soundness rules;
`check_refutations(decisions)` returns a typed per-decision exclusion reason, or `None` when
eligible. A sound recorded refutation can supply machine precedent context, while human
review, current-disposition and correction guards still apply. Candidate metadata is batched;
artifact reads occur after database reads close. Missing or unverifiable evidence is explicitly
excluded; operational storage failures propagate.

## Layers

Dependencies point inward only; `tests/v1/test_layering.py` fails the build on a violation.

```mermaid
flowchart TB
  CTX["context"] --> SVC["services"]
  SVC --> REN["rendering"] & REP["repositories"]
  REN --> REP
  REP --> PRV["providers"]
  PRV --> MOD["models"]
  MOD --> CON["contracts"]
  CON --> ERR["errors"]
```

## How work reaches a service

```mermaid
flowchart LR
  ENG["traust-engine<br/>(imports core; loads packs from config)"] -->|"ctx.assets.get(asset).materialize(request)"| MAT["Materializer<br/>thin: validate params"]
  LLM["skill / LLM"] -->|"runs"| CLI["traust CLI<br/>thin: argv → AssetRequest"] --> MAT
  MAT -->|calls one| SVC["service<br/>the work"]
  SVC --> REP["repositories"] & PRV["providers"]
  SVC -->|returns| JR["JobResult"]
  ENG -->|"next tick: route(state, events, refusals)"| RT["Router (pure)"]
```

traust and traust-engine import core and call services in-process. The CLI exists only so an LLM can enter the Python world. Worked example: `tests/v1/example/continuous_ops/`.

## Two setups, one API

| | Local user | SCI / team |
|---|---|---|
| Config | `artifacts.path` only | + `database.url` (Postgres), object store |
| `ArtifactPublisher.publish` | validate → objects → SQLite `artifact` row | validate → objects → Postgres `artifact` row |

With no `database.url`, `Context` keeps the record store in SQLite at `<home>/traust.db` (`home` defaults to `~/.traust`) and creates the schema from the traust-contracts DDL on first use. A configured `database.url` is never touched: whoever provisions it creates the schema (`apply_schema(engine, contracts.database_ddl(dialect))`). `ctx.services()` builds every service over one shared unit of work. Contracts owns and tests the schema; core tests repository behaviour.

## Store upgrades

A store's shape is the db contract's (traust-contracts owns and tests it). Fresh stores are
bootstrapped whole — baseline DDL plus the upgrade channel — on first open. An existing
store is never migrated behind an open's back: a local store applies pending upgrades at
open (opening the new version is the consent), a configured database refuses until its
deployment applies them.

On upgrade day, an operator plans, looks, then applies — the command the deployment's
own entrypoint carries:

```bash
traust-server --config traust.yaml db upgrade            # plan: names, hashes, destructive reasons
traust-server --config traust.yaml db upgrade --apply    # the deliberate call
```

The same command applies core's data channel (the Python backfills in
`traust_core.v1.data_migrations`) after the db contract's scripts, since a configured open
refuses a store behind either. Exit 0: current, applied, or no local store yet (a local open
creates it; a configured database is its deployment's to provision). Exit 1: pending
without `--apply`, version 0, or a channel refusal. The Python behind it, for embedders:

```python
ctx = Context.from_file(Path("traust.yaml"))
plan = ctx.store_status()  # empty | version_0 | behind | current
for upgrade in ctx.pending_db_upgrades():  # a pre-channel store: what its first apply runs
    print(upgrade.name, upgrade.sha256[:12], upgrade.destructive or "")
applied = ctx.apply_db_upgrades()  # the deliberate call
entries = ctx.apply_data_migrations()  # then the data channel (ctx.pending_data_migrations())
```

A script that declares a destructive reason (`-- destructive: …` in its header) applies
only when acknowledged: `--allow-destructive` on the command,
`ctx.apply_db_upgrades(allow_destructive=True)` in Python, after the refusal has named
what would run and why.

A database created before the upgrade channel starts on it "verified": the first
`db upgrade --apply` stamps only the shipped scripts whose objects the database verifiably
carries, and applies the rest through the channel — nothing runs that already ran, nothing
is stamped that never applied — and from then on the store is on the routine. A local store
is brought on by its first open; a configured database refuses until its deployment brings
it on. One sentinel object per script is a proof of presence, not of shape — a database
someone hand-changed can still fail a later script's own guard, transactionally, and that
refusal is the operator's to resolve with the contract's owners.

## Dashboards and reports

Dashboards are fast, filtered aggregates over the facts; reports are jobs that produce
artifacts. Serving splits by role so a slow read can never starve a write:

```bash
traust-server --config traust.yaml --role query|command|ops|reports   # default: all
```

| Route | What |
|---|---|
| `POST /v1/dashboards:query` | one metrics query over the finding's stamped current answer (state, effective severity, decided, validity, category, and the shipped product's slug — `findings` groups and filters by `product`; a repository shipping in several products counts in each product's row and once under a multi-product filter, `None` when nothing ships it). `validity` separates `false_positive` from `not_affected`, which share the `false_positive` state; `None` is no answer. Subjects: `findings`, `review_items`. Every query takes the repository filter (empty = the whole estate); `group_by` ≤ 3, row cap 1,000 |
| `POST /v1/reports` | request a report as a job: the last ready build answers 200, a queued or in-flight build 202 |
| `GET /v1/reports/{order_id}` | the report order's status |
| `GET /v1/reports/{order_id}/file` | the rendered file from object storage (the cache is the product: no cache layer) |

The dashboard vocabulary (subjects, dimensions, measures) lives in `models/dashboard.py`, the
single source; the SDK generates from the published models. State is the stamped fold, written
by the same function the reads use — never recomputed on the request path.

Budgets (the seeded rig, 350k findings, `make perf-load`): the dashboard query holds **40 ms
p95** under duress beside the stamped write door (the findings rollup it replaced measured
86 s on the same rig); a page herd — 50 users loading a whole page, five cards each, 250
queries at once — holds **662 ms p95 with zero failures**.

Removed with these routes: `/v1/insights/*`, `/v1/findings/count`, `/v1/findings/summaries`.
The dashboard query answers count and summaries; the insight views live on as the report
builders behind `POST /v1/reports` (relocating them into the reports domain is a follow-up).

## Run the REST API locally

```bash
make serve-local                      # http://127.0.0.1:8080, Swagger at /docs; SQLite under .local/home
make token NAME=me@example.com        # a person's token  -> .local/me@example.com.token
make token NAME=runner-1 MACHINE=1    # a runner's token  -> .local/runner-1.token
```

The first run writes `.local/traust.yaml` (`home` plus `identity: { trust_local: true }`: this machine's local issuer is trusted, for development only); edit it to add `database.url` for Postgres. Tokens last seven days. From Go, `traust.NewClient(traust.Config{BaseURL: "http://127.0.0.1:8080", Tokens: traust.FileTokenSource{Path: ".local/runner-1.token"}})`; a person's token is what submitting orders and decisions need, a runner's what claiming and completing need.

Outside `make`, the same is `traust-server --config traust.yaml` and `traust-server --config traust.yaml token NAME [--machine]`. `token` refuses a config without `identity.trust_local`; a deployment trusts its OIDC issuers instead (`identity.issuers`).

## Usage

```yaml
# traust.yaml (local user)
artifacts: { path: ./analysis-results }
```

```python
ctx = Context.from_file(Path("traust.yaml"))  # entry point only
publisher = ctx.artifact_publisher(SPECS)  # SPECS: the caller's PublishSpecs
published = publisher.publish("triage", raw_bytes)
triage = publisher.get(published.artifact_id)
```

`POST /v1/verification-records` requires a verified machine bearer token and a strict
`{"payload": "<original JSON text>", "provenance": {...}, "run_order_id": "<order UUID>", "lease_generation": 1}`
body. The report is parsed as `VerificationArtifact` without reserializing its evidence
bytes. `VerificationService.record_order` admits only the live lease holder of an order
for the report's repository and an asset in the server's `recording.verification`
allowlist (empty by default). `provenance.run_id` must equal `run_order_id`; the new
assessment durably records that order, and replay cannot move it to another order.
The lease remains locked through the report's mutations and is rechecked before commit.
Admission and replay return the owner's native `Verification`; 401, 403, 404, 409 and
422 use `application/problem+json`. Original finding references must be native UUIDs;
event envelopes and layer IDs are not request fields. Authentication is not a human
countersign: report verdicts remain machine-assessment judgments under the owner's policy.

`POST /v1/validation-records` requires a verified machine bearer and a strict JSON body
with `run_order_id` (UUID), `lease_generation` (positive integer from claim/start),
`payload` (the original UTF-8 JSON text), `provenance` (`Provenance`) and `bindings`
(`ValidationRecordInput`). The service locks that order
through recording and requires its live lease to belong to the actual caller. Its asset
must appear in the server's `recording.validation` allowlist (empty by default), and
every source assessment must belong to the order's one non-null repository.
`provenance.run_id` must equal `run_order_id`; new assessments retain that order ID.
Native assessment, artifact and finding UUIDs are required; source report paths and
labels do not establish identity. The existing validation owner retains exact bytes,
applies policy/target/soundness/grade rules and returns `ValidationRecordResult`.
Exact retries under the same live lease retain native IDs. A distinct producing order
may record a distinct run of identical report bytes, including a reference to matching
retained report evidence. Each new run gets its own native assessment and artifacts;
existing rows and their order linkage are never adopted or relinked.
Recording neither extends the lease nor completes the order.
Reports remain unsigned machine judgments or review-only evidence, never human
sign-offs. Errors use problem+json: 401 (bearer), 403 (caller, holder, repository or
asset), 404 (unknown order or binding), 409 (lease state, expiry, replay or evidence
integrity), 422 (body, report, binding or run-ID validation).

## Worked examples (copy these shapes)

Code facts reads recorded documents; it never invokes tools. Attach a
`CodeFactsArtifact` through `AssessmentService.record(..., kind=AssessmentKind.TOOL_SCAN, ...)`.
The latest assessment is authoritative: failed/degraded scans, missing evidence,
and unmeasured sections are explicit errors, not zero counts or older snapshots.
Symbols are ordered by path, line and name and match exact name/path filters.
Facts pages are limited to 1–1000 entries, with cursors bound to the artifact and
requested kinds; a changed latest scan invalidates the cursor. Crypto facts are not
recorded: `code_facts.crypto(ref_id, ToolRequest(workspace=checkout))` runs the probe over the
checkout and reads crypto packages from the ref's dependency rows, so ingest the commit's
manifest SBOM first (`syft scan dir:<checkout> -o cyclonedx-json`, then
`exposure.ingest_sbom(raw, ref_id)`). The image tier reads the same way from the image's SBOM
(`syft scan <name>@<digest> -o cyclonedx-json`, then `exposure.ingest_image_sbom(raw, digest)`).
Other enumerator-specific fact kinds remain with their
skill-port slices.

`exposure.record_manifest_sbom(ref_id)` is the requeue door for an unchanged head.
The `manifest_sbom` assessment identifies Core's coverage probe (`traust-manifest-coverage`,
version `2`); the bound `manifest-coverage` document's `tool` still identifies the SBOM
cataloger and its real version. Older assessments identified only the cataloger. Their
empty coverage maps cannot rule out Docker dependencies. Requeue selected refs after
upgrading the producer and readers: each old scan needs a new assessment, not a new SHA
or SBOM ID. Subsequent requeues reuse that assessment. A failed refresh leaves the old
scan attached and its Docker negative unknown; document-only imports still have no coverage.
Dependency-reach and PQC portfolio reports use legacy gaps for non-Docker ecosystems and
separately count legacy scans with unknown Docker coverage, missing scans, and unrecognized
probes. The older `manifest_coverage` and `package_coverage` tuple-or-None APIs, and the
dependency-reach `with_coverage` sidecar, remain conservative: they treat a legacy scan as
unknown across ecosystems rather than imply complete Docker coverage.
Requeue repairs missing or duplicate coverage only for a ref's own completed manifest scan;
duplicates must each have a valid binding. Readers still reject damaged coverage, and requeue
does not suppress invalid bindings, malformed artifacts, or unrelated scan identities.
Do not use pre-upgrade readers to certify historical Docker negatives. Do not deploy this
producer or requeue scans until an approved contracts revision admitting
`unsupported-manifest` in both the reason enum and coverage schema is merged and pinned.
The current pin admits neither; an external Docker image fails the entire manifest ingest
before Syft runs. Skipping Docker coverage would falsely certify it as complete.

Java route ownership credits resolver receivers only when they resolve to declared
injected fields with admitted injection initialization and no later field writes
or setter mutation in the checkout hierarchy, and only while the field's value stays
unaliased: a local copy, a method reference, an argument hand-off or a returned field
leaves it judged. Unproven fields and request-selected resolver values remain judged.
Framework request getters are resolved by qualified type, explicit import (an imported
outer class qualifies its nested types) and package: checkout class/record/enum
lookalikes do not prove an authenticated caller, while genuine framework references
remain eligible. A field's request-ness is judged by the file declaring the field,
not the handler's imports.

Publisher output is read by artifact ID. Companion documents are rendered from the validated
primary and stored by digest; publishing alone indexes only the primary. Recording a security
audit renders its Markdown (`security-audit.md`, the `reporting.render` view, a vector-only
finding showing the calculator's score) and holds it as its own artifact row on the same
assessment, never listed as a validation source or review evidence. A renderer failure is
Core's fault (`ViewContractError`, 500) and writes nothing.
The sole rendering exception, pending human review (XWING-2355), is the
[remediation git patch](#remediation-patch-retention), which retains digest-bound
producer text and has its own artifact row.
Aggregates use `ArtifactPublisher.stage` / `stage_companion` before acquiring write
locks, then `publish_staged` / `record_companion` inside their metadata transaction;
staging performs validation and object I/O only, indexing performs database I/O only.
Publishing failure raises a typed error; an object left by a failed row write is
safe to retry because its key is content-addressed.

All in [`tests/v1/example/`](tests/v1/example):

| File | Shows |
|---|---|
| `model.py`, `repository.py`, `services.py` | SQL + in-memory repository mechanics over a non-contract table, unit of work, service (predates one-service-per-domain; for contract tables copy `repositories/traust/inventory/repository.py`) |
| `artifact_publishing.py` | a publish spec (`TRIAGE` over `TriageArtifact`) with a rendered markdown companion |
| `report.py` | read through a repository → pure `build_report` → render → publish |
| `router.py` | a pure router, table-tested |
| `provider.py` | a tool provider: request DTO, `check()`, `acquire()` with provenance |
| `continuous_ops/` | engine → materializer → service → repository → `JobResult`, then a pure router reads the stored state; the same service reached from a CLI |

The real table repository to copy is `src/traust_core/v1/repositories/traust/inventory/repository.py` (a `TableSpec`, a narrow protocol, a `SqlTableRepository` subclass); its tests are in `tests/v1/repositories/tables/`.

### Regression-pair source trees

`detection_quality.regression_pairs(...)` reads finding paths from complete worktrees pinned
to the last-reported and fixed commits. It requires Git, not forge archives: archives can omit
tracked files marked `export-ignore`. Both worktrees are released on success or failure;
later default-branch changes do not affect the paired contents.

## Leased report-recording authority

`OpsService.recording` is the service-owned guard for native report mutations.
It requires a verified machine principal, its own active leased order, the positive
`lease_generation` returned by claim or start, the same repository, a server-authorized
asset for the report kind, and matching provenance (`run_id` and source). The order row
stays locked through the report transaction; expiry is checked again before the
outer commit. A caller cannot gain recording authority from a bearer token alone.
Every assessment, triage, validation, remediation (including a patch `diff`), and
verification recording body carries `lease_generation` as a top-level JSON integer,
not a provenance field. A missing or non-positive value is a 422; an older generation
is a 409 even for a byte-for-byte replay by the same worker. No report response changes.

`PortfolioService.record_forge_facts` and `ExposureService.record_manifest_sbom`
accept `run_order_id`, `worker`, and `lease_generation` together for scheduled runs.
They check the claim before acquisition and again under the order lock before the
shared database transaction commits, including cache hits. Omit all three for a
manual observation or scan. Attribution-only feed snapshots and below-range scans
do not grant or renew a lease.

An already-dispatched worker can obtain its native order with `POST /v1/orders/start`
and `{"order": {"asset": "verify", "priority": 1, "repository_id": "<registered repository UUID>"}, "lease_seconds": 300}`.
The strict `StartRecordingRequest` returns the persisted `RunOrder`. Its `lease_generation`
increments on each grant, not on heartbeat or expiry. Hold on to that generation and pass it
unchanged on heartbeat, completion and order-bound writes, even if the same machine gets the
order again. Only the completing worker and generation may replay its outcome. The lease holder comes
from the verified machine caller, never the body. `OpsService.start_recording` checks the
asset's report-recording allowlist and a matching `recording.start` capability before
delegating to the existing `start` owner. Each capability has `principal` (the verified
machine's full `machine:...` reference), `assets`, and `repository_ids` (existing native
UUIDs); all must match within one capability. Missing or empty capabilities grant
nothing. The repository must exist; fleet-wide starts are refused. Lease duration is
positive and at most one day. A planned or queued order is reused without replacing
its admission fields; an active lease or awaiting-approval order is never taken over.
Normal in-process `OpsService.start` retains its existing orchestration semantics.
The `recording.start` principal/asset/repository grant shape is a conservative
development review candidate for Shaun, not pre-approved deployment policy.

Recording capabilities default to deny. Bind the deployment's existing asset
names explicitly in `traust.yaml`; these are authorization allowlists, not defaults
or new pack assets:

```yaml
recording:
  assessment: [audit]
  triage: [triage]
  validation: [validate]
  verification: [verify]
  start: []  # Explicit principal/asset/repository grants are required for worker starts.
```

New report assessments store `run_order_id` at creation. A replay cannot relink an
append-only assessment from another or an unbound run. Independent validation
executions still use their existing provenance-based run identity. Recording does
not heartbeat, complete, or extend the lease; the runner lifecycle remains separate.

`POST /v1/remediation-records` returns the native `WorkItem` after
`RemediationService.record_order` authorizes the lease and records the exact report bytes.
Its asset is the scheduler's `remediate_finding`, also used for explicit worker starts;
the unmerged `remediation` asset is not accepted. Until contracts provides a separate
remediation recording section and source type, authorize it in `recording.triage` and
use `TRIAGE_REPORT` provenance. This does not authorize remediation leases to record triage.
The report's metadata and findings must match the leased repository.

A named `RunOrder.work_item_id` constrains both work-item selection and digest replay.
A stale order cannot record against a newer attempt or another finding set. Orders
without a named item retain finding-set selection and digest replay; explicitly started
orders should name the work item when they must distinguish remediation attempts.

Existing native verification inputs are available through
`GET /v1/findings/{finding_id}`, `GET /v1/repositories/{repository_id}/refs` and
`GET /v1/refs/{repository_ref_id}`; the existing onboarding owner can register refs.
`VerificationService.prepare` consumes an existing native work item.

`POST /v1/assessment-records` is the explicit secure-code claim-intake workflow.
Its strict `AssessmentRecordRequest` contains `run_order_id`, `lease_generation`, `repository_ref_id`,
`payload` (the original UTF-8 report JSON), `provenance`, and `assessor_version`.
`AssessmentService.record_secure_code` authorizes through `OpsService.recording`
with the default-deny `recording.assessment` capability and existing
`VULN_SCAN_REPORT` provenance. It applies the report's full `canonical_write` gate
and, before staging anything, the report checks `reporting validate` runs
(`ReportingService.check`: the same contract and content checks, not the strict warnings);
a report they find errors in is refused (422, every error in the detail) with nothing
written, and warnings never refuse. Every secure-code recording runs them (`record` with
kind `secure_code` too), and so does every `container` and `rpm` recording through `record`, so
Core is the one validator. A container audit's `metadata.repository` is its image pinned by
digest (`ImageReference`, the container profile); every other audit's, an RPM audit's dist-git
URL included, is its repository URL; a new secure-code write whose https `metadata.repository`
names a repository other than the one it records on (`names_other_repository`: `HttpsRepoUrl`
identity with path case folded as on the forges, so `.git`, a trailing slash, host and path case
fold; a value that does not parse, a port or a control character names another; a repository
recorded under a URL that is not https has nothing to compare) is refused (422); a replay of a
recorded report is never re-checked. A leased recording whose `metadata.target` differs from the order's
server-resolved target (a component order without one, a whole-repository order with one) is the
report's content, so it is refused as a payload (422, `ValidationError`); the wrong lease holder,
asset or repository scope stays an authorization refusal (403). The checks read the profile, so a checked kind's report
must state the one its skill writes (`REPORT_PROFILES`: `container` for a container assessment,
`rpm` for an RPM one; `code` or none for secure-code). An RPM audit records no PEACH review:
from harness 0.15.0 the checks require `peach_isolation_review` of code and container audits
only (contracts: a packaging repository is no tenant boundary). It then shares assessment/artifact
recording and existing
`FindingCandidate.of_report` → `FindingIntake.accept`. The owner fixes kind to
`secure_code` and assessor to `skill:secure-code-audit`; no report-authored validity
or resolution becomes a decision. `AssessmentRecordResult` returns native
`assessment_id`, `artifact_id`, and `intake` (`IntakeResult`, whose `findings` maps
original labels to native UUIDs and `created` names newly admitted findings).
The assessment also holds the report's rendered Markdown as its own `security-audit.md`
artifact: `GET /v1/assessments/{assessment_id}/artifacts?kind=security-audit.md`, then the
content door. Recording takes JSON only; reports recorded before this hold no Markdown row.
`provenance.occurred_at` is immutable event data, not lease authority. Capture the
generation before execution; never read the current lease to stamp an earlier
attempt's output. Under the lease lock,
the same order, subject (ref for authored; source assessment for triage), and
exact bytes replay the recorded IDs. Changing the subject or bytes conflicts.
The order cannot adopt an unbound or differently bound assessment.

An authored report may omit `metadata.commit`; if supplied it must exactly match
the selected inventory ref's SHA. Unstamped rows go through native intake. A
supplied fingerprint must match the native calculation, as must its algorithm
when named. A mismatch or an algorithm without a fingerprint refuses the report;
Core neither rewrites the artifact nor guesses another identity epoch. These
checks do not redefine historical imports or third-party scanner intake.

`GET /v1/assessments/{assessment_id}/intake` returns
`AssessmentIntakeBindings` (`{"findings": {"<original label>": "<native UUID>"}}`),
with no `created` history. For secure-code assessments, the read verifies the retained
report's digest, derives its candidates through the same report model, and resolves
them through the finding-intake identity owner. Only matches with an occurrence
on this assessment are returned; a row held for rebaseline has no binding until
admitted. An occurrence that no report row identifies is an integrity error.

**A row's finding after a move (D31).** A settled rebaseline move is recorded by Core's own
`baseline_rewrite` decision (`REBASELINER`, contracts `0013`: `from_fingerprint_algo`,
`from_fingerprint`, `to_fingerprint_algo`, `to_fingerprint` and `move_assessment_id`, the held
audit the step is settled from), beside the person's decision and proved in the ledger in the
move's transaction; its `statement_key` covers the five and its time. A move's audit is an
assessment of the finding's own repository; another repository's is refused. A row's child,
then its base (below), under every URL the repository has had, is looked up exactly among the
identities the findings its assessment admitted held when it was admitted, and retained
claims'. A move applies to its own audit's report and to a report that admitted the finding
after the move's decision, its settlement (the occurrence's time); any other report reads the
move's `from`, and one admitted in the same millisecond reads its `from` too. So the first
report's rows still bind a moved finding, a report admitted while the review was pending reads
the identity the finding held then, and two findings swapping identities through a third leave
each report one reading. Intake never files under a recorded `from`: a new filing there is a
new finding. Settling goes audit by audit, oldest first: the finding takes each audit's
identity (one step per audit, onto its last held move; a step repeating one its review and audit
recorded is refused), then that audit's held rows are admitted, so it ends on the newest; an exposure
identity links its own advisory, and leaving one for a path identity takes back the link the
finding had on its path. Admitting a recorded finding, and each settlement step (before it
locks the finding), sleeps until the database clock has passed that finding's newest recorded
move (SQLite's is millisecond-grained, and either may be set back); a move further ahead than
the bound is refused at once, to retry. A replay admits nothing new and never waits, and another
finding's move never holds a recording. A recording whose finding would be dated at or before a
move settled for it, a move dated before a report that already admitted its finding, and a step
dated before the finding's earlier move, are refused, to retry. A row two admitted findings name
still binds none.

**The recording lock (PR-C's C1).** Report intake's recordings, settlements and feed link writes
take one transaction lock (`RecordingLock`, `SqlUnitOfWork.write(lock=...)`) as the first statement
of their transaction: PostgreSQL's `pg_advisory_xact_lock`, and SQLite's write intent. Recordings
(`AssessmentService` for the kinds whose findings it takes in, `LOCKED_KINDS`) and the other
doors that file findings share it, so they still overlap one another: the impact door
(`ExposureService.record` and `record_scope`), a scanner run (`AssessmentService.record_scan`), a
below-range review (`BelowRangeService.record`, its filing after its advisory keeping) and a
verification's regressions (`VerificationService`). A settlement (`FindingService.settle_move`,
and the answer to a rebaseline review before it locks the finding), a claim correction
(`FindingService.correct_claim`), which moves a finding as a settlement does, and a feed's write
of advisories and package links (`ExposureService`'s advisory keeping and provenance link) hold
it alone, so none runs during any recording. A distribution's claim of a legacy finding (D37,
`FindingIntake._rekey`) moves it under whichever lock its caller holds (shared in a recording,
alone in a settlement) and is refused with none held. Two claims of one finding conflict through
the rekey's compare-and-set; a recording may still admit the legacy finding by its old key while
another recording rekeys it. A feed lookup whose advisory, aliases and links are all kept writes nothing and
takes no lock. A leased recording takes it before its order's lock. A transaction sharing it
can't take it alone, and on PostgreSQL a caller's open transaction that already wrote or locked a
row can't take it at all (it could wait on a recording waiting on that row). Its clock
invariant: a recording whose rows read stored links reads the newest advisory and package link,
waits until the database clock has passed it, and is refused, to retry, if its audit is then
dated at or before it; a feed's write waits until the clock has passed the newest audit recorded
under the lock, and is refused if one is dated at or after a row it wrote. So every link a
recording read is dated before its audit, and every link written since after it. A replay
writes no audit and waits for no link. An impact filing's identity is its kept advisory and the
package its document names, never a stored link, and no read binds an impact analysis as of its
audit, so the clock invariant leaves it out (`LOCKED_KINDS` has no `impact`). So does it leave
out the other filers: a scanner hit, a below-range review and a verification's regression are
identified by what they state (a kept advisory and package, or a weakness at its paths), never a
stored link, and none is bound as of its audit. Each link table's
newest row is one probe of its `created_at` index (contracts 0016). Two recordings of one
document schema still queue on that schema's artifact stream lock (`lock_imported`) from
publication to commit.

**A row's finding (D31, PR-C's C2).** Which finding a recorded report or vuln-scan row names is
computed from the stored document, never from today's feed (`FindingIntake.row_candidates`, the
one reader: the intake doors, a finding's page row, triage's stated evidence, validation and a
replay all call it). A row's child is the exposure its stated dependency was filed under, read
as the store held it at the audit (`with_exposures(as_of=...)`, `StoredAdvisories.kept`): the
advisory name and each package link dated strictly before the audit's `created_at`. Advisories
and links are append-only (contracts `0012`), and the recording lock's clock invariant dates
every link a recording read before its audit and every later one after it, so that read is the
recording's own. Its base is its own path identity, plus the older-report key above. The child,
else the base: the first that names an admitted finding binds, so a row filed as its exposure
never also names the path finding a sibling at its path and weakness was filed as. An exact
retry of a report or vuln scan is told apart before any feed is read and returns its rows as
bound, admitting and holding nothing again. Validation binds a security-audit row through this
read alone; a stated stamp was checked at recording, and a settled move since leaves it the
finding's `from`. Audits recorded before this read get no fallback. Until held rows are derived
(C3), a row held for its rebaseline review whose sibling sits at its path and weakness can bind
that sibling through its base, as before.

For triage assessments, `AssessmentService` delegates to
`FindingDecisions.intake_bindings`. That owner verifies the original triage artifact
and shares the recording path's join against findings reported by its baseline assessment,
read as of the triage's recording: the findings the baseline had reported by then, each verdict
naming the one holding its identity then (`identities_at`: a move recorded after the triage, or
in its instant, reads its `from`), else the one a move recorded before then gave it (contracts
0013). So a settled rebaseline or a distribution's first claim (D37) after the triage keeps its
verdicts on their findings, and a row settled onto another finding later adds none. Recording
refuses an identity two of those findings have held; reading gives it to the finding holding it
then, as triages recorded before this rule were bound. Recording a triage sleeps until the
database clock has passed its findings' newest recorded move (refused at once, to retry, beyond
the bound), opens its assessment, then locks those findings (`lock_for_update`: a move changes
its finding's row before recording it, so one still committing is waited for and read) and
resolves its verdicts as of the assessment's time; a move dated at or after it is refused, to
retry. A validation citing a triage assessment binds its rows through the same read. The keys
are the triage artifact's own row labels (`fNNN`), not rewritten `orig_id` values. All joined
non-duplicate rows are included, including weakness and undetermined rows that produced no
decision. Missing evidence, missing or out-of-scope baselines, and identities no finding held
then (an identity changed with no move record) fail closed. No title, ordinal, or consumer-side
matcher is used. Historical report and triage bytes remain unchanged.

Authenticated artifact reads expose the existing publisher's native metadata and
digest-verified bytes without reparsing the report through a consumer schema.
Use `GET /v1/artifacts/{artifact_id}` for `Artifact`, and
`GET /v1/artifacts/{artifact_id}/content` for exact `application/octet-stream`
content. Both use the request's shared unit of work and existing artifact owner.

## Contracts

traust-contracts is a pinned dependency (`[tool.uv.sources]` git rev in `pyproject.toml`). traust-core reads its **data files** (schemas, enums, DDL) from the installed package, through `traust_core.v1.contracts` only. Nothing is copied or generated.

```mermaid
flowchart LR
  C["traust-contracts @ pinned rev<br/>(installed dependency: schemas · enums · DDL)"] --> G["contracts.validate()<br/>write gate, exact"]
  C --> D["contracts.database_ddl()<br/>create tables"]
  C --> R["models.artifacts.TriageArtifact, ...<br/>fields from the schema"]
```

| Task | How |
|---|---|
| Move to a new contracts version | change the `rev` in `pyproject.toml`, `uv sync`, `make test` |
| Try an unreleased contracts change | `uv add --editable ../traust-contracts` locally (don't commit) |
| Add a named artifact | one line in `models/artifacts.py`: `class XArtifact(ArtifactDocument, name=…, schema=…, kind=…)` |
| See an artifact's fields | `TriageArtifact.describe()` (field tree with types, required/optional); `TriageArtifact.schema_path()` |

### PQC worklist Insight

`ctx.services().pqc.worklist(PqcFilter(...), chokepoints=(...))` is the one owner of
the former Traust sweep worklist. Selection and ordering are unchanged: one repository,
the representative registered ref ranked by default flag then registration time/ID,
caller chokepoint fragments first, crypto-CWE associations next, then the tail.
Cursors retain `<tier-index>|<repository-url>`. Global inventory includes repositories
with no registered commit; explicit empty ref scope stays empty rather than widening.
Product and explicit ref scopes intersect.

`ViewName.PQC_WORKLIST` builds an ephemeral `PqcWorklist` through that service. Its
packaged view schema retains scope, entries, full liveness, scan provenance and nullable
currency. Use at most one `ViewFilter.product_ids` value, optional `repository_ref_ids`
(`None`: all, `()`: none), and `pqc_chokepoints` (nonblank caller URL fragments).
Historical/time-window, team/category, single-repository and unrelated filters are
refused, and other views cannot silently ignore the new worklist parameters. The
existing REST registry accepts repeated `product_id`, `repository_ref_id` and
`chokepoint` query parameters with the same constraints.
`WorklistPriorityPolicy` owns the unchanged tier decision separately from data reads.
Liveness is batched through `PortfolioService.liveness_in(selected_repository_ids)`, so a
one-ref scope does not enumerate or read observations for unrelated inventory. The ID-scoped
and paginated liveness doors share the same recorded-observation policy.

Publishing renders structured Markdown/HTML without storing rows or object bytes,
scanning, checking out repositories or ingesting dependencies. Unknown scan currency
stays null in the model and renders as `—`, not stale/false or a readiness claim.
Availability is the existing liveness service's recorded evidence, not an access grant;
this migration does not change when its routing statuses are produced.
Chokepoints remain per-run adopter inputs; no persistence/configuration home is invented.

### PQC source scanner

`providers.pqc.PqcScanTool` runs the configured `pqc-scan` binary over a supplied checkout.
Register it with `Context.register_pqc_scanner(binary, rules, adapter_version=..., scan_commit=...)`;
the binary and merged rules pack remain caller-owned inputs, not files vendored into core.
The deployment's `ProcessRunner` must allow `pqc-scan`; its timeout and environment policy apply.

**Placement exception:** consumer-adoption plan 15, decision 4 / row 52 explicitly approves
this provider in core, with engine orchestration. This overrides the consuming-package-only
security-tool rule in the [legacy provider recipe, item 8](.agents/skills/traust-core-patterns/provider.md)
(Qodo checklist 6208), as recorded in PR #373. Rule-pack content and readiness policy retain
their existing owners; this is not a second engine scanner.

The provider checks the binary's adjacent `.sha256` record, stamps the binary/rules, parses
required coverage and raw findings, and retains CBOM bytes. Missing/malformed output and nonzero
exits fail rather than becoming clean scans. Changed binary/rules during a run invalidate its result.
These are raw facts, not readiness verdicts.

Scanner hits require a nonempty checkout-relative source file and a positive integer line when
one is supplied. Readiness also requires an executable, checksum-valid binary.

| Scanner output | Default budget |
|---|---|
| Report JSON | 16 MiB |
| Optional CBOM | 16 MiB |
| Findings | 50,000 |
| Combined process stdout/stderr | 1 MiB |

Outputs exceeding a budget fail explicitly, not as clean scans. Capped process capture is
file-backed and monitored while running, with bounded reads into memory; temporary disk usage
can overshoot between checks. `PqcScanError.result` retains bounded internal diagnostics, but
its public message and ordinary process logs do not include raw scanner output.

Rule discovery recursively includes regular `.yml` and `.yaml` files, excluding file symlinks.
Counts accept the scanner's YAML mapping or sequence forms through Context's shared decoder.
The fingerprint binds sorted relative paths and file-content hashes. This replaces the old
root-only stamp format: previously cached stamps refresh once; historical records are not rewritten.

`PqcService.prescan` remains the owner of post-processing, recorded facts and same-pack reuse;
its crypto census requires an ingested manifest SBOM. Engine schedules work but does not own a
second scanner implementation.
`PqcService.scan_states` compares source facts against adapter version, rules digest, scanner
commit and binary digest. Scanner replacement or rule changes invalidate source currency.
SBOM-only currency depends on the adapter/mapping pack, not scanner-only metadata.
Zero-file or unmeasured source coverage cannot assert a verified zero-hit or automatically
produce not-applicable readiness, regardless of rule count; recorded facts remain available.

### PQC effort writes

`PqcService.check` and new `record` admissions select the installed
`pqc-readiness#/$defs/canonical_write` contract: sizes are canonical or null,
and `blocked_external` is an independent optional boolean. Both clock items and
remediations carry that flag through service results; absence stays unknown.
`contracts.validate` and `validate_json` accept schema-name JSON Pointer fragments
for these existing opt-in profiles.

Historical artifact parsing and stored effort labels remain unchanged. An exact
stored report replays its existing assessment; a different report with deprecated
effort is refused before publication. Readiness buckets and scores remain the
producer's supplied policy results, not an inference from effort size.
First recording, replay and reads use the same persisted timestamp projection.

### Threat-model mitigation writes

New `AssessmentService.record` threat-model runs validate the serialized bytes
against `threat-model#/$defs/canonical_write` before recording or publication,
including documents already published by reference. Historical parsing and an
exact stored run's replay retain their original bytes and identity.
Replay matches original provenance through the repository's native timestamp
comparison, including SQLite millisecond storage; a distinct stored time still
starts a new run and must satisfy canonical admission.

Mitigation size may be null; external blocking is an independent optional
boolean. Quick wins recognize the registry's canonical small sizes and approved
historical aliases without changing risk, status or class-closure eligibility.
Unknown size is not a quick win. Reported blocking stays separate in JSON and
the optional display column; absent blocking is not invented as false.

### Authored report effort and roadmap writes

New report-schema assessment runs validate finding effort/blocking and roadmap
effort/priority/blocking against the existing canonical collection subnodes
before recording or publication. This applies to every registered report role,
including already-published references and alternate document wrappers.
Unrelated severity-override constraints are not activated by this rollout.

Effort may be null; blocking remains independent and optional. Roadmap priority
must be explicitly authored in its registered domain, without guessed mappings
from severity, deadlines or legacy prose. Historical full-schema reads and exact
stored-run replay keep their raw values, native timestamp identity and bytes.




### Triage verdict and finding-kind writes

`FindingDecisions.record` validates new triage bytes against
`triage#/$defs/canonical_write` before writing an assessment, artifact, kind or
decision. A verified defense-in-depth gap uses `verdict: true_positive` and
`kind: weakness`, with rule 13 and no severity; the decision validity is
`confirmed`, not a new triage verdict. Omitted kind preserves the existing
finding kind. An undetermined or manual-test outcome remains review-only,
including when its kind is known.

For unbound triage with optional signing, kind changes commit with triage and
artifact admission, so an interrupted import can resume by verdict. When signing
is required, the batch commits only after the repository's new root is signed.
Replay cannot overwrite a later judgment.

Summary and rendering keep weaknesses separate from actionable vulnerabilities.
Broken weakness citations retain the re-vote requirement. Historical
`verdict: hardening` artifacts remain readable, and exact baseline-scoped replay
retains stored bytes and IDs without reapplying an old kind over later judgment.
Prepublishing a legacy artifact does not authorize a new deprecated write.

### Native triage REST records

`GET /v1/assessments/{assessment_id}/triage-input` returns the existing
`TriageInput`, including native finding and occurrence bindings. Each item's `stated` lists, in row order,
the `advisory_backed` marker and `dependency` block (with any `gap`) of every report or scan row
bound to it, by the identity recording used; `stated` is null when no readable row binds, so an
absent gap is unknown.
`POST /v1/assessments/{assessment_id}/triage-records` accepts strict
`{"run_order_id": "<owned order UUID>", "lease_generation": 1, "payload": "<original UTF-8 JSON text>", "provenance": {...}}` and calls
`FindingDecisions.record_triage`. Its `TriageRecordResult` always includes the
recorded assessment/artifact UUIDs, even when every finding queues review and
`decisions` is empty. The in-process `record` decision-list projection remains
available over the same recording implementation.

The server resolves citation files from the assessment's recorded repository
and exact commit through its existing forge provider (`gh`/`glab` and deployment
credentials). Requests cannot select a server checkout path or another repository.
Local and forge views share citation matching; unreadable, unauthorized or
truncated source trees fail rather than being treated as absent evidence.
Source bytes, canonical admission, replay, kind persistence and decision policy
remain with the existing owner.

Authentication alone does not authorize recording. The service requires the
caller's own active repository-scoped order lease, an explicitly authorized
server asset for triage, and provenance bound to that order. New assessments
retain their native `run_order_id`; replay cannot adopt another or an unbound run.

The recording server checks **its own** `ledger:` configuration before serving
decision-producing recording capabilities. A triage asset requires
`ledger.required: true`, `key_path` and `public_key_path` for a working cosign
pair. The leased writer checks again: each decision, its event, the batch
signature, review items and assessment metadata commit together. A refused
record leaves no published database state; unreferenced content-addressed bytes
may remain after a late failure. A review-only triage creates no layer.

Order-bound validation, remediation (the `remediate_finding` alias on the
triage allowlist), verification, cloud-audit judgments and fuzz confirmations
require ledger events but do not themselves mandate signed roots. An enabled
pack asset can additionally require signing in deployment preflight. Unjudged
assessment intake, read-only servers and standalone decisions do not inherit
the triage signing requirement.

### Registry reader review candidate

`contracts.normalize_enum(name, value)` reads replacement metadata from the
installed pinned contracts data through this module's existing resource loader.
The Python placement and affected-contract review remain pending; this callable
candidate does not activate ledger reads or writers.

```python
from traust_core.v1 import contracts

view = contracts.normalize_enum("source_type", "interactive")
for pair in view.pairs:
    print(pair.enum, pair.value)
```

Unlike the existing filename-stem APIs `enum_values("source-type")` and
`enum("source-type")`, the normalizer accepts the registry document's exact
`name`, such as `source_type`, matching the Go SDK. There is no separator,
case or Unicode folding. Unknown enum names raise `ConfigError`; unknown values
in a known enum retain their exact spelling, because readers are not validators.

The frozen `EnumNormalization` contains ordered `EnumValue` pairs and a
`dropped` flag. Declared rename/merge/split replacements retain their order.
Retired keys still resolve when absent from current values; a one-way drop keeps
the original pair with `dropped=True`. Results cannot poison the cached registry.
The currently pinned data declares no deprecations, so values read unchanged;
legacy effort strings are never inferred to be sizes. Free-text mapping and
cross-field policy remain outside this API.

Neutral acceptance cases are authored in contracts' test fixtures and retained
as test-only copies in Core and SDK, not packaged runtime definitions. They
exercise replacements without choosing production vocabulary or requiring a
sibling checkout. No dependency pin or historical payload changes are made.

## Two kinds of code

| Kind | Answers | Lives in |
|---|---|---|
| **Core** | *what* the data means and *how* it is stored, read and run: models, repositories, services, policies | this repo, by role: `models/<section>.py`, `repositories/traust/<section>/<table>.py` (+ `traust_ops/`, `traust_ledger/`), `services/<subject>.py` (`services/findings/` is a package) |
| **Pack policy** | *when / which*: routing rules, cadences, lanes, skills, CLIs | traust (`traust_pack_security`), not this repo |

Everything here is `v1` API, reshaped in place until it is frozen. Each contract table has one repository; beyond `add`/`get`/`update` its methods are the questions asked of that table. Tests mirror `src`: `tests/v1/<role>/test_<subject>.py`.

## Rules

- Services never open connections, build paths, start processes or read env vars; they receive what they need through their constructor.
- `Context` at entry points only.
- Data is parsed into a model once, at the edge. No bare `dict` across a function boundary.
- SQLAlchemy Core only: no ORM mapped classes. Models never know about the database; the shared repository base gives only `add`/`get`/`update`.
- Unknown or unmeasured values are `None`, never `0`.
- Every table repository has behaviour tests on SQLite and Postgres; stores and providers have contract tests.
- traust-core is the hub: other traust repos depend on it, not the reverse. The only code dependency is traust-ledger's pure functions (Merkle, signing, verifying), imported only by `services/ledger.py`; traust-contracts is pinned data. HTTP only in providers (outbound) and the HTTP adapter (inbound).

## Domain services

Services own their domain's use cases and declare the section unit of work they need;
`SqlTraustUnitOfWork` satisfies those protocols on one connection.

| Domain | Service | Unit of work (tables) |
|---|---|---|
| Portfolio: what we protect | `services.portfolio` · `PortfolioService`, `PortfolioSync` (forge org listings and single repositories into the inventory; `import_owners` mirrors the one declared ownership source; `owner_hints` are OWNERS / contributor handles, never stored), `RepoStateQuery` | `InventoryUnitOfWork` (product, release, component, repository, repository_ref, team, ownership) |
| Onboarding: bring a project under the platform | `services.onboarding` · `OnboardingService` (`plan` dry run with gaps, `onboard` registers product, repositories, branches, teams and plans the baseline orders) | none: composes `PortfolioService`, `PortfolioSync`, `OpsService` |
| Exposure: known vulns reaching us | `services.exposure` · `ExposureService` (`refresh_feed` snapshots a feed, `refresh_feeds` every registered one (a failed feed keeps its last snapshot and reports `last_error`); an incremental feed (`providers.feeds.PagedJsonFeed`, Red Hat CVEs) builds on its last snapshot; staleness is the latest `feed_snapshot`; `exploit_signals` reads EPSS and KEV per advisory from the latest snapshots; `exploit_context` joins them onto the CVE-bearing items of an artifact's `findings` / `candidates` list, with the repository's product reach and owning teams (through `PortfolioService`); `source_document` returns a registered feed source's document for one identifier (`providers.feeds.FeedSource`: NVD, Red Hat CSAF and VEX documents, Scorecard; one over the source's `max_document_bytes`, default 32 MiB, is refused after reading one byte past it), whose declared probes are `ProviderCatalog` readiness (`feed-source:*`); `find_advisory` fetches an advisory through `providers.osv` and keeps its identity, aliases and packages, ranges stay on the `AdvisoryRecord`; `ingest_sbom` reads CycloneDX / SPDX JSON (`models.sbom_formats`) into a commit's manifest SBOM; `dependencies(ref_id)` reads it back as package + version rows (`NoManifestSbomError` when none was ingested); `ingest_image_sbom` / `image_dependencies(digest)` do the same for an image's SBOM on its append-only `image` row (`NoImageSbomError`); `affected` is the blast radius through base images and internal libraries; `impact` answers for the whole tracked fleet (each attached branch line's latest commit — default, release-imported or user-attached, `PortfolioService.tracked_refs`; `PortfolioSync.attach_branch` / `POST /v1/repositories/{id}/branches` attaches a line, the Snyk-style "scan this branch"): rows for the refs whose SBOM uses the advisory's ecosystems (affected, fixed, not using, unresolved manifest, undetermined when a version can't be ordered), counts for the proven rest and every gap (stale line, no SBOM, coverage unknown), never silently missing, with `complete`, `fixable` and `as_of`; a repository group's `suggested_products` names what the product-definitions registry's repo-url tier says ships an unmapped repository, as a read-only hint (a slug match never suggests); `investigate` plans each repository of the answer with a gap or evidence due (a scan — `repo_state` then `manifest_sbom` — when one is due, else `impact_evidence` when evidence is due, else nothing, saying why) and queues the orders in one `impact_investigate` `run_batch` a poll can watch — an order's work walks every tracked line of its repository; `prepare` / `record` are the impact-analysis skill doors: one commit's evidence and classification (`ImpactEvidence.classification`); `record` takes the caller's order lease — `run_order_id`, `worker`, `lease_generation` — and a lost lease refuses the record, with the `providers.analysis` pipeline (`PIPELINE`, cheapest first: govulncheck, source scans) over a checkout the caller passes; `resolve_symbols` returns the functions the advisory's fix touched (OSV-published, else mined from fix commits through `SourceProvider.commit`); `consumes_fix` says whether a commit's SBOMs carry a fix released elsewhere; `scanner_matches` reads scanner outputs through those readers, and `adjudicate` files one commit's matches by the CVSS plan's D8 table from the same per-ref answer as `impact` (a finding at the published score unless a recorded impact analysis eliminates it; a filed match whose row would eliminate it carries `dependency.gap: undetermined`, and a match with no row carries no classification;an `unanalysed` advisory is never eliminated; `read_only` looks advisories up without keeping them and writes nothing; severity is never set)), then an `impact` assessment and, for an affected commit, its dependency finding) | `TraustUnitOfWork` (package, sbom, dependency, image, advisory, advisory_package, feed_snapshot + findings) |
| Assessment: what we looked at | `services.assessment` · `AssessmentService` | `AssessmentsUnitOfWork` (assessment, artifact, occurrence, location) |
| Findings: what's wrong and every decision on it | `services.findings` · `FindingService` + `intake`, `decisions`, `review`, `precedents`, `cvss` (which source's CVSS a finding shows); `FindingViewQuery` shares rich views/history; `IdentityPolicy`, `RatingPolicy` | `TraustUnitOfWork` (finding, cwe, finding_cwe, finding_label, finding_external_ref, decision, decision_approver, decision_divergence, review_item); `Disposition.fold` interprets historical classifiers and explicit evidence strength |
| Attestation: human sign-off | `services.attestation` · `AttestationService` | `FindingsUnitOfWork` — a human answer is a `decision` that resolves a `review_item` |
| Identity: who is acting | `services.identity` · `IdentityService`; `models.identity` (`Principal`, `Role`) | none: principals come from `providers.identity` (OIDC, local user, directory) |
| Operations: orders, leases, spend | `services.operations` · `OpsService` (`submit` stores a person's order as planned — the engine's admission (pack menu, approval holds, budget) is the one path that queues it; a door-only asset (`remediate_finding`) is refused there and queued only by `POST /v1/remediations`; `start` never takes over an order awaiting approval), `SpendService`, `SpendViews` (`ctx.spend_views.usage_summary(source, window, group_by)`: a source's usage per day, skill and model at list prices, unrecorded; it never opens the record store, and `SpendService.usage_summary` is the same answer); `FeedQuery` (the ops feed: orders that stopped or finished, new assessments and recorded releases after a `(timestamp, id)` cursor, oldest first; composes `OpsService`, `AssessmentService` and `PortfolioService`, whose `recorded_release` gives the router a release's repositories and change) | `OpsUnitOfWork` (run_batch, run_order, spend_event, feed_snapshot, assessment_input; composed `OrderQueryReader` for history) |
| Ledger: proof of decisions | `services.ledger` · `LedgerService`: an append grows the layer's tree from its stored frontier (O(log n), never rereads events); `decide` / `restate` sign their append, `record` seals once per triage; `verify` / `checkpoint` recompute from events; `audit` verifies every layer, for the scheduled `ledger_audit` asset | `LedgerUnitOfWork` (layers, events) |
| PQC, code facts, compliance, detection quality | `services.pqc`, `services.code_facts`, `services.compliance`, `services.detection_quality` | `AssessmentsUnitOfWork` — content is read from the assessment's artifacts, never tables |
| Validation: supplied machine reports | `services.validation` · `ValidationService.record`, `evidence` | `TraustUnitOfWork` — source/baseline assessments, artifacts, findings decisions and evidence external refs; no live execution |
| Remediation | `services.remediation` | `TraustUnitOfWork` — assessments + decisions + external refs + artifacts |

Insight (dashboards) has no repository: views read services and render.

`AssessmentService.latest_recorded(repository_id, kind)` returns the newest completed or
degraded assessment across the repository's refs, normalizing historical kind aliases.
`GET /v1/repositories/{repository_id}/assessments/latest?kind=<AssessmentKind>` exposes the
same typed `Assessment` (`get_latest_recorded_assessment` / SDK `GetLatestRecordedAssessment`).
The kind is required; an unknown repository or no recorded match returns 404, and reads
require the usual authenticated caller. Pending, failed and unknown statuses are excluded.
The scoped assessment query returns at most one row, ordered by `occurred_at`, `created_at`
and `id` descending; consumers need not fetch or walk assessment history.

Direct human judgements use `services.findings.decisions.decide(RecordDecision(...), principal)`.
Authenticate with `services.identity.authenticate(Credential(token=...))`; the service requires a
verified human, derives the actor from that principal and supplies the clock time when omitted.
`RecordDecision` requires `finding_id`, a meaningful rationale and at least one selected validity
or resolution, or the pending challenged vector it countersigns; it carries no severity level
(D16). Evidence grade, source channel, repository refs, artifact and judgement
time are optional. New writes accept only canonical contract enums, including
`SourceChannel.INTERACTIVE` for a local direct statement.

Retries of the same normalized judged values return the original decision ID, even when the
rationale, source channel or transport time changes. Historical reads normalize deprecated
classifiers without rewriting stored decisions, ledger events or Merkle bytes. Only explicit
E0–E3 grades establish evidence strength (E0 is strongest); actor and source provenance do not.
Weaker or ungraded claims cannot override stronger proof. Verified-human risk acceptance is a
governance closure, not proof of a fix: it can close an earlier technical disposition without
changing its validity or inventing an evidence grade. An administrator's correction uses
`restate(Restatement(...), principal)`, retaining authority, ticket, rationale and independent
approver gates; a retried correction is authorized before deduplication. A restatement changes a
severity only through the calculator: `challenged_cvss_vector` or `clear_severity` (D16).

`services.findings.list(FindingFilter(...), PageRequest(...))` pages the same folded
state as `get` and `baseline`, including locations, CWE identifiers and taxonomy labels.
Unrated or unreported findings have `effective_severity=None`; only a reported or human
rating supplies a severity. `review_surfaces(repository_id, as_of=None)` merges the latest
audit with later scans and keeps a surface open until its findings are affirmatively closed.
Closing one review item does not bypass the finding's evidence-strength or independent-review gates.

Every `FindingView`, including REST detail and repository/batch listings, carries
`first_reported_at` and `last_reported_at`: the earliest and latest reporting
assessments' `occurred_at`, not row creation or decision times. Both are `None` when
no assessment has reported the finding. An `as_of` listing uses only reports at or
before its cutoff and omits findings not yet reported, reusing the fold's loaded facts
without another query.

`FindingService.get_by_fingerprint(repository_id, fingerprint, fingerprint_algo=None)` resolves
opaque fingerprints exactly, without trimming, recomputing identity or matching titles.
`GET /v1/repositories/{repository_id}/findings/by-fingerprint` exposes the same `FindingView`
through `get_finding_by_fingerprint` / SDK `GetFindingByFingerprint`. The identity query reads
at most two matching rows and refuses ambiguous algorithms with 409. Supplying the algorithm
uses the complete existing identity key; omitting it can examine more entries within the
repository's index scope. Hydrating the selected view retains the normal per-finding
history and context reads, rather than bounding all related records to two.

`summary` and `timeline` retain unknown open findings in the registered `unrated`
bucket of `open_by_severity` (including JSON output), while their individual effective
severity stays `None`. The timeline's `risk_index` is `None` when any open finding has
neither a CVSS score nor a severity; fleet trends propagate that absence. Known ratings
retain their existing score/band-midpoint arithmetic.

Executive-summary credential rows and SLA escalations retain `severity=None` and
sort after known severities. Rollup totals include `open.unrated`; Markdown shows
an unrated column when needed and `-` for an individual absent severity.
CVSS-floor SLAs still apply to unrated findings: overdue counts and resolved-time
medians use the registered `unrated` aggregate key without assigning a severity.

`assessment.record` accepts canonical `AssessmentKind` values, publishes a document
when provenance names none, and records container/RPM report findings in the same
transaction. Replaying the same document, commit, kind and occurrence time returns the
original assessment, including historical spelling reads; a later occurrence is a new run.
`record_audit` uses the same record owner and atomically adds the cloud-config judgments.
Explicit report `kind` passes through `FindingCandidate` and intake to a new finding;
omission stays unknown. Intake does not infer validity or evidence strength from kind,
and a later observation does not overwrite an existing finding's classification.
Within one batch, duplicate fingerprints share their agreed explicit kind regardless of
input order. Conflicting explicit kinds fail preflight before insertion; this does not
change the no-overwrite policy for findings already present before the batch.

New audit reports omit `validation_status` when no validity answer is authored.
Any explicit reported value is checked against the canonical validity registry from
serialized bytes, after the exact historical-run replay lookup and before publication.
Correction context is not a validity answer; neither omission nor kind supplies proof.
Historical schemas, stored bytes and exact-run replay retain their existing behavior.

Provenance lead dates and elapsed SLA durations use UTC instants, including across
non-UTC database sessions and daylight-saving transitions. Stored timestamps and
the existing `RatingPolicy.sla_due` deadline policy are unchanged.

`services.insight.SarifExport.document(views, repository_url)` projects these views to SARIF;
the registered `sarif` Insight view (`insight.build(ViewName.SARIF, ViewFilter(repository_id=…,
as_of=…, categories=…))`, `GET /v1/insights/sarif?repository_id=…`) applies it to one
repository's baseline and refuses a product or team scope.
Unknown severity uses level `none`, a null `traust/severity` and no `security-severity`;
it is never turned into an informational rating. False positives and accepted risks are
suppressions, and resolved findings are `absent`.

### Impact record admission

`ctx.services().exposure.record(ref_id, document, provenance)` validates the retained
payload and requires its classification to agree with the existing evidence rubric,
including schema-declared L4 evidence. The assessment, artifact metadata, finding and
occurrence share one database transaction; intake refusal leaves no partial assessment.
An exact replay returns the original identifiers without inventing a validity decision.

### Countersign and review

`services.attestation.request(finding_id, decision_id, reason)` opens one pending item per finding,
reason and proposed decision (including null); repeating the request returns that same item.
A linked decision must concern that finding; different proposals never substitute for each other.
After closure, a new request can ask a second reviewer. `services.attestation.pending(...)`
and `services.findings.review.cases(...)` return `Page[ReviewItemCase]`, honoring finding,
reason, status and the returned keyset cursor. The separate `review.queue(...)` retains
the folded-state queue used for repository/kind filtering.
Each rich case holds the canonical `review_item`, `finding: FindingView`, normalized
decision `history`, external references and Core-selected `evidence_artifact_ids`.
`services.findings.artifacts.metadata(id)` reads artifact metadata and `.payload(id)`
returns digest-verified bytes, including non-schema validation-recording companions.
Typed `.get(id)` remains for schema documents; `validation.evidence(id)` verifies
retained validation report context. Voided validation retains its report and companion
without manufacturing a decision.
`FindingViewQuery` batch-loads context once per page, shared with finding get/list/baseline
reads; callers must not rebuild cards with per-item
get/history calls. Review `get` and `for_finding` still return `ReviewItem` rows; `for_finding`
includes historical closed items. Historical `confirmed` review status reads as canonical
`accepted`, without rewriting the stored row.

`attest(review_item_id, principal, AttestationDecision.CONFIRM|REJECT, RecordDecision(...))`
requires a verified human for either outcome, including administrators. Both outcomes record the
reviewer's explicit judgement and rationale; rejection never invents an opposite verdict or
silently discards the answer. The decision, its ledger event and the matching review closure share
one transaction. An exact reviewed-answer replay returns the original item; another author,
judgement, rationale or outcome conflicts without leaving an orphan decision.
Reusing an already-recorded normalized judgement also requires its original rationale: decision
identity deliberately excludes rationale, so review cannot silently replace that retained text.

`services.findings.review.resolve(review_item_id, statement, principal, status=...)` owns that
atomic operation. `needs_review(finding_id)` includes outstanding requests and an E0 refutation
awaiting a second independent human.
Machine false positives outside the auto-accept tier require analyst review; auto-accepts retain
the existing salted audit valve. An E0-confirmed finding remains open after one later E0 human
refutation and closes only after a distinct later E0 human concurs. A repeated signer is not a
second independent judgement, and omitted evidence grade stays null.

`review.countersign` in `traust.yaml` sets the auto-accept bar and the audit sample rate as a
`default` and per product and repository UUID. `ReviewPolicy.terms` resolves each condition. A
product's value is its own, else `default`, else the shipped rules (two concurring votes, no
dissent, clean citations, confidence 8, a low or informational claim, one in ten audited); the
strictest among the products shipping a repository is its floor (`default`, else shipped, for a
repository in no product). The repository's own value only tightens the floor: a looser one never
takes effect, and preflight reports it, as it does a policy UUID that names no registered product
or repository. Triage recording resolves the terms before it writes, stamps `auto_accept_tier`
and queues the audit item under them, so a policy change applies to new decisions only.
`validation_refutation.auto_accept` (shipped false; strictest is false) does the same for a
validation run's refutation: validation recording resolves the terms before it writes and, when
it is on, stamps `auto_accept_tier` on the false positive and leaves it to the audit sample
instead of an analyst review. Only a `false_positive` takes the tier (the decision DDL), and
validation records no other refutation.

Human `decide` and `restate` verify and lock the existing ledger layer before a new judgement.
Corruption returns the integrity conflict without changing decisions, reviews, events or proof
metadata. This admission is linear in layer history; the existing frontier append remains
logarithmic. `perf/queries/test_ledger.py` measures the complete countersign path on both typical
and 10k-event layers, separately from the append-only benchmark. Attestations use the existing
decision event (`append_decision`), not a parallel `append_attestation` event.

### Querying orders

`POST /v1/orders/query` (`query_orders`) calls `OpsService.query(OrderQueryRequest)` and
returns `OrderQueryPage`: `items` contain the native `order`, nullable `repository_url`,
and an opaque per-item `cursor`; `next` is null at the end. Resume after any consumed
item, not necessarily the final item fetched. Page sizes may change from 1 to 1000;
changing filters or ordering requires a new query without a cursor (otherwise 422).

Filters compose: `states`, `repository_id`, `repository_ids`, `run_batch_id`, `asset`,
`ids` (null means unrestricted, an empty array means no matches), and `exclude_ids`.
Each `ids`, `exclude_ids`, or `repository_ids` selector is limited to 500 entries;
oversized selectors are rejected, not truncated. `states` is bounded by its vocabulary.
`q` matches a literal, case-insensitive substring of the displayed repository reference
(URL, else repository UUID, else order UUID), asset, or verbatim state before paging.
`sort_by` accepts `created_at`, `started_at`, `finished_at`, `asset`, `state`,
`repository`, `reason`, `id`, or `ids`; `sort_order` is `asc` or `desc` (default
`created_at` descending). Nulls always follow present values, text uses bytewise
ordering, and ties use the order UUID in the requested direction. `sort_by=ids`
requires distinct `ids` and follows their supplied sequence, independent of direction.
`OrderReads` is a cross-domain composite query, like `RepoStateQuery` and `CensusReads`,
not a second operations table repository. The ops unit of work exposes its narrow
`OrderQueryReader` capability without depending on the concrete SQL composer.
Nullable sorts may read the non-null and null segments separately; combined
materialization is bounded to `limit + 1`. Common created/started history pages use
the corresponding contract-owned indexes; arbitrary sorts and substring searches
can still inspect a larger matching population.

Cursors enumerate current data, not a transactional snapshot. Lifecycle changes
can move rows under mutable sorts; prefer immutable creation-time or ID ordering
for historical walks and refresh to incorporate changes to filters or live values.
Existing indexed `GET /v1/orders` filters and its cursor contract remain unchanged.

### Operational classifiers

`models.operations` exports the contract-backed `SessionTask` and `SessionResult`, plus
`SessionRecord` for runner-computed file digests. `OpsService.record_session(order_id,
worker, session, lease_generation=…)` appends immutable evidence bearing that same generation;
identical evidence is idempotent and changed evidence for the same executor session conflicts.
`ops.manifest` returns session entries when present and preserves the empty-manifest response.
`BelowRangeService.record` accepts an explicit optional `run_order_id` independently of legacy
provenance IDs; newly created ordered reviews link to it, manual reviews remain unattributed,
and reused documents preserve their original attribution.

`models.operations.OrderState`, `OrderReason`, `WorkLane` and `RescanEventSource`
load their values from the pinned contracts registry. `OpsService.submit`, `plan`
and `schedule` validate new routing classifiers; completion and withholding validate
reason codes before changing an order or publishing its run manifest.
An asset such as `dashboards` is not a lane: unrouted work leaves `lane=None`.
Existing lane, event-source and reason text remains readable without relabelling
historical rows. Current machine codes keep their existing spelling; diagnostic
prose is emitted in structured logs rather than stored as a new reason code.

`DegradedKey` owns common gap causes and ledger counters. `Context.services()`
also permits identifiers from its current feed registry, the insight view model and the below-range coverage-gap reasons;
registering a feed after service construction is respected without fetching it.
Completion rejects unknown keys and invalid counts before changing a lease or
publishing a manifest. Source/view counts are not collapsed into generic causes.
Historical unknown keys remain readable and survive progress updates; original
artifact bytes remain unchanged.


### Scanner precedent inputs

`AssessmentService.record_scan(ref_id, raw, format, provenance)` owns scanner source
metadata: its assessment records the kind, parsed scanner name/version and actual run
time. `FindingCandidate` has no `origin`; parsers and report projections accept no
parallel origin argument. Origin rollups use the finding's first assessment's
assessor, even when another scanner later reports the same finding. Raw report
origin fields and their historical schemas/SDK representations are unchanged.

`AssessmentService.record_scan` preserves an unambiguous SARIF enclosing function or method
in `CodeSpan.symbol` and the stored `location.symbol`. Inline logical locations, run-level
indices and parent references are supported; fully qualified names take precedence. Missing
or ambiguous functions remain unknown. `FindingDecisions.prepare` attaches prior adjudications
matching that symbol, the vendor-normalized file path and a shared CWE.

Intake reconciles duplicate location claims across the batch before inserting them. A single
supplied symbol is retained; conflicting symbols roll back the intake. Retries preserve the
original append-only locations, and later assessments can supply additional metadata.

Bound SARIF artifact `hashes["sha-256"]` claims travel through `CodeSpan.hashes` into append-only
`LocationHash` rows, read through `repositories.traust.findings.location_hash`. The run's unique
repository/revision binding must match the assessed ref. `file-bytes-sha256/v1` means exact whole-file
bytes claimed by the scanner, not independently read source. Ambiguous references, invalid digests
and conflicting duplicate claims fail atomically; retries never enrich historical locations.

Precedents still require the symbol, vendor-normalized path and shared CWE. `PrecedentReason.basis`
is `hash_backed` only for equal compatible claims bound to the selected verdict's judged commit.
Missing usable claims or unknown verdict binding preserve `symbol_only` context with an explicit
`unavailable_reason`; incompatible or unequal comparable claims reject the pair. This evidence
basis is separate from human/machine strength. Candidate locations are paged by `(symbol, id)` and
anchors are read in bulk, so historical unanchored verdicts remain eligible without per-row I/O.

Scanner candidate batches are revalidated at intake, including copied models and nested
locations, before finding writes. Scanner assessment creation and intake share one unit of
work, so a malformed batch or later persistence failure leaves no partial assessment.
Replay uses an indexed native-timestamp lookup and returns the stored record; SQLite keeps
the existing millisecond contract and PostgreSQL its native precision. No verdict or evidence
grade is inferred from a scanner report.

## Not built yet

| Item | Where |
|---|---|
| First real providers (git, forges; paginated and indexed feeds such as rh-cve and VEX) | packages / `providers.feeds` |

## Versioning

`traust_core.v1` is the platform API, reshaped in place until it is frozen. There are no releases: consumers pin a git commit SHA (`[tool.uv.sources] traust-core = { git = "…", rev = "<sha>" }`), the same way core pins traust-contracts.

## Development

```bash
make setup              # uv sync + git hooks (lint on commit, conventional subject, lint + testmon-selected tests on push; FULL=1 for the complete suite)
make lint-fix
make test               # unit tests
make coverage           # + coverage (coverage-html for htmlcov/)

make db-up              # shared traust-postgres container (same as contracts and ledger)
make test-integration   # Postgres tests (marked `integration`)
make test-repositories  # repository layer on SQLite and Postgres
make db-down
```

## Adoption parity APIs

| Capability | Core owner |
|---|---|
| Aliased advisory context | `ExposureService.find_advisory` / preparation preserve each alias package's ecosystem, ranges, fixes and source provenance; sweep exposes nullable `fix_available`. |
| CVE replay | `DetectionQualityService.cve_replay`, `cve_replay_oracle`, `cve_replay_candidates`, `cve_replay_trends`; typed results in `models.cve_replay`. |
| Spend declarations | `SpendService.record(SpendEvent(...))` retains `repository_label`, `loc`, `batch`, `note` and optional canonical `repository_id`. |
| Repository availability | `PortfolioService.record_forge_facts`, `record_liveness`, `liveness`, `liveness_in`, `liveness_reference`; `Liveness` / `RepoLiveness` in `models.inventory`. |
| Reviewed claim corrections | `FindingService.request_claim_correction`, `correct_claim`, `claim`; `services.findings.claims` and `models.finding_claims`. |
| Configuration cap | `ConfigMatrix.enumerate(ToolRequest(..., params={"max_triples": n}))` accepts nonnegative integers, retains judged defaults first and reports truncation as a coverage gap. |

CVE replay reads the original bound audit report, not later context. Monitor queries finish
before any snapshot/watermark is recorded; failed or malformed sources advance nothing.
Presence adjudication requires a verified human principal and evidence. Unknown presence
never enters missed-finding trends, and a confirmed miss is not benchmark admission.

Claim requests retain digest-checked proposal bytes and queue review. Acceptance requires
the restate role, ticket, meaningful rationale and configured independent approvers.
It rejects stale bases, changed original occurrence sets and fingerprint collisions.
Title/fingerprint and the accepted claim projection change; original occurrences, reported
severity and disposition do not. `claim(finding_id, as_of=...)` supports historical reads.
Ledger proof and the finding/review projections share one transaction.

Spend identity resolves only a registered exact URL/UUID or the associated order; ambiguous
labels remain supplied text, with cost retained and canonical identity unknown. Ordered
events store no independent repository ID: every rollup derives it from the order, including
an unknown order repository. Only order-less declarations store canonical repository identity.
Declared/measured token double counting is unchanged.

Availability is `active`, `archived`, `moved`, `missing`, `disabled` or `unknown`.
Credential/network failures remain unknown, not missing or reachable. Unqueried repositories
have no invented observation time and are absent from stored snapshots; unchanged status
keeps its original `status_since`. Availability is separate from successful commit observations.

Imported artifact publication serializes each kind and admits a new row only when database
statement time advances beyond its latest publication. Clock ties retry within a bounded
window; a frozen/backward clock raises `RepositoryError` without changing history.
SQLite's millisecond resolution limits same-kind publication throughput.
`latest_imported` returns the retained document and prior ID; `publish_successor` rejects
stale priors and older-digest reverts. No publication-revision column or historical backfill
is used. New schema changes are bootstrap-only: existing databases are not upgraded by
conditional scripts or automatic reconciliation.

`ArtifactPublisher.stage` validates and uploads immutable bytes before write/lease locks;
`publish_staged` publishes their metadata within the caller's atomic transaction.
`ArtifactDocument.from_document` captures the serialized snapshot, not its caller's mutable
mapping. Native scanner assessments retain `finding-intake` label/fingerprint bindings so
claim review never guesses an original label from a replacement report.
