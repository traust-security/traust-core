"""`traust-server`: serve the REST API, mint a local token for it, or run the
store's db-contract upgrades. Imports nothing from FastAPI until it serves."""

from __future__ import annotations

import argparse
import logging
import os
import signal
import socket
import sys
import threading
from pathlib import Path

from traust_core.v1.context import Config, Context, StoreState
from traust_core.v1.context.serve import hand_config, hand_role, handed_config, handed_role
from traust_core.v1.data_migrations import DataMigration, DataMigrationError
from traust_core.v1.errors import ConfigError, RepositoryError, ValidationError
from traust_core.v1.models.operations import WorkerId
from traust_core.v1.repositories.contract import SqlTraustUnitOfWork
from traust_core.v1.rest.roles import Role
from traust_core.v1.services.reports import ReportWorker
from traust_core.v1.services.retention import ORPHAN_GRACE

_REST_EXTRA = {"fastapi", "starlette", "uvicorn"}
_UNTRUSTED = "this config does not trust its local issuer: set identity.trust_local: true"
# The rate card spend is priced from, beside traust.yaml (contracts `model-registry`).
_RATE_CARD = "model-registry.yaml"
_WORKER_FACTORY = "traust_core.v1.rest.server:_worker_app"

log = logging.getLogger(__name__)


def main(argv: list[str] | None = None) -> None:
    parser = _parser()
    args = parser.parse_args(argv)
    if args.command == "sweep":
        if not args.orphans and (args.apply or args.bind):
            parser.error("--apply and --bind belong to --orphans")
        if args.orphans and args.full:
            parser.error("--full belongs to the retention pass, not --orphans")
    config = Config.from_file(args.config) if args.config else Config()
    if args.command == "token":
        print(_token(config, args.identity, machine=args.machine))
        return
    if args.command == "sweep":
        if args.orphans:
            _sweep_orphans(config, apply=args.apply, bind=args.bind)
        else:
            _sweep(config, full=args.full)
        return
    if args.command == "db":
        raise SystemExit(_db_upgrade(Context(config), args))
    if args.role == Role.REPORTS:
        raise SystemExit(_report_worker(config, args.config))
    try:
        import uvicorn
    except ModuleNotFoundError as e:
        if (e.name or "").split(".")[0] not in _REST_EXTRA:
            raise
        raise SystemExit(
            "traust-server needs the REST extra: pip install 'traust-core[rest]'"
        ) from e

    if args.workers > 1:
        # uvicorn spawns fresh processes and can only take an import string for them:
        # the config path is handed over, never the object
        if args.config is not None:
            hand_config(args.config)
        hand_role(args.role)
        uvicorn.run(
            _WORKER_FACTORY,
            host=args.host,
            port=args.port,
            workers=args.workers,
            factory=True,
            log_config=None,
        )
        return
    uvicorn.run(
        _app(config, args.config, Role(args.role)),
        host=args.host,
        port=args.port,
        log_config=None,
    )


def _app(config: Config, config_path: Path | None, role: Role = Role.ALL):
    """The app fully wired: feeds registered, the rate card loaded when the deployment
    ships one beside its config."""
    context = Context(config)
    context.configure_logging()
    context.register_feeds()
    if (rate_card := _rate_card(config_path)) is not None:
        context.register_model_catalog(rate_card)
        log.info("model registry (rate card) loaded from %s", rate_card)
    else:
        log.warning(
            "no %s beside %s: usage settles as spend-unpriced, never as a priced spend_event",
            _RATE_CARD,
            config_path,
        )
    from traust_core.v1.rest.app import create_app

    log.info("serving role %s", role, extra={"operation": "server.role", "outcome": role})
    return create_app(context, role)


def _report_context(config: Config, config_path: Path | None) -> Context:
    """The reports role's context, wired like the API's: feeds registered, the rate card
    when the deployment ships one — a freshness report names its feed sources."""
    context = Context(config)
    context.configure_logging()
    context.register_feeds()
    if (rate_card := _rate_card(config_path)) is not None:
        context.register_model_catalog(rate_card)
    return context


def _report_worker(config: Config, config_path: Path | None) -> int:
    context = _report_context(config, config_path)
    services = context.services()
    worker = ReportWorker(
        services.ops, services.reports, WorkerId(f"reports-{socket.gethostname()}-{os.getpid()}")
    )
    stop = threading.Event()
    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, lambda *_: stop.set())
    log.info("serving role reports", extra={"operation": "server.role", "outcome": "reports"})
    worker.run(stop)
    return 0


def _worker_app():
    """The importable factory a multi-worker uvicorn spawns in each process: the config
    re-read from the path the parent handed it. One worker per process is what the
    CPU-bound insight reads need - a fold in one process no longer taxes every other
    request (measured: 7 concurrent dashboard reads, 29.4s p50 single-process, 14.2s at
    four workers)."""
    path = handed_config()
    return _app(Config.from_file(path) if path else Config(), path, Role(handed_role() or "all"))


def _sweep(config: Config, *, full: bool = False) -> None:
    """The one-shot retention pass: what traust.yaml's windows expire, now. Run it from the
    scheduler that owns the cadence; nothing in core sweeps on a timer. An exit status is the
    scheduler's signal: a kind that stopped on a store failure fails the command."""
    context = Context(config)
    context.configure_logging()
    retention = context.retention(context.unit_of_work(SqlTraustUnitOfWork))
    if retention is None:
        raise SystemExit("traust.yaml sets no retention.artifacts window: nothing to sweep")
    swept = retention.sweep(full=full)
    for pruned in swept.kinds:
        print(
            f"{pruned.kind}: deleted {pruned.deleted} document(s) older than {pruned.window}, "
            f"kept {pruned.retained} still referenced, {pruned.unreadable} unreadable"
            + ("" if pruned.complete else f", stopped on {pruned.stopped}")
        )
    if not swept.complete:
        raise SystemExit(1)


def _sweep_orphans(config: Config, *, apply: bool, bind: bool) -> None:
    """The one-shot orphan pass: staged artifact bytes no row names, past the grace period.
    It only counts them unless `apply`; `bind` first binds the store to this catalog. A refusal
    or a store failure fails the command with its reason, never a traceback."""
    context = Context(config)
    context.configure_logging()
    try:
        orphans = context.orphans(context.unit_of_work(SqlTraustUnitOfWork))
        if bind:
            print(f"the store is bound to catalog {orphans.bind()}")
        found = orphans.sweep(apply=apply)
    except (ConfigError, RepositoryError, ValidationError) as e:
        # a string SystemExit prints only its message; the cause stays for whoever catches it
        raise SystemExit(f"orphan sweep refused: {e}") from e
    print(
        f"listed {found.listed} artifact object(s): {found.orphaned} orphaned past "
        f"{ORPHAN_GRACE}, {found.deleted} deleted, {found.young} still inside it"
        + ("" if found.bound else "; the store is not bound to this catalog (--bind)")
        + ("" if found.complete else f", stopped on {found.stopped}")
    )
    if not found.complete:
        raise SystemExit(1)


def _rate_card(config_path: Path | None) -> Path | None:
    """The model registry beside the served traust.yaml, when the deployment ships one; the
    registry is a config-home file, not a traust.yaml key."""
    if config_path is None:
        return None
    path = config_path.parent / _RATE_CARD
    return path if path.is_file() else None


def _token(config: Config, identity: str, *, machine: bool) -> str:
    """A token from this server's local issuer, for development against a local server."""
    if config.identity is None or not config.identity.trust_local:
        raise SystemExit(_UNTRUSTED)
    return Context(config).local_issuer.mint(identity, machine=machine).token.get_secret_value()


def _db_upgrade(context: Context, args: argparse.Namespace) -> int:
    """Plan the store's db-contract upgrades and data-channel entries; ``--apply`` runs them,
    the operator's call.

    The command an operator (or deploy job) runs against a pinned store: names, hashes and
    declared destructive reasons first, application only when asked, destructive work only
    when acknowledged. A store from before the channel starts on it verified: the plan shows
    what it carries (stamped) and what the runner applies, in order. The data channel applies
    after the db contract's scripts. Exit 0: current, applied, or no local store yet. Exit 1:
    pending without ``--apply``, an empty configured database (its deployment provisions
    it), or a channel refusal.
    """
    try:
        if args.allow_destructive and not args.apply:
            print(
                "--allow-destructive acknowledges an apply: add --apply, or drop the flag",
                file=sys.stderr,
            )
            return 2
        status = context.store_status()
        if status.state is StoreState.EMPTY:
            if context.config.database.url is None:
                print("no store yet: it is created on first open (local) or by its deployment")
                return 0
            print(
                "the configured database is empty: its deployment provisions it, never this "
                "command (core README, Two setups, one API)"
            )
            return 1
        waiting = context.pending_data_migrations()
        if status.state is StoreState.PRE_CHANNEL:
            verified, remainder = context.channel_plan()
            if not args.apply:
                print("not on the channel yet: the store predates it.")
                print("bringing it on verifies what this database carries against the")
                print("shipped channel, stamps what verifies, and applies the rest:")
                print(
                    f"  stamped as applied (verified): "
                    f"{', '.join(upgrade.name for upgrade in verified) or 'nothing'}"
                )
                print("  applied by the runner, in order:")
                for upgrade in remainder:
                    mark = f"  [destructive: {upgrade.destructive}]" if upgrade.destructive else ""
                    print(f"    {upgrade.name}  sha256:{upgrade.sha256[:12]}{mark}")
                _print_data_plan(waiting)
                print("rerun with --apply to bring it on")
                if any(upgrade.destructive for upgrade in remainder):
                    print("(the destructive scripts apply only with --allow-destructive)")
                return 1
            applied = context.apply_db_upgrades(allow_destructive=args.allow_destructive)
            # by name, not by the plan's count: a concurrent open may have stamped them first
            carried = {upgrade.name for upgrade in verified}
            stamped = [upgrade for upgrade in applied if upgrade.name in carried]
            ran = [upgrade for upgrade in applied if upgrade.name not in carried]
            print(
                f"on the channel: {len(stamped)} script(s) stamped as applied (verified): "
                f"{', '.join(upgrade.name for upgrade in stamped) or 'nothing'}"
            )
            print(
                f"applied {len(ran)} upgrade(s): "
                f"{', '.join(upgrade.name for upgrade in ran) or 'nothing'}"
            )
        else:
            if not status.pending and not waiting:
                print("up to date")
                return 0
            if status.pending:
                print(f"{len(status.pending)} upgrade(s) pending:")
            for upgrade in status.pending:
                mark = f"  [destructive: {upgrade.destructive}]" if upgrade.destructive else ""
                print(f"  {upgrade.name}  sha256:{upgrade.sha256[:12]}{mark}")
            _print_data_plan(waiting)
            if not args.apply:
                print("pending upgrades - rerun with --apply to run them")
                return 1
            if status.pending:
                applied = context.apply_db_upgrades(allow_destructive=args.allow_destructive)
                names = ", ".join(upgrade.name for upgrade in applied) or "nothing"
                print(f"applied {len(applied)} upgrade(s): {names}")
        if waiting:
            entries = context.apply_data_migrations()
            names = ", ".join(entry.name for entry in entries) or "nothing"
            print(f"applied {len(entries)} data migration(s): {names}")
    except (ConfigError, DataMigrationError) as error:
        print(str(error), file=sys.stderr)
        return 1
    return 0


def _print_data_plan(waiting: list[DataMigration]) -> None:
    if waiting:
        print(f"{len(waiting)} data migration(s) pending, applied after the upgrades:")
    for entry in waiting:
        print(f"  {entry.name}  sha256:{entry.sha256[:12]}")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="traust-server", description=__doc__)
    parser.add_argument("--config", type=Path, help="traust-core config YAML (default: ~/.traust)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument(
        "--workers",
        type=int,
        default=1,
        help="server processes: CPU-bound insight reads serialize in one, so concurrent "
        "dashboards need more than one process to use the CPU budget",
    )
    parser.add_argument(
        "--role",
        choices=[r.value for r in Role],
        default=Role.ALL.value,
        help="serve one role: query (reads), command (writes), ops (run orders), reports (the "
        "report-building worker, no routes); all serves every route",
    )
    commands = parser.add_subparsers(dest="command")
    token = commands.add_parser("token", help="print a token from this server's local issuer")
    token.add_argument("identity", help="a person's email, or a runner's name with --machine")
    token.add_argument("--machine", action="store_true", help="a machine (runner) identity")
    sweep = commands.add_parser(
        "sweep", help="delete the artifact bytes traust.yaml's retention windows expire"
    )
    sweep.add_argument(
        "--full",
        action="store_true",
        help="walk each kind from its oldest expired row, ignoring where the last pass stopped",
    )
    sweep.add_argument(
        "--orphans",
        action="store_true",
        help="instead, count the staged artifact bytes no row names, past the grace period",
    )
    sweep.add_argument(
        "--apply", action="store_true", help="with --orphans, delete the bytes it counts"
    )
    sweep.add_argument(
        "--bind",
        action="store_true",
        help="with --orphans, first bind the store to this catalog (once, by the catalog that "
        "wrote it); --apply refuses an unbound store",
    )
    db = commands.add_parser("db", help="the store's db-contract channel")
    db_commands = db.add_subparsers(dest="db_command", required=True)
    upgrade = db_commands.add_parser(
        "upgrade", help="plan pending db-contract upgrades; --apply runs them"
    )
    upgrade.add_argument(
        "--apply", action="store_true", help="apply what the plan shows (default: plan only)"
    )
    upgrade.add_argument(
        "--allow-destructive",
        action="store_true",
        help="with --apply: acknowledge scripts that declare a destructive reason",
    )
    return parser
