"""A test session leaves nothing of its own behind in the temp directory."""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

# The temp-dir names the child tests create: the contract databases (the session template;
# traust-observe- was the observation copies' old name), checkout workspaces, and
# tempfile's default name.
SUITE_PREFIXES = ("traust-contract-", "traust-observe-", "checkout-")
DEFAULT_NAME = re.compile(r"^tmp[a-z0-9_]{8}$")

# One test per source: each one leaked before its fix.
CHILD_TESTS = (
    "tests/v1/services/test_portfolio_observation.py"
    "::test_state_recomputes_findings_and_age_without_contacting_forge",
    "tests/v1/providers/test_mirror.py"
    "::test_a_second_checkout_of_a_moved_head_fetches_only_the_delta",
    "tests/v1/services/test_portfolio_disposition.py"
    "::test_onboarding_plans_nothing_for_a_dispositioned_repository",
)


def test_the_contract_databases_checkouts_and_homes_leave_no_temp_dirs(tmp_path: Path) -> None:
    """One test per source that leaked, not the whole suite (the providers' own checkout
    tests assert their leftovers). The child session gets its own TMPDIR, so other suites
    running at the same time can't show up as leftovers."""
    private = tmp_path / "tmpdir"
    private.mkdir()
    env = {
        name: value
        for name, value in os.environ.items()
        if not name.startswith(("PYTEST_", "COV_CORE_"))
    }
    env["TMPDIR"] = str(private)
    child = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *CHILD_TESTS],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=600,
    )
    assert child.returncode == 0, child.stdout + child.stderr
    assert f"{len(CHILD_TESTS)} passed" in child.stdout, child.stdout
    leftovers = sorted(
        p.name
        for p in private.iterdir()
        if p.name.startswith(SUITE_PREFIXES) or DEFAULT_NAME.match(p.name)
    )
    assert leftovers == []
