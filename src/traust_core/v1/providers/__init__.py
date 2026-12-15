"""How core reaches outside the process: tools, forges, feeds, the ledger, identity."""

from __future__ import annotations

import re

# a hostile checkout steers tool stderr and manifest text: C0/escape bytes never reach a
# recorded note, a row or a log line — they read as one space, never as glued text or as a
# terminal escape the console might honour
CONTROL_BYTES = re.compile(r"[\x00-\x1f\x7f]")
