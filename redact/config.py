"""Runtime configuration: the HMAC salt and the allowlist."""
from __future__ import annotations

import os
import secrets
import sys
from pathlib import Path

ALLOWLIST = Path(__file__).resolve().parent.parent / "data" / "allowlist.txt"


def salt() -> bytes:
    """REDACTION_SALT keeps value fingerprints comparable across runs; without it, each run gets a random one."""
    value = os.environ.get("REDACTION_SALT", "")
    if value:
        if len(value) < 16:
            raise ValueError("REDACTION_SALT must be at least 16 characters")
        return value.encode()
    print("note: REDACTION_SALT not set; fingerprints will not match across runs", file=sys.stderr)
    return secrets.token_bytes(32)


def allowlist(path: Path = ALLOWLIST) -> tuple[str, ...]:
    if not path.exists():
        return ()
    return tuple(l.strip() for l in path.read_text().splitlines() if l.strip() and not l.startswith("#"))
