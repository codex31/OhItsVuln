"""Environment configuration loaded from `.env` (no external dependency)."""

from __future__ import annotations

import os
from pathlib import Path

DEFAULT_WORKERS = 3
MAX_WORKERS = 64


def load_dotenv(path: str | Path = ".env") -> None:
    """Copy KEY=VALUE pairs from `.env` into os.environ without overriding."""
    file = Path(path)
    if not file.is_file():
        return
    for raw in file.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key:
            os.environ.setdefault(key, value)


def default_workers() -> int:
    """Workers from OHITSVULN_WORKERS / .env, falling back to 3."""
    try:
        value = int(os.environ.get("OHITSVULN_WORKERS", DEFAULT_WORKERS))
    except ValueError:
        return DEFAULT_WORKERS
    return value if value > 0 else DEFAULT_WORKERS


def clamp_workers(workers: int) -> int:
    """Bound worker count to a sane maximum so a scan cannot exhaust the host."""
    return max(1, min(workers, MAX_WORKERS))
