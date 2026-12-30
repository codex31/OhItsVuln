from __future__ import annotations

import json

from ohitsvuln.core.engine import RunResult


def to_json(result: RunResult) -> str:
    return json.dumps(
        {
            "target": result.target,
            "duration_ms": result.duration_ms,
            "errors": result.errors,
            "findings": [f.to_dict() for f in result.findings],
        },
        indent=2,
    )
