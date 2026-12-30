from __future__ import annotations

from ohitsvuln.core.engine import RunResult


def to_markdown(result: RunResult) -> str:
    lines = [f"# Report: {result.target}", "", "| Severity | Module | Title |", "| --- | --- | --- |"]
    for f in result.findings:
        lines.append(f"| {f.severity.value} | `{f.module}` | {f.title} |")
    return "\n".join(lines) + "\n"
