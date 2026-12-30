from __future__ import annotations

from ohitsvuln.core.engine import RunResult

_ACRONYMS = {"dns", "tls", "tcp", "http", "url", "xml", "ssl", "ip"}


def module_label(module_name: str) -> str:
    """Turn `recon.http_headers` into `HTTP Headers Recon`."""
    stage, _, rest = module_name.partition(".")
    parts = rest.split("_") if rest else module_name.split("_")
    words = [p.upper() if p in _ACRONYMS else p.title() for p in parts]
    if stage and stage not in parts:
        words.append(stage.title())
    return " ".join(words)


def to_simple(result: RunResult) -> str:
    """One human line per module: `Paths Recon: admin -> 403, login -> 403`."""
    grouped: dict[str, list[str]] = {}
    for finding in result.findings:
        grouped.setdefault(finding.module, []).append(finding.title)
    lines = [f"Target: {result.target}"]
    for module, titles in grouped.items():
        lines.append(f"{module_label(module)}: {', '.join(titles)}")
    if result.errors:
        lines.append(f"Errors: {len(result.errors)}")
    return "\n".join(lines) + "\n"
