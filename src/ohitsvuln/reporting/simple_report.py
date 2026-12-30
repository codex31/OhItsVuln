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
    """One human line per finding: `DNS Recon: resolved: 127.0.0.1`."""
    lines = [f"Target: {result.target}"]
    for finding in result.findings:
        lines.append(f"{module_label(finding.module)}: {finding.title}")
    if result.errors:
        lines.append(f"Errors: {len(result.errors)}")
    return "\n".join(lines) + "\n"
