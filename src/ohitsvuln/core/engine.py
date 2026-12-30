from __future__ import annotations

import time
from dataclasses import dataclass, field

from ohitsvuln.core.finding import Finding, Severity
from ohitsvuln.core.module import Module
from ohitsvuln.core.registry import REGISTRY, Registry


@dataclass
class RunResult:
    target: str
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    duration_ms: int = 0


class Engine:
    def __init__(self, registry: Registry | None = None) -> None:
        self.registry = registry or REGISTRY

    def run(self, modules: list[Module], ctx) -> RunResult:
        started = time.monotonic()
        result = RunResult(target=ctx.target)
        for module in modules:
            try:
                result.findings.extend(module.run(ctx))
            except Exception as exc:  # module crashes become findings
                message = f"{module.name}: {exc}"
                result.errors.append(message)
                result.findings.append(
                    Finding(
                        module=module.name,
                        target=ctx.target,
                        severity=Severity.INFO,
                        title="module error",
                        evidence=message,
                    )
                )
        result.duration_ms = int((time.monotonic() - started) * 1000)
        return result
