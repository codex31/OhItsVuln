from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, replace

from ohitsvuln.config import MAX_WORKERS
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
    """Runs modules over a shared RunContext.

    Concurrency contract: with ``workers > 1`` every module receives the
    SAME RunContext instance concurrently, so modules must treat it as
    read-only (see ``RunContext``). Per-module state belongs on the module
    instance, not the context.
    """

    def __init__(self, registry: Registry | None = None) -> None:
        self.registry = registry or REGISTRY

    def _run_module(self, module: Module, ctx) -> tuple[list[Finding], list[str], int]:
        """Run one module against a per-module copy of the shared context.

        The options dict is copied per module so a module mutating its own
        copy cannot race with other workers; the rest of the context is
        read-only per the ``RunContext`` contract.
        """
        started = time.monotonic()
        ctx = replace(ctx, options=dict(ctx.options))
        try:
            findings, errors = module.run(ctx), []
        except Exception as exc:  # module crashes become findings
            message = f"{module.name}: {exc}"
            finding = Finding(
                module=module.name,
                target=ctx.target,
                severity=Severity.INFO,
                title="module error",
                evidence=message,
            )
            findings, errors = [finding], [message]
        return findings, errors, int((time.monotonic() - started) * 1000)

    def run(
        self,
        modules: list[Module],
        ctx,
        progress=None,
        workers: int = 1,
        log=None,
    ) -> RunResult:
        started = time.monotonic()
        result = RunResult(target=ctx.target)
        workers = max(1, min(workers, MAX_WORKERS))
        total = len(modules)
        outcomes: list[tuple[list[Finding], list[str], int] | None] = [None] * total

        def note(message: str) -> None:
            if log is not None:
                log(message)

        note(f"start: {total} modules, workers={workers}, target={ctx.target}")
        for module in modules:
            note(f"queue: {module.name}")

        def record(index: int, module: Module, done: int) -> None:
            if progress is not None:
                progress(done, total, module)
            findings, errors, elapsed = outcomes[index]
            status = f"{len(findings)} findings"
            if errors:
                status += f", {len(errors)} error"
            note(f"done: {module.name} ({status}, {elapsed}ms)")

        if workers <= 1 or total <= 1:
            for index, module in enumerate(modules):
                outcomes[index] = self._run_module(module, ctx)
                record(index, module, index + 1)
        else:
            with ThreadPoolExecutor(max_workers=workers) as pool:
                futures = {
                    pool.submit(self._run_module, module, ctx): (index, module)
                    for index, module in enumerate(modules)
                }
                done = 0
                for future in as_completed(futures):
                    index, module = futures[future]
                    outcomes[index] = future.result()
                    done += 1
                    record(index, module, done)

        # Findings stay in the caller's module order regardless of finish order.
        for outcome in outcomes:
            if outcome is None:
                continue
            findings, errors, _ = outcome
            result.findings.extend(findings)
            result.errors.extend(errors)
        result.duration_ms = int((time.monotonic() - started) * 1000)
        note(f"finish: {len(result.findings)} findings, {result.duration_ms}ms total")
        return result
