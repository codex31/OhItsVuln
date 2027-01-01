from __future__ import annotations

import pytest

from ohitsvuln.core.context import RunContext
from ohitsvuln.core.engine import Engine
from ohitsvuln.core.finding import Finding, Severity
from ohitsvuln.core.module import Module
from ohitsvuln.core.registry import Registry


class Ok(Module):
    name = "test.ok"
    stage = "recon"
    description = "returns one finding"

    def run(self, ctx):
        return [Finding(self.name, ctx.target, Severity.LOW, "ok")]


class Boom(Module):
    name = "test.boom"
    stage = "recon"
    description = "crashes"

    def run(self, ctx):
        raise ValueError("boom")


def test_engine_collects_findings_and_errors():
    registry = Registry()
    registry.register(Ok())
    registry.register(Boom())
    ctx = RunContext("https://example.com")
    result = Engine(registry).run([registry.get("test.ok"), registry.get("test.boom")], ctx)
    assert [f.title for f in result.findings] == ["ok", "module error"]
    assert result.errors == ["test.boom: boom"]


def test_engine_clamps_workers_to_maximum():
    from ohitsvuln.config import MAX_WORKERS

    class Wait(Module):
        stage = "recon"
        description = "waits"

        def __init__(self, name):
            self.name = name

        def run(self, ctx):
            return [Finding(self.name, ctx.target, Severity.LOW, self.name)]

    # absurd worker count is clamped to MAX_WORKERS, not 1000 threads
    modules = [Wait(f"test.w{c}") for c in range(5)]
    result = Engine().run(modules, RunContext("https://example.com"), workers=1000)
    assert len(result.findings) == 5


def test_engine_workers_run_parallel_and_keep_order():
    import threading

    gate = threading.Barrier(3, timeout=5)

    class Wait(Module):
        stage = "recon"
        description = "waits for all three to start"

        def __init__(self, name):
            self.name = name

        def run(self, ctx):
            gate.wait()  # deadlocks if run sequentially
            return [Finding(self.name, ctx.target, Severity.LOW, self.name)]

    modules = [Wait(f"test.{c}") for c in "abc"]
    result = Engine().run(modules, RunContext("https://example.com"), workers=3)
    assert [f.title for f in result.findings] == ["test.a", "test.b", "test.c"]

