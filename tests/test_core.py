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

