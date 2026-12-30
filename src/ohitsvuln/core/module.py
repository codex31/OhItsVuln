from __future__ import annotations

from typing import ClassVar

from ohitsvuln.core.context import RunContext
from ohitsvuln.core.finding import Finding


class Module:
    """Base contract for every module.

    Subclasses set `name`, `stage`, `description` and implement `run`.
    """

    name: ClassVar[str] = ""
    stage: ClassVar[str] = ""
    description: ClassVar[str] = ""
    options: ClassVar[dict[str, str]] = {}

    def run(self, ctx: RunContext) -> list[Finding]:  # pragma: no cover - contract
        raise NotImplementedError
