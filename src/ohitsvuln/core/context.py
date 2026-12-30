from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ohitsvuln.core.scope import Scope


@dataclass
class RunContext:
    target: str
    scope: Scope = field(default_factory=Scope)
    options: dict[str, Any] = field(default_factory=dict)

    def authorize(self, target: str | None = None) -> str:
        return self.scope.authorize(target or self.target)
