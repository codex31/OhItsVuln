from __future__ import annotations
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse


@dataclass
class RunContext:
    """Shared execution context for all modules in one run.

    Contract: a RunContext is READ-ONLY for modules while the engine is
    executing them (sequentially or in a worker pool). Modules must not
    mutate ``target``, ``options`` or any attribute; write-once state a
    module needs across its own findings belongs in its own dataclass
    attribute, not the context. The engine may read the context freely.
    """

    target: str
    options: dict[str, Any] = field(default_factory=dict)

    @property
    def host(self) -> str:
        return urlparse(self.target).hostname or self.target
