"""Framework primitives."""

from ohitsvuln.core.context import RunContext
from ohitsvuln.core.engine import Engine
from ohitsvuln.core.finding import Finding, Severity
from ohitsvuln.core.module import Module
from ohitsvuln.core.registry import REGISTRY, Registry
from ohitsvuln.core.scope import Scope, ScopeViolation

__all__ = [
    "Engine",
    "Finding",
    "Module",
    "REGISTRY",
    "Registry",
    "RunContext",
    "Scope",
    "ScopeViolation",
    "Severity",
]
