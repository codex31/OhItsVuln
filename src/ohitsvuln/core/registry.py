from __future__ import annotations

from ohitsvuln.core.module import Module


class Registry:
    def __init__(self) -> None:
        self._modules: dict[str, Module] = {}

    def register(self, module: Module) -> Module:
        if not module.name or module.name in self._modules:
            raise ValueError(f"invalid or duplicate module name: {module.name!r}")
        self._modules[module.name] = module
        return module

    def get(self, name: str) -> Module:
        return self._modules[name]

    def all(self) -> list[Module]:
        return sorted(self._modules.values(), key=lambda m: (m.stage, m.name))

    def names(self) -> list[str]:
        return sorted(self._modules)


REGISTRY = Registry()
