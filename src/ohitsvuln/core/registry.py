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
        try:
            return self._modules[name]
        except KeyError:
            raise KeyError(f"unknown module: {name!r} (available: {', '.join(self.names())})") from None

    def all(self) -> list[Module]:
        return sorted(self._modules.values(), key=lambda m: (m.stage, m.name))

    def names(self) -> list[str]:
        return sorted(self._modules)


REGISTRY = Registry()
