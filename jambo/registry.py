"""Validated module registry with searchable metadata."""

from __future__ import annotations

from typing import Callable, Iterable

from .models import ModuleSpec


class RegistryError(ValueError):
    """Raised for duplicate or invalid module registrations."""


class ModuleRegistry:
    def __init__(self) -> None:
        self._modules: dict[str, ModuleSpec] = {}

    def register(self, spec: ModuleSpec) -> ModuleSpec:
        spec.validate()
        if spec.key in self._modules:
            raise RegistryError(f"Duplicate module key: {spec.key}")
        self._modules[spec.key] = spec
        return spec

    def module(
        self,
        key: str,
        *,
        name: str,
        side: str,
        category: str,
        operation: str,
        description: str,
        passive: bool = True,
        risk: str = "Low",
        tags: Iterable[str] = (),
    ) -> Callable[[Callable], Callable]:
        """Decorator form of :meth:`register`."""

        def decorate(runner: Callable) -> Callable:
            self.register(
                ModuleSpec(
                    key=key,
                    name=name,
                    side=side,
                    category=category,
                    operation=operation,
                    description=description,
                    runner=runner,
                    passive=passive,
                    risk=risk,
                    tags=tuple(tags),
                )
            )
            return runner

        return decorate

    def get(self, key: str) -> ModuleSpec | None:
        return self._modules.get(str(key).strip().lower())

    def require(self, key: str) -> ModuleSpec:
        spec = self.get(key)
        if spec is None:
            raise RegistryError(f"Unknown module: {key}")
        return spec

    def all(self) -> list[ModuleSpec]:
        return sorted(self._modules.values(), key=lambda item: item.key)

    def keys(self) -> list[str]:
        return [item.key for item in self.all()]

    def filter(
        self,
        *,
        side: str = "",
        category: str = "",
        passive: bool | None = None,
        tag: str = "",
        text: str = "",
    ) -> list[ModuleSpec]:
        results = self.all()
        if side:
            results = [item for item in results if item.side == side.lower()]
        if category:
            results = [
                item for item in results
                if category.lower() in item.category.lower()
            ]
        if passive is not None:
            results = [item for item in results if item.passive is passive]
        if tag:
            results = [item for item in results if tag.lower() in item.tags]
        if text:
            needle = text.strip().casefold()
            results = [
                item for item in results
                if needle in " ".join(
                    [item.key, item.name, item.description, item.category, *item.tags]
                ).casefold()
            ]
        return results

    def resolve(self, spec: str) -> list[str]:
        """Expand 'all', 'recon', 'defensive', a preset-style word or a key."""
        request = spec.strip().lower()
        if request in {"all", "*", "everything"}:
            return self.keys()
        groups = {
            "recon": [item.key for item in self.filter(side="offensive")],
            "offensive": [item.key for item in self.filter(side="offensive")],
            "defensive": [item.key for item in self.filter(side="defensive")],
            "passive": [item.key for item in self.filter(passive=True)],
            "active": [item.key for item in self.filter(passive=False)],
        }
        if request in groups:
            return groups[request]
        if self.get(request):
            return [request]
        keys: list[str] = []
        unknown: list[str] = []
        for token in request.replace(",", " ").split():
            if self.get(token):
                keys.append(token)
            elif token in groups:
                keys.extend(groups[token])
            else:
                unknown.append(token)
        if unknown:
            raise RegistryError("Unknown module selector(s): " + ", ".join(unknown))
        return list(dict.fromkeys(keys))

    def validate_all(self) -> None:
        for spec in self.all():
            spec.validate()

    def describe(self) -> list[dict]:
        return [item.to_dict() for item in self.all()]
