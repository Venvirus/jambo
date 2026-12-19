"""Built-in module library. Every module is read-only by design."""

from __future__ import annotations

from ..models import ModuleSpec
from ..registry import ModuleRegistry

__all__ = ["build_registry"]


def build_registry() -> ModuleRegistry:
    """Construct a registry with all built-in modules registered once."""
    from .defensive import events, host, integrity
    from .offensive import dns, domain, ports, tls

    registry = ModuleRegistry()
    for module in (dns, domain, tls, ports, host, integrity, events):
        registry.register(ModuleSpec(**module.SPEC, runner=module.run))
    return registry
