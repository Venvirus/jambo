from __future__ import annotations

import unittest

from jambo.models import ModuleSpec
from jambo.modules import build_registry
from jambo.registry import ModuleRegistry, RegistryError


def noop(ctx):
    from jambo.models import ModuleResult

    return ModuleResult("No-op", "test.noop", ctx.host)


class RegistryTests(unittest.TestCase):
    def test_builtin_registry(self) -> None:
        registry = build_registry()
        keys = registry.keys()
        self.assertIn("recon.dns.records", keys)
        self.assertIn("defensive.host.config", keys)
        self.assertEqual(len(keys), len(set(keys)))
        registry.validate_all()

    def test_resolve_groups(self) -> None:
        registry = build_registry()
        self.assertEqual(set(registry.resolve("all")), set(registry.keys()))
        self.assertTrue(all(key.startswith("defensive.") for key in registry.resolve("defensive")))
        self.assertEqual(registry.resolve("recon.dns.records"), ["recon.dns.records"])

    def test_duplicate_rejected(self) -> None:
        registry = ModuleRegistry()
        spec = ModuleSpec(
            key="test.noop", name="No-op", side="offensive", category="Test",
            operation="recon.dns", description="", runner=noop,
        )
        registry.register(spec)
        with self.assertRaises(RegistryError):
            registry.register(spec)

    def test_invalid_metadata_rejected(self) -> None:
        registry = ModuleRegistry()
        spec = ModuleSpec(
            key="bad key!", name="Bad", side="unknown", category="Test",
            operation="", description="", runner=noop,
        )
        with self.assertRaises(ValueError):
            registry.register(spec)

    def test_filter_by_tag(self) -> None:
        self.assertTrue(build_registry().filter(tag="dns"))


if __name__ == "__main__":
    unittest.main()
