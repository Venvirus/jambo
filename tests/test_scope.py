from __future__ import annotations

import unittest

from jambo.scope import ScopeSet, parse_entry


class ScopeTests(unittest.TestCase):
    def test_exact_domain_and_controlled_subdomain(self) -> None:
        scope = ScopeSet(["example.com"])
        self.assertTrue(scope.allows("example.com"))
        self.assertTrue(scope.allows("www.example.com"))
        self.assertFalse(scope.allows("notexample.com"))

    def test_subdomains_can_be_disabled(self) -> None:
        scope = ScopeSet(["example.com"], allow_subdomains=False)
        self.assertFalse(scope.allows("www.example.com"))

    def test_wildcard_does_not_include_apex(self) -> None:
        scope = ScopeSet(["*.example.com"])
        self.assertTrue(scope.allows("a.example.com"))
        self.assertFalse(scope.allows("example.com"))

    def test_exclusions_win(self) -> None:
        scope = ScopeSet(["example.com"], ["admin.example.com"])
        self.assertFalse(scope.allows("admin.example.com"))
        self.assertFalse(scope.allows("x.admin.example.com"))
        self.assertTrue(scope.allows("www.example.com"))

    def test_cidr_and_ip(self) -> None:
        scope = ScopeSet(["93.184.216.0/24", "8.8.8.8"])
        self.assertTrue(scope.allows("93.184.216.34"))
        self.assertTrue(scope.allows("8.8.8.8"))
        self.assertFalse(scope.allows("8.8.4.4"))

    def test_private_targets_blocked_by_default(self) -> None:
        scope = ScopeSet(["10.0.0.0/8"])
        allowed, reason = scope.check("10.1.2.3")
        self.assertFalse(allowed)
        self.assertIn("Private", reason)

    def test_private_targets_can_be_enabled(self) -> None:
        scope = ScopeSet(["10.0.0.0/8"], allow_private_targets=True)
        self.assertTrue(scope.allows("10.1.2.3"))

    def test_local_only_with_flag(self) -> None:
        scope = ScopeSet(["example.com"])
        self.assertFalse(scope.allows("local"))
        self.assertTrue(scope.allows("local", allow_local=True))

    def test_url_is_normalized(self) -> None:
        scope = ScopeSet(["example.com"])
        self.assertTrue(scope.allows("https://www.example.com/path?q=1"))

    def test_invalid_entry_rejected(self) -> None:
        with self.assertRaises(ValueError):
            parse_entry("")


if __name__ == "__main__":
    unittest.main()
