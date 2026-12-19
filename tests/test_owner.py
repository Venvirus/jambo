from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from jambo.config import Config
from jambo.owner import EmergencyStop, OwnerAuthority


class OwnerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.config = Config.default()
        self.config.set("execution.stop_file", str(Path(self.tmp.name) / "STOP"))

    def test_owner_identity_is_case_insensitive(self) -> None:
        authority = OwnerAuthority(self.config)
        self.assertTrue(authority.is_owner("OWNER"))
        self.assertFalse(authority.is_owner("analyst"))

    def test_automation_toggle(self) -> None:
        authority = OwnerAuthority(self.config)
        self.assertTrue(authority.enabled)
        authority.set_enabled(False)
        self.assertFalse(authority.enabled)
        authority.set_enabled(True)
        self.assertTrue(authority.enabled)

    def test_emergency_stop_round_trip(self) -> None:
        authority = OwnerAuthority(self.config)
        self.assertFalse(authority.stop_engaged)
        path = authority.engage_stop("maintenance")
        self.assertTrue(path.is_file())
        self.assertTrue(authority.stop_engaged)
        self.assertEqual(authority.stop.detail().get("reason"), "maintenance")
        self.assertTrue(authority.clear_stop())
        self.assertFalse(authority.stop_engaged)
        self.assertFalse(authority.clear_stop())

    def test_module_permissions(self) -> None:
        self.config.set("policy.module_permissions", {
            "test.disabled": False,
            "test.limited": ["recon.dns"],
            "test.rule": {"enabled": True, "operations": ["recon.tls"]},
        })
        authority = OwnerAuthority(self.config)
        self.assertFalse(authority.module_permission("test.disabled", "recon.dns")[0])
        self.assertTrue(authority.module_permission("test.limited", "recon.dns")[0])
        self.assertFalse(authority.module_permission("test.limited", "recon.tls")[0])
        self.assertFalse(authority.module_permission("test.rule", "recon.dns")[0])
        self.assertTrue(authority.module_permission("test.rule", "recon.tls")[0])
        self.assertTrue(authority.module_permission("test.other", "recon.dns")[0])

    def test_authority_never_bypasses_scope_text(self) -> None:
        summary = OwnerAuthority(self.config).summary()
        self.assertIn("automation=enabled", summary)
        self.assertIn("stop=clear", summary)

    def test_emergency_stop_standalone(self) -> None:
        stop = EmergencyStop(Path(self.tmp.name) / "nested" / "FLAG")
        self.assertFalse(stop.is_engaged())
        stop.engage("test")
        self.assertTrue(stop.is_engaged())
        self.assertEqual(stop.detail()["reason"], "test")
        stop.clear()
        self.assertFalse(stop.is_engaged())


if __name__ == "__main__":
    unittest.main()
