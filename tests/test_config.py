from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from jambo.config import Config, ConfigError
from jambo.models import ExecutionMode

EXAMPLE = Path(__file__).resolve().parent.parent / "configs" / "jambo.example.yaml"


class ConfigTests(unittest.TestCase):
    def test_defaults_are_valid(self) -> None:
        config = Config.default()
        config.validate()
        self.assertEqual(config.mode, ExecutionMode.SUPERVISED)
        self.assertEqual(config.get("version"), 2)

    def test_example_file_loads(self) -> None:
        config = Config.load(EXAMPLE)
        self.assertEqual(config.mode, ExecutionMode.SUPERVISED)
        self.assertEqual(config.get("audit.hash_chain"), True)
        self.assertIn("recon.dns", config.get("policy.allowed_operations"))

    def test_invalid_mode_is_rejected(self) -> None:
        config = Config.default()
        with self.assertRaises(ConfigError):
            config.set("execution.mode", "wild-west")

    def test_bad_rate_is_rejected(self) -> None:
        config = Config.default()
        with self.assertRaises(ConfigError):
            config.set("execution.rate_per_second", -1)

    def test_environment_override(self) -> None:
        os.environ["JAMBO_MODE"] = "manual"
        try:
            config = Config.load(EXAMPLE)
            self.assertEqual(config.mode, ExecutionMode.MANUAL)
        finally:
            os.environ.pop("JAMBO_MODE", None)

    def test_set_and_save_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "nested" / "jambo.yaml"
            config = Config.default()
            config.set("scope.include", ["example.com"])
            config.save(target)
            reloaded = Config.load(target)
            self.assertEqual(reloaded.get("scope.include"), ["example.com"])


if __name__ == "__main__":
    unittest.main()
