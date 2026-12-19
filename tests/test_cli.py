from __future__ import annotations

import argparse
import unittest
from unittest.mock import Mock, patch

from jambo import cli
from jambo.config import Config
from jambo.models import AuthorizationDecision, Decision
from jambo.modules import build_registry
from jambo.scope import ScopeSet


class CliTests(unittest.TestCase):
    def test_dry_run_uses_module_impact(self) -> None:
        config = Config.default()
        auth = Mock()
        auth.authorize.return_value = AuthorizationDecision(
            decision=Decision.ALLOW, reason="allowed", mode=config.mode
        )
        components = {
            "config": config,
            "registry": build_registry(),
            "scope": ScopeSet(["example.com"]),
            "auth": auth,
        }
        args = argparse.Namespace(
            target="example.com",
            modules=["recon.tls.config"],
            operator="operator",
            engagement="",
            evidence="",
            approval="",
            auto_scope=False,
            ports="",
            dry_run=True,
        )

        with patch.object(cli, "build_components", return_value=components):
            with patch.object(cli, "_print"):
                cli.cmd_run(args)

        request = auth.authorize.call_args.args[0]
        self.assertEqual(request.impact, "sensitive")


if __name__ == "__main__":
    unittest.main()
