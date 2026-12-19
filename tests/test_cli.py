from __future__ import annotations

import argparse
import io
import unittest
from contextlib import redirect_stdout
from unittest.mock import Mock, patch

from jambo import cli
from jambo.config import Config
from jambo.models import AuthorizationDecision, Decision
from jambo.modules import build_registry
from jambo.scope import ScopeSet


class CliTests(unittest.TestCase):
    def test_terminal_header_shows_brand_and_section(self) -> None:
        output = io.StringIO()
        with redirect_stdout(output):
            cli._header("Module registry")

        self.assertIn("G-JAMBO", output.getvalue())
        self.assertIn("MODULE REGISTRY", output.getvalue())

    def test_terminal_color_requires_interactive_output(self) -> None:
        stream = Mock()
        stream.isatty.return_value = False

        self.assertEqual(cli._paint("G-JAMBO", "1;36", stream), "G-JAMBO")

    def test_terminal_color_respects_no_color(self) -> None:
        stream = Mock()
        stream.isatty.return_value = True
        with patch.dict("os.environ", {"NO_COLOR": "1"}, clear=True):
            self.assertEqual(cli._paint("G-JAMBO", "1;36", stream), "G-JAMBO")

    def test_json_only_output_has_no_terminal_branding(self) -> None:
        config = Config.default()
        components = {
            "config": config,
            "registry": build_registry(),
            "scope": ScopeSet(["example.com"]),
            "auth": Mock(),
            "audit": Mock(),
        }
        args = argparse.Namespace(
            target="example.com",
            modules=["recon.dns.records"],
            operator="operator",
            engagement="",
            evidence="",
            approval="",
            auto_scope=False,
            ports="",
            dry_run=False,
            json_only=True,
            json=False,
            no_report=True,
            report_format=None,
        )
        engine = Mock()
        reporter = Mock()
        reporter.to_json.return_value = '{"report": true}'
        output = io.StringIO()

        with patch.object(cli, "build_components", return_value=components):
            with patch.object(cli, "ExecutionEngine", return_value=engine):
                with patch.object(cli, "Reporter", return_value=reporter):
                    with redirect_stdout(output):
                        cli.cmd_run(args)

        self.assertEqual(output.getvalue(), '{"report": true}\n')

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
            json_only=False,
        )

        with patch.object(cli, "build_components", return_value=components):
            with patch.object(cli, "_print"):
                cli.cmd_run(args)

        request = auth.authorize.call_args.args[0]
        self.assertEqual(request.impact, "sensitive")


if __name__ == "__main__":
    unittest.main()
