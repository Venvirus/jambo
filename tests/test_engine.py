from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from jambo.audit import AuditLog
from jambo.auth import ApprovalStore, AuthorizationEngine
from jambo.config import Config
from jambo.engine import ExecutionEngine, RunOptions
from jambo.models import Finding, ModuleResult, ModuleSpec
from jambo.registry import ModuleRegistry
from jambo.scope import ScopeSet


def sample_runner(ctx):
    return ModuleResult(
        module="Sample", key="test.sample", target=ctx.host, status="ok",
        output="checked", findings=[Finding(
            module="Sample", target=ctx.host, severity="Low",
            title="Sample finding", recommendation="Review sample output.",
        )],
    )


class EngineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        folder = Path(self.tmp.name)
        self.config = Config.default()
        self.config.set("execution.mode", "manual")
        self.config.set("audit.path", str(folder / "audit.jsonl"))
        self.config.set("policy.approval_store", str(folder / "approvals.json"))
        self.config.set("execution.stop_file", str(folder / "STOP"))
        self.config.set("scope.include", ["example.com"])
        self.audit = AuditLog(self.config.get("audit.path"))
        self.auth = AuthorizationEngine(
            self.config, self.audit, ApprovalStore(self.config.get("policy.approval_store"))
        )
        self.registry = ModuleRegistry()
        self.registry.register(ModuleSpec(
            key="test.sample", name="Sample", side="offensive", category="Test",
            operation="recon.dns", description="", runner=sample_runner,
        ))
        self.engine = ExecutionEngine(
            self.config, self.registry, ScopeSet.from_config(self.config),
            self.auth, self.audit,
        )

    def test_authorized_run_executes_module(self) -> None:
        summary = self.engine.run(RunOptions(
            target="example.com", keys=["test.sample"], evidence="confirmed"
        ))
        self.assertEqual(len(summary.results), 1)
        self.assertEqual(summary.results[0].status, "ok")
        self.assertEqual(summary.score, 3)
        self.assertEqual(summary.grade, "Low")

    def test_missing_confirmation_blocks_module(self) -> None:
        summary = self.engine.run(RunOptions(
            target="example.com", keys=["test.sample"]
        ))
        self.assertEqual(summary.results[0].status, "denied")
        self.assertIn("confirmation", summary.results[0].error)

    def test_out_of_scope_blocks_module(self) -> None:
        summary = self.engine.run(RunOptions(
            target="evil.test", keys=["test.sample"], evidence="confirmed"
        ))
        self.assertEqual(summary.results[0].status, "denied")

    def test_auto_scope_only_when_empty(self) -> None:
        self.config.set("scope.include", [])
        engine = ExecutionEngine(
            self.config, self.registry, ScopeSet.from_config(self.config),
            self.auth, self.audit,
        )
        summary = engine.run(RunOptions(
            target="example.com", keys=["test.sample"], evidence="confirmed",
            auto_scope=True,
        ))
        self.assertEqual(summary.results[0].status, "ok")

    def test_owner_can_disable_automation(self) -> None:
        self.config.set("execution.enabled", False)
        summary = self.engine.run(RunOptions(
            target="example.com", keys=["test.sample"], evidence="confirmed"
        ))
        self.assertEqual(len(summary.results), 1)
        self.assertEqual(summary.results[0].status, "denied")
        self.assertIn("disabled by owner", summary.results[0].error)
        self.assertIn(
            "execution.blocked", [item["event"] for item in self.audit.entries()]
        )

    def test_emergency_stop_blocks_run(self) -> None:
        from jambo.owner import OwnerAuthority
        OwnerAuthority(self.config).engage_stop("test stop")
        summary = self.engine.run(RunOptions(
            target="example.com", keys=["test.sample"], evidence="confirmed"
        ))
        self.assertEqual(summary.results[0].status, "denied")
        self.assertIn("Emergency stop", summary.results[0].error)

    def test_impact_is_forwarded_to_authorization(self) -> None:
        def intrusive(ctx):
            return sample_runner(ctx)
        self.registry.register(ModuleSpec(
            key="test.intrusive", name="Intrusive", side="offensive",
            category="Test", operation="recon.dns", description="",
            runner=intrusive, impact="prohibited",
        ))
        summary = self.engine.run(RunOptions(
            target="example.com", keys=["test.intrusive"], evidence="confirmed"
        ))
        self.assertEqual(summary.results[0].status, "denied")
        self.assertIn("Impact", summary.results[0].error)

    def test_unknown_module_raises(self) -> None:
        with self.assertRaises(Exception):
            self.engine.run(RunOptions(
                target="example.com", keys=["missing"], evidence="confirmed"
            ))

    def test_audit_records_run(self) -> None:
        self.engine.run(RunOptions(
            target="example.com", keys=["test.sample"], evidence="confirmed"
        ))
        events = [item["event"] for item in self.audit.entries()]
        self.assertIn("module.finished", events)
        self.assertIn("run.finished", events)


if __name__ == "__main__":
    unittest.main()
