from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from jambo.audit import AuditLog
from jambo.auth import ApprovalStore, AuthorizationEngine
from jambo.config import Config
from jambo.models import AuthorizationRequest, Decision, ExecutionMode
from jambo.scope import ScopeSet


def checker(scope: ScopeSet):
    return lambda target, local: scope.check(target, allow_local=local)


class AuthTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        folder = Path(self.tmp.name)
        self.config = Config.default()
        self.config.set("audit.path", str(folder / "audit.jsonl"))
        self.config.set("policy.approval_store", str(folder / "approvals.json"))
        self.audit = AuditLog(self.config.get("audit.path"))
        self.store = ApprovalStore(self.config.get("policy.approval_store"))
        self.auth = AuthorizationEngine(self.config, self.audit, self.store)
        self.scope = ScopeSet(["example.com"])

    def test_supervised_routine_is_automatic(self) -> None:
        request = AuthorizationRequest("example.com", "recon.dns", "test.dns")
        decision = self.auth.authorize(request, checker(self.scope))
        self.assertEqual(decision.decision, Decision.ALLOW)
        self.assertIn("Routine", decision.reason)

    def test_supervised_sensitive_requires_approval(self) -> None:
        request = AuthorizationRequest(
            "example.com", "recon.tls", "test.tls", impact="sensitive"
        )
        decision = self.auth.authorize(request, checker(self.scope))
        self.assertEqual(decision.decision, Decision.REQUIRE_APPROVAL)

    def test_prohibited_impact_is_always_denied(self) -> None:
        request = AuthorizationRequest(
            "example.com", "recon.dns", "test.dns", impact="prohibited",
            evidence="confirmed",
        )
        self.assertEqual(
            self.auth.authorize(request, checker(self.scope)).decision,
            Decision.DENY,
        )

    def test_intrusive_requires_controlled_environment(self) -> None:
        approval = self.store.create(
            approver="owner", operations=["recon.dns"], scope=["example.com"],
            engagement="", hours=24, evidence="lab-snapshot",
        )
        request = AuthorizationRequest(
            "example.com", "recon.dns", "test.dns", approval_id=approval.id,
            evidence="lab-snapshot", impact="intrusive",
        )
        self.assertEqual(
            self.auth.authorize(request, checker(self.scope)).decision,
            Decision.DENY,
        )
        self.config.set("policy.controlled_environment", True)
        self.assertEqual(
            self.auth.authorize(request, checker(self.scope)).decision,
            Decision.ALLOW,
        )

    def test_module_permission_can_disable_a_module(self) -> None:
        self.config.set("policy.module_permissions", {"test.dns": False})
        request = AuthorizationRequest("example.com", "recon.dns", "test.dns")
        decision = self.auth.authorize(request, checker(self.scope))
        self.assertEqual(decision.decision, Decision.DENY)
        self.assertIn("owner policy", decision.reason)

    def test_approval_grants_operation(self) -> None:
        approval = self.store.create(
            approver="lead", operations=["recon.dns"], scope=["example.com"],
            engagement="", hours=24,
        )
        request = AuthorizationRequest(
            "example.com", "recon.dns", "test.dns", approval_id=approval.id
        )
        decision = self.auth.authorize(request, checker(self.scope))
        self.assertEqual(decision.decision, Decision.ALLOW)
        self.assertEqual(decision.approval_id, approval.id)

    def test_out_of_scope_is_denied_even_with_approval(self) -> None:
        approval = self.store.create(
            approver="lead", operations=["recon.dns"], scope=["example.com"],
            engagement="", hours=24,
        )
        request = AuthorizationRequest(
            "evil.example", "recon.dns", "test.dns", approval_id=approval.id
        )
        decision = self.auth.authorize(request, checker(self.scope))
        self.assertEqual(decision.decision, Decision.DENY)

    def test_operation_not_in_policy_is_denied(self) -> None:
        request = AuthorizationRequest("example.com", "exploit.rce", "test.rce")
        decision = self.auth.authorize(request, checker(self.scope))
        self.assertEqual(decision.decision, Decision.DENY)

    def test_manual_mode_needs_confirmation(self) -> None:
        self.config.set("execution.mode", "manual")
        request = AuthorizationRequest(
            "example.com", "recon.dns", "test.dns", mode=ExecutionMode.MANUAL
        )
        self.assertEqual(
            self.auth.authorize(request, checker(self.scope)).decision,
            Decision.REQUIRE_APPROVAL,
        )
        confirmed = AuthorizationRequest(
            "example.com", "recon.dns", "test.dns", evidence="ticket-42",
            mode=ExecutionMode.MANUAL,
        )
        self.assertEqual(
            self.auth.authorize(confirmed, checker(self.scope)).decision,
            Decision.ALLOW,
        )

    def test_owner_mode_checks_approver_and_evidence(self) -> None:
        self.config.set("execution.mode", "owner_authorized")
        wrong = self.store.create(
            approver="analyst", operations=["recon.dns"], scope=["example.com"],
            engagement="", hours=24,
        )
        request = AuthorizationRequest(
            "example.com", "recon.dns", "test.dns", approval_id=wrong.id,
            evidence="ticket-1", mode=ExecutionMode.OWNER_AUTHORIZED,
        )
        self.assertEqual(
            self.auth.authorize(request, checker(self.scope)).decision,
            Decision.DENY,
        )
        owner = self.store.create(
            approver="owner", operations=["recon.dns"], scope=["example.com"],
            engagement="", hours=24, evidence="board approval",
        )
        request = AuthorizationRequest(
            "example.com", "recon.dns", "test.dns", approval_id=owner.id,
            mode=ExecutionMode.OWNER_AUTHORIZED,
        )
        self.assertEqual(
            self.auth.authorize(request, checker(self.scope)).decision,
            Decision.ALLOW,
        )

    def test_expired_approval_is_denied(self) -> None:
        approval = self.store.create(
            approver="lead", operations=["recon.dns"], scope=["example.com"],
            engagement="", hours=1,
        )
        approval.expires_at = "2000-01-01T00:00:00Z"
        self.store.add(approval)
        request = AuthorizationRequest(
            "example.com", "recon.dns", "test.dns", approval_id=approval.id
        )
        self.assertEqual(
            self.auth.authorize(request, checker(self.scope)).decision,
            Decision.DENY,
        )

    def test_audit_receives_every_decision(self) -> None:
        self.auth.authorize(
            AuthorizationRequest("example.com", "recon.dns", "test.dns"),
            checker(self.scope),
        )
        self.assertTrue(
            any(item["event"] == "authorization.decision" for item in self.audit.entries())
        )

    def test_revocation_blocks(self) -> None:
        approval = self.store.create(
            approver="lead", operations=["recon.dns"], scope=["example.com"],
            engagement="", hours=24,
        )
        self.store.revoke(approval.id)
        request = AuthorizationRequest(
            "example.com", "recon.dns", "test.dns", approval_id=approval.id
        )
        self.assertEqual(
            self.auth.authorize(request, checker(self.scope)).decision,
            Decision.DENY,
        )


if __name__ == "__main__":
    unittest.main()
