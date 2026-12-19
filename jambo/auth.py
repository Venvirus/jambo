"""Centralized authorization: policy, approvals and mode enforcement."""

from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from .audit import AuditLog
from .config import Config
from .models import (
    Approval,
    AuthorizationDecision,
    AuthorizationRequest,
    Decision,
    ExecutionMode,
    IMPACT_ACTIONS,
    IMPACTS,
)
from .owner import OwnerAuthority
from .scope import ScopeSet
from .utils import ensure_parent, now_iso


class ApprovalStore:
    """Local, human-editable JSON store of approval records."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._lock = threading.RLock()
        self._records = self._load()

    def _load(self) -> list[Approval]:
        if not self.path.exists():
            return []
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            items = raw if isinstance(raw, list) else raw.get("approvals", [])
            return [Approval.from_dict(item) for item in items]
        except (OSError, ValueError, KeyError, TypeError):
            return []

    def _save(self) -> None:
        ensure_parent(self.path)
        self.path.write_text(
            json.dumps([item.to_dict() for item in self._records], indent=2),
            encoding="utf-8",
        )

    def add(self, approval: Approval) -> Approval:
        with self._lock:
            self._records = [item for item in self._records if item.id != approval.id]
            self._records.append(approval)
            self._save()
            return approval

    def create(
        self,
        approver: str,
        operations: list[str],
        scope: list[str],
        engagement: str,
        hours: int = 24,
        evidence: str = "",
        approval_id: str = "",
    ) -> Approval:
        from datetime import timedelta

        expires = datetime.now(timezone.utc) + timedelta(hours=hours)
        approval = Approval(
            id=approval_id or f"AP-{uuid.uuid4().hex[:10].upper()}",
            approver=approver,
            operations=list(operations),
            scope=list(scope),
            engagement=engagement,
            expires_at=expires.isoformat(timespec="seconds").replace("+00:00", "Z"),
            evidence=evidence,
        )
        return self.add(approval)

    def get(self, approval_id: str) -> Approval | None:
        return next((item for item in self._records if item.id == approval_id), None)

    def revoke(self, approval_id: str) -> bool:
        with self._lock:
            approval = self.get(approval_id)
            if approval is None:
                return False
            approval.revoked = True
            self._save()
            return True

    def all(self) -> list[Approval]:
        return list(self._records)

    def matching(
        self,
        operation: str,
        target: str,
        operator: str,
        engagement: str,
    ) -> Approval | None:
        """Find a currently valid approval covering this operation and target."""
        for approval in reversed(self._records):
            if not approval.is_valid_at():
                continue
            if operation not in approval.operations:
                continue
            if approval.engagement and engagement and approval.engagement != engagement:
                continue
            scope = ScopeSet(approval.scope)
            if scope.check(target, allow_local=operation.startswith("defensive."))[0]:
                return approval
        return None


class AuthorizationEngine:
    """Turns a request into an audited allow / deny / approval decision."""

    def __init__(
        self,
        config: Config,
        audit: AuditLog,
        store: ApprovalStore | None = None,
    ) -> None:
        self.config = config
        self.audit = audit
        self.store = store or ApprovalStore(
            str(config.get("policy.approval_store", "./data/approvals.json"))
        )
        self.owner = OwnerAuthority(config)

    def authorize(
        self,
        request: AuthorizationRequest,
        scope_check: Callable[[str, bool], tuple[bool, str]],
    ) -> AuthorizationDecision:
        policy = self.config.data["policy"]
        allow_local = request.operation.startswith("defensive.")
        scope_ok, reason = scope_check(request.target, allow_local)
        if not scope_ok:
            return self._finish(request, Decision.DENY, f"Scope: {reason}")

        if not bool(self.config.get("execution.enabled", True)):
            return self._finish(
                request,
                Decision.DENY,
                "Automated execution is disabled by owner control.",
            )

        if policy.get("require_authorization", True) is False:
            return self._finish(
                request, Decision.ALLOW, "Authorization disabled by policy."
            )

        if request.operation not in policy.get("allowed_operations", []):
            return self._finish(
                request,
                Decision.DENY,
                f"Operation '{request.operation}' is not permitted by policy.",
            )

        permitted, module_problem = self.owner.module_permission(
            request.module, request.operation
        )
        if not permitted:
            return self._finish(request, Decision.DENY, module_problem)

        impact = request.impact if request.impact in IMPACTS else "routine"
        controls = policy.get("impact_controls", {})
        action = str(controls.get(impact, "approval")).lower()
        if action not in IMPACT_ACTIONS:
            action = "approval"
        if action == "deny":
            return self._finish(
                request, Decision.DENY, f"Impact '{impact}' is blocked by policy."
            )
        if action == "explicit" and not policy.get("controlled_environment", False):
            return self._finish(
                request,
                Decision.DENY,
                "Intrusive validation requires a configured controlled environment.",
            )

        needs_approval = (
            action in ("approval", "explicit")
            or request.operation in policy.get("approval_required_for", [])
            or request.mode is ExecutionMode.OWNER_AUTHORIZED
        )
        approval = self.store.get(request.approval_id) if request.approval_id else None
        if approval is None and needs_approval:
            approval = self.store.matching(
                request.operation, request.target, request.operator, request.engagement
            )

        if request.mode is ExecutionMode.MANUAL:
            if not request.evidence.strip():
                return self._finish(
                    request,
                    Decision.REQUIRE_APPROVAL,
                    "Manual mode requires an explicit confirmation token.",
                )
            if needs_approval and approval is None:
                return self._finish(
                    request,
                    Decision.REQUIRE_APPROVAL,
                    f"Operation '{request.operation}' requires recorded approval.",
                )
            if approval is not None and not self._approval_valid(
                request, approval, policy
            ):
                return self._finish(request, Decision.DENY, "Approval is unusable.")
            return self._finish(
                request, Decision.ALLOW, "Manual confirmation accepted.",
                approval.id if approval else "",
            )

        if approval is None:
            if not needs_approval:
                return self._finish(
                    request,
                    Decision.ALLOW,
                    "Routine operation allowed within approved scope and limits.",
                )
            return self._finish(
                request,
                Decision.REQUIRE_APPROVAL,
                f"{impact.capitalize()} operation requires recorded approval "
                f"for '{request.operation}' / '{request.target}'.",
            )
        problem = self._approval_problem(request, approval, policy)
        if problem:
            decision = (
                Decision.REQUIRE_APPROVAL if "no approval" in problem.lower()
                else Decision.DENY
            )
            return self._finish(request, decision, problem, approval.id)
        return self._finish(
            request,
            Decision.ALLOW,
            f"Approval {approval.id} authorizes this operation.",
            approval.id,
        )

    def _approval_problem(
        self, request: AuthorizationRequest, approval: Approval, policy: dict
    ) -> str:
        if not approval.is_valid_at():
            return "Approval is expired or revoked."
        if request.operation not in approval.operations:
            return f"Approval does not cover operation '{request.operation}'."
        hours = policy.get("max_approval_hours", 720)
        try:
            created = datetime.fromisoformat(approval.created_at.replace("Z", "+00:00"))
            expires = datetime.fromisoformat(approval.expires_at.replace("Z", "+00:00"))
            if (expires - created).total_seconds() > float(hours) * 3600:
                return "Approval duration exceeds the configured maximum."
        except ValueError:
            return "Approval timestamps are malformed."
        if request.engagement and approval.engagement != request.engagement:
            return "Approval belongs to a different engagement."
        if request.mode is ExecutionMode.OWNER_AUTHORIZED:
            owners = [str(item).lower() for item in policy.get("owner_approvers", [])]
            if approval.approver.lower() not in owners:
                return "Owner-authorized mode needs an owner approver."
            if not request.evidence.strip() and not approval.evidence.strip():
                return "Owner-authorized mode requires supporting evidence."
        if request.impact == "intrusive" and policy.get("explicit_requires_owner", True):
            owners = [str(item).lower() for item in policy.get("owner_approvers", [])]
            if approval.approver.lower() not in owners:
                return "Intrusive validation requires an owner approver."
            if not request.evidence.strip() and not approval.evidence.strip():
                return "Intrusive validation requires supporting evidence."
        approval_scope = ScopeSet(approval.scope)
        ok, why = approval_scope.check(
            request.target, allow_local=request.operation.startswith("defensive.")
        )
        return "" if ok else f"Approval scope: {why}"

    def _approval_valid(
        self, request: AuthorizationRequest, approval: Approval, policy: dict
    ) -> bool:
        return not self._approval_problem(request, approval, policy)

    def _finish(
        self,
        request: AuthorizationRequest,
        decision: Decision,
        reason: str,
        approval_id: str = "",
    ) -> AuthorizationDecision:
        result = AuthorizationDecision(
            decision=decision,
            reason=reason,
            approval_id=approval_id,
            mode=request.mode,
        )
        self.audit.append(
            "authorization.decision",
            actor=request.operator,
            target=request.target,
            operation=request.operation,
            decision=decision.value,
            reason=reason,
            data={
                "module": request.module,
                "engagement": request.engagement,
                "approval_id": approval_id,
                "mode": request.mode.value,
                "impact": request.impact,
            },
        )
        return result
