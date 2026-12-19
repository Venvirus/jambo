"""Shared, typed data models for the JAMBO framework."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable

from .utils import now_iso

SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
SEVERITY_WEIGHTS = {"Critical": 25, "High": 15, "Medium": 7, "Low": 3, "Info": 1}
SIDES = ("offensive", "defensive", "control")
IMPACTS = ("routine", "sensitive", "intrusive", "prohibited")
IMPACT_ACTIONS = ("auto", "approval", "explicit", "deny")


class ExecutionMode(str, Enum):
    """How strictly a run is gated before modules execute."""

    MANUAL = "manual"                  # operator confirms each operation
    SUPERVISED = "supervised"          # an approver must pre-approve the operation
    AUTOMATIC = "automatic"            # engagement policy pre-authorises operations
    OWNER_AUTHORIZED = "owner_authorized"  # owner approval with evidence and expiry

    @classmethod
    def parse(cls, value: str) -> "ExecutionMode":
        try:
            return cls(str(value).strip().lower())
        except ValueError as exc:
            raise ValueError(
                f"Unknown execution mode {value!r}. "
                f"Expected one of: {', '.join(item.value for item in cls)}"
            ) from exc


class Decision(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"

    @property
    def allowed(self) -> bool:
        return self is Decision.ALLOW


@dataclass(frozen=True)
class Target:
    """Normalized assessment target plus the original operator input."""

    host: str
    kind: str                 # domain | ipv4 | ipv6 | local
    original: str = ""

    @property
    def is_local(self) -> bool:
        return self.kind == "local"


@dataclass
class Approval:
    """A recorded, revocable authorization from an approver or owner."""

    id: str
    approver: str
    operations: list[str]
    scope: list[str]
    engagement: str
    expires_at: str
    created_at: str = field(default_factory=now_iso)
    evidence: str = ""
    revoked: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "approver": self.approver,
            "operations": list(self.operations),
            "scope": list(self.scope),
            "engagement": self.engagement,
            "expires_at": self.expires_at,
            "created_at": self.created_at,
            "evidence": self.evidence,
            "revoked": self.revoked,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Approval":
        return cls(
            id=str(data["id"]),
            approver=str(data.get("approver", "")),
            operations=[str(item) for item in data.get("operations", [])],
            scope=[str(item) for item in data.get("scope", [])],
            engagement=str(data.get("engagement", "")),
            expires_at=str(data.get("expires_at", "")),
            created_at=str(data.get("created_at", now_iso())),
            evidence=str(data.get("evidence", "")),
            revoked=bool(data.get("revoked", False)),
        )

    def is_valid_at(self, timestamp: str | None = None) -> bool:
        if self.revoked:
            return False
        if not self.expires_at:
            return False
        moment = datetime.fromisoformat((timestamp or now_iso()).replace("Z", "+00:00"))
        expiry = datetime.fromisoformat(self.expires_at.replace("Z", "+00:00"))
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
        return moment < expiry


@dataclass(frozen=True)
class AuthorizationRequest:
    """Everything the control plane needs to decide on one operation."""

    target: str
    operation: str
    module: str
    operator: str = "operator"
    engagement: str = ""
    evidence: str = ""
    approval_id: str = ""
    mode: ExecutionMode = ExecutionMode.SUPERVISED
    impact: str = "routine"


@dataclass(frozen=True)
class AuthorizationDecision:
    decision: Decision
    reason: str
    approval_id: str = ""
    mode: ExecutionMode = ExecutionMode.SUPERVISED

    @property
    def allowed(self) -> bool:
        return self.decision.allowed

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision.value,
            "reason": self.reason,
            "approval_id": self.approval_id,
            "mode": self.mode.value,
        }


@dataclass
class Finding:
    """A security observation with evidence and a remediation hint."""

    module: str
    target: str
    severity: str
    title: str
    evidence: str = ""
    recommendation: str = ""
    category: str = ""

    def validate(self) -> None:
        if self.severity not in SEVERITIES:
            raise ValueError(f"Severity must be one of {', '.join(SEVERITIES)}")
        if not self.title.strip():
            raise ValueError("A finding must have a title.")

    def to_dict(self) -> dict[str, Any]:
        return {
            "module": self.module,
            "target": self.target,
            "severity": self.severity,
            "title": self.title,
            "evidence": self.evidence,
            "recommendation": self.recommendation,
            "category": self.category,
        }


@dataclass
class ModuleResult:
    """Outcome of one module execution."""

    module: str
    key: str
    target: str
    status: str = "pending"       # ok | denied | error | skipped
    output: str = ""
    findings: list[Finding] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)
    error: str = ""
    duration_ms: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "module": self.module,
            "key": self.key,
            "target": self.target,
            "status": self.status,
            "output": self.output,
            "findings": [item.to_dict() for item in self.findings],
            "data": self.data,
            "error": self.error,
            "duration_ms": self.duration_ms,
        }


@dataclass(frozen=True)
class ModuleSpec:
    """Registry metadata. Kept separate from the runner for safe validation."""

    key: str
    name: str
    side: str
    category: str
    operation: str
    description: str
    runner: Callable[..., ModuleResult]
    passive: bool = True
    risk: str = "Low"
    tags: tuple[str, ...] = ()
    impact: str = "routine"

    def validate(self) -> None:
        if not self.key or not self.key.replace(".", "").replace("-", "").isalnum():
            raise ValueError(f"Invalid module key: {self.key!r}")
        if self.side not in SIDES:
            raise ValueError(f"Invalid side for {self.key}: {self.side!r}")
        if not self.operation:
            raise ValueError(f"Module {self.key} has no policy operation.")
        if not callable(self.runner):
            raise ValueError(f"Module {self.key} has no callable runner.")
        if self.risk not in SEVERITIES:
            raise ValueError(f"Invalid risk for {self.key}: {self.risk!r}")
        if self.impact not in IMPACTS:
            raise ValueError(f"Invalid impact for {self.key}: {self.impact!r}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "name": self.name,
            "side": self.side,
            "category": self.category,
            "operation": self.operation,
            "description": self.description,
            "passive": self.passive,
            "risk": self.risk,
            "tags": list(self.tags),
            "impact": self.impact,
        }


@dataclass
class RunSummary:
    """Collected output of an assessment run."""

    target: str
    operator: str
    mode: str
    results: list[ModuleResult] = field(default_factory=list)
    started_at: str = field(default_factory=now_iso)
    finished_at: str = ""

    @property
    def findings(self) -> list[Finding]:
        return [item for result in self.results for item in result.findings]

    @property
    def score(self) -> int:
        return min(100, sum(SEVERITY_WEIGHTS[item.severity] for item in self.findings))

    @property
    def grade(self) -> str:
        score = self.score
        if score >= 70:
            return "Critical"
        if score >= 45:
            return "High"
        if score >= 25:
            return "Moderate"
        if score >= 10:
            return "Guarded"
        return "Low"

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "operator": self.operator,
            "mode": self.mode,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "score": self.score,
            "grade": self.grade,
            "results": [item.to_dict() for item in self.results],
        }
