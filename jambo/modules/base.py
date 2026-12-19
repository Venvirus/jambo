"""Helpers shared by module implementations."""

from __future__ import annotations

from typing import Any, Iterable

from ..engine import RunContext
from ..models import Finding, ModuleResult


def make_finding(
    module: str,
    target: str,
    severity: str,
    title: str,
    evidence: str = "",
    recommendation: str = "",
    category: str = "",
) -> Finding:
    return Finding(
        module=module,
        target=target,
        severity=severity,
        title=title,
        evidence=evidence[:1200],
        recommendation=recommendation,
        category=category,
    )


def make_result(
    ctx: RunContext,
    name: str,
    key: str,
    lines: Iterable[str],
    findings: Iterable[Finding] = (),
    data: dict[str, Any] | None = None,
    status: str = "ok",
    error: str = "",
) -> ModuleResult:
    return ModuleResult(
        module=name,
        key=key,
        target=ctx.host,
        status=status,
        output="\n".join(str(line) for line in lines),
        findings=list(findings),
        data=data or {},
        error=error,
    )
