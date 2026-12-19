"""Bounded collection of local authentication/security events."""

from __future__ import annotations

import platform
from collections import Counter
from pathlib import Path

from ..base import make_finding, make_result
from ...engine import RunContext
from ...utils import run_command

NAME = "Local Security Events"
SPEC = {
    "key": "defensive.events.auth",
    "name": NAME,
    "side": "defensive",
    "category": "Logging",
    "operation": "defensive.events",
    "description": "Read a small, bounded set of local authentication events and summarise suspicious patterns.",
    "passive": True,
    "risk": "Medium",
    "tags": ("logs", "authentication", "local", "defensive"),
    "impact": "sensitive",
}
SUSPICIOUS = ("failed password", "invalid user", "authentication failure",
              "failed login", "brief authentication failure")


def _windows(ctx: RunContext) -> tuple[list[str], str]:
    code, output = run_command(
        ["wevtutil", "qe", "Security", "/c:25", "/rd:true", "/f:text"], timeout=ctx.timeout
    )
    if code != 0:
        return [], output or "Windows Security log is not readable by this account."
    return output.splitlines(), ""


def _linux(ctx: RunContext) -> tuple[list[str], str]:
    for candidate in ("/var/log/auth.log", "/var/log/secure"):
        path = Path(candidate)
        if path.is_file():
            try:
                with path.open("r", encoding="utf-8", errors="replace") as handle:
                    return handle.readlines()[-300:], ""
            except OSError as exc:
                return [], f"Could not read {candidate}: {exc}"
    return [], "No local authentication log found in the standard locations."


def run(ctx: RunContext):
    system = platform.system()
    if system == "Windows":
        lines, problem = _windows(ctx)
    elif system == "Linux":
        lines, problem = _linux(ctx)
    else:
        lines, problem = [], "Security event collection is not implemented for this platform."

    lowered = [item.lower() for item in lines]
    failures = sum(1 for item in lowered if any(word in item for word in SUSPICIOUS))
    ids = Counter(
        word for item in lowered for word in ("4625", "4624", "4688", "4720")
        if word in item
    )
    summary = [f"platform: {system}", f"events inspected: {len(lines)}",
               f"suspicious authentication markers: {failures}"]
    if ids:
        summary.append("event ids: " + ", ".join(f"{key}={value}" for key, value in sorted(ids.items())))
    if problem:
        summary.append(f"note: {problem[:300]}")
    for item in lines[-10:]:
        summary.append("  " + item.strip()[:180])

    findings = []
    if failures >= 5:
        findings.append(make_finding(
            NAME, "local", "High", "Repeated authentication failures in local log",
            f"{failures} failure markers in {len(lines)} inspected events.",
            "Investigate source addresses, enforce lockout/MFA and review exposed services.", "logs",
        ))
    elif failures:
        findings.append(make_finding(
            NAME, "local", "Low", "Authentication failure observed in local log",
            f"{failures} failure marker(s) in {len(lines)} inspected events.",
            "Correlate with expected administrative activity.", "logs",
        ))
    return make_result(ctx, NAME, SPEC["key"], summary, findings, {
        "events_inspected": len(lines), "failure_markers": failures,
        "event_ids": dict(ids), "note": problem,
    })
