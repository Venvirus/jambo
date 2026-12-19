"""Local host configuration audit (read-only)."""

from __future__ import annotations

import os
import platform
import re
import sys
from pathlib import Path

from ..base import make_finding, make_result
from ...engine import RunContext
from ...utils import run_command

NAME = "Host Security Audit"
SPEC = {
    "key": "defensive.host.config",
    "name": NAME,
    "side": "defensive",
    "category": "Host",
    "operation": "defensive.host",
    "description": "Inspect local OS, account policy, firewall and update settings. Host data never leaves the machine.",
    "passive": True,
    "risk": "Low",
    "tags": ("host", "local", "hardening", "defensive"),
    "impact": "routine",
}


def _firewall() -> tuple[str, bool | None]:
    system = platform.system()
    if system == "Windows":
        code, output = run_command(
            ["netsh", "advfirewall", "show", "allprofiles", "state"], timeout=8
        )
        if code == 0:
            states = re.findall(r"State\s+(\w+)", output, flags=re.IGNORECASE)
            return output.strip(), all(state.lower() == "on" for state in states) if states else None
        return output, None
    if system == "Linux":
        code, output = run_command(["ufw", "status"], timeout=8)
        if code == 0:
            return output.strip(), "active" in output.lower()
        code, output = run_command(["firewall-cmd", "--state"], timeout=8)
        if code == 0:
            return output.strip(), output.strip().lower() == "running"
        return "No supported firewall tool reported status.", None
    if system == "Darwin":
        code, output = run_command(["pfctl", "-s", "info"], timeout=8)
        if code == 0:
            match = re.search(r"Status:\s*(\w+)", output)
            return output.strip(), bool(match and match.group(1).lower() == "enabled")
        return output, None
    return "Unsupported platform.", None


def _password_policy() -> tuple[str, int | None]:
    if platform.system() == "Windows":
        code, output = run_command(["net", "accounts"], timeout=8)
        if code == 0:
            match = re.search(r"Maximum password age\s+([\d\-]+)", output)
            days = int(match.group(1)) if match and match.group(1).isdigit() else None
            return output.strip(), days
        return output, None
    path = Path("/etc/login.defs")
    if path.is_file():
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
            match = re.search(r"^\s*PASS_MAX_DAYS\s+(\d+)", text, flags=re.MULTILINE)
            days = int(match.group(1)) if match else None
            return f"PASS_MAX_DAYS={days if days is not None else 'unset'}", days
        except OSError as exc:
            return f"Could not read {path}: {exc}", None
    return "No password-age policy file found.", None


def _updates() -> tuple[str, bool | None]:
    system = platform.system()
    if system == "Windows":
        code, output = run_command(["sc", "query", "wuauserv"], timeout=8)
        if code == 0:
            return output.strip(), "RUNNING" in output.upper()
        return output, None
    if system == "Linux":
        present = Path("/etc/apt/apt.conf.d/50unattended-upgrades").exists() or \
            Path("/etc/dnf/automatic.conf").exists()
        return "unattended-upgrades configuration " + ("present" if present else "not found"), present or None
    return "Update check not implemented for this platform.", None


def run(ctx: RunContext):
    lines = [
        f"host: {platform.node()}",
        f"platform: {platform.platform()}",
        f"python: {sys.version.split()[0]}",
        f"user: {os.environ.get('USERNAME') or os.environ.get('USER') or '(unknown)'}",
    ]
    findings = []
    firewall_text, firewall_on = _firewall()
    lines.append(f"firewall: {'on' if firewall_on else 'off or undetermined' if firewall_on is None else 'off'}")
    lines.append("  " + firewall_text[:400].replace("\n", " | "))
    if firewall_on is False:
        findings.append(make_finding(
            NAME, "local", "High", "Host firewall is not active",
            "Firewall status query reported disabled.",
            "Enable the platform firewall and document approved exceptions.", "host",
        ))

    password_text, max_days = _password_policy()
    lines.append(f"password policy: {password_text[:300].replace(chr(10), ' | ')}")
    if max_days is not None and (max_days > 90 or max_days == 99999):
        findings.append(make_finding(
            NAME, "local", "Medium", "Password age policy is weak",
            f"Maximum password age is {max_days} days.",
            "Set password rotation or move to passkeys/MFA per organisational policy.", "host",
        ))

    update_text, automatic = _updates()
    lines.append(f"updates: {update_text[:300].replace(chr(10), ' | ')}")
    if automatic is False:
        findings.append(make_finding(
            NAME, "local", "Medium", "Automatic updates appear disabled",
            "Update service or unattended configuration is not active.",
            "Enable automatic security updates or a managed patching process.", "host",
        ))
    return make_result(ctx, NAME, SPEC["key"], lines, findings, {
        "firewall_enabled": firewall_on, "password_max_days": max_days,
        "automatic_updates": automatic,
    })
