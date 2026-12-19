"""Owner authority, automation controls and an emergency stop.

Ownership grants administrative control over JAMBO itself. It does not bypass
scope, approvals, impact gates, execution limits or audit logging.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .config import Config
from .utils import ensure_parent, now_iso


class EmergencyStop:
    """A cross-process stop flag backed by a small sentinel file."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def is_engaged(self) -> bool:
        return self.path.exists()

    def engage(self, reason: str = "") -> Path:
        ensure_parent(self.path)
        self.path.write_text(
            json.dumps(
                {"engaged_at": now_iso(), "reason": reason.strip()},
                indent=2,
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        return self.path

    def clear(self) -> bool:
        if not self.path.exists():
            return False
        self.path.unlink()
        return True

    def detail(self) -> dict[str, Any]:
        if not self.path.exists():
            return {}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {"note": "Stop file is present but unreadable."}


class OwnerAuthority:
    """Config-backed owner permissions and runtime controls."""

    def __init__(self, config: Config) -> None:
        self.config = config

    @property
    def owners(self) -> list[str]:
        return [str(item).strip().lower() for item in
                self.config.get("policy.owner_approvers", []) if str(item).strip()]

    def is_owner(self, identity: str) -> bool:
        return str(identity).strip().lower() in self.owners

    @property
    def enabled(self) -> bool:
        return bool(self.config.get("execution.enabled", True))

    def set_enabled(self, value: bool) -> None:
        self.config.set("execution.enabled", bool(value))

    @property
    def stop(self) -> EmergencyStop:
        return EmergencyStop(self.config.get("execution.stop_file", "./data/STOP"))

    @property
    def stop_engaged(self) -> bool:
        return self.stop.is_engaged()

    def engage_stop(self, reason: str = "") -> Path:
        return self.stop.engage(reason)

    def clear_stop(self) -> bool:
        return self.stop.clear()

    def module_permission(self, module_key: str, operation: str) -> tuple[bool, str]:
        """Resolve an optional owner rule for one module."""
        permissions = self.config.get("policy.module_permissions", {}) or {}
        if not isinstance(permissions, dict) or module_key not in permissions:
            return True, ""
        rule = permissions[module_key]
        if isinstance(rule, dict):
            if not bool(rule.get("enabled", True)):
                return False, f"Module '{module_key}' is disabled by owner policy."
            operations = rule.get("operations")
            if operations is not None:
                if not isinstance(operations, list) or operation not in operations:
                    return False, (
                        f"Module '{module_key}' is not permitted to use "
                        f"operation '{operation}'."
                    )
            return True, ""
        if isinstance(rule, list):
            if operation not in rule:
                return False, (
                    f"Module '{module_key}' is not permitted to use "
                    f"operation '{operation}'."
                )
            return True, ""
        if not rule:
            return False, f"Module '{module_key}' is disabled by owner policy."
        return True, ""

    def limits(self) -> dict[str, Any]:
        return {
            "max_workers": self.config.get("execution.max_workers"),
            "timeout_seconds": self.config.get("execution.timeout_seconds"),
            "rate_per_second": self.config.get("execution.rate_per_second"),
            "max_ports": self.config.get("modules.max_ports"),
            "max_banner_bytes": self.config.get("modules.max_banner_bytes"),
        }

    def summary(self) -> str:
        state = "enabled" if self.enabled else "disabled"
        stop = "ENGAGED" if self.stop_engaged else "clear"
        return (
            f"automation={state}  owners={', '.join(self.owners) or '(none)'}  "
            f"stop={stop}  stop_file={self.config.get('execution.stop_file')}  "
            f"controlled_env={bool(self.config.get('policy.controlled_environment'))}"
        )
