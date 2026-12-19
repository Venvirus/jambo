"""Typed, validated configuration loading with safe defaults."""

from __future__ import annotations

import copy
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .models import ExecutionMode
from .utils import ensure_parent

DEFAULTS: dict[str, Any] = {
    "version": 2,
    "execution": {
        "mode": "supervised",
        "enabled": True,
        "stop_file": "./data/STOP",
        "max_workers": 8,
        "timeout_seconds": 10,
        "rate_per_second": 4.0,
        "stop_on_error": False,
    },
    "scope": {
        "include": [],
        "exclude": [],
        "allow_subdomains": True,
        "allow_private_targets": False,
        "auto_add_explicit_target": True,
    },
    "policy": {
        "require_authorization": True,
        "allowed_operations": [
            "recon.dns",
            "recon.domain",
            "recon.tls",
            "network.connect",
            "defensive.host",
            "defensive.integrity",
            "defensive.events",
        ],
        "approval_required_for": ["network.connect", "defensive.events"],
        "owner_approvers": ["owner"],
        "max_approval_hours": 720,
        "approval_store": "./data/approvals.json",
        "impact_controls": {
            "routine": "auto",
            "sensitive": "approval",
            "intrusive": "explicit",
            "prohibited": "deny",
        },
        "controlled_environment": False,
        "explicit_requires_owner": True,
        "module_permissions": {},
    },
    "audit": {
        "enabled": True,
        "path": "./data/audit.jsonl",
        "hash_chain": True,
        "fail_closed": True,
    },
    "reporting": {
        "output_dir": "./reports",
        "formats": ["json", "markdown", "html"],
    },
    "modules": {
        "dns_resolver": "1.1.1.1",
        "max_ports": 200,
        "max_banner_bytes": 512,
        "max_ct_records": 25,
        "integrity_paths": ["./configs"],
        "integrity_manifest": "./data/integrity.json",
    },
}


class ConfigError(ValueError):
    """Raised when configuration is missing, malformed or unsafe."""


def deep_merge(base: dict[str, Any], extra: dict[str, Any]) -> dict[str, Any]:
    result = copy.deepcopy(base)
    for key, value in extra.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = deep_merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


@dataclass
class Config:
    """Wrapper around a validated configuration dictionary."""

    data: dict[str, Any] = field(default_factory=lambda: copy.deepcopy(DEFAULTS))
    path: Path | None = None

    @classmethod
    def default(cls) -> "Config":
        return cls(copy.deepcopy(DEFAULTS))

    @classmethod
    def load(cls, path: str | Path, apply_env: bool = True) -> "Config":
        source = Path(path)
        if not source.is_file():
            raise ConfigError(f"Configuration file not found: {source}")
        try:
            raw = yaml.safe_load(source.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError as exc:
            raise ConfigError(f"Invalid YAML in {source}: {exc}") from exc
        if not isinstance(raw, dict):
            raise ConfigError("The configuration root must be a mapping.")
        config = cls(deep_merge(DEFAULTS, raw), path=source)
        if apply_env:
            config.apply_env()
        config.validate()
        return config

    def apply_env(self) -> None:
        overrides = (
            ("JAMBO_MODE", ("execution", "mode")),
            ("JAMBO_AUDIT_PATH", ("audit", "path")),
            ("JAMBO_REPORT_DIR", ("reporting", "output_dir")),
            ("JAMBO_DNS_RESOLVER", ("modules", "dns_resolver")),
        )
        for env_name, (section, key) in overrides:
            value = os.environ.get(env_name)
            if value:
                self.data[section][key] = value
        for env_name, (section, key) in (
            ("JAMBO_RATE", ("execution", "rate_per_second")),
            ("JAMBO_WORKERS", ("execution", "max_workers")),
            ("JAMBO_TIMEOUT", ("execution", "timeout_seconds")),
        ):
            value = os.environ.get(env_name)
            if value:
                try:
                    number = float(value)
                except ValueError as exc:
                    raise ConfigError(f"{env_name} must be numeric") from exc
                self.data[section][key] = number

    def validate(self) -> None:
        data = self.data
        if data.get("version") != 2:
            raise ConfigError("Unsupported configuration version; expected 2.")
        for section in ("execution", "scope", "policy", "audit", "reporting", "modules"):
            if not isinstance(data.get(section), dict):
                raise ConfigError(f"Section '{section}' must be a mapping.")

        execution = data["execution"]
        try:
            ExecutionMode.parse(execution["mode"])
        except (KeyError, ValueError) as exc:
            raise ConfigError(str(exc) if str(exc) else "execution.mode is required") from exc
        for key, low, high in (
            ("max_workers", 1, 32),
            ("timeout_seconds", 1, 120),
        ):
            number = execution.get(key)
            if not isinstance(number, (int, float)) or not low <= number <= high:
                raise ConfigError(f"execution.{key} must be between {low} and {high}.")
        rate = execution.get("rate_per_second")
        if not isinstance(rate, (int, float)) or not 0.1 <= rate <= 50:
            raise ConfigError("execution.rate_per_second must be between 0.1 and 50.")
        if not isinstance(execution.get("enabled"), bool):
            raise ConfigError("execution.enabled must be a boolean.")
        if not str(execution.get("stop_file", "")).strip():
            raise ConfigError("execution.stop_file is required.")

        scope = data["scope"]
        for key in ("include", "exclude"):
            if not isinstance(scope.get(key), list) or not all(
                isinstance(item, str) for item in scope[key]
            ):
                raise ConfigError(f"scope.{key} must be a list of strings.")
        for key in ("allow_subdomains", "allow_private_targets", "auto_add_explicit_target"):
            if not isinstance(scope.get(key), bool):
                raise ConfigError(f"scope.{key} must be a boolean.")

        policy = data["policy"]
        if not isinstance(policy.get("allowed_operations"), list):
            raise ConfigError("policy.allowed_operations must be a list.")
        if not isinstance(policy.get("approval_required_for"), list):
            raise ConfigError("policy.approval_required_for must be a list.")
        for key in ("require_authorization",):
            if not isinstance(policy.get(key), bool):
                raise ConfigError(f"policy.{key} must be a boolean.")
        hours = policy.get("max_approval_hours")
        if not isinstance(hours, (int, float)) or not 1 <= hours <= 24 * 365:
            raise ConfigError("policy.max_approval_hours must be between 1 and 8760.")
        controls = policy.get("impact_controls")
        if not isinstance(controls, dict):
            raise ConfigError("policy.impact_controls must be a mapping.")
        from .models import IMPACT_ACTIONS, IMPACTS
        for impact in IMPACTS:
            action = controls.get(impact, "approval")
            if action not in IMPACT_ACTIONS:
                raise ConfigError(
                    f"policy.impact_controls.{impact} must be one of: "
                    + ", ".join(IMPACT_ACTIONS)
                )
        for key in ("controlled_environment", "explicit_requires_owner"):
            if not isinstance(policy.get(key), bool):
                raise ConfigError(f"policy.{key} must be a boolean.")
        if not isinstance(policy.get("module_permissions"), dict):
            raise ConfigError("policy.module_permissions must be a mapping.")

        audit = data["audit"]
        for key in ("enabled", "hash_chain", "fail_closed"):
            if not isinstance(audit.get(key), bool):
                raise ConfigError(f"audit.{key} must be a boolean.")
        if not audit.get("path"):
            raise ConfigError("audit.path is required.")

        reporting = data["reporting"]
        formats = reporting.get("formats")
        allowed_formats = {"json", "markdown", "html"}
        if not isinstance(formats, list) or not formats or any(
            item not in allowed_formats for item in formats
        ):
            raise ConfigError("reporting.formats must contain json, markdown and/or html.")

        modules = data["modules"]
        ports = modules.get("max_ports")
        if not isinstance(ports, int) or not 1 <= ports <= 2000:
            raise ConfigError("modules.max_ports must be between 1 and 2000.")
        for key in ("integrity_paths",):
            if not isinstance(modules.get(key), list):
                raise ConfigError(f"modules.{key} must be a list.")

    def get(self, dotted: str, default: Any = None) -> Any:
        node: Any = self.data
        for part in dotted.split("."):
            if not isinstance(node, dict) or part not in node:
                return default
            node = node[part]
        return node

    @property
    def mode(self) -> ExecutionMode:
        return ExecutionMode.parse(str(self.get("execution.mode")))

    def set(self, dotted: str, value: Any) -> None:
        parts = dotted.split(".")
        node = self.data
        for part in parts[:-1]:
            node = node.setdefault(part, {})
            if not isinstance(node, dict):
                raise ConfigError(f"{dotted} is not a mapping path.")
        node[parts[-1]] = value
        self.validate()

    def save(self, path: str | Path) -> Path:
        target = Path(path)
        ensure_parent(target)
        target.write_text(
            yaml.safe_dump(self.data, sort_keys=False, allow_unicode=True),
            encoding="utf-8",
        )
        return target

    def summary(self) -> str:
        return (
            f"mode={self.get('execution.mode')}  "
            f"scope={len(self.get('scope.include', []))} include / "
            f"{len(self.get('scope.exclude', []))} exclude  "
            f"audit={self.get('audit.path')}  "
            f"rate={self.get('execution.rate_per_second')}/s"
        )
