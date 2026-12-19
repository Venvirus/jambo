"""Deterministic scope evaluation with explicit subdomain rules."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any

from .config import Config
from .utils import classify_target, is_private_address, normalize_target


@dataclass(frozen=True)
class ScopeEntry:
    kind: str          # domain | wildcard | suffix | ip | cidr
    value: str
    network: Any = None

    def matches(self, host: str, allow_subdomains: bool) -> bool:
        if self.kind == "ip":
            return host == self.value
        if self.kind == "cidr":
            try:
                return ipaddress.ip_address(host) in self.network
            except ValueError:
                return False
        if self.kind == "domain":
            return host == self.value or (
                allow_subdomains and host.endswith("." + self.value)
            )
        if self.kind == "wildcard":
            # *.example.com matches a.example.com, never example.com itself.
            return host != self.value and host.endswith("." + self.value)
        if self.kind == "suffix":
            return host.endswith(self.value) and host != self.value
        return False

    def __str__(self) -> str:
        if self.kind == "cidr" and self.network is not None:
            return str(self.network)
        return self.value


def parse_entry(value: str) -> ScopeEntry:
    raw = str(value).strip().lower().rstrip(".")
    if not raw:
        raise ValueError("Scope entries cannot be empty.")
    if raw.startswith("*."):
        host = normalize_target(raw[2:])
        if not host:
            raise ValueError(f"Invalid wildcard scope entry: {value}")
        return ScopeEntry("wildcard", host)
    if raw.startswith("."):
        host = normalize_target(raw)
        if not host:
            raise ValueError(f"Invalid suffix scope entry: {value}")
        return ScopeEntry("suffix", host)
    try:
        return ScopeEntry("cidr", raw, ipaddress.ip_network(raw, strict=False))
    except ValueError:
        pass
    try:
        address = ipaddress.ip_address(raw)
        return ScopeEntry("ip", str(address))
    except ValueError:
        pass
    host = normalize_target(raw)
    if not host or " " in host:
        raise ValueError(f"Invalid scope entry: {value}")
    return ScopeEntry("domain", host)


class ScopeSet:
    """Include/exclude rule set. Exclusions always win over inclusions."""

    def __init__(
        self,
        include: list[str],
        exclude: list[str] | None = None,
        allow_subdomains: bool = True,
        allow_private_targets: bool = False,
    ) -> None:
        self.include = [parse_entry(item) for item in include]
        self.exclude = [parse_entry(item) for item in (exclude or [])]
        self.allow_subdomains = bool(allow_subdomains)
        self.allow_private_targets = bool(allow_private_targets)

    @classmethod
    def from_config(cls, config: Config) -> "ScopeSet":
        return cls(
            include=list(config.get("scope.include", [])),
            exclude=list(config.get("scope.exclude", [])),
            allow_subdomains=bool(config.get("scope.allow_subdomains", True)),
            allow_private_targets=bool(config.get("scope.allow_private_targets", False)),
        )

    def with_target(self, target: str) -> "ScopeSet":
        """Return a copy with one exact target added (never persisted)."""
        host, _kind = classify_target(target)
        if not host:
            return self
        entries = [str(item) for item in self.include]
        entries.append(host)
        return ScopeSet(
            entries, [str(item) for item in self.exclude],
            self.allow_subdomains, self.allow_private_targets,
        )

    def is_excluded(self, host: str) -> bool:
        return any(
            entry.matches(host, allow_subdomains=True) for entry in self.exclude
        )

    def check(self, target: str, allow_local: bool = False) -> tuple[bool, str]:
        host, kind = classify_target(target)
        if not host:
            return False, "No target supplied."
        if kind == "unknown":
            return False, f"Target '{host}' is not a valid domain or IP address."
        if kind == "local":
            if allow_local:
                return (False, f"Local target '{host}' is explicitly excluded.") \
                    if self.is_excluded(host) else (True, "Local target allowed for host checks.")
            return False, "Local targets are only valid for defensive host modules."
        if self.is_excluded(host):
            return False, f"Target '{host}' matches an exclusion rule."
        if is_private_address(host) and not self.allow_private_targets:
            return False, f"Private address '{host}' is not permitted by configuration."
        for entry in self.include:
            if entry.matches(host, self.allow_subdomains):
                return True, f"Target '{host}' matches scope entry '{entry}'."
        if not self.include:
            return False, "No scope entries are configured."
        return False, f"Target '{host}' is outside the declared scope."

    def allows(self, target: str, allow_local: bool = False) -> bool:
        return self.check(target, allow_local=allow_local)[0]

    def describe(self) -> list[str]:
        return [f"include {entry}" for entry in self.include] + [
            f"exclude {entry}" for entry in self.exclude
        ]
