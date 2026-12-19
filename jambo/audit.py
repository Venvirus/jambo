"""Append-only, hash-chained security audit trail."""

from __future__ import annotations

import json
import os
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from .utils import canonical_json, ensure_parent, now_iso, sha256_text

GENESIS = "0" * 64


class AuditError(RuntimeError):
    """Raised when a security event cannot be recorded and fail-closed is on."""


@dataclass
class AuditEvent:
    seq: int
    timestamp: str
    event: str
    actor: str = ""
    target: str = ""
    operation: str = ""
    decision: str = ""
    reason: str = ""
    data: dict[str, Any] = field(default_factory=dict)
    prev_hash: str = GENESIS
    hash: str = ""

    def base(self) -> dict[str, Any]:
        return {
            "seq": self.seq,
            "timestamp": self.timestamp,
            "event": self.event,
            "actor": self.actor,
            "target": self.target,
            "operation": self.operation,
            "decision": self.decision,
            "reason": self.reason,
            "data": self.data,
        }

    def to_dict(self) -> dict[str, Any]:
        return {**self.base(), "prev_hash": self.prev_hash, "hash": self.hash}


class AuditLog:
    """JSONL audit log with a SHA-256 chain over every record.

    A missing or unwritable audit file raises ``AuditError`` when ``fail_closed``
    is enabled: security-relevant work must never proceed silently unlogged.
    """

    def __init__(
        self,
        path: str | Path,
        hash_chain: bool = True,
        fail_closed: bool = True,
    ) -> None:
        self.path = Path(path)
        self.hash_chain = bool(hash_chain)
        self.fail_closed = bool(fail_closed)
        self._lock = threading.RLock()
        self.errors: list[str] = []
        self._last_hash, self._last_seq = self._read_tail()

    def _read_tail(self) -> tuple[str, int]:
        if not self.path.exists():
            return GENESIS, 0
        last_hash, last_seq = GENESIS, 0
        try:
            for line in self.path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                record = json.loads(line)
                if isinstance(record, dict) and record.get("hash"):
                    last_hash = str(record["hash"])
                    last_seq = int(record.get("seq", last_seq))
        except (OSError, ValueError, TypeError) as exc:
            self.errors.append(f"Could not read audit tail: {exc}")
        return last_hash, last_seq

    def append(
        self,
        event: str,
        *,
        actor: str = "",
        target: str = "",
        operation: str = "",
        decision: str = "",
        reason: str = "",
        data: dict[str, Any] | None = None,
    ) -> AuditEvent:
        with self._lock:
            record = AuditEvent(
                seq=self._last_seq + 1,
                timestamp=now_iso(),
                event=event,
                actor=actor,
                target=target,
                operation=operation,
                decision=decision,
                reason=reason,
                data=data or {},
            )
            if self.hash_chain:
                record.prev_hash = self._last_hash
                record.hash = sha256_text(
                    canonical_json(record.base()) + record.prev_hash
                )
            try:
                ensure_parent(self.path)
                with self.path.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(record.to_dict(), ensure_ascii=False) + "\n")
                    handle.flush()
                    os.fsync(handle.fileno())
            except OSError as exc:
                message = f"Audit write failed: {exc}"
                if self.fail_closed:
                    raise AuditError(message) from exc
                self.errors.append(message)
                return record
            self._last_hash = record.hash or self._last_hash
            self._last_seq = record.seq
            return record

    def entries(self, limit: int = 200) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        records: list[dict[str, Any]] = []
        try:
            for line in self.path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    value = json.loads(line)
                    if isinstance(value, dict):
                        records.append(value)
        except (OSError, ValueError) as exc:
            self.errors.append(f"Could not read audit log: {exc}")
        return list(reversed(records))[:limit]

    def verify(self) -> tuple[bool, list[str]]:
        """Recompute every link in the chain. Returns (ok, errors)."""
        errors: list[str] = []
        previous = GENESIS
        expected_seq = 1
        if not self.path.exists():
            return True, []
        try:
            lines = self.path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            return False, [f"Could not read audit log: {exc}"]
        for number, line in enumerate(lines, start=1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
                stored_hash = str(record.pop("hash", ""))
                stored_previous = str(record.pop("prev_hash", GENESIS))
                base = record
                if int(record.get("seq", -1)) != expected_seq:
                    errors.append(f"line {number}: sequence gap or reorder.")
                if self.hash_chain:
                    if stored_previous != previous:
                        errors.append(f"line {number}: broken previous-hash link.")
                    expected = sha256_text(canonical_json(base) + previous)
                    if stored_hash != expected:
                        errors.append(f"line {number}: record hash mismatch.")
                    previous = stored_hash
                expected_seq += 1
            except (ValueError, TypeError, AttributeError) as exc:
                errors.append(f"line {number}: malformed record ({exc}).")
        return not errors, errors

    def export(self, destination: str | Path) -> Path:
        target = Path(destination)
        ensure_parent(target)
        target.write_text(
            json.dumps(self.entries(limit=10_000), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        return target


class NullAudit:
    """No-op audit used only when ``audit.enabled`` is explicitly false."""

    def __init__(self) -> None:
        self.errors: list[str] = []

    def append(self, event: str, **kwargs: Any) -> None:
        return None

    def entries(self, limit: int = 200) -> list[dict[str, Any]]:
        return []

    def verify(self) -> tuple[bool, list[str]]:
        return True, ["Audit logging is disabled by configuration."]

    def export(self, destination: str | Path) -> Path:
        raise AuditError("Audit logging is disabled; nothing to export.")
