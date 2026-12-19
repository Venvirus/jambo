"""Small, dependency-light helpers shared across the framework."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import socket
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import urlsplit


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def sha256_file(path: Path, limit: int = 256 * 1024 * 1024) -> str:
    digest = hashlib.sha256()
    read = 0
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            read += len(chunk)
            if read > limit:
                raise ValueError(f"File exceeds integrity size limit: {path}")
            digest.update(chunk)
    return digest.hexdigest()


def normalize_target(value: str) -> str:
    """Strip URL/credentials/port/fragment noise and return a comparable host."""
    raw = (value or "").strip()
    if not raw:
        return ""
    if "://" not in raw and not raw.startswith("//"):
        candidate = "//" + raw
    else:
        candidate = raw
    try:
        parts = urlsplit(candidate)
        host = parts.hostname or ""
    except ValueError:
        host = ""
    if not host:
        host = re.split(r"[/:?#]", raw, maxsplit=1)[0]
    return host.strip().strip("[]").rstrip(".").lower()


def classify_target(value: str) -> tuple[str, str]:
    """Return (normalized host, kind) for a domain, IP or local sentinel."""
    host = normalize_target(value)
    if not host:
        return "", ""
    if host in {"localhost", "127.0.0.1", "::1", "local"}:
        return host, "local"
    try:
        address = ipaddress.ip_address(host)
        return host, f"ipv{address.version}"
    except ValueError:
        if re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", host):
            return host, "domain"
        return host, "unknown"


def is_private_address(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_private
    except ValueError:
        return False


def parse_port_spec(value: str, maximum: int = 2000) -> list[int]:
    ports: set[int] = set()
    for part in (value or "").replace(" ", "").split(","):
        if not part:
            continue
        if "-" in part:
            start_text, end_text = part.split("-", 1)
            if not (start_text.isdigit() and end_text.isdigit()):
                raise ValueError(f"Invalid port range: {part}")
            start, end = int(start_text), int(end_text)
            if start > end:
                raise ValueError(f"Port range is reversed: {part}")
            ports.update(range(start, end + 1))
        elif part.isdigit():
            ports.add(int(part))
        else:
            raise ValueError(f"Invalid port entry: {part}")
    if not ports:
        raise ValueError("Enter at least one port.")
    if any(port < 1 or port > 65535 for port in ports):
        raise ValueError("Ports must be between 1 and 65535.")
    if len(ports) > maximum:
        raise ValueError(f"Limit a scan to {maximum} ports per run.")
    return sorted(ports)


def run_command(args: Iterable[str], timeout: int = 10) -> tuple[int, str]:
    """Run a read-only command without a shell, with a hard timeout."""
    argv = [str(item) for item in args]
    try:
        completed = subprocess.run(
            argv, capture_output=True, text=True, timeout=timeout, check=False
        )
        output = (completed.stdout or "") + (completed.stderr or "")
        return completed.returncode, output.strip()
    except FileNotFoundError:
        return 127, f"Command not available: {argv[0]}"
    except subprocess.TimeoutExpired:
        return 124, f"Command timed out after {timeout}s: {argv[0]}"
    except OSError as exc:
        return 1, f"Command failed: {exc}"


def friendly_error(exc: BaseException) -> str:
    if isinstance(exc, socket.gaierror):
        return f"Name resolution failed: {exc}"
    if isinstance(exc, socket.timeout):
        return "Network operation timed out."
    if isinstance(exc, TimeoutError):
        return "Operation timed out."
    if isinstance(exc, PermissionError):
        return "Permission denied."
    return f"{type(exc).__name__}: {exc}"


def ensure_parent(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)


def env_override(name: str) -> str | None:
    return os.environ.get(name)
