"""File integrity baselines and comparison (SHA-256 manifests)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from ..base import make_finding, make_result
from ...engine import RunContext
from ...utils import ensure_parent, now_iso, sha256_file

NAME = "File Integrity Monitor"
SPEC = {
    "key": "defensive.integrity.files",
    "name": NAME,
    "side": "defensive",
    "category": "Integrity",
    "operation": "defensive.integrity",
    "description": "Create or verify a SHA-256 manifest of configured local paths. No files are modified.",
    "passive": True,
    "risk": "Low",
    "tags": ("integrity", "sha256", "local", "defensive"),
    "impact": "routine",
}
MAX_FILES = 5000


def _collect(roots: list[str]) -> dict[str, str]:
    digests: dict[str, str] = {}
    for root in roots:
        base = Path(root)
        if not base.exists():
            continue
        targets = [base] if base.is_file() else [
            item for item in base.rglob("*") if item.is_file() and not item.is_symlink()
        ]
        for item in targets[:MAX_FILES]:
            try:
                digests[str(item.resolve())] = sha256_file(item)
            except (OSError, ValueError):
                continue
    return digests


def run(ctx: RunContext):
    roots = [str(item) for item in ctx.config.get("modules.integrity_paths", [])]
    manifest = Path(str(ctx.config.get("modules.integrity_manifest", "./data/integrity.json")))
    current = _collect(roots)
    lines = [f"paths: {', '.join(roots) or '(none configured)'}",
             f"files observed: {len(current)}", f"manifest: {manifest}"]

    if not manifest.exists():
        ensure_parent(manifest)
        payload = {"created_at": now_iso(), "files": current}
        manifest.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
        lines.append("baseline created — run again to detect changes.")
        return make_result(ctx, NAME, SPEC["key"], lines, [], {
            "mode": "baseline", "files": len(current), "manifest": str(manifest),
        })

    try:
        payload = json.loads(manifest.read_text(encoding="utf-8"))
        baseline = payload.get("files", {})
    except (OSError, ValueError) as exc:
        return make_result(
            ctx, NAME, SPEC["key"], lines + [f"Manifest unreadable: {exc}"],
            status="error", error=f"Manifest unreadable: {exc}",
        )
    added = sorted(set(current) - set(baseline))
    removed = sorted(set(baseline) - set(current))
    changed = sorted(
        path for path in set(current) & set(baseline)
        if current[path] != baseline[path]
    )
    lines.append(f"added: {len(added)}   modified: {len(changed)}   removed: {len(removed)}")
    for path in (added + changed + removed)[:20]:
        lines.append(f"  {path}")

    findings = []
    for label, items in (("added", added), ("modified", changed), ("removed", removed)):
        if items:
            findings.append(make_finding(
                NAME, "local", "Medium", f"Integrity baseline: {len(items)} file(s) {label}",
                "Examples: " + ", ".join(items[:5]),
                "Review each change against an approved change record.", "integrity",
            ))
    return make_result(ctx, NAME, SPEC["key"], lines, findings, {
        "mode": "verify", "added": added, "modified": changed, "removed": removed,
        "baseline_created_at": payload.get("created_at", ""),
    })
