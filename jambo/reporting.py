"""Structured and human-readable assessment reporting."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from .models import RunSummary, SEVERITIES
from .utils import ensure_parent, now_iso


class Reporter:
    """Build one report model and render it in several formats."""

    def __init__(self, summary: RunSummary) -> None:
        self.summary = summary

    def build(self) -> dict[str, Any]:
        findings = sorted(
            self.summary.findings,
            key=lambda item: (SEVERITIES.index(item.severity), item.module),
        )
        counts = {name: 0 for name in SEVERITIES}
        for finding in findings:
            counts[finding.severity] += 1
        actions: list[str] = []
        for finding in findings:
            advice = finding.recommendation.strip()
            if advice and advice not in actions and len(actions) < 5:
                actions.append(advice)
        return {
            "generated_at": now_iso(),
            "target": self.summary.target,
            "operator": self.summary.operator,
            "mode": self.summary.mode,
            "started_at": self.summary.started_at,
            "finished_at": self.summary.finished_at,
            "risk": {
                "score": self.summary.score,
                "grade": self.summary.grade,
                "counts": counts,
            },
            "next_actions": actions,
            "findings": [item.to_dict() for item in findings],
            "modules": [item.to_dict() for item in self.summary.results],
            "safety": "Read-only assessment. Requires authorization and scope approval.",
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.build(), indent=indent, ensure_ascii=False)

    def to_markdown(self) -> str:
        report = self.build()
        risk = report["risk"]
        lines = [
            f"# JAMBO assessment - {report['target']}",
            "",
            f"*Generated {report['generated_at']} | mode `{report['mode']}`*",
            "",
            f"**Risk: {risk['grade']} ({risk['score']}/100)**",
            "",
            "Severity counts: " + ", ".join(
                f"{key} {value}" for key, value in risk["counts"].items() if value
            ) or "no findings",
            "",
            "## Findings",
            "",
        ]
        if not report["findings"]:
            lines.append("No findings were produced.")
        for finding in report["findings"]:
            lines.extend([
                f"### [{finding['severity']}] {finding['title']}",
                f"- Module: `{finding['module']}`",
                f"- Target: `{finding['target']}`",
                f"- Evidence: {finding['evidence'] or 'n/a'}",
                f"- Recommendation: {finding['recommendation'] or 'n/a'}",
                "",
            ])
        lines.extend(["## Next best actions", ""])
        if report["next_actions"]:
            lines.extend(
                f"{index}. {action}"
                for index, action in enumerate(report["next_actions"], start=1)
            )
        else:
            lines.append("No actions recorded.")
        lines.extend(["", "## Module results", ""])
        for module in report["modules"]:
            lines.append(
                f"- `{module['key']}` - {module['status']} "
                f"({module['duration_ms']} ms, {len(module['findings'])} findings)"
            )
            if module["error"]:
                lines.append(f"  - error: {module['error']}")
        lines.extend(["", "---", report["safety"]])
        return "\n".join(lines)

    def to_html(self) -> str:
        report = self.build()
        risk = report["risk"]
        rows = "\n".join(
            "<tr class='{sev}'><td>{sev}</td><td>{title}</td><td>{ev}</td><td>{rec}</td></tr>".format(
                sev=html.escape(finding["severity"]).lower(),
                title=html.escape(finding["title"]),
                ev=html.escape(finding["evidence"][:240]),
                rec=html.escape(finding["recommendation"]),
            )
            for finding in report["findings"]
        ) or "<tr><td colspan='4'>No findings were produced.</td></tr>"
        actions = "\n".join(
            f"<li>{html.escape(action)}</li>" for action in report["next_actions"]
        ) or "<li>No actions recorded.</li>"
        return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>JAMBO — {html.escape(report['target'])}</title>
<style>
body{{font:14px/1.5 system-ui,sans-serif;max-width:1000px;margin:40px auto;color:#18231f}}
h1{{color:#0B5D3B}} .card{{background:#f7f7f2;border:1px solid #d3e0da;padding:16px;border-radius:8px}}
table{{border-collapse:collapse;width:100%}} th,td{{border:1px solid #d3e0da;padding:8px;text-align:left;vertical-align:top}}
th{{background:#0B5D3B;color:#fff}} .high,.critical{{background:#fff0f0}} .medium{{background:#fff9e6}}
</style></head><body>
<h1>JAMBO assessment — {html.escape(report['target'])}</h1>
<div class="card"><strong>Risk: {html.escape(risk['grade'])} ({risk['score']}/100)</strong><br>
Generated {html.escape(report['generated_at'])} · mode {html.escape(report['mode'])} · operator {html.escape(report['operator'])}</div>
<h2>Findings</h2><table><thead><tr><th>Severity</th><th>Title</th><th>Evidence</th><th>Recommendation</th></tr></thead><tbody>
{rows}</tbody></table>
<h2>Next best actions</h2><ol>{actions}</ol>
<p><small>{html.escape(report['safety'])}</small></p></body></html>"""

    def terminal(self) -> str:
        report = self.build()
        risk = report["risk"]
        lines = [
            "JAMBO ASSESSMENT",
            f"  target  {report['target']}",
            f"  risk    {risk['grade']}  {risk['score']}/100",
            "  counts  " + (", ".join(
                f"{key} {value}" for key, value in risk["counts"].items() if value
            ) or "no findings"),
        ]
        for finding in report["findings"][:12]:
            lines.append(f"  [{finding['severity']:<8}] {finding['title'][:70]}")
        if report["next_actions"]:
            lines.append("  NEXT STEPS")
            for index, action in enumerate(report["next_actions"], start=1):
                lines.append(f"    {index}. {action}")
        return "\n".join(lines)

    def write(self, output_dir: str | Path, formats: list[str]) -> dict[str, Path]:
        base = Path(output_dir)
        base.mkdir(parents=True, exist_ok=True)
        written: dict[str, Path] = {}
        stem = f"jambo-{self.summary.target.replace(':', '_').replace('/', '_')}"
        for fmt in formats:
            if fmt == "json":
                path = base / f"{stem}.json"
                path.write_text(self.to_json(), encoding="utf-8")
            elif fmt == "markdown":
                path = base / f"{stem}.md"
                path.write_text(self.to_markdown(), encoding="utf-8")
            elif fmt == "html":
                path = base / f"{stem}.html"
                path.write_text(self.to_html(), encoding="utf-8")
            else:
                continue
            written[fmt] = path
        return written
