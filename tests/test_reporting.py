from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from jambo.models import Finding, ModuleResult, RunSummary
from jambo.reporting import Reporter


def summary() -> RunSummary:
    return RunSummary(
        target="example.com", operator="tester", mode="manual",
        results=[ModuleResult(
            module="Sample", key="test.sample", target="example.com",
            status="ok", output="checked", duration_ms=12,
            findings=[Finding(
                module="Sample", target="example.com", severity="High",
                title="Exposed service <script>", evidence="port open",
                recommendation="Restrict access to the service.",
            )],
        )],
    )


class ReporterTests(unittest.TestCase):
    def test_score_and_grade(self) -> None:
        report = summary()
        self.assertEqual(report.score, 15)
        self.assertEqual(report.grade, "Guarded")

    def test_json_report(self) -> None:
        data = Reporter(summary()).build()
        self.assertEqual(data["risk"]["counts"]["High"], 1)
        self.assertEqual(data["next_actions"], ["Restrict access to the service."])

    def test_markdown_has_findings(self) -> None:
        text = Reporter(summary()).to_markdown()
        self.assertIn("[High]", text)
        self.assertIn("Restrict access", text)

    def test_html_escapes_findings(self) -> None:
        text = Reporter(summary()).to_html()
        self.assertIn("&lt;script&gt;", text)
        self.assertNotIn("<script>", text)

    def test_write_all_formats(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            written = Reporter(summary()).write(folder, ["json", "markdown", "html"])
            self.assertEqual(set(written), {"json", "markdown", "html"})
            for path in written.values():
                self.assertTrue(Path(path).is_file())

    def test_terminal_contains_risk(self) -> None:
        self.assertIn("Guarded", Reporter(summary()).terminal())


if __name__ == "__main__":
    unittest.main()
