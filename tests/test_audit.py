from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from jambo.audit import AuditError, AuditLog


class AuditTests(unittest.TestCase):
    def test_chain_verifies(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            log = AuditLog(Path(folder) / "audit.jsonl")
            log.append("authorization.decision", decision="allow", reason="测试 ok")
            log.append("module.finished", decision="ok", data={"modules": 1})
            ok, errors = log.verify()
            self.assertTrue(ok, errors)
            self.assertEqual(len(log.entries()), 2)
            self.assertEqual(log.entries()[0]["seq"], 2)

    def test_tampering_is_detected(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "audit.jsonl"
            log = AuditLog(path)
            log.append("authorization.decision", decision="allow")
            lines = path.read_text(encoding="utf-8").splitlines()
            record = json.loads(lines[0])
            record["decision"] = "deny"
            lines[0] = json.dumps(record)
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            ok, errors = AuditLog(path).verify()
            self.assertFalse(ok)
            self.assertTrue(any("hash mismatch" in item for item in errors))

    def test_fail_closed_on_unwritable_path(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            blocker = Path(folder) / "blocker"
            blocker.write_text("file", encoding="utf-8")
            log = AuditLog(blocker / "audit.jsonl", fail_closed=True)
            with self.assertRaises(AuditError):
                log.append("run.started")

    def test_non_fail_closed_records_error(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            blocker = Path(folder) / "blocker"
            blocker.write_text("file", encoding="utf-8")
            log = AuditLog(blocker / "audit.jsonl", fail_closed=False)
            log.append("run.started")
            self.assertTrue(log.errors)


if __name__ == "__main__":
    unittest.main()
