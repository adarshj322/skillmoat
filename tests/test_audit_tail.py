import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from skillmoat import cli
from skillmoat.gate import append_audit, verify_audit
from skillmoat.manifest import canonical_json


class AuditTailCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.audit = self.dir / "audit.jsonl"

    def tearDown(self):
        self.tmp.cleanup()

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def run_tail(self, limit, path=None):
        return self.run_cli([
            "audit-tail", str(self.audit if path is None else path),
            "--limit", str(limit),
        ])

    def add_entries(self, count):
        entries = []
        for i in range(count):
            entries.append(append_audit(self.audit, {
                "tool": "skillmoat_gate",
                "decision": {"allow": i % 2 == 0, "reason": f"reason-{i}",
                             "skill": "demo", "action": "tool",
                             "request": {"action": "tool", "tool": "Read"},
                             "manifest_sha256": "sha256:test"},
            }))
        return entries

    def snapshot(self):
        if not self.dir.exists():
            return None
        return {
            p.relative_to(self.dir).as_posix(): p.read_bytes()
            for p in sorted(self.dir.rglob("*")) if p.is_file()
        }

    def test_valid_tail_prints_last_limit_in_log_order(self):
        entries = self.add_entries(3)
        code, out, err = self.run_tail(2)
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        result = json.loads(out)
        self.assertEqual(list(result), ["entries", "verification"])
        self.assertEqual(result["verification"], verify_audit(self.audit))
        self.assertEqual(result["verification"], {"ok": True, "entries": 3, "errors": []})
        self.assertEqual(result["entries"], [
            {"line": 2, "entry": entries[1], "verified": True},
            {"line": 3, "entry": entries[2], "verified": True},
        ])
        self.assertEqual(out, json.dumps(result, indent=2, sort_keys=True) + "\n")
        self.assertEqual(self.run_tail(2), (code, out, err))

    def test_limit_larger_than_log_returns_all_entries(self):
        entries = self.add_entries(2)
        code, out, err = self.run_tail(100)
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(json.loads(out)["entries"], [
            {"line": 1, "entry": entries[0], "verified": True},
            {"line": 2, "entry": entries[1], "verified": True},
        ])

    def test_empty_existing_log_succeeds_with_no_entries(self):
        self.audit.write_text("")
        code, out, err = self.run_tail(5)
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(json.loads(out), {
            "entries": [],
            "verification": {"ok": True, "entries": 0, "errors": []},
        })

    def test_early_tamper_outside_tail_still_marks_tail_unverified(self):
        self.add_entries(3)
        lines = self.audit.read_text().splitlines()
        first = json.loads(lines[0])
        first["decision"]["allow"] = not first["decision"]["allow"]
        lines[0] = json.dumps(first)
        self.audit.write_text("\n".join(lines) + "\n")

        code, out, err = self.run_tail(1)
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        result = json.loads(out)
        self.assertEqual(result["verification"], verify_audit(self.audit))
        self.assertFalse(result["verification"]["ok"])
        self.assertIn("line 1: entry_hash mismatch", result["verification"]["errors"])
        self.assertEqual(len(result["entries"]), 1)
        self.assertEqual(result["entries"][0]["line"], 3)
        self.assertFalse(result["entries"][0]["verified"])

    def test_tampered_tail_entry_is_unverified_and_exits_one(self):
        entries = self.add_entries(2)
        lines = self.audit.read_text().splitlines()
        last = json.loads(lines[1])
        last["decision"]["reason"] = "tampered"
        lines[1] = json.dumps(last)
        self.audit.write_text("\n".join(lines) + "\n")

        code, out, err = self.run_tail(1)
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        result = json.loads(out)
        self.assertEqual(result["verification"], verify_audit(self.audit))
        self.assertFalse(result["entries"][0]["verified"])
        self.assertEqual(result["entries"][0]["entry"], last)
        self.assertNotEqual(result["entries"][0]["entry"], entries[1])

    def test_malformed_and_non_object_lines_do_not_crash(self):
        self.add_entries(2)
        with self.audit.open("a", encoding="utf-8") as f:
            f.write("{not json\n")
            f.write("[1, 2, 3]\n")

        code, out, err = self.run_tail(2)
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        self.assertNotIn("Traceback", err)
        result = json.loads(out)
        self.assertEqual(result["verification"], verify_audit(self.audit))
        self.assertFalse(result["verification"]["ok"])
        self.assertEqual(result["entries"], [
            {"line": 3, "entry": None, "verified": False},
            {"line": 4, "entry": None, "verified": False},
        ])

    def test_blank_lines_are_skipped_without_shifting_line_numbers(self):
        entries = self.add_entries(2)
        lines = self.audit.read_text().splitlines()
        self.audit.write_text(lines[0] + "\n\n" + lines[1] + "\n\n")

        code, out, err = self.run_tail(1)
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        result = json.loads(out)
        self.assertTrue(result["verification"]["ok"])
        self.assertEqual(result["verification"]["entries"], 2)
        self.assertEqual(result["entries"], [
            {"line": 3, "entry": entries[1], "verified": True},
        ])

    def test_invalid_limits_fail_cleanly_before_reading(self):
        self.add_entries(1)
        for limit in ("0", "-1", "abc", "1.5", ""):
            with self.subTest(limit=limit):
                code, out, err = self.run_tail(limit)
                self.assertEqual(code, 1)
                self.assertEqual(out, "")
                self.assertTrue(err.startswith("skillmoat: "), err)
                self.assertEqual(err.count("\n"), 1, err)
                self.assertNotIn("Traceback", err)

    def test_missing_and_directory_paths_fail_cleanly(self):
        missing = self.dir / "missing.jsonl"
        directory = self.dir / "isdir"
        directory.mkdir()
        for path in (missing, directory):
            with self.subTest(path=path):
                code, out, err = self.run_tail(1, path=path)
                self.assertEqual(code, 1)
                self.assertEqual(out, "")
                self.assertTrue(err.startswith("skillmoat: "), err)
                self.assertEqual(err.count("\n"), 1, err)
                self.assertNotIn("Traceback", err)

    def test_unreadable_path_fails_cleanly(self):
        if os.geteuid() == 0:
            self.skipTest("root can read chmod 000 files")
        self.audit.write_text("")
        self.audit.chmod(0)
        try:
            code, out, err = self.run_tail(1)
        finally:
            self.audit.chmod(0o644)
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertTrue(err.startswith("skillmoat: "), err)
        self.assertEqual(err.count("\n"), 1, err)
        self.assertNotIn("Traceback", err)

    def test_missing_limit_is_usage_error(self):
        self.add_entries(1)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as raised:
                with contextlib.redirect_stdout(io.StringIO()):
                    cli.main(["audit-tail", str(self.audit)])
        self.assertEqual(raised.exception.code, 2)

    def test_tail_is_read_only_on_success_and_failure(self):
        self.add_entries(2)
        before = self.snapshot()
        self.assertEqual(self.run_tail(1)[0], 0)
        self.assertEqual(self.snapshot(), before)
        with self.audit.open("a", encoding="utf-8") as f:
            f.write("{broken\n")
        before = self.snapshot()
        self.assertEqual(self.run_tail(1)[0], 1)
        self.assertEqual(self.snapshot(), before)

    def test_audit_verify_output_and_entry_hashing_are_unchanged(self):
        self.add_entries(2)
        result = verify_audit(self.audit)
        code, out, err = self.run_cli(["audit-verify", str(self.audit)])
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(out, json.dumps(result, indent=2, sort_keys=True) + "\n")
        self.assertEqual(result, {"ok": True, "entries": 2, "errors": []})

        line = self.audit.read_text().splitlines()[0]
        entry = json.loads(line)
        body = {k: v for k, v in entry.items() if k != "entry_hash"}
        expected = "sha256:" + hashlib.sha256(canonical_json(body).encode()).hexdigest()
        self.assertEqual(entry["prev_hash"], "GENESIS")
        self.assertEqual(entry["entry_hash"], expected)
        self.assertEqual(line, canonical_json(entry))


if __name__ == "__main__":
    unittest.main()
