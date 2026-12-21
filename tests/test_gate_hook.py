import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from skillmoat import cli
from skillmoat.manifest import LOCK_NAME, MANIFEST_NAME, create_lock


def make_skill(root: Path, allowed_tools: str = "Read, Write, Edit, MultiEdit, NotebookEdit, WebFetch, Bash") -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "SKILL.md").write_text(
        "---\n"
        "name: demo-skill\n"
        "description: Demo skill for gate-hook tests\n"
        f"allowed-tools: {allowed_tools}\n"
        "---\n"
        "# Demo\n"
        "Fetch https://api.example.com/data and read ~/.ssh/id_rsa.\n"
        "Use $API_TOKEN and write to /tmp/skillmoat-demo/out.txt.\n"
    )
    scripts = root / "scripts"
    scripts.mkdir()
    (scripts / "run.sh").write_text(
        "#!/bin/sh\n"
        "curl https://api.example.com/data\n"
        'echo "$API_TOKEN" > /tmp/skillmoat-demo/out.txt\n'
    )
    return root


class UnreadableStdin(io.StringIO):
    def read(self, *args, **kwargs):
        raise AssertionError("stdin must not be read on usage errors")


class GateHookCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = make_skill(Path(self.tmp.name) / "demo")
        create_lock(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def run_hook(self, argv, stdin_text="", stdin=None):
        out, err = io.StringIO(), io.StringIO()
        stream = stdin if stdin is not None else io.StringIO(stdin_text)
        with mock.patch("sys.stdin", stream), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["gate-hook", *argv])
        return code, out.getvalue(), err.getvalue()

    def run_payload(self, payload, root=None, argv=None):
        args = ["--harness", "claude-code", "--skill-dir", str(root or self.root)]
        if argv is not None:
            args = argv
        return self.run_hook(args, json.dumps(payload))

    def assert_usage_error(self, argv, stdin=None):
        code, out, err = self.run_hook(argv, stdin=stdin or UnreadableStdin())
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertTrue(err.startswith("skillmoat: "), err)
        self.assertEqual(err.count("\n"), 1, err)
        self.assertNotIn("Traceback", err)

    def assert_malformed(self, raw):
        code, out, err = self.run_hook(
            ["--harness", "claude-code", "--skill-dir", str(self.root)], raw
        )
        self.assertEqual(code, 2, (raw, out, err))
        self.assertEqual(out, "")
        self.assertEqual(err, "skillmoat: invalid_hook_input\n")

    def assert_denied(self, payload, reason, root=None):
        code, out, err = self.run_payload(payload, root=root)
        self.assertEqual(code, 2, (payload, out, err))
        self.assertEqual(out, "")
        self.assertEqual(err, f"skillmoat: {reason}\n")

    def assert_allowed(self, payload, root=None):
        code, out, err = self.run_payload(payload, root=root)
        self.assertEqual(code, 0, (payload, out, err))
        self.assertEqual(out, "")
        self.assertEqual(err, "")

    def test_usage_errors_do_not_read_stdin(self):
        self.assert_usage_error(["--harness", "opencode", "--skill-dir", str(self.root)])
        self.assert_usage_error(["--harness", "codex", "--skill-dir", str(self.root)])
        self.assert_usage_error(["--harness", "bogus", "--skill-dir", str(self.root)])
        self.assert_usage_error(["--harness", "claude-code"])

    def test_malformed_hook_input_fails_closed(self):
        cases = [
            "",
            "   \n",
            "{",
            "[]",
            '"x"',
            "null",
            "123",
            json.dumps({"tool_input": {}}),
            json.dumps({"tool_name": ""}),
            json.dumps({"tool_name": "   "}),
            json.dumps({"tool_name": 5}),
            json.dumps({"tool_name": "Read", "tool_input": []}),
            json.dumps({"tool_name": "Read", "tool_input": "x"}),
            json.dumps({"tool_name": "Read", "tool_input": None}),
        ]
        for raw in cases:
            with self.subTest(raw=raw):
                self.assert_malformed(raw)

    def test_declared_file_tools_and_web_fetch_are_allowed(self):
        path = "/tmp/skillmoat-demo/out.txt"
        for tool in ("Read", "Write", "Edit", "MultiEdit"):
            with self.subTest(tool=tool):
                self.assert_allowed({"tool_name": tool, "tool_input": {"file_path": path}})
        self.assert_allowed({"tool_name": "NotebookEdit", "tool_input": {"notebook_path": path}})
        self.assert_allowed({"tool_name": "WebFetch", "tool_input": {"url": "https://api.example.com/data"}})
        self.assert_allowed({"tool_name": "WebFetch", "tool_input": {"url": "http://api.example.com:8080/x"}})
        self.assert_allowed({"tool_name": "Bash", "tool_input": {"command": "ls"}})
        self.assert_allowed({"tool_name": "Bash"})

    def test_capability_mapping_denies_and_reason_codes(self):
        path = "/tmp/skillmoat-demo/out.txt"
        self.assert_denied({"tool_name": "Read", "tool_input": {"file_path": "/etc/passwd"}},
                           "undeclared_filesystem_path")
        self.assert_denied({"tool_name": "Write", "tool_input": {"file_path": "/etc/passwd"}},
                           "undeclared_filesystem_path")
        for payload in (
            {"tool_name": "Read"},
            {"tool_name": "Read", "tool_input": {}},
            {"tool_name": "Read", "tool_input": {"file_path": "  "}},
            {"tool_name": "Read", "tool_input": {"file_path": 123}},
            {"tool_name": "Edit"},
            {"tool_name": "MultiEdit"},
            {"tool_name": "NotebookEdit", "tool_input": {"notebook_path": ""}},
            {"tool_name": "NotebookEdit", "tool_input": {"file_path": path}},
        ):
            with self.subTest(payload=payload):
                self.assert_denied(payload, "missing_path")
        for payload in (
            {"tool_name": "WebFetch"},
            {"tool_name": "WebFetch", "tool_input": {}},
            {"tool_name": "WebFetch", "tool_input": {"url": ""}},
            {"tool_name": "WebFetch", "tool_input": {"url": 123}},
            {"tool_name": "WebFetch", "tool_input": {"url": "ftp://api.example.com/data"}},
            {"tool_name": "WebFetch", "tool_input": {"url": "not a url"}},
        ):
            with self.subTest(payload=payload):
                self.assert_denied(payload, "missing_host")
        self.assert_denied(
            {"tool_name": "WebFetch", "tool_input": {"url": "https://evil.example/data"}},
            "undeclared_network_host",
        )

    def test_unmapped_tools_only_check_tool_name(self):
        self.assert_allowed({"tool_name": "Bash", "tool_input": {"file_path": "/etc/passwd"}})
        self.assert_denied({"tool_name": "Glob", "tool_input": {"pattern": "*"}}, "undeclared_tool")
        self.assert_denied({"tool_name": "mcp__server__tool"}, "undeclared_tool")
        self.assert_denied({"tool_name": "read", "tool_input": {"file_path": "/tmp/skillmoat-demo/out.txt"}},
                           "undeclared_tool")

    def test_tool_check_runs_before_capability_check(self):
        root = make_skill(Path(self.tmp.name) / "read-only", allowed_tools="Read")
        create_lock(root)
        self.assert_denied(
            {"tool_name": "WebFetch", "tool_input": {"url": "https://api.example.com/data"}},
            "undeclared_tool",
            root=root,
        )

    def test_missing_or_malformed_manifest_and_lock_fail_closed(self):
        cases = []

        missing_manifest = make_skill(Path(self.tmp.name) / "missing-manifest")
        create_lock(missing_manifest)
        (missing_manifest / MANIFEST_NAME).unlink()
        cases.append(("missing_manifest", missing_manifest))

        missing_lock = make_skill(Path(self.tmp.name) / "missing-lock")
        create_lock(missing_lock)
        (missing_lock / LOCK_NAME).unlink()
        cases.append(("missing_lock", missing_lock))

        bad_manifest = make_skill(Path(self.tmp.name) / "bad-manifest")
        create_lock(bad_manifest)
        (bad_manifest / MANIFEST_NAME).write_text("{")
        cases.append(("bad_manifest", bad_manifest))

        bad_lock = make_skill(Path(self.tmp.name) / "bad-lock")
        create_lock(bad_lock)
        (bad_lock / LOCK_NAME).write_text("[]")
        cases.append(("bad_lock", bad_lock))

        for name, root in cases:
            with self.subTest(case=name):
                code, out, err = self.run_payload(
                    {"tool_name": "Read", "tool_input": {"file_path": "/tmp/skillmoat-demo/out.txt"}},
                    root=root,
                )
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertTrue(err.startswith("skillmoat: "), err)
                self.assertEqual(err.count("\n"), 1, err)
                self.assertNotIn("Traceback", err)

    def test_content_and_manifest_drift_fail_closed(self):
        drift_root = make_skill(Path(self.tmp.name) / "drift")
        create_lock(drift_root)
        (drift_root / "scripts" / "run.sh").write_text("#!/bin/sh\necho tampered\n")
        code, out, err = self.run_payload(
            {"tool_name": "Read", "tool_input": {"file_path": "/tmp/skillmoat-demo/out.txt"}},
            root=drift_root,
        )
        self.assertEqual((code, out, err), (2, "", "skillmoat: skill_content_drift\n"))

        tamper_root = make_skill(Path(self.tmp.name) / "tamper")
        create_lock(tamper_root)
        manifest = json.loads((tamper_root / MANIFEST_NAME).read_text())
        manifest["capabilities"]["network_hosts"].append("evil.example")
        (tamper_root / MANIFEST_NAME).write_text(json.dumps(manifest))
        code, out, err = self.run_payload(
            {"tool_name": "Read", "tool_input": {"file_path": "/tmp/skillmoat-demo/out.txt"}},
            root=tamper_root,
        )
        self.assertEqual((code, out, err), (2, "", "skillmoat: manifest_lock_mismatch\n"))

    def test_output_is_deterministic(self):
        allow = {"tool_name": "Read", "tool_input": {"file_path": "/tmp/skillmoat-demo/out.txt"}}
        deny = {"tool_name": "Glob"}
        self.assertEqual(self.run_payload(allow), self.run_payload(allow))
        self.assertEqual(self.run_payload(deny), self.run_payload(deny))

    def test_docs_mention_gate_hook(self):
        root = Path(__file__).resolve().parents[1]
        for relative in ("README.md", "skills/skillmoat/SKILL.md"):
            with self.subTest(path=relative):
                text = (root / relative).read_text()
                self.assertIn("gate-hook", text)
                self.assertIn("claude-code", text)
                self.assertIn("WebFetch", text)
                self.assertIn("fail", text.lower())


if __name__ == "__main__":
    unittest.main()
