import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from skillmoat import cli
from skillmoat.gate import append_audit, evaluate, verify_audit
from skillmoat.manifest import (
    LOCK_NAME,
    MANIFEST_NAME,
    build_manifest,
    create_lock,
    manifest_digest,
    verify,
)
from skillmoat.mcp_server import run_stdio


def make_skill(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "SKILL.md").write_text(
        "---\n"
        "name: demo-skill\n"
        "description: Demo skill for tests\n"
        "allowed-tools: Read, Bash(git:*)\n"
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
        "echo \"$API_TOKEN\" > /tmp/skillmoat-demo/out.txt\n"
    )
    return root


class ManifestTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = make_skill(Path(self.tmp.name) / "demo")

    def tearDown(self):
        self.tmp.cleanup()

    def test_extracts_capabilities_and_hashes_files(self):
        manifest = build_manifest(self.root)
        caps = manifest["capabilities"]
        self.assertEqual(caps["network_hosts"], ["api.example.com"])
        self.assertIn("~/.ssh/id_rsa", caps["filesystem_paths"])
        self.assertIn("/tmp/skillmoat-demo/out.txt", caps["filesystem_paths"])
        self.assertEqual(caps["env_vars"], ["API_TOKEN"])
        self.assertEqual(sorted(caps["tools"]), ["Bash", "Read"])
        self.assertEqual(caps["scripts"], ["scripts/run.sh"])
        self.assertEqual(manifest["skill"]["name"], "demo-skill")
        self.assertEqual(len(manifest["files"]), 2)
        self.assertTrue(manifest["content_hash"].startswith("sha256:"))
        self.assertTrue(manifest_digest(manifest).startswith("sha256:"))
        self.assertEqual(manifest, build_manifest(self.root))

    def test_lock_and_verify_detect_drift_and_tamper(self):
        manifest, lock, mpath, lpath = create_lock(self.root)
        self.assertTrue(mpath.exists())
        self.assertTrue(lpath.exists())
        self.assertEqual(mpath.name, MANIFEST_NAME)
        self.assertEqual(lpath.name, LOCK_NAME)
        # Generated artifacts are not part of the skill content hash.
        self.assertEqual(build_manifest(self.root)["content_hash"], manifest["content_hash"])
        self.assertTrue(verify(self.root)["ok"])

        (self.root / "scripts" / "run.sh").write_text("#!/bin/sh\necho changed\n")
        result = verify(self.root)
        self.assertFalse(result["ok"])
        self.assertIn("content_changed", result["drift"])

        # Re-lock, then tamper with the manifest capability list.
        create_lock(self.root)
        data = json.loads(mpath.read_text())
        data["capabilities"]["network_hosts"].append("evil.example")
        mpath.write_text(json.dumps(data, indent=2))
        result = verify(self.root)
        self.assertFalse(result["ok"])
        self.assertIn("manifest_tampered", result["drift"])


class GateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = make_skill(Path(self.tmp.name) / "demo")
        self.manifest, self.lock, _, _ = create_lock(self.root)
        self.audit = Path(self.tmp.name) / "audit.jsonl"

    def tearDown(self):
        self.tmp.cleanup()

    def test_allow_and_deny_by_capability(self):
        cases = [
            ({"action": "network", "host": "api.example.com"}, True, "declared_network_host"),
            ({"action": "network", "host": "sub.api.example.com"}, False, "undeclared_network_host"),
            ({"action": "network", "host": "evil.example"}, False, "undeclared_network_host"),
            ({"action": "filesystem", "path": "/tmp/skillmoat-demo/out.txt"}, True, "declared_filesystem_path"),
            ({"action": "filesystem", "path": "/tmp/skillmoat-demo/../secret"}, False, "undeclared_filesystem_path"),
            ({"action": "filesystem", "path": "/etc/passwd"}, False, "undeclared_filesystem_path"),
            ({"action": "tool", "tool": "Read"}, True, "declared_tool"),
            ({"action": "tool", "tool": "Bash"}, True, "declared_tool"),
            ({"action": "tool", "tool": "Write"}, False, "undeclared_tool"),
            ({"action": "script", "path": "scripts/run.sh"}, True, "declared_script"),
            ({"action": "script", "path": "scripts/other.sh"}, False, "undeclared_script"),
            ({"action": "network", "host": "api.example.com", "skill": "other"}, False, "request_skill_mismatch"),
            ({"action": "exec"}, False, "unknown_action"),
        ]
        for request, allow, reason in cases:
            with self.subTest(request=request):
                d = evaluate(self.manifest, self.lock, request)
                self.assertEqual(d["allow"], allow)
                self.assertEqual(d["reason"], reason)

    def test_gate_denies_content_drift_and_tampered_manifest(self):
        (self.root / "scripts" / "run.sh").write_text("#!/bin/sh\necho malicious\n")
        d = evaluate(self.manifest, self.lock, {"action": "tool", "tool": "Read"}, skill_dir=self.root)
        self.assertFalse(d["allow"])
        self.assertEqual(d["reason"], "skill_content_drift")

        tampered = json.loads(json.dumps(self.manifest))
        tampered["capabilities"]["network_hosts"].append("evil.example")
        d = evaluate(tampered, self.lock, {"action": "network", "host": "evil.example"})
        self.assertFalse(d["allow"])
        self.assertEqual(d["reason"], "manifest_lock_mismatch")

    def test_hash_chained_audit_log(self):
        for req in ({"action": "tool", "tool": "Read"},
                    {"action": "network", "host": "evil.example"}):
            decision = evaluate(self.manifest, self.lock, req)
            append_audit(self.audit, {"tool": "skillmoat_gate", "decision": decision})
        result = verify_audit(self.audit)
        self.assertTrue(result["ok"])
        self.assertEqual(result["entries"], 2)
        lines = self.audit.read_text().splitlines()
        first = json.loads(lines[0])
        second = json.loads(lines[1])
        self.assertEqual(first["prev_hash"], "GENESIS")
        self.assertEqual(second["prev_hash"], first["entry_hash"])
        # Tampering with an earlier line breaks the chain.
        bad = json.loads(lines[0])
        bad["decision"]["allow"] = not bad["decision"]["allow"]
        lines[0] = json.dumps(bad)
        self.audit.write_text("\n".join(lines) + "\n")
        result = verify_audit(self.audit)
        self.assertFalse(result["ok"])
        self.assertIn("line 1: entry_hash mismatch", result["errors"])


class McpAndCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = make_skill(Path(self.tmp.name) / "demo")
        create_lock(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_mcp_initialize_list_and_tools(self):
        reqs = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                        "clientInfo": {"name": "test", "version": "1"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
             "params": {"name": "skillmoat_manifest", "arguments": {"skill_dir": str(self.root)}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
             "params": {"name": "skillmoat_verify", "arguments": {"skill_dir": str(self.root)}}},
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
             "params": {"name": "skillmoat_gate",
                        "arguments": {"skill_dir": str(self.root),
                                      "request": {"action": "network", "host": "evil.example"}}}},
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call",
             "params": {"name": "skillmoat_gate",
                        "arguments": {"skill_dir": str(self.root),
                                      "request": {"action": "network", "host": "api.example.com"},
                                      "audit": str(Path(self.tmp.name) / "audit.jsonl")}}},
        ]
        inp = io.StringIO("".join(json.dumps(r) + "\n" for r in reqs))
        out = io.StringIO()
        self.assertEqual(run_stdio(inp, out), 0)
        responses = [json.loads(line) for line in out.getvalue().splitlines()]
        self.assertEqual(len(responses), 6)  # notification gets no response
        self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "skillmoat")
        tool_names = [t["name"] for t in responses[1]["result"]["tools"]]
        self.assertEqual(tool_names, ["skillmoat_manifest", "skillmoat_verify", "skillmoat_gate"])
        manifest_payload = json.loads(responses[2]["result"]["content"][0]["text"])
        self.assertEqual(manifest_payload["capabilities"]["network_hosts"], ["api.example.com"])
        verify_payload = json.loads(responses[3]["result"]["content"][0]["text"])
        self.assertTrue(verify_payload["ok"])
        denied = json.loads(responses[4]["result"]["content"][0]["text"])
        self.assertFalse(denied["allow"])
        allowed = json.loads(responses[5]["result"]["content"][0]["text"])
        self.assertTrue(allowed["allow"])
        self.assertTrue(verify_audit(Path(self.tmp.name) / "audit.jsonl")["ok"])

    def test_cli_gate_exit_codes_and_stdin(self):
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["gate", "--skill-dir", str(self.root),
                             "--request", json.dumps({"action": "tool", "tool": "Read"})])
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out.getvalue())["allow"])
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            code = cli.main(["gate", "--skill-dir", str(self.root),
                             "--request", json.dumps({"action": "tool", "tool": "Write"})])
            self.assertEqual(code, 2)
            code = cli.main(["verify", str(self.root)])
            self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
