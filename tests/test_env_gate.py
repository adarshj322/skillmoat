import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from skillmoat import cli
from skillmoat.gate import evaluate, verify_audit
from skillmoat.manifest import create_lock, manifest_digest

REPO_ROOT = Path(__file__).resolve().parents[1]


def make_skill(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "SKILL.md").write_text(
        "---\n"
        "name: demo-skill\n"
        "description: Demo skill for env gate tests\n"
        "allowed-tools: Read\n"
        "---\n"
        "# Demo\n"
        "Use $API_TOKEN to call https://api.example.com/data.\n"
    )
    return root


class EnvGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = make_skill(Path(self.tmp.name) / "demo")
        self.manifest, self.lock, _, _ = create_lock(self.root)
        self.audit = Path(self.tmp.name) / "audit.jsonl"

    def tearDown(self):
        self.tmp.cleanup()

    def test_allow_declared_env_var(self):
        decision = evaluate(
            self.manifest, self.lock, {"action": "env", "name": "API_TOKEN"}
        )
        self.assertTrue(decision["allow"])
        self.assertEqual(decision["reason"], "declared_env_var")
        self.assertEqual(decision["action"], "env")
        self.assertEqual(decision["skill"], self.lock["skill"])
        self.assertEqual(decision["manifest_sha256"], self.lock["manifest_sha256"])

    def test_deny_undeclared_env_var(self):
        decision = evaluate(
            self.manifest, self.lock, {"action": "env", "name": "OTHER_TOKEN"}
        )
        self.assertFalse(decision["allow"])
        self.assertEqual(decision["reason"], "undeclared_env_var")

    def test_exact_case_sensitive_no_prefix_wildcards(self):
        for name in ("api_token", "API_", "API_TOKEN_EXTRA"):
            with self.subTest(name=name):
                decision = evaluate(
                    self.manifest, self.lock, {"action": "env", "name": name}
                )
                self.assertFalse(decision["allow"])
                self.assertEqual(decision["reason"], "undeclared_env_var")

    def test_trims_surrounding_whitespace_only(self):
        allowed = evaluate(
            self.manifest, self.lock, {"action": "env", "name": "  API_TOKEN  "}
        )
        self.assertTrue(allowed["allow"])
        self.assertEqual(allowed["reason"], "declared_env_var")
        for name in ("API TOKEN", "API\nTOKEN"):
            with self.subTest(name=name):
                decision = evaluate(
                    self.manifest, self.lock, {"action": "env", "name": name}
                )
                self.assertFalse(decision["allow"])
                self.assertEqual(decision["reason"], "undeclared_env_var")

    def test_missing_blank_and_non_string_name_denies(self):
        requests = [
            {"action": "env"},
            {"action": "env", "name": ""},
            {"action": "env", "name": "   "},
            {"action": "env", "name": None},
            {"action": "env", "name": 123},
            {"action": "env", "name": ["API_TOKEN"]},
        ]
        for request in requests:
            with self.subTest(request=request):
                decision = evaluate(self.manifest, self.lock, request)
                self.assertFalse(decision["allow"])
                self.assertEqual(decision["reason"], "missing_env")

    def test_non_string_manifest_env_entry_never_matches_or_raises(self):
        manifest = json.loads(json.dumps(self.manifest))
        manifest["capabilities"]["env_vars"] = [None, "API_TOKEN"]
        lock = dict(self.lock)
        lock["manifest_sha256"] = manifest_digest(manifest)
        decision = evaluate(manifest, lock, {"action": "env", "name": "API_TOKEN"})
        self.assertTrue(decision["allow"])
        self.assertEqual(decision["reason"], "declared_env_var")
        decision = evaluate(manifest, lock, {"action": "env", "name": "None"})
        self.assertFalse(decision["allow"])
        self.assertEqual(decision["reason"], "undeclared_env_var")

    def test_action_casing_is_normalized(self):
        decision = evaluate(
            self.manifest, self.lock, {"action": "ENV", "name": "API_TOKEN"}
        )
        self.assertTrue(decision["allow"])
        self.assertEqual(decision["action"], "env")
        self.assertEqual(decision["reason"], "declared_env_var")

    def test_cli_exit_codes_and_audit(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main([
                "gate", "--skill-dir", str(self.root), "--audit", str(self.audit),
                "--request", json.dumps({"action": "env", "name": "API_TOKEN"}),
            ])
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out.getvalue())["allow"])
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main([
                "gate", "--skill-dir", str(self.root), "--audit", str(self.audit),
                "--request", json.dumps({"action": "env", "name": "OTHER_TOKEN"}),
            ])
        self.assertEqual(code, 2)
        self.assertFalse(json.loads(out.getvalue())["allow"])
        result = verify_audit(self.audit)
        self.assertTrue(result["ok"])
        self.assertEqual(result["entries"], 2)

    def test_docs_document_env_request_shape(self):
        for rel in ("README.md", "skills/skillmoat/SKILL.md"):
            with self.subTest(file=rel):
                self.assertIn('"action":"env"', (REPO_ROOT / rel).read_text())


if __name__ == "__main__":
    unittest.main()
