import contextlib
import io
import json
import os
import re
import shlex
import tempfile
import tomllib
import unittest
from pathlib import Path

from skillmoat import cli

HARNESSES = ("opencode", "claude-code", "codex")
PLACEHOLDER_RE = re.compile(r"/path/to/[A-Za-z0-9._-]+")


class HookConfigCliTests(unittest.TestCase):
    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["hook-config", *argv])
        return code, out.getvalue(), err.getvalue()

    def run_harness(self, harness):
        code, out, err = self.run_cli("--harness", harness)
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertEqual(set(payload), {"harness", "snippet", "notes"})
        self.assertEqual(payload["harness"], harness)
        self.assertTrue(payload["snippet"].strip())
        self.assertTrue(payload["notes"].strip())
        return payload, out

    def test_opencode_snippet_is_valid_json_mcp_config(self):
        payload, _ = self.run_harness("opencode")
        snippet = json.loads(payload["snippet"])
        server = snippet["mcp"]["servers"]["skillmoat"]
        self.assertEqual(server["type"], "local")
        self.assertEqual(server["command"], ["skillmoat", "mcp"])
        self.assertEqual(server.get("disabled", False), False)

    def test_codex_snippet_is_valid_toml_mcp_config(self):
        payload, _ = self.run_harness("codex")
        snippet = tomllib.loads(payload["snippet"])
        server = snippet["mcp_servers"]["skillmoat"]
        self.assertEqual(server["command"], "skillmoat")
        self.assertEqual(server["args"], ["mcp"])

    def test_claude_code_snippet_is_pretooluse_gate_hook(self):
        payload, _ = self.run_harness("claude-code")
        snippet = json.loads(payload["snippet"])
        groups = snippet["hooks"]["PreToolUse"]
        self.assertTrue(groups)
        hooks = groups[0]["hooks"]
        self.assertEqual(hooks[0]["type"], "command")
        command = hooks[0]["command"]
        self.assertIn("skillmoat gate --skill-dir /path/to/skill --request", command)
        tokens = shlex.split(command)
        self.assertEqual(tokens[:4], ["skillmoat", "gate", "--skill-dir", "/path/to/skill"])
        flags = {token for token in tokens if token.startswith("--")}
        self.assertLessEqual(flags, {"--skill-dir", "--manifest", "--lock", "--request", "--audit"})
        request = json.loads(tokens[tokens.index("--request") + 1])
        self.assertEqual(request, {"action": "tool", "tool": "Bash"})

    def test_notes_cover_placeholders_and_gate_exit_semantics(self):
        for harness in HARNESSES:
            with self.subTest(harness=harness):
                payload, _ = self.run_harness(harness)
                notes = payload["notes"]
                for token in ("0 = allow", "2 = deny", "1 = usage/error"):
                    self.assertIn(token, notes)
                for placeholder in set(PLACEHOLDER_RE.findall(payload["snippet"])):
                    self.assertIn(placeholder, notes)

    def test_output_is_deterministic(self):
        for harness in HARNESSES:
            with self.subTest(harness=harness):
                first = self.run_cli("--harness", harness)
                second = self.run_cli("--harness", harness)
                self.assertEqual(first, second)

    def test_command_has_no_side_effects(self):
        with tempfile.TemporaryDirectory() as tmp:
            before = list(Path(tmp).iterdir())
            old_cwd = os.getcwd()
            os.chdir(tmp)
            try:
                for harness in HARNESSES:
                    self.assertEqual(self.run_cli("--harness", harness)[0], 0)
            finally:
                os.chdir(old_cwd)
            self.assertEqual(list(Path(tmp).iterdir()), before)

    def test_unknown_harness_fails_cleanly_as_cli_error(self):
        code, out, err = self.run_cli("--harness", "bogus")
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertTrue(err.startswith("skillmoat: "), err)
        self.assertEqual(err.count("\n"), 1, err)
        self.assertNotIn("Traceback", err)

    def test_docs_mention_hook_config(self):
        root = Path(__file__).resolve().parents[1]
        for relative in ("README.md", "skills/skillmoat/SKILL.md"):
            with self.subTest(path=relative):
                text = (root / relative).read_text()
                self.assertIn("hook-config", text)
                for harness in HARNESSES:
                    self.assertIn(harness, text)
                self.assertIn("/path/to/skill", text)
                self.assertIn("example", text.lower())


if __name__ == "__main__":
    unittest.main()
