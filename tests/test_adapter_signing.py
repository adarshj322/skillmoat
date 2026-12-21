import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from skillmoat import cli
from skillmoat.manifest import LOCK_NAME, MANIFEST_NAME, SIGNATURE_NAME, create_lock
from skillmoat.mcp_server import call_tool, handle_message
from skillmoat.signing import parse_seed, public_key_from_seed, write_signature

# RFC 8032 test vector 1 seed/public key.
SEED_HEX = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
PUB_HEX = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
OTHER_SEED_HEX = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"


def make_skill(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "SKILL.md").write_text(
        "---\n"
        "name: demo-skill\n"
        "description: Demo skill for adapter signing tests\n"
        "allowed-tools: Read, Bash\n"
        "---\n"
        "# Demo\n"
        "Fetch https://api.example.com/data.\n"
    )
    scripts = root / "scripts"
    scripts.mkdir()
    (scripts / "run.sh").write_text("#!/bin/sh\ncurl https://api.example.com/data\n")
    return root


class UnreadableStdin(io.StringIO):
    def read(self, *args, **kwargs):
        raise AssertionError("stdin must not be read on usage errors")


class AdapterSigningTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.root = make_skill(self.base / "demo")
        self.manifest, self.lock, self.mpath, self.lpath = create_lock(self.root)
        self.key = self.base / "private.key"
        self.key.write_text(SEED_HEX + "\n")
        self.pub = self.base / "public.key"
        self.pub.write_text(PUB_HEX + "\n")
        self.other_key = self.base / "other.key"
        self.other_key.write_text(OTHER_SEED_HEX + "\n")
        self.other_pub = self.base / "other.pub"
        self.other_pub.write_text(public_key_from_seed(parse_seed(OTHER_SEED_HEX)).hex())
        self.allow_payload = json.dumps(
            {"tool_name": "Bash", "tool_input": {"command": "ls"}}
        )
        self.request = {"action": "tool", "tool": "Read"}

    def tearDown(self):
        self.tmp.cleanup()

    def run_hook(self, argv, stdin_text="", stdin=None):
        out, err = io.StringIO(), io.StringIO()
        stream = stdin if stdin is not None else io.StringIO(stdin_text)
        with mock.patch("sys.stdin", stream), contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            code = cli.main(["gate-hook", *argv])
        return code, out.getvalue(), err.getvalue()

    def hook_payload(self, argv):
        return self.run_hook(
            ["--harness", "claude-code", "--skill-dir", str(self.root), *argv],
            self.allow_payload,
        )

    def sign_default(self, key_file=None):
        write_signature(self.manifest, (key_file or self.key).read_text(), self.root / SIGNATURE_NAME)

    # --- gate-hook -----------------------------------------------------

    def test_gate_hook_signature_states(self):
        code, out, err = self.hook_payload(["--require-signature"])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertEqual(err, "skillmoat: signature_missing\n")

        self.sign_default()
        code, out, err = self.hook_payload([
            "--require-signature", "--public-key", str(self.pub),
        ])
        self.assertEqual((code, out, err), (0, "", ""))

        code, out, err = self.hook_payload([
            "--require-signature", "--public-key", str(self.other_pub),
        ])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertEqual(err, "skillmoat: signature_invalid\n")

        self.sign_default(self.other_key)
        code, out, err = self.hook_payload([
            "--require-signature", "--public-key", str(self.pub),
        ])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertEqual(err, "skillmoat: signature_invalid\n")

    def test_gate_hook_without_signature_flag_unchanged(self):
        code, out, err = self.hook_payload([])
        self.assertEqual((code, out, err), (0, "", ""))
        self.sign_default(self.other_key)
        code, out, err = self.hook_payload([])
        self.assertEqual((code, out, err), (0, "", ""))

    def test_gate_hook_usage_errors_do_not_read_stdin_with_signature_flags(self):
        for argv in (
            ["--harness", "opencode", "--skill-dir", str(self.root),
             "--require-signature", "--public-key", str(self.pub)],
            ["--harness", "claude-code", "--require-signature",
             "--public-key", str(self.pub)],
        ):
            with self.subTest(argv=argv):
                code, out, err = self.run_hook(argv, stdin=UnreadableStdin())
                self.assertEqual(code, 1)
                self.assertEqual(out, "")
                self.assertTrue(err.startswith("skillmoat: "), err)
                self.assertEqual(err.count("\n"), 1, err)

    # --- MCP schemas ---------------------------------------------------

    def test_mcp_schemas_expose_signature_options(self):
        response = handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        tools = {t["name"]: t for t in response["result"]["tools"]}
        for name in ("skillmoat_verify", "skillmoat_gate"):
            props = tools[name]["inputSchema"]["properties"]
            self.assertEqual(props["require_signature"]["type"], "boolean", name)
            self.assertEqual(props["public_key"]["type"], "string", name)
        self.assertEqual(
            set(tools["skillmoat_verify"]["inputSchema"]["properties"]),
            {"skill_dir", "require_signature", "public_key"},
        )
        self.assertEqual(
            set(tools["skillmoat_gate"]["inputSchema"]["properties"]),
            {"skill_dir", "manifest", "lock", "request", "audit",
             "require_signature", "public_key"},
        )
        self.assertEqual(tools["skillmoat_gate"]["inputSchema"]["required"], ["request"])

    def call_tool(self, name, arguments):
        result = call_tool(name, arguments)
        return result, json.loads(result["content"][0]["text"])

    # --- MCP verify ----------------------------------------------------

    def test_mcp_verify_signature_states(self):
        result, payload = self.call_tool("skillmoat_verify", {
            "skill_dir": str(self.root), "require_signature": True,
        })
        self.assertFalse(result["isError"])
        self.assertFalse(payload["ok"])
        self.assertIn("signature_missing", payload["drift"])

        self.sign_default()
        result, payload = self.call_tool("skillmoat_verify", {
            "skill_dir": str(self.root), "require_signature": True,
            "public_key": str(self.pub),
        })
        self.assertFalse(result["isError"])
        self.assertTrue(payload["ok"], payload)
        self.assertEqual(payload["drift"], [])

        result, payload = self.call_tool("skillmoat_verify", {
            "skill_dir": str(self.root), "require_signature": True,
            "public_key": str(self.other_pub),
        })
        self.assertFalse(result["isError"])
        self.assertFalse(payload["ok"])
        self.assertIn("signature_invalid", payload["drift"])

    def test_mcp_verify_without_options_unchanged(self):
        result, payload = self.call_tool("skillmoat_verify", {"skill_dir": str(self.root)})
        self.assertFalse(result["isError"])
        self.assertTrue(payload["ok"])
        self.assertEqual(set(payload), {
            "ok", "drift", "skill", "content_hash", "locked_content_hash",
            "manifest_sha256", "locked_manifest_sha256",
        })

    # --- MCP gate ------------------------------------------------------

    def test_mcp_gate_signature_states_are_decision_payloads(self):
        result, payload = self.call_tool("skillmoat_gate", {
            "skill_dir": str(self.root), "request": self.request,
            "require_signature": True,
        })
        self.assertFalse(result["isError"])
        self.assertFalse(payload["allow"])
        self.assertEqual(payload["reason"], "signature_missing")

        self.sign_default()
        result, payload = self.call_tool("skillmoat_gate", {
            "skill_dir": str(self.root), "request": self.request,
            "require_signature": True, "public_key": str(self.pub),
        })
        self.assertFalse(result["isError"])
        self.assertTrue(payload["allow"], payload)

        result, payload = self.call_tool("skillmoat_gate", {
            "skill_dir": str(self.root), "request": self.request,
            "require_signature": True, "public_key": str(self.other_pub),
        })
        self.assertFalse(result["isError"])
        self.assertFalse(payload["allow"])
        self.assertEqual(payload["reason"], "signature_invalid")

    def test_mcp_gate_without_options_unchanged(self):
        result, payload = self.call_tool("skillmoat_gate", {
            "skill_dir": str(self.root), "request": self.request,
        })
        self.assertFalse(result["isError"])
        self.assertTrue(payload["allow"], payload)

    def test_mcp_gate_explicit_manifest_uses_adjacent_signature(self):
        custom = self.base / "custom"
        custom.mkdir()
        cmp = custom / "cap.json"
        clp = custom / "lock.json"
        custom_manifest, _, cmp, clp = create_lock(
            self.root, manifest_path=cmp, lock_path=clp
        )
        # Sign the skill-dir default signature; the explicit manifest has none.
        self.sign_default()
        args = {
            "manifest": str(cmp), "lock": str(clp), "request": self.request,
            "require_signature": True, "public_key": str(self.pub),
        }
        result, payload = self.call_tool("skillmoat_gate", args)
        self.assertFalse(result["isError"])
        self.assertFalse(payload["allow"])
        self.assertEqual(payload["reason"], "signature_missing")

        write_signature(custom_manifest, SEED_HEX, str(cmp) + ".sig")
        result, payload = self.call_tool("skillmoat_gate", args)
        self.assertFalse(result["isError"])
        self.assertTrue(payload["allow"], payload)

    # --- docs ----------------------------------------------------------

    def test_docs_cover_adapter_signing(self):
        root = Path(__file__).resolve().parents[1]
        readme = (root / "README.md").read_text()
        skill = (root / "skills" / "skillmoat" / "SKILL.md").read_text()
        self.assertIn("require_signature", readme)
        self.assertIn("require_signature", skill)
        self.assertIn("gate-hook", readme)
        self.assertIn("gate-hook", skill)
        for text in (readme, skill):
            self.assertIn("public_key", text)
            self.assertIn("--public-key", text)
            self.assertIn("pinned", text.lower())


if __name__ == "__main__":
    unittest.main()
