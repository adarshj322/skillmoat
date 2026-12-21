import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from skillmoat import cli
from skillmoat.gate import evaluate
from skillmoat.manifest import (
    LOCK_NAME,
    MANIFEST_NAME,
    SIGNATURE_NAME,
    build_manifest,
    create_lock,
    iter_skill_files,
    manifest_digest,
    verify,
)
from skillmoat.signing import (
    parse_seed,
    public_key_from_seed,
    sign_message,
    signature_status,
    verify_message,
    write_signature,
)

# RFC 8032 test vector 1 (empty message).
SEED_HEX = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
PUB_HEX = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
SIG_HEX = (
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
)
OTHER_SEED_HEX = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"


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
    )
    scripts = root / "scripts"
    scripts.mkdir()
    (scripts / "run.sh").write_text(
        "#!/bin/sh\ncurl https://api.example.com/data\n"
    )
    return root


def run_cli(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(argv)
    return code, out.getvalue(), err.getvalue()


class Ed25519Tests(unittest.TestCase):
    def test_rfc_8032_vector_1(self):
        seed = parse_seed(SEED_HEX)
        self.assertEqual(seed.hex(), SEED_HEX)
        self.assertEqual(parse_seed(" " + SEED_HEX + "\n"), seed)
        self.assertEqual(public_key_from_seed(seed).hex(), PUB_HEX)
        signature = sign_message(seed, b"")
        self.assertEqual(signature.hex(), SIG_HEX)
        self.assertTrue(verify_message(bytes.fromhex(PUB_HEX), b"", signature))
        self.assertFalse(verify_message(bytes.fromhex(PUB_HEX), b"x", signature))
        bad = bytearray(signature)
        bad[0] ^= 1
        self.assertFalse(verify_message(bytes.fromhex(PUB_HEX), b"", bytes(bad)))

    def test_rejects_bad_seed(self):
        for text in ("", "00" * 31, "zz" * 32, "00" * 33):
            with self.subTest(text=text), self.assertRaises(ValueError):
                parse_seed(text)


class SigningCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.root = make_skill(self.base / "demo")
        self.manifest, self.lock, self.mpath, self.lpath = create_lock(self.root)
        self.key = self.base / "private.key"
        self.key.write_text(SEED_HEX + "\n")
        self.pub = self.base / "public.key"
        self.pub.write_text(PUB_HEX + "\n")
        self.request = json.dumps({"action": "tool", "tool": "Read"})

    def tearDown(self):
        self.tmp.cleanup()

    def test_sign_writes_deterministic_artifact_and_preserves_inputs(self):
        before_manifest = self.mpath.read_bytes()
        before_lock = self.lpath.read_bytes()
        code, out, err = run_cli(["sign", str(self.root), "--key", str(self.key)])
        self.assertEqual(code, 0, err)
        self.assertEqual(err, "")
        self.assertEqual(self.mpath.read_bytes(), before_manifest)
        self.assertEqual(self.lpath.read_bytes(), before_lock)
        sig_path = self.root / SIGNATURE_NAME
        self.assertTrue(sig_path.exists())
        artifact = json.loads(sig_path.read_text())
        self.assertEqual(artifact["schema_version"], 1)
        self.assertEqual(artifact["algorithm"], "ed25519")
        self.assertEqual(artifact["public_key"], PUB_HEX)
        self.assertEqual(artifact["manifest_sha256"], manifest_digest(self.manifest))
        self.assertEqual(len(artifact["signature"]), 128)
        summary = json.loads(out)
        self.assertEqual(summary["signature_path"], str(sig_path))
        self.assertEqual(summary["skill"], "demo-skill")
        self.assertEqual(summary["algorithm"], "ed25519")
        self.assertEqual(summary["manifest_sha256"], artifact["manifest_sha256"])
        self.assertEqual(summary["public_key"], PUB_HEX)
        self.assertNotIn(SEED_HEX, out)
        self.assertNotIn(SEED_HEX, sig_path.read_text())

        first_file = sig_path.read_bytes()
        code2, out2, err2 = run_cli(["sign", str(self.root), "--key", str(self.key)])
        self.assertEqual(code2, 0, err2)
        self.assertEqual(out2, out)
        self.assertEqual(sig_path.read_bytes(), first_file)

    def test_signature_is_excluded_from_content_hash(self):
        before = build_manifest(self.root)
        code, _, err = run_cli(["sign", str(self.root), "--key", str(self.key)])
        self.assertEqual(code, 0, err)
        after = build_manifest(self.root)
        self.assertEqual(after["content_hash"], before["content_hash"])
        self.assertNotIn(SIGNATURE_NAME, [rel for rel, _ in iter_skill_files(self.root)])
        self.assertTrue(verify(self.root)["ok"])

    def test_verify_require_signature_states(self):
        code, out, _ = run_cli(["verify", str(self.root), "--require-signature"])
        self.assertEqual(code, 1)
        result = json.loads(out)
        self.assertFalse(result["ok"])
        self.assertIn("signature_missing", result["drift"])
        # Flag off preserves the original result shape and exit code.
        code, out, _ = run_cli(["verify", str(self.root)])
        self.assertEqual(code, 0)
        old = json.loads(out)
        self.assertTrue(old["ok"])
        self.assertEqual(set(old), {
            "ok", "drift", "skill", "content_hash", "locked_content_hash",
            "manifest_sha256", "locked_manifest_sha256",
        })

        run_cli(["sign", str(self.root), "--key", str(self.key)])
        code, out, _ = run_cli([
            "verify", str(self.root), "--require-signature",
            "--public-key", str(self.pub),
        ])
        self.assertEqual(code, 0, out)

        # Wrong pinned public key.
        other_pub = self.base / "other.pub"
        other_pub.write_text(public_key_from_seed(parse_seed(OTHER_SEED_HEX)).hex())
        code, out, _ = run_cli([
            "verify", str(self.root), "--require-signature",
            "--public-key", str(other_pub),
        ])
        self.assertEqual(code, 1)
        self.assertIn("signature_invalid", json.loads(out)["drift"])

        # Malformed signature artifact.
        sig_path = self.root / SIGNATURE_NAME
        sig_path.write_text("{not json")
        code, out, _ = run_cli(["verify", str(self.root), "--require-signature"])
        self.assertEqual(code, 1)
        self.assertIn("signature_invalid", json.loads(out)["drift"])

        # Tampered manifest -> valid old signature no longer matches manifest.
        run_cli(["sign", str(self.root), "--key", str(self.key)])
        data = json.loads(self.mpath.read_text())
        data["capabilities"]["network_hosts"].append("evil.example")
        self.mpath.write_text(json.dumps(data, indent=2))
        code, out, _ = run_cli(["verify", str(self.root), "--require-signature"])
        self.assertEqual(code, 1)
        self.assertIn("signature_mismatch", json.loads(out)["drift"])

    def test_gate_require_signature(self):
        code, out, _ = run_cli([
            "gate", "--skill-dir", str(self.root), "--require-signature",
            "--request", self.request,
        ])
        self.assertEqual(code, 2)
        decision = json.loads(out)
        self.assertFalse(decision["allow"])
        self.assertEqual(decision["reason"], "signature_missing")

        # Flag off still allows.
        code, out, _ = run_cli([
            "gate", "--skill-dir", str(self.root), "--request", self.request,
        ])
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out)["allow"])

        run_cli(["sign", str(self.root), "--key", str(self.key)])
        code, out, _ = run_cli([
            "gate", "--skill-dir", str(self.root), "--require-signature",
            "--public-key", str(self.pub), "--request", self.request,
        ])
        self.assertEqual(code, 0, out)
        self.assertTrue(json.loads(out)["allow"])

        sig_path = self.root / SIGNATURE_NAME
        sig_path.write_text("bad")
        code, out, _ = run_cli([
            "gate", "--skill-dir", str(self.root), "--require-signature",
            "--request", self.request,
        ])
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(out)["reason"], "signature_invalid")

        # Re-lock after a skill change: manifest/lock agree but old signature does not.
        run_cli(["sign", str(self.root), "--key", str(self.key)])
        (self.root / "scripts" / "run.sh").write_text("#!/bin/sh\necho changed\n")
        create_lock(self.root)
        code, out, _ = run_cli([
            "gate", "--skill-dir", str(self.root), "--require-signature",
            "--request", self.request,
        ])
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(out)["reason"], "signature_mismatch")

    def test_gate_explicit_manifest_and_lock_paths(self):
        custom_dir = self.base / "custom"
        custom_dir.mkdir()
        mpath = custom_dir / "cap.json"
        lpath = custom_dir / "lock.json"
        manifest, lock, mpath, lpath = create_lock(
            self.root, manifest_path=mpath, lock_path=lpath
        )
        # Rebuild so the custom manifest reflects current files.
        custom_manifest = json.loads(mpath.read_text())
        sig_path = Path(str(mpath) + ".sig")
        write_signature(custom_manifest, SEED_HEX, sig_path)
        code, out, _ = run_cli([
            "gate", "--manifest", str(mpath), "--lock", str(lpath),
            "--require-signature", "--public-key", str(self.pub),
            "--request", self.request,
        ])
        self.assertEqual(code, 0, out)
        self.assertTrue(json.loads(out)["allow"])

        sig_path.unlink()
        code, out, _ = run_cli([
            "gate", "--manifest", str(mpath), "--lock", str(lpath),
            "--require-signature", "--request", self.request,
        ])
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(out)["reason"], "signature_missing")

    def test_gate_evaluate_defaults_and_no_skill_dir(self):
        decision = evaluate(self.manifest, self.lock, {"action": "tool", "tool": "Read"})
        self.assertTrue(decision["allow"])
        decision = evaluate(
            self.manifest, self.lock, {"action": "tool", "tool": "Read"},
            require_signature=True,
        )
        self.assertFalse(decision["allow"])
        self.assertEqual(decision["reason"], "signature_missing")
        code, out, _ = run_cli(["verify", str(self.root), "--require-signature"])
        self.assertEqual(code, 1)
        self.assertFalse(json.loads(out)["ok"])

    def test_signature_status_helpers(self):
        artifact, sig_path = write_signature(
            self.manifest, SEED_HEX, self.base / "custom.sig"
        )
        self.assertIsNone(signature_status(self.manifest, sig_path))
        self.assertEqual(signature_status({}, sig_path), "signature_mismatch")
        self.assertEqual(
            signature_status(self.manifest, self.base / "missing.sig"),
            "signature_missing",
        )
        bad = dict(artifact, algorithm="rsa")
        sig_path.write_text(json.dumps(bad))
        self.assertEqual(signature_status(self.manifest, sig_path), "signature_invalid")

    def test_sign_errors_are_clean_and_do_not_leak_key(self):
        bad_key = self.base / "bad.key"
        secret_like = "not-a-valid-key-" + SEED_HEX
        bad_key.write_text(secret_like)
        cases = [
            (["sign", str(self.base / "nope"), "--key", str(self.key)],
             "not a directory"),
            (["sign", str(self.root), "--key", str(self.base / "missing.key")],
             "missing.key"),
            (["sign", str(self.root), "--key", str(bad_key)], "private key"),
        ]
        for argv, _ in cases:
            with self.subTest(argv=argv):
                code, out, err = run_cli(argv)
                self.assertEqual(code, 1)
                self.assertEqual(out, "")
                lines = [line for line in err.splitlines() if line.strip()]
                self.assertEqual(len(lines), 1, err)
                self.assertTrue(lines[0].startswith("skillmoat: "), err)
                self.assertNotIn("Traceback", err)
                self.assertNotIn(SEED_HEX, err)
                self.assertNotIn("not-a-valid-key", err)

        # Missing manifest and invalid manifest.
        empty = make_skill(self.base / "empty")
        code, out, err = run_cli(["sign", str(empty), "--key", str(self.key)])
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertNotIn("Traceback", err)
        bad_manifest = make_skill(self.base / "badman")
        (bad_manifest / MANIFEST_NAME).write_text("[]")
        code, out, err = run_cli(["sign", str(bad_manifest), "--key", str(self.key)])
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertTrue(err.startswith("skillmoat: "), err)
        self.assertNotIn("Traceback", err)


class DocumentationTests(unittest.TestCase):
    def test_docs_document_signing_and_limits(self):
        root = Path(__file__).resolve().parents[1]
        readme = (root / "README.md").read_text()
        skill = (root / "skills" / "skillmoat" / "SKILL.md").read_text()
        for text in (readme, skill):
            self.assertIn("sign", text)
            self.assertIn("--require-signature", text)
            self.assertIn("--public-key", text)
            self.assertIn("skills.cap.json.sig", text)
            self.assertIn("ed25519", text.lower())
        self.assertIn("not authorship", readme)
        self.assertIn("not authorship", skill)
        self.assertNotIn("signatures are roadmap", readme.lower())
        self.assertNotIn("not a cryptographic signature", readme.lower())


if __name__ == "__main__":
    unittest.main()
