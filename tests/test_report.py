import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from skillmoat import cli
from skillmoat.manifest import CAPABILITY_FIELDS, MANIFEST_NAME, LOCK_NAME


def manifest(**overrides):
    data = {
        "schema_version": 1,
        "skill": {"name": "demo-skill", "description": "Demo skill for tests"},
        "content_hash": "sha256:abc123",
        "files": [{"path": "SKILL.md"}, {"path": "scripts/run.sh"}],
        "capabilities": {field: [] for field in CAPABILITY_FIELDS},
    }
    data.update(overrides)
    return data


class ReportCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, payload):
        path = self.dir / MANIFEST_NAME
        if isinstance(payload, str):
            path.write_text(payload)
        else:
            path.write_text(json.dumps(payload))
        return self.dir

    def run_report(self, skill_dir):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["report", str(skill_dir)])
        return code, out.getvalue(), err.getvalue()

    def test_populated_manifest_prints_deterministic_summary(self):
        skill_dir = self.write(manifest(capabilities={
            "network_hosts": ["b.example", "a.example", "a.example"],
            "filesystem_paths": ["/etc/passwd", "~/.ssh/id_rsa"],
            "env_vars": ["TOKEN"],
            "tools": ["Read", "Bash"],
            "scripts": ["scripts/run.sh"],
        }))
        code, out, err = self.run_report(skill_dir)
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        for text in ("demo-skill", "Demo skill for tests", "sha256:abc123",
                     "2", "not verified", "skills.cap.json"):
            self.assertIn(text, out)
        positions = [out.index(f"### {field}") for field in CAPABILITY_FIELDS]
        self.assertEqual(positions, sorted(positions))
        for item in ("- a.example\n- b.example\n",
                     "- /etc/passwd\n- ~/.ssh/id&#95;rsa\n",
                     "- TOKEN\n", "- Bash\n- Read\n", "- scripts/run.sh\n"):
            self.assertIn(item, out)
        self.assertNotIn("a.example\n- a.example", out)
        self.assertFalse(out.lstrip().startswith("{"))
        again = self.run_report(skill_dir)
        self.assertEqual(again, (code, out, err))

    def test_empty_capabilities_show_all_fields_explicitly(self):
        skill_dir = self.write(manifest())
        code, out, err = self.run_report(skill_dir)
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        for field in CAPABILITY_FIELDS:
            start = out.index(f"### {field}")
            end = out.find("\n### ", start + 1)
            section = out[start:] if end == -1 else out[start:end]
            self.assertIn("_None._", section)
        self.assertGreaterEqual(out.count("_None._"), len(CAPABILITY_FIELDS))

    def test_missing_unreadable_and_invalid_json_fail_cleanly(self):
        missing_dir = Path(self.tmp.name) / "missing"
        missing_dir.mkdir()
        bad_json = self.write("{not json")
        non_object = self.write("[]")
        directory_manifest = Path(self.tmp.name) / "isdir"
        (directory_manifest / MANIFEST_NAME).mkdir(parents=True)
        not_a_directory = self.dir / "plain-file"
        not_a_directory.write_text("x")
        for skill_dir in (missing_dir, bad_json, non_object,
                          directory_manifest, not_a_directory):
            with self.subTest(skill_dir=skill_dir):
                code, out, err = self.run_report(skill_dir)
                self.assertEqual(code, 1)
                self.assertEqual(out, "")
                self.assertTrue(err.startswith("skillmoat: "), err)
                self.assertEqual(err.count("\n"), 1, err)
                self.assertNotIn("Traceback", err)

    def test_malformed_metadata_and_capabilities_fail_cleanly(self):
        malformed = []

        def add(mutator):
            data = manifest()
            mutator(data)
            malformed.append(data)

        add(lambda d: d.pop("skill"))
        add(lambda d: d.__setitem__("skill", []))
        add(lambda d: d["skill"].pop("name"))
        add(lambda d: d["skill"].__setitem__("name", 3))
        add(lambda d: d["skill"].pop("description"))
        add(lambda d: d["skill"].__setitem__("description", None))
        add(lambda d: d.pop("files"))
        add(lambda d: d.__setitem__("files", "SKILL.md"))
        add(lambda d: d.pop("content_hash"))
        add(lambda d: d.__setitem__("content_hash", 123))
        add(lambda d: d.__setitem__("capabilities", []))
        add(lambda d: d["capabilities"].__setitem__("network_hosts", "api.example"))
        add(lambda d: d["capabilities"].__setitem__("tools", ["Read", 3]))
        for data in malformed:
            with self.subTest(data=data):
                skill_dir = self.write(data)
                code, out, err = self.run_report(skill_dir)
                self.assertEqual(code, 1)
                self.assertEqual(out, "")
                self.assertTrue(err.startswith("skillmoat: "), err)
                self.assertEqual(err.count("\n"), 1, err)
                self.assertNotIn("Traceback", err)

    def test_untrusted_values_cannot_corrupt_markdown_layout(self):
        evil = ("ok\n## Injected\n<script>alert(1)</script> "
                "`code` [link](x) *em* _em_ | pipe \\ back")
        skill_dir = self.write(manifest(
            skill={"name": evil, "description": evil},
            capabilities={
                "network_hosts": [evil],
                "filesystem_paths": ["x\n### Fake\n<tag>"],
                "env_vars": [], "tools": [], "scripts": [],
            },
        ))
        code, out, err = self.run_report(skill_dir)
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertNotIn("<script>", out)
        self.assertNotIn("<tag>", out)
        headings = [line for line in out.splitlines() if line.startswith("#")]
        self.assertEqual(headings, [
            "# SkillMoat capability report",
            "## Skill",
            "## Capabilities",
            *[f"### {field}" for field in CAPABILITY_FIELDS],
        ])
        self.assertNotIn("## Injected", out)
        self.assertNotIn("### Fake", out)

    def test_report_is_read_only_on_success_and_failure(self):
        skill_dir = self.write(manifest(capabilities={
            "network_hosts": ["api.example"], **{
                field: [] for field in CAPABILITY_FIELDS if field != "network_hosts"}}))
        (skill_dir / "SKILL.md").write_text("---\nname: demo-skill\n---\n")

        def snapshot(root):
            return {
                p.relative_to(root).as_posix(): p.read_bytes()
                for p in sorted(root.rglob("*")) if p.is_file()
            }

        before = snapshot(skill_dir)
        self.assertEqual(self.run_report(skill_dir)[0], 0)
        self.assertEqual(snapshot(skill_dir), before)
        self.assertFalse((skill_dir / LOCK_NAME).exists())

        self.write("{not json")
        before = snapshot(skill_dir)
        self.assertEqual(self.run_report(skill_dir)[0], 1)
        self.assertEqual(snapshot(skill_dir), before)
        self.assertFalse((skill_dir / LOCK_NAME).exists())


if __name__ == "__main__":
    unittest.main()
