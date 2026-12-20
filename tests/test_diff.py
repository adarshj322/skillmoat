import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from skillmoat import cli
from skillmoat.manifest import diff_manifests

FIELDS = ("network_hosts", "filesystem_paths", "env_vars", "tools", "scripts")


def caps(**overrides):
    data = {field: [] for field in FIELDS}
    data.update(overrides)
    return {"capabilities": data}


class DiffHelperTests(unittest.TestCase):
    def test_added_removed_and_set_semantics(self):
        old = caps(network_hosts=["b.example", "a.example", "a.example"],
                   tools=["Read", "Grep"])
        new = caps(network_hosts=["c.example", "a.example"], tools=["Read"])
        self.assertEqual(diff_manifests(old, new), {
            "added": {"network_hosts": ["c.example"], "filesystem_paths": [],
                      "env_vars": [], "tools": [], "scripts": []},
            "removed": {"network_hosts": ["b.example"], "filesystem_paths": [],
                        "env_vars": [], "tools": ["Grep"], "scripts": []},
        })

    def test_missing_and_unknown_fields_ignored(self):
        old = {"capabilities": {"unknown": ["x"]}}
        new = {}
        self.assertEqual(diff_manifests(old, new), {
            "added": {field: [] for field in FIELDS},
            "removed": {field: [] for field in FIELDS},
        })

    def test_malformed_capabilities_raise(self):
        malformed = [
            {"capabilities": []},
            {"capabilities": {"network_hosts": "api.example"}},
            {"capabilities": {"tools": ["Read", 3]}},
            {"capabilities": {"env_vars": [None]}},
        ]
        for bad in malformed:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    diff_manifests(bad, caps())


class DiffCliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, payload):
        path = self.dir / name
        if isinstance(payload, str):
            path.write_text(payload)
        else:
            path.write_text(json.dumps(payload))
        return str(path)

    def run_cli(self, old, new):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["diff", old, new])
        return code, out.getvalue(), err.getvalue()

    def test_added_exits_1_and_reports_all_fields(self):
        old = self.write("old.json", caps(network_hosts=["a.example"]))
        new = self.write("new.json", caps(
            network_hosts=["a.example", "b.example"],
            filesystem_paths=["/etc/passwd"], env_vars=["TOKEN"],
            tools=["Bash"], scripts=["run.sh"]))
        code, out, err = self.run_cli(old, new)
        self.assertEqual(code, 1)
        self.assertEqual(err, "")
        self.assertEqual(json.loads(out), {
            "added": {"network_hosts": ["b.example"],
                      "filesystem_paths": ["/etc/passwd"], "env_vars": ["TOKEN"],
                      "tools": ["Bash"], "scripts": ["run.sh"]},
            "removed": {field: [] for field in FIELDS},
        })

    def test_removed_only_and_unchanged_exit_0(self):
        old = self.write("old.json", caps(network_hosts=["a.example", "b.example"],
                                          tools=["Read"]))
        new = self.write("new.json", caps(network_hosts=["b.example"]))
        code, out, err = self.run_cli(old, new)
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(json.loads(out)["removed"]["network_hosts"], ["a.example"])
        self.assertEqual(json.loads(out)["removed"]["tools"], ["Read"])
        self.assertEqual(json.loads(out)["added"], {field: [] for field in FIELDS})

        unchanged = self.write("same.json", caps(network_hosts=["b.example"]))
        code, out, err = self.run_cli(new, unchanged)
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        self.assertEqual(json.loads(out), {
            "added": {field: [] for field in FIELDS},
            "removed": {field: [] for field in FIELDS},
        })

    def test_mixed_add_and_remove_exits_1(self):
        old = self.write("old.json", caps(tools=["Read", "Grep"]))
        new = self.write("new.json", caps(tools=["Read", "Write"]))
        code, out, _ = self.run_cli(old, new)
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(out)["added"]["tools"], ["Write"])
        self.assertEqual(json.loads(out)["removed"]["tools"], ["Grep"])

    def test_invalid_inputs_error_without_stdout(self):
        valid = self.write("valid.json", caps())
        missing = str(self.dir / "missing.json")
        bad_json = self.write("bad.json", "{not json")
        non_object = self.write("list.json", "[]")
        bad_caps = self.write("badcaps.json", {"capabilities": {"tools": "Read"}})
        for old, new in [(missing, valid), (valid, missing), (bad_json, valid),
                         (valid, non_object), (valid, bad_caps)]:
            with self.subTest(old=old, new=new):
                code, out, err = self.run_cli(old, new)
                self.assertEqual(code, 1)
                self.assertEqual(out, "")
                self.assertTrue(err.startswith("skillmoat: "), err)


if __name__ == "__main__":
    unittest.main()
