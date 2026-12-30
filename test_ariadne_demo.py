import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import ariadne_demo as a


class TestAudit(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)
        self.root = self.base / "source"
        self.root.mkdir()

    def tearDown(self):
        self.temp.cleanup()

    def test_fixture_results(self):
        result = a.demo(self.root)
        self.assertEqual(result["files_inventoried"], 6)
        self.assertEqual(result["files_hashed"], 5)
        self.assertEqual(len(result["duplicate_groups"]), 2)
        self.assertFalse(result["errors"])
        self.assertEqual(result["duplicate_groups"][0]["sha256"], hashlib.sha256(b"").hexdigest())

    def test_same_size_different_content_not_grouped(self):
        (self.root / "a").write_bytes(b"one")
        (self.root / "b").write_bytes(b"two")
        self.assertEqual(a.inventory(self.root)["duplicate_groups"], [])

    def test_size_prefilter(self):
        (self.root / "a").write_bytes(b"a")
        (self.root / "b").write_bytes(b"bb")
        result = a.inventory(self.root)
        self.assertEqual(result["files_hashed"], 0)
        self.assertEqual(result["logical_bytes_inventoried"], 3)

    def test_source_unchanged(self):
        a.demo(self.root)
        before = {p.relative_to(self.root): (p.stat().st_mtime_ns, p.read_bytes()) for p in self.root.rglob("*") if p.is_file()}
        a.inventory(self.root)
        after = {p.relative_to(self.root): (p.stat().st_mtime_ns, p.read_bytes()) for p in self.root.rglob("*") if p.is_file()}
        self.assertEqual(before, after)

    def test_symlink_skipped(self):
        target = self.base / "external"
        target.mkdir()
        (target / "private.txt").write_text("not scanned")
        try:
            (self.root / "pointer").symlink_to(target, target_is_directory=True)
        except OSError:
            self.skipTest("symlink creation not supported")
        result = a.inventory(self.root)
        self.assertEqual(result["files_inventoried"], 0)
        self.assertEqual(result["skipped"], ["pointer"])
        with self.assertRaises(ValueError):
            a.inventory(self.root / "pointer")

    def test_file_change_rejected(self):
        path = self.root / "a"
        path.write_bytes(b"old")
        expected = a.signature(path.lstat())
        path.write_bytes(b"changed")
        with self.assertRaises(OSError):
            a.hash_file(path, expected)

    def test_hash_failure_reported(self):
        (self.root / "a").write_bytes(b"same")
        (self.root / "b").write_bytes(b"same")
        with patch.object(a, "hash_file", side_effect=OSError("changed")):
            result = a.inventory(self.root)
        self.assertEqual(len(result["errors"]), 2)
        self.assertEqual(result["duplicate_groups"], [])

    def test_report_creation_and_overwrite_rejection(self):
        result = a.inventory(self.root)
        dest = self.base / "report.html"
        a.write_report(dest, self.root, result)
        self.assertIn("Storage audit", dest.read_text())
        with self.assertRaises(FileExistsError):
            a.write_report(dest, self.root, result)
        with self.assertRaises(ValueError):
            a.write_report(self.root / "inside.html", self.root, result)
        self.assertFalse((self.root / "inside.html").exists())

    def test_html_escape(self):
        result = {"duplicate_groups": [{"bytes_per_file": 1, "sha256": "abc", "paths": ["<script>"]}], "errors": [], "skipped": [], "files_hashed": 2, "logical_bytes_inventoried": 2, "files_inventoried": 2}
        self.assertIn("&lt;script&gt;", a.render(result))
        self.assertNotIn("<script>", a.render(result))


if __name__ == "__main__":
    unittest.main()
