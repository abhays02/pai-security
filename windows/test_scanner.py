import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from windows.scanner import scan, Limits

class ScannerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
    def fixture(self, name, data):
        p = self.root / name
        p.write_bytes(data)
        return p
    def test_plain_file_hash_and_unknown(self):
        p = self.fixture("notes.txt", b"hello")
        report = scan(p)
        self.assertEqual(report["entries"][0]["sha256"], hashlib.sha256(b"hello").hexdigest())
        self.assertEqual(report["entries"][0]["status"], "no_indicators")
        self.assertNotIn("malware", report["entries"][0]["status"])
    def test_mismatch_and_double_extension(self):
        self.fixture("report.pdf.exe", b"MZ harmless header fixture")
        self.fixture("photo.jpg", b"%PDF-1.4 mock")
        entries = {Path(e["path"]).name: e for e in scan(self.root)["entries"]}
        self.assertIn("double_extension", entries["report.pdf.exe"]["indicators"])
        self.assertIn("extension_header_mismatch", entries["photo.jpg"]["indicators"])
        self.assertEqual(entries["photo.jpg"]["status"], "review")
    def test_size_limit(self):
        p = self.fixture("large.txt", b"1234")
        e = scan(p, Limits(max_file_bytes=2))["entries"][0]
        self.assertEqual(e["status"], "skipped")
        self.assertIsNone(e["sha256"])
    def test_symlink_outside_tree(self):
        outer = self.root / "outer"
        outer.mkdir()
        target = outer / "secret.txt"
        target.write_bytes(b"harmless")
        inner = self.root / "inner"
        inner.mkdir()
        link = inner / "link.txt"
        try:
            link.symlink_to(target)
        except OSError:
            self.skipTest("symlink not available")
        e = scan(inner)["entries"][0]
        self.assertEqual(e["status"], "skipped")
        self.assertIsNone(e["sha256"])
    def test_relative_traversal_rejected(self):
        child = self.root / "child"
        child.mkdir()
        report = scan(child / "..")
        self.assertEqual(report["entries"][0]["status"], "skipped")
    def test_missing_input(self):
        self.assertEqual(scan(self.root / "missing")["entries"][0]["status"], "error")
    def test_access_error(self):
        p = self.fixture("denied.txt", b"harmless")
        with patch("windows.scanner.os.open", side_effect=PermissionError("denied")):
            self.assertEqual(scan(p)["entries"][0]["status"], "error")
    def test_entry_limit(self):
        for i in range(4):
            self.fixture(str(i), b"x")
        report = scan(self.root, Limits(max_entries=2))
        self.assertFalse(report["complete"])
        self.assertEqual(len(report["entries"]), 2)
    def test_link_ancestor(self):
        outer = self.root / "outer"
        outer.mkdir()
        (outer / "sample.txt").write_bytes(b"harmless")
        link = self.root / "link"
        try:
            link.symlink_to(outer, target_is_directory=True)
        except OSError:
            self.skipTest("symbolic link unavailable")
        e = scan(link / "sample.txt")["entries"][0]
        self.assertEqual(e["reason"], "link_or_reparse_point")

    def test_unreadable_entry_limit(self):
        for i in range(4):
            self.fixture(str(i), b"x")
        real = Path.lstat
        def deny_children(path):
            if path.parent == self.root:
                raise PermissionError("denied")
            return real(path)
        with patch.object(Path, "lstat", deny_children):
            report = scan(self.root, Limits(max_entries=2))
        self.assertEqual(len(report["entries"]), 2)
        self.assertFalse(report["complete"])

    def test_directory_limit(self):
        for i in range(4):
            (self.root / str(i)).mkdir()
        report = scan(self.root, Limits(max_entries=2))
        self.assertFalse(report["complete"])

    def test_time_limit(self):
        p = self.fixture("sample.txt", b"x")
        with patch("windows.scanner.time.monotonic", side_effect=[0.0, 2.0]):
            report = scan(p, Limits(max_seconds=1))
        self.assertFalse(report["complete"])

if __name__ == "__main__":
    unittest.main()
