import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch
from android.archive_scanner import inspect_file

class Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def make(self, name, entries):
        p = self.root / name
        with zipfile.ZipFile(p, 'w') as z:
            for n, data in entries:
                z.writestr(n, data)
        return p

    def codes(self, result):
        return {f['code'] for f in result['findings']}

    def test_ordinary_apk_metadata_is_not_a_verdict(self):
        apk = self.make('sample.apk', [('AndroidManifest.xml', b'placeholder'), ('classes.dex', b'placeholder'), ('lib/arm64-v8a/libdemo.so', b'placeholder')])
        with patch.object(zipfile.ZipFile, 'open', side_effect=AssertionError('payload must not be read')):
            result = inspect_file(apk)
        self.assertEqual(result['status'], 'inspected')
        self.assertEqual(result['members'], 3)
        self.assertEqual(result['findings'], [])
        self.assertIn('not a malware verdict', result['notice'])

    def test_paths_and_executable_extensions(self):
        p = self.make('sample.zip', [('../harmless.txt', b'demo'), ('C:\\example\\ordinary.txt', b'demo'), ('readme.pdf.exe', b'placeholder'), ('normal.txt', b'hello')])
        result = inspect_file(p)
        self.assertEqual(result['status'], 'inspected')
        self.assertTrue({'unsafe_path','potentially_executable'} <= self.codes(result))
        self.assertFalse((self.root.parent / 'harmless.txt').exists())

    def test_archive_entry_limit(self):
        p = self.make('large.zip', [('a.txt', b'x'), ('b.txt', b'y')])
        result = inspect_file(p, max_entries=1)
        self.assertEqual(result['status'], 'not_inspected')
        self.assertIn('limit', self.codes(result))

    def test_archive_size_limit(self):
        p = self.make('large.apk', [('a.txt', b'x')])
        self.assertEqual(inspect_file(p, max_bytes=10)['status'], 'not_inspected')

    def test_invalid_archive(self):
        p = self.root / 'bad.apk'; p.write_bytes(b'not ZIP')
        self.assertIn('invalid_archive', self.codes(inspect_file(p)))

    def test_plain_file_type_only(self):
        p = self.root / 'script.sh'; p.write_text('example text')
        result = inspect_file(p)
        self.assertEqual(result['status'], 'metadata_only')
        self.assertIn('potentially_executable', self.codes(result))

    def test_missing_and_directory(self):
        self.assertEqual(inspect_file(self.root/'missing.zip')['status'], 'not_inspected')
        self.assertEqual(inspect_file(self.root)['status'], 'not_inspected')

if __name__ == '__main__': unittest.main()
