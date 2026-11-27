import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import secaudit  # noqa: E402


class SecauditTests(unittest.TestCase):
    def test_extra_uid_zero(self):
        accounts, malformed = secaudit.parse_passwd(
            (Path(__file__).parent / "fixtures/passwd-bad.txt").read_text(encoding="utf-8")
        )
        self.assertEqual([item["name"] for item in accounts if
                          item["uid"] == 0 and item["name"] != "root"],
                         ["intruder"])
        self.assertEqual(malformed, [3])

    def test_suid_mode(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample"
            path.write_text("x", encoding="utf-8")
            os.chmod(path, 0o4755)
            self.assertTrue(secaudit.privileged_mode(path.stat().st_mode))
            self.assertFalse(secaudit.privileged_mode(stat.S_IFREG | 0o755))

    def test_overlapping_scan_roots_do_not_duplicate_files(self):
        with tempfile.TemporaryDirectory() as directory:
            nested = Path(directory) / "nested"
            nested.mkdir()
            (nested / "sample").write_text("x", encoding="utf-8")
            files = list(secaudit.walk_files((directory, str(nested)), []))
            self.assertEqual(len(files), 1)

    def test_empty_password_and_mode_666_are_critical(self):
        accounts = {"uid0_extra": [], "empty_password": ["unsafe"]}
        files = {"suid_suspicious": [], "world_writable": [],
                 "mode_666": ["/tmp/unsafe"], "orphan": []}
        ports = {"unexpected_ports": []}
        counts = secaudit.finding_counts(accounts, files, ports)
        self.assertEqual(counts["empty_password"], 1)
        self.assertEqual(counts["mode_666"], 1)
        self.assertTrue(any(counts.values()))


if __name__ == "__main__":
    unittest.main()
