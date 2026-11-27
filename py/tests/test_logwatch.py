import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
import unittest
from unittest.mock import patch


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import logwatch  # noqa: E402


FIXTURE = Path(__file__).parent / "fixtures/sample.log"
END = datetime(2026, 11, 27, 13, 0, tzinfo=timezone.utc)


class LogwatchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = logwatch.analyze(
            FIXTURE.read_text(encoding="utf-8").splitlines(),
            END - timedelta(days=1), END,
        )

    def test_normalized_errors_are_grouped(self):
        errors = self.report["top_errors"]
        self.assertEqual(self.report["counts"]["matched_errors"], 4)
        self.assertTrue(any(item["count"] == 2 and "PATH" in item["pattern"]
                            for item in errors))

    def test_failed_login_ips(self):
        self.assertEqual(self.report["top_failed_ips"][0],
                         {"ip": "10.0.0.5", "count": 2})
        self.assertEqual(self.report["top_failed_ips"][1],
                         {"ip": "10.0.0.6", "count": 1})

    def test_unparsed_line_is_counted(self):
        self.assertEqual(self.report["counts"]["unparsed"], 1)
        self.assertEqual(self.report["counts"]["total"], 6)
        self.assertEqual(self.report["unparsed_examples"], ["this line cannot be parsed"])

    def test_journalctl_receives_local_timestamp(self):
        args = type("Args", (), {"source": "journal"})()
        with patch.object(logwatch.subprocess, "run") as run:
            run.return_value.returncode = 0
            run.return_value.stdout = ""
            logwatch.read_lines(args, END)
        self.assertEqual(run.call_args.args[0][2], "2026-11-27 13:00:00")


if __name__ == "__main__":
    unittest.main()
