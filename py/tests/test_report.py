from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import tempfile
import unittest


sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import report  # noqa: E402


class ReportTests(unittest.TestCase):
    def test_html_sections_and_counters_match_json(self):
        end = datetime(2026, 11, 27, 13, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as directory:
            logs = Path(directory)
            (logs / "health_2026-11-27_12-00.log").write_text(
                "2026-11-27 12:00:00 | cpu=OK(5%) | mem=WARN(70%) | "
                "disk=OK(39%) | net=CRIT(100%)\n", encoding="utf-8"
            )
            (logs / "logwatch.json").write_text(json.dumps({
                "period": {"to": end.isoformat()},
                "top_errors": [{"count": 2, "pattern": "failed N"}],
                "top_failed_ips": [{"ip": "10.0.0.5", "count": 11}],
            }), encoding="utf-8")
            (logs / "secaudit.json").write_text(json.dumps({
                "timestamp": end.isoformat(), "accounts": {"uid0_extra": []},
                "files": {"world_writable": []}, "ports": {"unexpected_ports": []},
            }), encoding="utf-8")
            data = report.collect(logs, end - timedelta(days=1), end, 10)
            restored = json.loads(json.dumps(data))
            self.assertEqual(restored["counters"], {"CRIT": 1, "WARN": 2, "OK": 3})
            page = report.render_html(data)
            for heading in ("Здоровье системы", "Топ ошибок",
                            "Подозрительные учётки и файлы", "Действия реагирования"):
                self.assertIn(heading, page)
            for key, value in restored["counters"].items():
                self.assertIn(f"{key}: {value}", page)

    def test_empty_period_has_no_report(self):
        end = datetime(2026, 11, 27, 13, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as directory:
            self.assertIsNone(report.collect(Path(directory), end - timedelta(days=1),
                                             end, 10))

    def test_login_count_at_threshold_is_not_warning(self):
        end = datetime(2026, 11, 27, 13, tzinfo=timezone.utc)
        with tempfile.TemporaryDirectory() as directory:
            logs = Path(directory)
            (logs / "logwatch.json").write_text(json.dumps({
                "period": {"to": end.isoformat()},
                "top_failed_ips": [{"ip": "10.0.0.5", "count": 10}],
            }), encoding="utf-8")
            data = report.collect(logs, end - timedelta(days=1), end, 10)
            self.assertEqual(data["counters"]["WARN"], 0)


if __name__ == "__main__":
    unittest.main()
