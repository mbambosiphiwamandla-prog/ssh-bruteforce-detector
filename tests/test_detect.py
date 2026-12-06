import os, sys, unittest
import contextlib
import io
import tempfile
from unittest.mock import patch
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from detect_bruteforce import analyse, main

LOG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "data", "sample_auth.log")


class TestDetect(unittest.TestCase):
    def test_finds_three_attackers(self):
        r = analyse(LOG, 2026, 10, 5)
        self.assertEqual({x["ip"] for x in r}, {"198.51.100.23", "198.51.100.77", "203.0.113.5"})

    def test_normal_users_not_flagged(self):
        r = analyse(LOG, 2026, 10, 5)
        self.assertFalse(any(x["ip"].startswith("192.0.2.") for x in r))

    def test_detects_compromise(self):
        r = {x["ip"]: x for x in analyse(LOG, 2026, 10, 5)}
        self.assertIsNotNone(r["203.0.113.5"]["success_after"])
        self.assertIsNone(r["198.51.100.23"]["success_after"])

    def test_rejects_invalid_threshold_and_window(self):
        with self.assertRaisesRegex(ValueError, "threshold must be at least 1"):
            analyse(LOG, 2026, 0, 5)
        with self.assertRaisesRegex(ValueError, "window must be zero or greater"):
            analyse(LOG, 2026, 10, -1)

    def test_invalid_timestamp_reports_file_and_line(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "bad.log")
            with open(path, "w") as log:
                log.write("Feb 30 12:00:00 host sshd[1]: Failed password for root from 203.0.113.1 port 1234 ssh2\n")
            with self.assertRaisesRegex(ValueError, r"bad\.log:1: invalid timestamp"):
                analyse(path, 2026, 10, 5)

    def test_unreadable_log_has_cli_error_without_traceback(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "missing.log")
            stderr = io.StringIO()
            with patch("sys.argv", ["detect_bruteforce.py", path]):
                with contextlib.redirect_stderr(stderr):
                    with self.assertRaises(SystemExit) as error:
                        main()
            self.assertEqual(error.exception.code, 2)
            self.assertIn(f"cannot read {path}", stderr.getvalue())
            self.assertNotIn("Traceback", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
