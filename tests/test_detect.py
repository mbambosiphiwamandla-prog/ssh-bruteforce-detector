import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from detect_bruteforce import analyse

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


if __name__ == "__main__":
    unittest.main()
