"""Tests for the nuclei process manager against the fake nuclei binary."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

from nuclei_mcp.runner import ScanRunner

FAKE = Path(__file__).parent / "fake_nuclei.py"


class RunnerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.runner = ScanRunner([sys.executable, str(FAKE)], self.tmp.name,
                                 default_rate_limit=99)

    def start_one(self, **kw):
        kw.setdefault("targets",
                      "https://app.example.com, https://api.example.com")
        kw.setdefault("name", "unit")
        return self.runner.start(**kw)

    def test_version(self):
        self.assertIn("v3.4.5", self.runner.version())

    def test_start_writes_targets_and_argv(self):
        s = self.start_one(tags="cve", severity="high,critical",
                           include_rr=True)
        try:
            self.assertEqual(s.targets_path.read_text().splitlines(),
                             ["https://app.example.com",
                              "https://api.example.com"])
            self.assertIn("-tags", s.argv)
            self.assertIn("cve", s.argv)
            self.assertIn("high,critical", s.argv)
            self.assertIn("-irr", s.argv)
            self.assertIn("-rl", s.argv)
            self.assertIn("99", s.argv)
            self.assertIn("-duc", s.argv)
        finally:
            self.runner.stop(s.id)

    def test_bad_severity_rejected(self):
        with self.assertRaises(ValueError):
            self.start_one(severity="bogus")

    def test_empty_targets_rejected(self):
        with self.assertRaises(ValueError):
            self.runner.start(" , \n ")

    def test_full_lifecycle_and_stats(self):
        s = self.start_one(include_rr=True)
        st = self.runner.status(self.runner.get(s.id))
        self.assertEqual(st["status"], "running")
        self.assertEqual(st["results"], 0)
        s.proc.wait(timeout=20)
        st = self.runner.status(self.runner.get(s.id))
        self.assertEqual(st["status"], "completed")
        self.assertEqual(st["results"], 4)
        self.assertEqual(st["by_severity"], {"critical": 2, "info": 2})
        recs = [json.loads(l) for l in s.out_path.read_text().splitlines()]
        self.assertIn("request", recs[0])
        self.assertIn("response", recs[0])
        self.assertEqual(recs[0]["ip"], "10.0.0.9")

    def test_no_irr_means_no_request_response(self):
        s = self.start_one()
        s.proc.wait(timeout=20)
        rec = json.loads(s.out_path.read_text().splitlines()[0])
        self.assertNotIn("request", rec)
        self.assertNotIn("response", rec)

    def test_stop(self):
        s = self.start_one()
        st = self.runner.stop(s.id)
        self.assertIsNotNone(st.returncode)

    def test_unknown_scan(self):
        with self.assertRaises(ValueError):
            self.runner.get(999)

    def test_extra_flags_appended(self):
        r = ScanRunner([sys.executable, str(FAKE)], self.tmp.name,
                       extra_flags=["-proxy", "http://127.0.0.1:3128"])
        s = r.start("https://app.example.com")
        try:
            i = s.argv.index("-proxy")
            self.assertEqual(s.argv[i + 1], "http://127.0.0.1:3128")
        finally:
            r.stop(s.id)


if __name__ == "__main__":
    unittest.main(verbosity=2)
