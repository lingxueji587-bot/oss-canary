import json
import os
import sys
import tempfile
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from oss_canary.canary import CanaryServer  # noqa: E402
from oss_canary.cli import main as cli_main  # noqa: E402
from oss_canary.indicators import (  # noqa: E402
    SUFFIXES,
    classify_request,
    is_silverfox_ua,
    match_suffix,
)
from oss_canary.scan import parse_line, scan_lines, scan_text, summarise  # noqa: E402


class TestIndicators(unittest.TestCase):
    def test_match_suffix(self):
        self.assertEqual(match_suffix("/gp.dat"), "/gp.dat")
        self.assertEqual(match_suffix("/ooo.jpg?x=1"), "/ooo.jpg")
        self.assertEqual(match_suffix("gp.dat"), None)
        self.assertEqual(match_suffix("/tad"), "/tad")
        self.assertIn("/tad", SUFFIXES)

    def test_silverfox_ua(self):
        self.assertTrue(is_silverfox_ua("Microsoft OneDrive"))
        self.assertFalse(is_silverfox_ua("curl/8.0"))
        self.assertFalse(is_silverfox_ua(""))

    def test_classify(self):
        self.assertEqual(classify_request("/gp.dat", "OneDrive")["level"], "high")
        self.assertEqual(classify_request("/gp.dat", "curl")["level"], "medium")
        self.assertEqual(classify_request("/favicon.ico", "curl")["level"], "none")


class TestScan(unittest.TestCase):
    COMBINED = (
        '10.10.10.2 - - [23/Dec/2026:06:00:00 +0000] "GET /gp.dat HTTP/1.1" 200 1593 '
        '"-" "Microsoft OneDrive"'
    )

    def test_parse_combined(self):
        rec = parse_line(self.COMBINED)
        self.assertIsNotNone(rec)
        self.assertEqual(rec["ip"], "10.10.10.2")
        self.assertEqual(rec["path"], "/gp.dat")
        self.assertEqual(rec["status"], 200)

    def test_scan_combined(self):
        hits = scan_text(self.COMBINED)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["level"], "high")

    def test_scan_ignores_clean_lines(self):
        lines = [
            '10.0.0.1 - - [23/Dec/2026:06:00:00 +0000] "GET /index.html HTTP/1.1" 200 10 "-" "Mozilla"',
            '10.0.0.1 - - [23/Dec/2026:06:00:00 +0000] "GET /gp.dat HTTP/1.1" 200 10 "-" "curl"',
        ]
        hits = scan_lines(lines)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["level"], "medium")

    def test_scan_jsonl(self):
        line = json.dumps({"ip": "10.0.0.5", "path": "/ff4.jpg", "user_agent": "OneDrive"})
        hits = scan_lines([line])
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["level"], "high")

    def test_summarise(self):
        hits = scan_text(self.COMBINED)
        s = summarise(hits)
        self.assertEqual(s["total"], 1)
        self.assertEqual(s["by_level"], {"high": 1})
        self.assertEqual(s["by_ip"], {"10.10.10.2": 1})


class TestCanaryServer(unittest.TestCase):
    def test_hit_and_404(self):
        with CanaryServer() as srv:
            with urllib.request.urlopen(srv.url + "/gp.dat") as resp:
                self.assertEqual(resp.status, 200)
                self.assertIn(b"oss-canary", resp.read())
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(srv.url + "/not-found")
            self.assertEqual(ctx.exception.code, 404)
            self.assertEqual(len(srv.hits), 2)
            summary = CanaryServer.score_hits(srv.hits)
            self.assertEqual(summary["total"], 2)
            self.assertEqual(summary["by_level"]["medium"], 1)

    def test_jsonl_log(self):
        fd, path = tempfile.mkstemp(suffix=".jsonl")
        os.close(fd)
        try:
            with CanaryServer(log_path=path) as srv:
                urllib.request.urlopen(srv.url + "/tad").read()
            with open(path, encoding="utf-8") as fh:
                lines = [json.loads(x) for x in fh if x.strip()]
            self.assertEqual(len(lines), 1)
            self.assertEqual(lines[0]["path"], "/tad")
            self.assertEqual(lines[0]["status"], 200)
        finally:
            os.remove(path)


class TestCli(unittest.TestCase):
    def test_suffixes_and_check(self):
        self.assertEqual(cli_main(["suffixes"]), 0)
        self.assertEqual(cli_main(["check", "/gp.dat", "--ua", "OneDrive"]), 0)

    def test_scan_exit_code(self):
        fd, path = tempfile.mkstemp(suffix=".log")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(TestScan.COMBINED + "\n")
        try:
            self.assertEqual(cli_main(["scan", path, "--json"]), 1)
        finally:
            os.remove(path)
        self.assertEqual(cli_main(["scan", os.devnull]), 0)


if __name__ == "__main__":
    unittest.main()
