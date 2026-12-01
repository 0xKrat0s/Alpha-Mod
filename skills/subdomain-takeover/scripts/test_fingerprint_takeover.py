#!/usr/bin/env python3
"""Offline unit tests for fingerprint_takeover.py — no network.

Run:  python3 test_fingerprint_takeover.py
"""
import importlib.util
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))

# the shipped layout is scripts/test_fingerprint_takeover.py next to
# scripts/fingerprint_takeover.py; when the file is copied to OUTDIR per the
# skill's gate rule, pass the path:  test_fingerprint_takeover.py /path/to/script
SCRIPT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
    HERE, "fingerprint_takeover.py")

spec = importlib.util.spec_from_file_location("fingerprint_takeover", SCRIPT)
ft = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ft)


class MatchBodyTests(unittest.TestCase):
    def test_s3_signature(self):
        hit = ft.match_body("<Code>NoSuchBucket</Code>")
        self.assertEqual(hit, ("aws-s3", "VULNERABLE"))

    def test_cloudfront_is_check(self):
        hit = ft.match_body("ERROR: The request could not be satisfied")
        self.assertEqual(hit, ("cloudfront", "CHECK"))

    def test_no_match(self):
        self.assertIsNone(ft.match_body("<html>Welcome to nginx</html>"))


class CnameGateTests(unittest.TestCase):
    def test_cname_pattern_agrees(self):
        self.assertTrue(ft.match_cname("aws-s3", "dead.s3.amazonaws.com"))
        self.assertTrue(ft.match_cname("github-pages", "site.github.io"))

    def test_cname_pattern_disagrees(self):
        self.assertFalse(ft.match_cname("aws-s3", "dead.example.io"))
        self.assertFalse(ft.match_cname("heroku", "dead.s3.amazonaws.com"))

    def test_empty_cname_never_matches(self):
        self.assertFalse(ft.match_cname("aws-s3", ""))


class ClassifyTests(unittest.TestCase):
    def test_two_source_agreement(self):
        got = ft.classify("s.example.com", "<Code>NoSuchBucket</Code>",
                          "dead.s3.amazonaws.com")
        self.assertEqual((got["verdict"], got["service"]),
                         ("VULNERABLE", "aws-s3"))

    def test_two_source_downgrade(self):
        got = ft.classify("s.example.com", "<Code>NoSuchBucket</Code>",
                          "dead.example.io")
        self.assertEqual(got["verdict"], "CHECK")
        self.assertIn("downgrade", got["note"])

    def test_check_verdict_not_upgraded_by_cname(self):
        # a CHECK service never becomes VULNERABLE even with a matching cname
        got = ft.classify("s.example.com",
                          "ERROR: The request could not be satisfied",
                          "d1.cloudfront.net")
        self.assertEqual(got["verdict"], "CHECK")


class HelpersTests(unittest.TestCase):
    def test_read_subs_skips_comments_blanks(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt",
                                         delete=False) as fh:
            fh.write("# comment\n\n a.example.com \nb.example.com\n")
            path = fh.name
        try:
            self.assertEqual(ft.read_subs(path),
                             ["a.example.com", "b.example.com"])
        finally:
            os.unlink(path)

    def test_load_cname_targets(self):
        with tempfile.NamedTemporaryFile("w", suffix=".tsv",
                                         delete=False) as fh:
            fh.write("a.example.com\ts3.amazonaws.com\tNO_ADDR\n"
                     "b.example.com\t-\tNO_ADDR\n"
                     "c.example.com\tx.github.io\tRESOLVES\n")
            path = fh.name
        try:
            m = ft.load_cname_targets(path)
            self.assertEqual(m, {"a.example.com": "s3.amazonaws.com",
                                 "c.example.com": "x.github.io"})
        finally:
            os.unlink(path)

    def test_selftest_passes(self):
        # the embedded fixture suite must pass inside the test run too
        self.assertTrue(ft.selftest())


class MainSelftestExitTests(unittest.TestCase):
    def test_main_selftest_exits_zero(self):
        rc = None
        try:
            ft.main(["--selftest"])
        except SystemExit as exc:
            rc = exc.code
        self.assertEqual(rc, 0)

    def test_main_requires_nonempty_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            empty = os.path.join(tmp, "empty.txt")
            open(empty, "w").close()
            with self.assertRaises(SystemExit) as ctx:
                ft.main([empty, tmp])
            self.assertEqual(ctx.exception.code, 1)


if __name__ == "__main__":
    # drop our own argv so unittest doesn't parse the optional script path
    unittest.main(argv=[sys.argv[0]])
