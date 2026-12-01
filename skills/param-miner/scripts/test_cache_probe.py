#!/usr/bin/env python3
"""Offline unittest suite for cache_probe.py (param-miner skill).

Run:  python3 -m unittest test_cache_probe.py -v
"""

import json
import pathlib
import tempfile
import unittest

import cache_probe as cp


def write_capture(path, status, headers, body):
    lines = [f"HTTP/1.1 {status}"] + [f"{k}: {v}" for k, v in headers.items()] + ["", body]
    pathlib.Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")


class HeaderVerdictTests(unittest.TestCase):
    def test_parse_headers(self):
        h = cp.parse_headers("X-Cache: hit\nage: 3\nNot-A-Header\n")
        self.assertEqual(h["x-cache"], "hit")
        self.assertEqual(h["age"], "3")
        self.assertEqual(len(h), 2)

    def test_verdict_hit_via_x_cache(self):
        v, e = cp.cache_verdict({"x-cache": "hit"})
        self.assertEqual(v, cp.CACHED)
        self.assertIn("x-cache", e)

    def test_verdict_hit_via_cf(self):
        v, _ = cp.cache_verdict({"cf-cache-status": "HIT"})
        self.assertEqual(v, cp.CACHED)

    def test_verdict_hit_via_age(self):
        v, e = cp.cache_verdict({"age": "17"})
        self.assertEqual(v, cp.CACHED)
        self.assertEqual(e, "age: 17")

    def test_verdict_miss_is_no_evidence(self):
        v, _ = cp.cache_verdict({"x-cache": "miss"})
        self.assertEqual(v, cp.NO_EVIDENCE)

    def test_verdict_no_store(self):
        v, _ = cp.cache_verdict({"cache-control": "no-store, max-age=0"})
        self.assertEqual(v, cp.NOT_CACHEABLE)
        v2, _ = cp.cache_verdict({"cache-control": "private"})
        self.assertEqual(v2, cp.NOT_CACHEABLE)

    def test_verdict_no_headers(self):
        v, _ = cp.cache_verdict({})
        self.assertEqual(v, cp.NO_EVIDENCE)


class CaptureTests(unittest.TestCase):
    def test_split_capture_full_format(self):
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "c.cap"
            write_capture(p, "200 OK", {"Content-Type": "text/html"}, "hello body")
            status, headers, body = cp.split_capture(str(p))
            self.assertEqual(status, "200 OK")
            self.assertEqual(headers["content-type"], "text/html")
            self.assertEqual(body, "hello body")

    def test_marker_in_case_insensitive(self):
        self.assertTrue(cp.marker_in("T01-Ab", "see T01-AB here"))
        self.assertFalse(cp.marker_in("t01", "nothing"))


class CompareTests(unittest.TestCase):
    def test_changed_with_marker(self):
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td) / "b"
            probe = pathlib.Path(td) / "p"
            write_capture(base, "200 OK", {}, '{"total": 0}')
            write_capture(probe, "200 OK", {}, '{"total": 0, "debug": "t01-x on"}')
            res = cp.compare(str(base), str(probe), marker="t01-x")
            self.assertEqual(res["verdict"], cp.CHANGED)
            self.assertTrue(res["marker_seen"])
            self.assertTrue(res["body_diff_head"])

    def test_noise_only_is_unchanged(self):
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td) / "b"
            probe = pathlib.Path(td) / "p"
            write_capture(base, "200 OK", {"Date": "yesterday"}, "same")
            write_capture(probe, "200 OK", {"Date": "today"}, "same")
            res = cp.compare(str(base), str(probe))
            self.assertEqual(res["verdict"], cp.UNCHANGED)
            self.assertEqual(res["meaningful_changes"], [])

    def test_status_change_counts(self):
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td) / "b"
            probe = pathlib.Path(td) / "p"
            write_capture(base, "200 OK", {}, "x")
            write_capture(probe, "500 Internal Server Error", {}, "boom")
            res = cp.compare(str(base), str(probe))
            self.assertEqual(res["verdict"], cp.CHANGED)
            self.assertTrue(any(c.startswith("status:") for c in res["meaningful_changes"]))


class UnkeyedTests(unittest.TestCase):
    def test_unkeyed_input_detected(self):
        with tempfile.TemporaryDirectory() as td:
            pa = pathlib.Path(td) / "a"
            pb = pathlib.Path(td) / "b"
            write_capture(pa, "200 OK", {"X-Cache": "miss"}, "resp t03-aaaa")
            write_capture(pb, "200 OK", {"X-Cache": "hit", "Age": "10"}, "resp t03-aaaa")
            res = cp.unkeyed(str(pa), str(pb), "t03-aaaa", "t03-bbbb")
            self.assertEqual(res["verdict"], "UNKEYED_INPUT")

    def test_cached_own_marker_is_check(self):
        with tempfile.TemporaryDirectory() as td:
            pa = pathlib.Path(td) / "a"
            pb = pathlib.Path(td) / "b"
            write_capture(pa, "200 OK", {}, "resp t03-aaaa")
            write_capture(pb, "200 OK", {"X-Cache": "hit"}, "resp t03-bbbb")
            res = cp.unkeyed(str(pa), str(pb), "t03-aaaa", "t03-bbbb")
            self.assertEqual(res["verdict"], cp.CHECK)

    def test_keyed_or_uncached(self):
        with tempfile.TemporaryDirectory() as td:
            pa = pathlib.Path(td) / "a"
            pb = pathlib.Path(td) / "b"
            write_capture(pa, "200 OK", {}, "resp t03-aaaa")
            write_capture(pb, "200 OK", {"Cache-Control": "no-store"}, "resp t03-bbbb")
            res = cp.unkeyed(str(pa), str(pb), "t03-aaaa", "t03-bbbb")
            self.assertEqual(res["verdict"], "KEYED_OR_UNCACHED")


class CliTests(unittest.TestCase):
    def test_selftest_entry_point(self):
        self.assertEqual(cp.selftest(), 0)

    def test_results_are_json_serializable(self):
        with tempfile.TemporaryDirectory() as td:
            base = pathlib.Path(td) / "b"
            probe = pathlib.Path(td) / "p"
            write_capture(base, "200 OK", {}, "a")
            write_capture(probe, "200 OK", {}, "b")
            res = cp.compare(str(base), str(probe))
            json.dumps(res)  # must not raise


if __name__ == "__main__":
    unittest.main()
