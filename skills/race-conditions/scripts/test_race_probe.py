#!/usr/bin/env python3
"""Offline tests for race_probe.py — no external network.

A local threaded HTTP server plays the target:
  /once   POST single-use token: the FIRST completed request wins 200
          {"redeemed": true}, every other one gets 409 (a lock decides, so the
          harness is deterministic — exactly one winner regardless of timing).
  /limit  GET: first 3 requests win 200, the rest 429 (multi-success ceiling).
  /two-a, /two-b  independent single-use endpoints (multi-endpoint mode).

Live-loopback tests cover the full harness (parallel + last-byte + multi) plus
the scope and confirm gates; unit tests cover the pure builders/classifiers.

Run:  python3 test_race_probe.py
"""
import importlib.util
import json
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "race_probe.py")

spec = importlib.util.spec_from_file_location("race_probe", SCRIPT)
rp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rp)


class Target(BaseHTTPRequestHandler):
    """Single-use /once + rate-ceiling /limit + two independent endpoints."""

    server_version = "RaceTest/1"

    def _single_use(self, store):
        with store["lock"]:
            store["count"] += 1
            n = store["count"]
        if n == 1:
            body = json.dumps({"redeemed": True, "winner": n}).encode()
            self._reply(200, body)
        else:
            self._reply(409, b'{"error":"already used"}')

    def _reply(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(n)
        if self.path == "/once":
            self._single_use(self.server.store_once)
        elif self.path == "/two-a":
            self._single_use(self.server.store_a)
        elif self.path == "/two-b":
            self._single_use(self.server.store_b)
        else:
            self._reply(404, b'{"error":"no route"}')

    def do_GET(self):
        if self.path == "/limit":
            with self.server.store_limit["lock"]:
                self.server.store_limit["count"] += 1
                n = self.server.store_limit["count"]
            if n <= 3:
                self._reply(200, json.dumps({"slot": n}).encode())
            else:
                self._reply(429, b'{"error":"limit"}')
        else:
            self._reply(404, b'{"error":"no route"}')

    def log_message(self, *_a):  # keep test output clean
        pass


class _ServerMixin:
    N = 6  # one wave, small by design

    @classmethod
    def setUpClass(cls):
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Target)
        cls.httpd.store_once = {"count": 0, "lock": threading.Lock()}
        cls.httpd.store_a = {"count": 0, "lock": threading.Lock()}
        cls.httpd.store_b = {"count": 0, "lock": threading.Lock()}
        cls.httpd.store_limit = {"count": 0, "lock": threading.Lock()}
        t = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        t.start()
        cls.base = f"http://127.0.0.1:{cls.httpd.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def _reset(self):
        for attr in ("store_once", "store_a", "store_b", "store_limit"):
            with getattr(self.httpd, attr)["lock"]:
                getattr(self.httpd, attr)["count"] = 0


class LiveRaces(_ServerMixin, unittest.TestCase):
    N = 6  # one wave, small by design

    def _statuses(self, results):
        return sorted(r["status"] for r in results)

    def test_parallel_single_use_exactly_one_winner(self):
        self._reset()
        req, meta = rp.build_request("POST", self.base + "/once",
                                     ["Content-Type: application/json"], b'{"token":"t"}')
        results = rp.race_parallel(meta, req, self.N, timeout=10)
        self.assertEqual(len(results), self.N)
        self.assertEqual(self._statuses(results), [200] + [409] * (self.N - 1))
        s = rp.summarize(results, "single")
        self.assertEqual(s["verdict"], "LIKELY_SINGLE")

    def test_last_byte_single_use_exactly_one_winner(self):
        self._reset()
        req, meta = rp.build_request("POST", self.base + "/once",
                                     ["Content-Type: application/json"], b'{"token":"t"}')
        results = rp.race_last_byte(meta, req, self.N, timeout=10)
        self.assertEqual(len(results), self.N)
        self.assertEqual(self._statuses(results), [200] + [409] * (self.N - 1))
        winner = [r for r in results if r["status"] == 200][0]
        self.assertIn(b'"redeemed": true', winner["body"])

    def test_parallel_multi_ceiling_counts_three(self):
        self._reset()
        req, meta = rp.build_request("GET", self.base + "/limit")
        results = rp.race_parallel(meta, req, self.N, timeout=10)
        statuses = self._statuses(results)
        self.assertEqual(statuses, [200] * 3 + [429] * (self.N - 3))
        s = rp.summarize(results, "multi")
        self.assertEqual(s["verdict"], "OK_COUNT_3")

    def test_last_byte_n1_still_answers(self):
        req, meta = rp.build_request("GET", self.base + "/limit")
        results = rp.race_last_byte(meta, req, 1, timeout=10)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["status"], 200)

    def test_multi_endpoint_independent_tokens_both_win(self):
        self._reset()
        rows = [("POST", self.base + "/two-a", b'{"token":"a"}'),
                ("POST", self.base + "/two-b", b'{"token":"b"}')]
        results = rp.race_endpoints(rows, None, timeout=10)
        self.assertEqual(len(results), 2)
        by_url = {r["url"]: r["status"] for r in results}
        self.assertEqual(by_url[self.base + "/two-a"], 200)
        self.assertEqual(by_url[self.base + "/two-b"], 200)


class Gates(_ServerMixin, unittest.TestCase):
    def test_scope_unset_exits_4(self):
        old = os.environ.pop("SCOPE_ORIGINS", None)
        try:
            with self.assertRaises(SystemExit) as cm:
                rp.check_scope("https://api.example.com/x", rp.scope_origins())
            self.assertEqual(cm.exception.code, 4)
        finally:
            if old is not None:
                os.environ["SCOPE_ORIGINS"] = old

    def test_scope_out_exits_3(self):
        with self.assertRaises(SystemExit) as cm:
            rp.check_scope("https://evil.example.net/x", ["https://api.example.com"])
        self.assertEqual(cm.exception.code, 3)

    def test_scope_in_passes(self):
        rp.check_scope("https://API.example.com/x",
                       ["https://api.example.com", "https://other.example.org"])

    def test_origin_of_normalizes(self):
        self.assertEqual(rp.origin_of("http://EXAMPLE.com:80/"), "http://example.com")


class CLI(_ServerMixin, unittest.TestCase):
    """The argparse entry path, end-to-end, against the loopback server."""

    def _run_main(self, argv, env_scope):
        old = os.environ.get("SCOPE_ORIGINS")
        os.environ["SCOPE_ORIGINS"] = env_scope
        try:
            saved = sys.argv
            sys.argv = ["race_probe.py"] + argv
            with self.assertRaises(SystemExit) as cm:
                rp.main()
            return cm.exception.code
        finally:
            sys.argv = saved
            if old is None:
                os.environ.pop("SCOPE_ORIGINS", None)
            else:
                os.environ["SCOPE_ORIGINS"] = old

    def setUp(self):
        out = os.path.join(HERE, "_cli_out")
        self.addCleanup(lambda: __import__("shutil").rmtree(out, ignore_errors=True))

    def test_cli_state_change_requires_confirm(self):
        self._reset()
        out = os.path.join(HERE, "_cli_out")
        argv = [self.base + "/once", out, "--n", str(self.N), "--mode", "parallel"]
        code = self._run_main(argv, self.base)
        self.assertEqual(code, 5)

    def test_cli_parallel_wave_writes_results(self):
        self._reset()
        out = os.path.join(HERE, "_cli_out")
        argv = [self.base + "/once", out, "--n", str(self.N), "--mode", "parallel",
                "--header", "Content-Type: application/json", "--data", '{"token":"t"}',
                "--confirm"]
        code = self._run_main(argv, self.base)
        self.assertEqual(code, 0)
        with open(os.path.join(out, "race_results.json"), encoding="utf-8") as fh:
            rec = json.load(fh)
        self.assertEqual(rec["n"], self.N)
        self.assertEqual(rec["summary"]["verdict"], "LIKELY_SINGLE")
        self.assertEqual(rec["summary"]["status_counts"],
                         {"200": 1, "409": self.N - 1})
        self.assertLessEqual(len(rec["evidence"]), 8)

    def test_cli_out_of_scope_aborts_before_sending(self):
        self._reset()
        out = os.path.join(HERE, "_cli_out_unused")
        argv = [self.base + "/once", out, "--n", "3", "--confirm"]
        code = self._run_main(argv, "https://not-the-target.example.com")
        self.assertEqual(code, 3)
        with getattr(self.httpd, "store_once")["lock"]:
            self.assertEqual(self.httpd.store_once["count"], 0)


class PureUnits(unittest.TestCase):
    def test_build_request_framing(self):
        req, meta = rp.build_request("POST", "https://api.example.com/x?a=1",
                                     ["Content-Type: application/json"], b'{"t":1}')
        self.assertTrue(req.startswith(b"POST /x?a=1 HTTP/1.1\r\n"))
        self.assertIn(b"Host: api.example.com\r\n", req)
        self.assertIn(b"Content-Length: 7\r\n", req)
        self.assertTrue(req.endswith(b'{"t":1}'))
        self.assertTrue(meta["https"])

    def test_build_request_rejects_userinfo(self):
        with self.assertRaises(ValueError):
            rp.build_request("GET", "http://u:p@example.com/")

    def test_build_request_rejects_non_http(self):
        with self.assertRaises(ValueError):
            rp.build_request("GET", "ftp://example.com/x")

    def test_split_last_byte_roundtrip(self):
        req = b"GET / HTTP/1.1\r\n\r\n"
        prefix, tail = rp.split_last_byte(req, 1)
        self.assertEqual(prefix + tail, req)
        self.assertEqual(len(tail), 1)

    def test_parse_headers_malformed(self):
        with self.assertRaises(ValueError):
            rp.parse_headers(["bad-header"])

    def test_parse_endpoints_and_bodyfile(self):
        ep = os.path.join(HERE, "_ep_fixture.txt")
        bf = os.path.join(HERE, "_body_fixture.txt")
        with open(bf, "w") as fh:
            fh.write('{"k":1}')
        with open(ep, "w") as fh:
            fh.write("# note\nPOST http://a.example.com/x @" + bf + "\n\nGET http://b.example.com/y\n")
        rows = rp.parse_endpoints(ep)
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0][2], b'{"k":1}')
        self.assertEqual(rows[1][0], "GET")
        os.unlink(ep)
        os.unlink(bf)

    def test_parse_endpoints_empty_raises(self):
        ep = os.path.join(HERE, "_ep_empty.txt")
        with open(ep, "w") as fh:
            fh.write("# only a comment\n")
        with self.assertRaises(ValueError):
            rp.parse_endpoints(ep)
        os.unlink(ep)

    def test_summarize_buckets(self):
        two = [{"status": 200, "body": b"x", "elapsed_ms": 1}] * 2 + \
              [{"status": 409, "body": b"y", "elapsed_ms": 1}]
        self.assertEqual(rp.summarize(two, "single")["verdict"], "RACE_HIT")
        one = two[1:]
        self.assertEqual(rp.summarize(one, "single")["verdict"], "LIKELY_SINGLE")
        none = [{"status": 429, "body": b"z", "elapsed_ms": 1}] * 4
        s = rp.summarize(none, "single")
        self.assertEqual(s["verdict"], "NO_HIT")
        self.assertEqual(rp.summarize(two, "multi")["verdict"], "OK_COUNT_2")

    def test_evidence_lines_truncate(self):
        rs = [{"status": 500, "body": b"A" * 500, "elapsed_ms": 2, "error": "boom"}]
        lines = rp.evidence_lines(rs)
        self.assertEqual(len(lines), 1)
        self.assertIn("error=boom", lines[0])
        self.assertIn("status=500", lines[0])
        self.assertLessEqual(len(lines[0]), 130)

    def test_selftest_passes(self):
        self.assertEqual(rp.selftest(), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
