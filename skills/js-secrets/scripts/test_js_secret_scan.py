#!/usr/bin/env python3
"""Offline unit tests for js_secret_scan.py — no network.

Run:  python3 test_js_secret_scan.py [path/to/js_secret_scan.py]
"""
import base64
import importlib.util
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
    HERE, "js_secret_scan.py")

spec = importlib.util.spec_from_file_location("js_secret_scan", SCRIPT)
js = importlib.util.module_from_spec(spec)
spec.loader.exec_module(js)

BUNDLE = (
    '  var cfg = {apiKey: "AIzaSyA1bC2dE3fG4hI5jK6lM7nO8pQ9rS0tU1v", debug: true};\n'
    '  fetch("/api/v2/internal/users", {method: "GET"});\n'
    '  token = "' + "xoxb-" + "123456789012" + "-" + "1234567890123" + "-"
    + "abcdefghij" + '";\n'
    '  const k = "AKIAIOSFODNN7EXAMPLE";\n'
)
MAP = '{"sources":["webpack:///src/config.js"],' \
      '"sourcesContent":["const secretKey = \\"ghp_1111111111111111111111111111111111111\\";"]}'
DATAURI = ("//# sourceMappingURL=data:application/json;base64," +
           base64.b64encode(MAP.encode()).decode())


class RedactionTests(unittest.TestCase):
    def test_redact_hides_value(self):
        val = "AIzaSyA1bC2dE3fG4hI5jK6lM7nO8pQ9rS0tU1v"
        r = js.redact(val)
        self.assertTrue(r.startswith("AIzaSy…/"))
        self.assertNotIn(val[6:], r)
        self.assertNotIn(val, r)

    def test_redact_stable(self):
        self.assertEqual(js.redact("xoxb-123"), js.redact("xoxb-123"))


class SecretScanTests(unittest.TestCase):
    def test_high_confidence_patterns(self):
        names = {h["pattern"] for h in js.scan_secrets(BUNDLE)}
        for want in ("google-api-key", "slack-token", "aws-access-key"):
            self.assertIn(want, names)

    def test_generic_assignment_is_low(self):
        hits = [h for h in js.scan_secrets('apiKey = "supersecret123"')
                if h["pattern"] == "generic-secret-assign"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["confidence"], "low")

    def test_private_key_block(self):
        names = {h["pattern"] for h in
                 js.scan_secrets("-----BEGIN RSA PRIVATE KEY-----")}
        self.assertIn("private-key-block", names)

    def test_all_hits_redacted(self):
        for h in js.scan_secrets(BUNDLE + DATAURI):
            self.assertIn("…/", h["redacted"])
            self.assertNotIn("AIzaSyA1bC2dE3fG4hI5jK6lM7nO8pQ9rS0tU1v",
                             json.dumps(h))

    def test_dedup_by_redacted_value(self):
        self.assertEqual(len(js.scan_secrets("AKIAIOSFODNN7EXAMPLE AKIAIOSFODNN7EXAMPLE")), 1)


class EndpointTests(unittest.TestCase):
    def test_api_path_extracted(self):
        vals = {e["value"] for e in js.scan_endpoints(BUNDLE)}
        self.assertIn("/api/v2/internal/users", vals)

    def test_kind_recorded(self):
        kinds = {e["kind"] for e in js.scan_endpoints(BUNDLE)}
        self.assertIn("api-path", kinds)

    def test_sourcemap_content_scanned(self):
        eps = js.scan_endpoints(MAP)
        self.assertIsInstance(eps, list)  # scan must not crash on map bodies


class ScopeTests(unittest.TestCase):
    def test_in_scope_allowed(self):
        bad, seen = js.scope_check(["https://app.example.com/a.js",
                                    "https://cdn.example.com/b.js"],
                                   "https://app.example.com,https://cdn.example.com")
        self.assertEqual(bad, [])
        self.assertEqual(len(seen), 2)

    def test_out_of_scope_flagged(self):
        bad, _ = js.scope_check(["https://evil.net/a.js"],
                                "https://app.example.com")
        self.assertEqual(len(bad), 1)

    def test_local_paths_always_allowed(self):
        bad, _ = js.scope_check(["app.min.js", "chunk-1.js"], "")
        self.assertEqual(bad, [])


class SourcemapTests(unittest.TestCase):
    def test_datauri_regex(self):
        m = js.DATAURI_MAP.search(DATAURI)
        self.assertIsNotNone(m)
        decoded = base64.b64decode(m.group(1)).decode()
        self.assertIn("ghp_1111", decoded)
        self.assertIn("sources", decoded)

    def test_secret_inside_sourcemap(self):
        decoded = base64.b64decode(
            js.DATAURI_MAP.search(DATAURI).group(1)).decode()
        names = {h["pattern"] for h in js.scan_secrets(decoded)}
        self.assertIn("github-token", names)

    def test_sourcemappingurl_regex(self):
        m = js.SOURCEMAP_URL.search(BUNDLE + "\n//# sourceMappingURL=app.min.js.map")
        self.assertEqual(m.group(1), "app.min.js.map")


class MainTests(unittest.TestCase):
    def test_selftest_passes(self):
        self.assertTrue(js.selftest())

    def test_main_selftest_exits_zero(self):
        rc = None
        try:
            js.main(["--selftest"])
        except SystemExit as exc:
            rc = exc.code
        self.assertEqual(rc, 0)

    def test_network_without_scope_exits_4(self):
        with tempfile.TemporaryDirectory() as tmp:
            lst = os.path.join(tmp, "urls.txt")
            with open(lst, "w") as fh:
                fh.write("https://app.example.com/app.js\n")
            old = os.environ.pop("SCOPE_ORIGINS", None)
            try:
                with self.assertRaises(SystemExit) as ctx:
                    js.main([lst, tmp])
                self.assertEqual(ctx.exception.code, 4)
            finally:
                if old is not None:
                    os.environ["SCOPE_ORIGINS"] = old

    def test_local_scan_offline(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "src")
            os.makedirs(src)
            with open(os.path.join(src, "app.min.js"), "w") as fh:
                fh.write(BUNDLE)
            lst = os.path.join(tmp, "urls.txt")
            with open(lst, "w") as fh:
                fh.write("https://cdn.example.com/app.min.js\n")
            out = os.path.join(tmp, "out")
            js.main([lst, out, "--local", src])
            with open(os.path.join(out, "js_findings.json")) as fh:
                data = json.load(fh)
            self.assertEqual(data["findings"][0]["status"], 200)
            names = {h["pattern"] for h in data["findings"][0]["secrets"]}
            self.assertIn("google-api-key", names)
            with open(os.path.join(out, "secrets_redacted.txt")) as fh:
                body = fh.read()
            self.assertNotIn("AIzaSyA1bC2dE3fG4hI5jK6lM7nO8pQ9rS0tU1v", body)
            self.assertIn("…/", body)


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]])
