#!/usr/bin/env python3
"""Offline unit tests for authz_diff.py — no network.

Run:  python3 test_authz_diff.py [path/to/authz_diff.py]
"""
import importlib.util
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "authz_diff.py")

spec = importlib.util.spec_from_file_location("authz_diff", SCRIPT)
az = importlib.util.module_from_spec(spec)
spec.loader.exec_module(az)


def ex(role, case, status, body, owner=False, url=None, traffic_id=None):
    return {"role": role, "case": case, "owner": owner, "method": "GET",
            "url": url or "https://app.example.com/api/%s" % case,
            "status": status, "resp_body": body, "traffic_id": traffic_id}


class FlattenTests(unittest.TestCase):
    def test_nested(self):
        fb = az.flatten_body({"a": {"b": [1, {"c": "x"}]}, "d": None})
        self.assertEqual(fb["a.b.0"], 1)
        self.assertEqual(fb["a.b.1.c"], "x")
        self.assertIsNone(fb["d"])

    def test_empty_list(self):
        self.assertEqual(az.flatten_body({"l": []}), {"l[]": "[]"})

    def test_raw_string_body(self):
        fb = az.flatten_body(az.body_of({"resp_body": "not-json{"}))
        self.assertIn("_raw", fb)

    def test_json_string_body_parsed(self):
        fb = az.flatten_body(az.body_of({"resp_body": '{"a":1}'}))
        self.assertEqual(fb.get("a"), 1)


class SensitiveTests(unittest.TestCase):
    def test_defaults_cover_email_and_token(self):
        self.assertTrue(az.sensitive_hits({"data.0.email": "x"}))
        self.assertTrue(az.sensitive_hits({"access_token": "x"}))

    def test_custom_list(self):
        self.assertTrue(az.sensitive_hits({"salary_band": 5}, ["salary"]))
        self.assertFalse(az.sensitive_hits({"name": "x"}, ["salary"]))


class AdminPathTests(unittest.TestCase):
    def test_admin_paths(self):
        for p in ("/admin/users", "/api/user/7/role", "/management/x",
                  "/internal/jobs", "/settings/org"):
            self.assertTrue(az.ADMIN_PATH_RE.search(p), p)

    def test_non_admin_path(self):
        self.assertFalse(az.ADMIN_PATH_RE.search("/api/orders/9001"))


class ClassifyTests(unittest.TestCase):
    def setUp(self):
        self.owner = ex("user-a", "order-9001", 200,
                        '{"id":9001,"email":"a@x.com","total":"1.00"}', owner=True)
        self.d_full = az.diff_pair(self.owner,
                                   ex("user-b", "order-9001", 200,
                                      '{"id":9001,"email":"a@x.com","total":"1.00"}'))
        self.d_masked = az.diff_pair(self.owner,
                                     ex("user-b", "order-9001", 200,
                                        '{"id":9001,"email":"[masked]","total":"[masked]"}'))

    def test_full_return_is_bola(self):
        v, _, refs = az.classify("c", self.owner,
                                 ex("user-b", "order-9001", 200, '{"id":9001,"email":"a@x.com","total":"1.00"}'),
                                 self.d_full)
        self.assertEqual(v, "BOLA_IDOR")
        self.assertIn("WSTG-APIT-02", refs)

    def test_masked_values_still_leak_shape(self):
        v, _, _ = az.classify("c", self.owner,
                              ex("user-b", "order-9001", 200,
                                 '{"id":9001,"email":"[masked]","total":"[masked]"}'),
                              self.d_masked)
        self.assertEqual(v, "EXCESSIVE_DATA_EXPOSURE")

    def test_denied_is_consistent(self):
        v, _, _ = az.classify("c", self.owner,
                              ex("user-b", "c", 403, "no"),
                              az.diff_pair(self.owner, ex("user-b", "c", 403, "no")))
        self.assertEqual(v, "CONSISTENT")

    def test_404_is_unverified(self):
        v, reason, _ = az.classify("c", self.owner,
                                   ex("user-b", "c", 404, ""),
                                   az.diff_pair(self.owner, ex("user-b", "c", 404, "")))
        self.assertEqual(v, "UNVERIFIED")
        self.assertIn("nonexistent-id", reason)

    def test_admin_path_escalates(self):
        owner = ex("admin", "admin-users", 200,
                   '{"users":[{"id":1}]}', owner=True,
                   url="https://app.example.com/admin/users")
        other = ex("user-b", "admin-users", 200, '{"users":[{"id":1}]}',
                   url="https://app.example.com/admin/users")
        v, _, refs = az.classify("c", owner, other, az.diff_pair(owner, other))
        self.assertEqual(v, "PRIVILEGE_ESCALATION")
        self.assertIn("WSTG-ATHZ-03", refs)


class AnalyzeTests(unittest.TestCase):
    def test_fixture_matrix(self):
        result = az.analyze(az.FIXTURE)
        v = {("order-9001", "user-b"): "BOLA_IDOR",
             ("order-9002", "user-a"): "CONSISTENT",
             ("admin-users", "user-b"): "PRIVILEGE_ESCALATION",
             ("profile-9001", "user-b"): "EXCESSIVE_DATA_EXPOSURE",
             ("report-x", "user-b"): "UNVERIFIED"}
        got = {(d["case"], d["role"]): d["verdict"] for d in result["verdicts"]}
        for k, want in v.items():
            self.assertEqual(got.get(k), want, k)

    def test_missing_baseline_is_unverified(self):
        result = az.analyze({"exchanges": [
            ex("user-b", "order-9999", 200, '{"id":9999,"x":1,"y":2}')]})
        self.assertEqual(result["verdicts"][0]["verdict"], "UNVERIFIED")

    def test_grid_has_all_roles(self):
        result = az.analyze(az.FIXTURE)
        self.assertIn("user-a", result["grid"]["order-9001"])


class OutputTests(unittest.TestCase):
    def test_write_outputs_and_evidence(self):
        result = az.analyze(az.FIXTURE)
        with tempfile.TemporaryDirectory() as td:
            n = az.write_outputs(result, td)
            self.assertGreater(n, 0)
            with open(os.path.join(td, "authz_matrix.tsv")) as f:
                header = f.readline().split("\t")
            self.assertIn("case", header[0])
            with open(os.path.join(td, "authz_diff.json")) as f:
                back = json.load(f)
            self.assertEqual(len(back["verdicts"]), n)
            with open(os.path.join(td, "evidence.md")) as f:
                ev = f.read()
        self.assertIn('"role": "proof"', ev)
        self.assertIn('"role": "baseline"', ev)
        self.assertIn("t-102", ev)
        self.assertIn("WSTG-APIT-02", ev)


class InputTests(unittest.TestCase):
    def test_rejects_non_dict(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "bad.json")
            with open(p, "w") as f:
                json.dump([1, 2], f)
            with self.assertRaises(ValueError):
                az.load_pairs(p)

    def test_rejects_empty_exchanges(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "bad.json")
            with open(p, "w") as f:
                json.dump({"exchanges": []}, f)
            with self.assertRaises(ValueError):
                az.load_pairs(p)

    def test_rejects_missing_keys(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "bad.json")
            with open(p, "w") as f:
                json.dump({"exchanges": [{"role": "a", "method": "GET"}]}, f)
            with self.assertRaises(ValueError):
                az.load_pairs(p)


class SelftestTests(unittest.TestCase):
    def test_selftest_passes(self):
        self.assertEqual(az.selftest(), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
