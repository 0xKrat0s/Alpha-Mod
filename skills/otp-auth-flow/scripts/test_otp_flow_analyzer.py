#!/usr/bin/env python3
"""Offline unit tests for otp_flow_analyzer.py — no network.

Run:  python3 test_otp_flow_analyzer.py [path/to/otp_flow_analyzer.py]
"""
import importlib.util
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "otp_flow_analyzer.py")

spec = importlib.util.spec_from_file_location("otp_flow_analyzer", SCRIPT)
otpa = importlib.util.module_from_spec(spec)
spec.loader.exec_module(otpa)


def ex(step, status, body="", code=None, ts=None, req_body=None):
    d = {"step": step, "status": status, "resp_body": body}
    if code is not None:
        d["code_submitted"] = code
    if ts is not None:
        d["ts"] = ts
    if req_body is not None:
        d["req_body"] = req_body
    return d


def analyze(flow, min_attempts=5, max_window=900):
    return otpa.analyze_flow(flow, min_attempts, max_window)


class AttemptLimitTests(unittest.TestCase):
    def test_missing_limit_flagged(self):
        flow = {"name": "f", "exchanges": [ex("request-code", 200, "{}")]
                + [ex("verify-code", 400, '{"error":"invalid"}', code="%06d" % i)
                   for i in range(6)]}
        self.assertIn("MISSING_ATTEMPT_LIMIT", analyze(flow)["flags"])

    def test_under_cap_not_flagged(self):
        flow = {"name": "f", "exchanges": [ex("request-code", 200, "{}")]
                + [ex("verify-code", 400, '{"error":"invalid"}', code="%06d" % i)
                   for i in range(4)]}
        self.assertNotIn("MISSING_ATTEMPT_LIMIT", analyze(flow)["flags"])

    def test_lockout_is_positive_control(self):
        flow = {"name": "f", "exchanges": [ex("request-code", 200, "{}")]
                + [ex("verify-code", 400, '{"error":"invalid"}', code="%06d" % i)
                   for i in range(4)]
                + [ex("verify-code", 429, '{"error":"too many attempts"}', code="999999")]}
        r = analyze(flow)
        self.assertIn("ATTEMPT_LIMIT_PRESENT", r["flags"])
        self.assertNotIn("MISSING_ATTEMPT_LIMIT", r["flags"])

    def test_wording_lockout_counts(self):
        flow = {"name": "f", "exchanges": [ex("request-code", 200, "{}")]
                + [ex("verify-code", 400, '{"error":"invalid"}', code="%06d" % i)
                   for i in range(5)]
                + [ex("verify-code", 400, '{"error":"account locked, try again later"}',
                      code="999998")]}
        r = analyze(flow)
        self.assertNotIn("MISSING_ATTEMPT_LIMIT", r["flags"])

    def test_duplicate_wrong_code_not_a_new_attempt(self):
        flow = {"name": "f", "exchanges": [ex("request-code", 200, "{}"),
                                           ex("verify-code", 400, '{"e":"i"}', code="000000"),
                                           ex("verify-code", 400, '{"e":"i"}', code="000000"),
                                           ex("verify-code", 400, '{"e":"i"}', code="000001")]}
        self.assertEqual(analyze(flow)["counts"]["wrong_code_probes"], 3)
        self.assertNotIn("MISSING_ATTEMPT_LIMIT", analyze(flow)["flags"])


class ClientDecisionTests(unittest.TestCase):
    def test_failed_verify_then_consume_ok(self):
        flow = {"name": "f", "exchanges": [ex("request-code", 200, "{}"),
                                           ex("verify-code", 400, '{"error":"bad"}', code="000000"),
                                           ex("consume", 200, '{"next":"/reset"}')]}
        self.assertIn("CLIENT_DECIDED_SUSPECTED", analyze(flow)["flags"])

    def test_consume_denied_no_flag(self):
        flow = {"name": "f", "exchanges": [ex("request-code", 200, "{}"),
                                           ex("verify-code", 400, '{"error":"bad"}', code="000000"),
                                           ex("consume", 403, '{"error":"verification required"}')]}
        self.assertNotIn("CLIENT_DECIDED_SUSPECTED", analyze(flow)["flags"])

    def test_later_ok_verify_no_flag(self):
        flow = {"name": "f", "exchanges": [ex("request-code", 200, "{}"),
                                           ex("verify-code", 400, '{"error":"bad"}', code="000000"),
                                           ex("verify-code", 200, '{"success":true}', code="123456"),
                                           ex("consume", 200, '{"ok":true}')]}
        self.assertNotIn("CLIENT_DECIDED_SUSPECTED", analyze(flow)["flags"])


class LeakReplayEnumTests(unittest.TestCase):
    def test_code_in_response(self):
        flow = {"name": "f", "exchanges": [
            ex("request-code", 200, '{"message":"sent","otp":"123456"}'),
            ex("verify-code", 200, '{"success":true}', code="123456")]}
        self.assertIn("CODE_IN_RESPONSE", analyze(flow)["flags"])

    def test_replay_accepted(self):
        flow = {"name": "f", "exchanges": [ex("request-code", 200, "{}"),
                                           ex("verify-code", 200, "{}", code="654321"),
                                           ex("verify-code", 200, "{}", code="654321")]}
        self.assertIn("CODE_REPLAY_ACCEPTED", analyze(flow)["flags"])

    def test_enumeration_oracle(self):
        flow = {"name": "f", "exchanges": [ex("request-code", 200, "{}"),
                                           ex("verify-code", 404, '{"error":"no pending code"}', code="000000"),
                                           ex("verify-code", 400, '{"error":"invalid code"}', code="000001")]}
        self.assertIn("ENUMERATION_ORACLE", analyze(flow)["flags"])

    def test_uniform_invalid_no_oracle(self):
        flow = {"name": "f", "exchanges": [ex("request-code", 200, "{}")]
                + [ex("verify-code", 400, '{"error":"invalid code"}', code="%06d" % i)
                   for i in range(2)]}
        self.assertNotIn("ENUMERATION_ORACLE", analyze(flow)["flags"])


class BindingWindowTests(unittest.TestCase):
    def test_identifier_in_verify_body(self):
        flow = {"name": "f", "exchanges": [
            ex("request-code", 200, "{}"),
            ex("verify-code", 200, '{"success":true}', code="111111",
               req_body='{"code":"111111","email":"victim@example.com"}')]}
        self.assertIn("UNBOUND_IDENTIFIER_HINT", analyze(flow)["flags"])

    def test_window_over_cap(self):
        flow = {"name": "f", "exchanges": [ex("request-code", 200, "{}", ts=1700000000),
                                           ex("verify-code", 200, "{}", code="222222", ts=1700002000)]}
        self.assertIn("LONG_VALIDITY_SUSPECTED", analyze(flow)["flags"])

    def test_window_under_cap_positive(self):
        flow = {"name": "f", "exchanges": [ex("request-code", 200, "{}", ts=1700000000),
                                           ex("verify-code", 200, "{}", code="222222", ts=1700000300)]}
        self.assertIn("VALIDITY_WINDOW_OK", analyze(flow)["flags"])


class RedactionTests(unittest.TestCase):
    def test_mask_code(self):
        self.assertEqual(otpa.mask_code("123456"), "******")
        self.assertEqual(otpa.mask_code("12"), "**")

    def test_email_masked_in_evidence(self):
        line = otpa.evidence_line({"step": "verify-code", "status": 400,
                                   "code_submitted": "123456",
                                   "resp_body": '{"error":"invalid for bob@example.com"}'})
        self.assertNotIn("bob@example.com", line)
        self.assertNotIn("123456", line)

    def test_token_truncated_in_evidence(self):
        line = otpa.evidence_line({"step": "verify-code", "status": 400,
                                   "resp_body": '{"token":"abcdefghijklmnop123456"}'})
        self.assertNotIn("abcdefghijklmnop123456", line)


class RunTests(unittest.TestCase):
    def test_run_writes_outputs(self):
        flows = {"flows": [{"name": "f", "exchanges": [ex("request-code", 200, "{}")]}]}
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "flows.json")
            with open(src, "w") as fh:
                json.dump(flows, fh)
            out = os.path.join(tmp, "out")
            rc = otpa.run(src, out, 5, 900)
            self.assertEqual(rc, 0)
            self.assertTrue(os.path.exists(os.path.join(out, "otp_flow.tsv")))
            self.assertTrue(os.path.exists(os.path.join(out, "otp_flow_report.json")))
            with open(os.path.join(out, "otp_flow.tsv")) as fh:
                lines = fh.read().strip().split("\n")
            self.assertEqual(len(lines), 2)  # header + 1 flow


if __name__ == "__main__":
    unittest.main(verbosity=2)
