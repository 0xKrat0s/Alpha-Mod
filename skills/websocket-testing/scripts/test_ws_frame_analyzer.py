#!/usr/bin/env python3
"""Offline unit tests for ws_frame_analyzer.py — no network.

Run:  python3 test_ws_frame_analyzer.py [path/to/ws_frame_analyzer.py]
"""
import importlib.util
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "ws_frame_analyzer.py")

spec = importlib.util.spec_from_file_location("ws_frame_analyzer", SCRIPT)
wsa = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wsa)

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.SflKxwRJSMeKKF2QT4f"


def analyze(frames, transport="wss", name="s"):
    return wsa.analyze_socket({"name": name, "transport": transport, "frames": frames})


class TransportTests(unittest.TestCase):
    def test_ws_flagged(self):
        self.assertIn("NON_TLS_TRANSPORT", analyze([{"direction": "in", "payload": "ok"}],
                                                   transport="ws")["flags"])

    def test_wss_not_flagged(self):
        self.assertNotIn("NON_TLS_TRANSPORT", analyze([{"direction": "in", "payload": "ok"}])["flags"])


class SecretTests(unittest.TestCase):
    def test_jwt_flagged_and_redacted(self):
        r = analyze([{"direction": "in", "payload": '{"t":"%s"}' % JWT}])
        self.assertIn("SECRETS_IN_FRAMES", r["flags"])
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", json.dumps(r["findings"]))

    def test_email_flagged_and_redacted(self):
        r = analyze([{"direction": "in", "payload": '{"email":"bob@example.com"}'}])
        self.assertIn("SECRETS_IN_FRAMES", r["flags"])
        self.assertNotIn("bob@example.com", json.dumps(r["findings"]))

    def test_api_key_flagged_and_redacted(self):
        r = analyze([{"direction": "in", "payload": '{"api_key":"abcdefghijklmnop12"}'}])
        self.assertIn("SECRETS_IN_FRAMES", r["flags"])
        self.assertNotIn("abcdefghijklmnop12", json.dumps(r["findings"]))

    def test_outbound_secrets_not_flagged(self):
        r = analyze([{"direction": "out", "payload": '{"email":"bob@example.com"}'}])
        self.assertNotIn("SECRETS_IN_FRAMES", r["flags"])

    def test_clean_frame_not_flagged(self):
        r = analyze([{"direction": "in", "payload": '{"status":"ok"}'}])
        self.assertNotIn("SECRETS_IN_FRAMES", r["flags"])


class AuthOrderTests(unittest.TestCase):
    def test_sensitive_before_auth(self):
        r = analyze([{"direction": "in", "payload": '{"user_id":"u-9","ok":true}'}])
        self.assertIn("AUTH_NOT_REQUIRED_HINT", r["flags"])

    def test_auth_first_positive(self):
        r = analyze([{"direction": "out", "payload": '{"type":"auth","token":"abc"}'},
                     {"direction": "in", "payload": '{"user_id":"u-9"}'}])
        self.assertNotIn("AUTH_NOT_REQUIRED_HINT", r["flags"])

    def test_no_sensitive_data_no_flag(self):
        r = analyze([{"direction": "in", "payload": '{"status":"ok"}'}])
        self.assertNotIn("AUTH_NOT_REQUIRED_HINT", r["flags"])


class OtherCheckTests(unittest.TestCase):
    def test_idor_hint(self):
        r = analyze([{"direction": "in", "payload": '{"order_id":"9001"}'}])
        self.assertIn("PER_MESSAGE_IDOR_HINT", r["flags"])

    def test_socketio_detected(self):
        r = analyze([{"direction": "out", "payload": "40"},
                     {"direction": "in", "payload": '42["room.join","/admin"]'}])
        self.assertIn("SOCKETIO_PROTOCOL", r["flags"])

    def test_snapshot_on_connect(self):
        r = analyze([{"direction": "in", "payload": "x" * 3000}])
        self.assertIn("SNAPSHOT_ON_CONNECT", r["flags"])

    def test_small_payload_no_snapshot(self):
        r = analyze([{"direction": "in", "payload": "x" * 100}])
        self.assertNotIn("SNAPSHOT_ON_CONNECT", r["flags"])

    def test_clean_socket_zero_flags(self):
        r = analyze([{"direction": "out", "payload": '{"type":"auth","token":"abc"}'},
                     {"direction": "in", "payload": '{"status":"ok"}'}])
        self.assertEqual(r["flags"], [])


class RedactionTests(unittest.TestCase):
    def test_redact_jwt(self):
        self.assertEqual(wsa.redact("tok=" + JWT), "tok=[REDACTED-JWT]")

    def test_redact_email(self):
        self.assertEqual(wsa.redact("mail bob@example.com end"), "mail ***@*** end")

    def test_redact_truncates(self):
        self.assertTrue(wsa.redact("y" * 500, 100).endswith("chars)"))


class RunTests(unittest.TestCase):
    def test_run_writes_outputs(self):
        data = {"sockets": [{"name": "s", "transport": "wss", "frames": []}]}
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "sockets.json")
            with open(src, "w") as fh:
                json.dump(data, fh)
            rc = wsa.run(src, os.path.join(tmp, "out"))
            self.assertEqual(rc, 0)
            self.assertTrue(os.path.exists(os.path.join(tmp, "out", "ws_frames.tsv")))
            with open(os.path.join(tmp, "out", "ws_frames.tsv")) as fh:
                self.assertEqual(len(fh.read().strip().split("\n")), 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
