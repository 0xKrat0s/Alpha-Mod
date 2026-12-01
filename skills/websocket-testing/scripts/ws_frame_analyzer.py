#!/usr/bin/env python3
"""
ws_frame_analyzer.py SOCKETS.json OUTDIR [--selftest]

Reference template — not a turnkey product. Tune the sensitive-data patterns
and identifier keywords for the target before running; note changes in
CHANGES.md.

Offline analyzer for WebSocket frame captures. Input is one JSON file of
sockets; each socket has a name, transport ("ws" or "wss") and an ordered
frame list from the platform recorder (`traffic_messages` export) or from
ws_handshake_probe.js output. Each frame: direction ("in"|"out"), ts, payload.
The analyzer never touches the network.

Per socket it produces findings:
  NON_TLS_TRANSPORT       socket runs over ws:// (clear-text frames)
  SECRETS_IN_FRAMES       server-pushed frames carry JWTs / keys / emails
  AUTH_NOT_REQUIRED_HINT  sensitive server data arrived before the client sent
                          anything auth-shaped (first-frame token absent)
  PER_MESSAGE_IDOR_HINT   frames reference object/user ids — the per-message
                          authz matrix belongs to the authz-matrix skill
  SOCKETIO_PROTOCOL       socket.io/engine.io framing detected — check
                          namespace/room authorization on 4x join packets
  SNAPSHOT_ON_CONNECT     a large data snapshot arrives immediately on connect

All evidence lines are REDACTED (emails masked, JWTs/bearer tokens truncated).
Full frame payloads stay in the task OUTDIR — the report quotes redacted
evidence only.

Outputs in OUTDIR:
  ws_frames.tsv          one row per socket: flags + frame counts
  ws_frame_report.json   full findings with redacted evidence per socket

Stdlib only. --selftest runs the classifiers against embedded fixtures
(no network) and exits non-zero on failure.
"""
import argparse
import json
import os
import re
import sys

JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{4,}")
BEARER_RE = re.compile(r"\b(?:bearer|authorization[\"':\s]+)[A-Za-z0-9_\-\.]{16,}", re.I)
APIKEY_RE = re.compile(r"\b(?:api[_-]?key|apikey|secret|access[_-]?token|refresh[_-]?token)\"?\s*[:=]\s*\"([A-Za-z0-9_\-\.]{16,})\"", re.I)
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
ID_FIELD_RE = re.compile(r"\"(?:user_?id|uid|account_?id|order_?id|doc_?id|device_?id|tenant_?id|actor_?id)\"\s*:\s*(\"?[A-Za-z0-9\-]{1,64}\"?)", re.I)
AUTH_SHAPE_RE = re.compile(r"(token|auth|login|session|jwt|credential|handshake|challenge)", re.I)
SOCKETIO_RE = re.compile(r"^(4[0-9]?|42[^\d]|42\[|4[0-9].*?/[^,]+,)", re.M)

REDACTIONS = [
    (JWT_RE, "[REDACTED-JWT]"),
    (BEARER_RE, "bearer [REDACTED]"),
    (EMAIL_RE, "***@***"),
]


def redact(text, max_len=200):
    out = text if isinstance(text, str) else str(text)
    for rx, repl in REDACTIONS:
        out = rx.sub(repl, out)
    out = APIKEY_RE.sub(lambda m: m.group(0).replace(m.group(1), "[REDACTED]"), out)
    return out if len(out) <= max_len else out[:max_len] + "...(%d chars)" % len(out)


def finding(flag, severity, detail, evidence=None):
    return {"flag": flag, "severity_hint": severity, "detail": detail,
            "evidence": evidence or []}


def check_transport(sock):
    if sock.get("transport", "").lower() == "ws":
        return finding("NON_TLS_TRANSPORT", "medium",
                       "socket runs over clear-text ws:// — frames are readable and "
                       "writable by any network intermediary; cite HT-WEBSOCKET-ATTACKS")
    return None


def check_secrets(sock):
    hits = []
    for f in sock.get("frames", []):
        if f.get("direction") != "in":
            continue
        p = f.get("payload") or ""
        if JWT_RE.search(p) or BEARER_RE.search(p) or APIKEY_RE.search(p) or EMAIL_RE.search(p):
            hits.append(p)
    if hits:
        return finding("SECRETS_IN_FRAMES", "high",
                       "%d server-pushed frame(s) carry JWTs, bearer tokens, API keys "
                       "or email addresses — anyone who can read this socket (CSWSH "
                       "included) gets the same data" % len(hits),
                       [redact(h) for h in hits[:5]])
    return None


def check_auth_order(sock):
    frames = sock.get("frames", [])
    for f in frames:
        if f.get("direction") != "in":
            continue
        p = f.get("payload") or ""
        sensitive = (JWT_RE.search(p) or EMAIL_RE.search(p)
                    or "\"user" in p or ID_FIELD_RE.search(p))
        if not sensitive:
            continue
        idx = frames.index(f)
        prior_out = [x for x in frames[:idx] if x.get("direction") == "out"
                     and AUTH_SHAPE_RE.search(x.get("payload") or "")]
        if not prior_out:
            return finding("AUTH_NOT_REQUIRED_HINT", "high",
                           "sensitive server data arrived with no prior auth-shaped "
                           "outbound frame — the socket may need no client-side auth "
                           "beyond the handshake cookie (manual check: replay the "
                           "handshake without credentials)")
        return None
    return None


def check_idor_hints(sock):
    hits = []
    for f in sock.get("frames", []):
        p = f.get("payload") or ""
        m = ID_FIELD_RE.search(p)
        if m:
            hits.append(p)
    if hits:
        return finding("PER_MESSAGE_IDOR_HINT", "medium",
                       "%d frame(s) reference object/user ids — WebSocket messages are "
                       "rarely re-authorized per frame; the cross-role per-message matrix "
                       "belongs to the authz-matrix skill" % len(hits),
                       [redact(h) for h in hits[:5]])
    return None


def check_socketio(sock):
    for f in sock.get("frames", []):
        p = (f.get("payload") or "").strip()
        if p.startswith(("40", "42", "40/")) and (p[2:3] in ("/", "[", ",") or len(p) <= 3):
            return finding("SOCKETIO_PROTOCOL", "info",
                           "socket.io/engine.io framing detected — namespace/room "
                           "authorization is a common gap (inspect 4x connect and "
                           "42[\"event\",...] frames for other users' rooms; do not "
                           "subscribe to live streams)")
    return None


def check_snapshot(sock):
    frames = sock.get("frames", [])
    for f in frames:
        if f.get("direction") == "in" and len(f.get("payload") or "") > 2048:
            return finding("SNAPSHOT_ON_CONNECT", "medium",
                           "a >2KB data snapshot arrives on connect (payload size %d) — "
                           "an unauthenticated or cross-origin socket receives a bulk "
                           "data dump, which is what makes CSWSH high-impact"
                           % len(f["payload"]),
                           [redact(f["payload"], 120)])
    return None


CHECKS = [check_transport, check_secrets, check_auth_order,
          check_idor_hints, check_socketio, check_snapshot]


def analyze_socket(sock):
    findings = [f for f in (fn(sock) for fn in CHECKS) if f]
    frames = sock.get("frames", [])
    return {
        "socket": sock.get("name", "unnamed"),
        "transport": sock.get("transport", "?"),
        "flags": [f["flag"] for f in findings],
        "findings": findings,
        "counts": {"frames": len(frames),
                   "in": sum(1 for f in frames if f.get("direction") == "in"),
                   "out": sum(1 for f in frames if f.get("direction") == "out")},
    }


def run(sockets_path, outdir):
    with open(sockets_path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    sockets = data["sockets"] if isinstance(data, dict) else data
    results = [analyze_socket(s) for s in sockets]
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(outdir, "ws_frames.tsv"), "w", encoding="utf-8") as fh:
        fh.write("socket\ttransport\tframes\tin\tout\tflags\n")
        for r in results:
            c = r["counts"]
            fh.write("%s\t%s\t%d\t%d\t%d\t%s\n" % (
                r["socket"], r["transport"], c["frames"], c["in"], c["out"],
                ",".join(r["flags"]) or "-"))
    with open(os.path.join(outdir, "ws_frame_report.json"), "w", encoding="utf-8") as fh:
        json.dump({"results": results,
                   "note": ("handshake origin verdicts come from ws_handshake_probe.js; "
                            "a foreign-origin 101 there is a CANDIDATE — combine it with "
                            "the SECRETS_IN_FRAMES / AUTH_NOT_REQUIRED evidence here "
                            "before reporting CSWSH")}, fh, indent=1)
    print("sockets analyzed: %d" % len(results))
    print("tsv: %s" % os.path.join(outdir, "ws_frames.tsv"))
    print("report: %s" % os.path.join(outdir, "ws_frame_report.json"))
    for r in results:
        print("%-24s %s" % (r["socket"], ",".join(r["flags"]) or "-"))
    return 0


def selftest():
    chat = {"name": "chat", "transport": "wss", "frames": [
        {"direction": "in", "ts": 1, "payload": '{"user_id":"u-9","email":"alice@example.com","msg":"hi"}'},
        {"direction": "out", "ts": 2, "payload": "ping"},
        {"direction": "in", "ts": 3, "payload": '{"token":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.SflKxwRJSMeKKF2QT4f"}'}]}
    r = analyze_socket(chat)
    assert "SECRETS_IN_FRAMES" in r["flags"], r["flags"]
    assert "PER_MESSAGE_IDOR_HINT" in r["flags"], r["flags"]
    assert "AUTH_NOT_REQUIRED_HINT" in r["flags"], r["flags"]  # no prior auth-shaped out
    ev = json.dumps(r["findings"])
    assert "alice@example.com" not in ev, "email must be redacted"
    assert "eyJhbGciOiJIUzI1NiJ9" not in ev, "jwt must be redacted"

    authed = {"name": "authed", "transport": "wss", "frames": [
        {"direction": "out", "ts": 1, "payload": '{"type":"auth","token":"abc123"}'},
        {"direction": "in", "ts": 2, "payload": '{"user_id":"u-9","ok":true}'}]}
    r = analyze_socket(authed)
    assert "AUTH_NOT_REQUIRED_HINT" not in r["flags"], r["flags"]
    assert "PER_MESSAGE_IDOR_HINT" in r["flags"], r["flags"]

    cleartext = {"name": "plain", "transport": "ws", "frames": [
        {"direction": "in", "ts": 1, "payload": "ok"}]}
    r = analyze_socket(cleartext)
    assert "NON_TLS_TRANSPORT" in r["flags"], r["flags"]

    sio = {"name": "sio", "transport": "wss", "frames": [
        {"direction": "out", "ts": 1, "payload": "40"},
        {"direction": "in", "ts": 2, "payload": '42["room.join","/admin"]'}]}
    r = analyze_socket(sio)
    assert "SOCKETIO_PROTOCOL" in r["flags"], r["flags"]

    snap = {"name": "snapshot", "transport": "wss", "frames": [
        {"direction": "in", "ts": 1, "payload": '{"rows":["' + "x" * 3000 + '"]}'}]}
    r = analyze_socket(snap)
    assert "SNAPSHOT_ON_CONNECT" in r["flags"], r["flags"]

    clean = {"name": "clean", "transport": "wss", "frames": [
        {"direction": "out", "ts": 1, "payload": '{"type":"auth","token":"abc"}'},
        {"direction": "in", "ts": 2, "payload": '{"status":"ok"}'}]}
    r = analyze_socket(clean)
    assert r["flags"] == [], r["flags"]

    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        src = os.path.join(tmp, "s.json")
        with open(src, "w") as fh:
            json.dump({"sockets": [clean]}, fh)
        rc = run(src, os.path.join(tmp, "out"))
        assert rc == 0
        assert os.path.exists(os.path.join(tmp, "out", "ws_frames.tsv"))
        assert os.path.exists(os.path.join(tmp, "out", "ws_frame_report.json"))

    print("selftest: OK")
    return 0


def main():
    ap = argparse.ArgumentParser(description="Offline WebSocket frame analyzer")
    ap.add_argument("sockets", nargs="?", help="SOCKETS.json (recorder traffic_messages export)")
    ap.add_argument("outdir", nargs="?", help="output directory")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        return selftest()
    if not args.sockets or not args.outdir:
        ap.error("SOCKETS.json and OUTDIR are required (or --selftest)")
    return run(args.sockets, args.outdir)


if __name__ == "__main__":
    sys.exit(main())
