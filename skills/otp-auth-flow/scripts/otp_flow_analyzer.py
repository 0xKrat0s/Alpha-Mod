#!/usr/bin/env python3
"""
otp_flow_analyzer.py FLOWS.json OUTDIR [--min-probe-attempts 5] [--max-window-secs 900] [--selftest]

Reference template — not a turnkey product. Tune the identifier keyword lists
and the lockout signatures for the target before running; note changes in
CHANGES.md.

Offline analyzer for recorded verification-flow traces (OTP / 2FA / email-code
/ password-reset-code flows) captured through the platform recording proxy.
Input is one JSON file of flows; each flow is an ordered list of exchanges
(each: step, ts, status, req_body, resp_body, and for verify steps the
code_submitted). Steps: request-code | resend | verify-code | consume.
The analyzer never touches the network — it classifies an already-captured
trace so live probing stays capped and every verdict is evidence-bound.

Per flow it produces findings:
  ENUMERATION_ORACLE        wrong-code responses differ from each other
                            (distinguishable invalid codes / user states)
  CODE_IN_RESPONSE          the issued code is returned in the issue response
  MISSING_ATTEMPT_LIMIT     >= min-probe-attempts distinct wrong codes, zero
                            lockout signals (429 / lockout wording)
  CLIENT_DECIDED_SUSPECTED  a verify step failed server-side (4xx/5xx) and the
                            flow still completed without an intervening
                            successful verify or server-issued token
  CODE_REPLAY_ACCEPTED      the same submitted code verified twice
  UNBOUND_IDENTIFIER_HINT   verify/consume requests carry account identifiers
                            (email/phone/user_id) — manual binding check
  LONG_VALIDITY_SUSPECTED   issue->successful-verify window exceeds the cap

Every output line is REDACTED: submitted codes are masked (length preserved),
emails/phones are masked, tokens are truncated. Full bodies stay in the task
OUTDIR (the recorder already holds them) — the report quotes only redacted
evidence.

Outputs in OUTDIR:
  otp_flow.tsv       one row per flow: flags + counts (the decision table)
  otp_flow_report.json  full findings with redacted evidence lines per flow

Stdlib only. --selftest runs the classifiers against embedded fixtures
(no network) and exits non-zero on failure.
"""
import argparse
import json
import os
import re
import sys

# statuses / wording that count as an active lockout or throttle signal
LOCKOUT_STATUSES = {429, 423}
LOCKOUT_RE = re.compile(
    r"(too many|rate.?limit|lock(ed|out)|attempts? (?:exceeded|limit)|try again (?:in|later)|throttl)",
    re.I,
)

# identifier fields that make a verification step look account-bound by input
IDENTIFIER_KEYS = re.compile(
    r"\"(?:email|e-?mail|phone|mobile|msisdn|user_?id|uid|actor_?id|username|account_?id)\"\s*:",
    re.I,
)

# an issued code visibly echoed in an issue/resend response
CODE_FIELD_RE = re.compile(
    r"\"(?:otp|code|token|pin|passcode|verification_?code)\"\s*:\s*\"?(\d{4,10})\"?",
    re.I,
)
BARE_CODE_RE = re.compile(r"\b(\d{6})\b")

IDENTIFIER_MASK_RE = re.compile(
    r"([A-Za-z0-9._%+-]{1})[A-Za-z0-9._%+-]*@[A-Za-z0-9.-]+"
    r"|(\+?\d[\d\s().-]{6,}\d)"
)

FLOW_STEPS = {"request-code", "resend", "verify-code", "consume"}


def mask_code(code):
    return "*" * len(code) if code else code


def redact(text):
    """Mask emails, phone-ish numbers and long tokens in an evidence line."""
    if not isinstance(text, str):
        return text
    text = IDENTIFIER_MASK_RE.sub(lambda m: m.group(1) + "***@***" if m.group(1)
                                  else (m.group(2)[:3] + "***" if m.group(2) else m.group(0)), text)
    text = re.sub(r"\b([A-Za-z0-9_\-]{6})[A-Za-z0-9_\-]{12,}\b", r"\1***", text)
    return text


def evidence_line(ex, max_len=160):
    body = ex.get("resp_body") or ""
    snippet = body if len(body) <= max_len else body[:max_len] + "...(%d chars)" % len(body)
    return "step=%s status=%s code=%s body=%s" % (
        ex.get("step"), ex.get("status"),
        mask_code(ex.get("code_submitted")) if ex.get("code_submitted") else "-",
        redact(snippet))


def is_lockout(ex):
    if (ex.get("status") or 0) in LOCKOUT_STATUSES:
        return True
    return bool(LOCKOUT_RE.search(ex.get("resp_body") or ""))


def check_enumeration(flow):
    """Wrong-code responses that differ from each other = an oracle."""
    wrong = [e for e in flow["exchanges"]
             if e.get("step") == "verify-code" and not (200 <= (e.get("status") or 0) < 300)]
    shapes = set()
    for e in wrong:
        shapes.add((e.get("status"), (e.get("resp_body") or "")[:120]))
    if len(shapes) > 1:
        return {
            "flag": "ENUMERATION_ORACLE",
            "severity_hint": "medium",
            "detail": ("%d wrong-code probes returned %d distinct (status,body-shape) pairs"
                       % (len(wrong), len(shapes))),
            "evidence": [evidence_line(e) for e in wrong[:5]],
        }
    return None


def check_code_leak(flow):
    for e in flow["exchanges"]:
        if e.get("step") in ("request-code", "resend"):
            m = CODE_FIELD_RE.search(e.get("resp_body") or "") or BARE_CODE_RE.search(e.get("resp_body") or "")
            if m:
                return {
                    "flag": "CODE_IN_RESPONSE",
                    "severity_hint": "critical",
                    "detail": "issued code echoed in the %s response" % e.get("step"),
                    "evidence": [evidence_line(e)],
                }
    return None


def check_attempt_limit(flow, min_attempts):
    wrong, lockouts = [], 0
    seen_codes = set()
    for e in flow["exchanges"]:
        if e.get("step") == "verify-code" and not (200 <= (e.get("status") or 0) < 300):
            code = e.get("code_submitted") or "unknown-%d" % len(seen_codes)
            if code in seen_codes:
                continue  # replay of an already-tried value is not a new attempt
            seen_codes.add(code)
            wrong.append(e)
            if is_lockout(e):
                lockouts += 1
    if len(wrong) >= min_attempts and lockouts == 0:
        return {
            "flag": "MISSING_ATTEMPT_LIMIT",
            "severity_hint": "high",
            "detail": ("%d distinct wrong codes accepted with no lockout/throttle signal "
                       "(only %d attempts were sent; a full sweep was NOT run)"
                       % (len(wrong), len(wrong))),
            "evidence": [evidence_line(e) for e in wrong[:5]],
        }
    if lockouts:
        return {
            "flag": "ATTEMPT_LIMIT_PRESENT",
            "severity_hint": "info",
            "detail": "lockout/throttle signal after %d wrong codes (positive control)" % len(wrong),
            "evidence": [evidence_line(e) for e in wrong if is_lockout(e)][:2],
        }
    return None


def check_client_decided(flow):
    """Verify failed but the flow completed anyway, with no server token issued."""
    exchanges = flow["exchanges"]
    for i, e in enumerate(exchanges):
        if e.get("step") != "verify-code":
            continue
        status = e.get("status") or 0
        if 200 <= status < 300:
            continue
        after = exchanges[i + 1:]
        ok_verify_between = any(
            x.get("step") == "verify-code" and 200 <= (x.get("status") or 0) < 300 for x in after)
        consume_ok = next(
            (x for x in after if x.get("step") == "consume" and 200 <= (x.get("status") or 0) < 300), None)
        token_issued = any("\"token\"" in (x.get("resp_body") or "").lower()
                           or "\"session\"" in (x.get("resp_body") or "").lower()
                           for x in exchanges[i + 1:exchanges.index(consume_ok)] if consume_ok
                           and exchanges.index(x) < exchanges.index(consume_ok)) if consume_ok else True
        if consume_ok and not ok_verify_between and not token_issued:
            return {
                "flag": "CLIENT_DECIDED_SUSPECTED",
                "severity_hint": "critical",
                "detail": ("verify step failed (status %s) yet a later consume step succeeded "
                           "with no successful verify or server-issued token between them — "
                           "the client, not the server, decides flow success" % status),
                "evidence": [evidence_line(e), evidence_line(consume_ok)],
            }
    return None


def check_replay(flow):
    by_code = {}
    for e in flow["exchanges"]:
        if e.get("step") == "verify-code" and 200 <= (e.get("status") or 0) < 300:
            by_code.setdefault(e.get("code_submitted"), []).append(e)
    for code, hits in by_code.items():
        if len(hits) > 1:
            return {
                "flag": "CODE_REPLAY_ACCEPTED",
                "severity_hint": "high",
                "detail": "the same submitted code verified successfully %d times" % len(hits),
                "evidence": [evidence_line(e) for e in hits[:3]],
            }
    return None


def check_binding(flow):
    hits = []
    for e in flow["exchanges"]:
        if e.get("step") in ("verify-code", "consume") and IDENTIFIER_KEYS.search(e.get("req_body") or ""):
            hits.append(e)
    if hits:
        return {
            "flag": "UNBOUND_IDENTIFIER_HINT",
            "severity_hint": "medium",
            "detail": ("%d verify/consume request(s) carry account identifiers in the body — "
                       "manually check whether the code is bound to the session or to the "
                       "attacker-supplied identifier" % len(hits)),
            "evidence": [evidence_line(e) for e in hits[:5]],
        }
    return None


def check_validity_window(flow, max_window):
    issue_ts = next((e.get("ts") for e in flow["exchanges"]
                     if e.get("step") in ("request-code", "resend") and e.get("ts")), None)
    ok_ts = next((e.get("ts") for e in flow["exchanges"]
                  if e.get("step") == "verify-code" and 200 <= (e.get("status") or 0) < 300
                  and e.get("ts")), None)
    if issue_ts and ok_ts and ok_ts > issue_ts:
        window = ok_ts - issue_ts
        if window > max_window:
            return {
                "flag": "LONG_VALIDITY_SUSPECTED",
                "severity_hint": "medium",
                "detail": "issue->successful-verify window is %d s (cap %d s)" % (window, max_window),
                "evidence": [],
            }
        return {
            "flag": "VALIDITY_WINDOW_OK",
            "severity_hint": "info",
            "detail": "issue->verify window %d s" % window,
            "evidence": [],
        }
    return None


CHECKS = [
    check_enumeration,
    check_code_leak,
    check_replay,
    check_client_decided,
    check_binding,
]


def analyze_flow(flow, min_attempts, max_window):
    findings = []
    for fn in CHECKS:
        f = fn(flow)
        if f:
            findings.append(f)
    for fn, kw in ((check_attempt_limit, {"min_attempts": min_attempts}),
                   (check_validity_window, {"max_window": max_window})):
        f = fn(flow, **kw)
        if f:
            findings.append(f)
    flags = [f["flag"] for f in findings]
    n_wrong = sum(1 for e in flow["exchanges"]
                  if e.get("step") == "verify-code" and not (200 <= (e.get("status") or 0) < 300))
    n_ok = sum(1 for e in flow["exchanges"]
               if e.get("step") == "verify-code" and 200 <= (e.get("status") or 0) < 300)
    return {
        "flow": flow.get("name", "unnamed"),
        "findings": findings,
        "flags": flags,
        "counts": {"wrong_code_probes": n_wrong, "successful_verifies": n_ok,
                   "exchanges": len(flow["exchanges"])},
        "redaction_note": "codes masked; emails/phones/tokens redacted in evidence lines",
    }


def run(flows_path, outdir, min_attempts, max_window):
    with open(flows_path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    flows = data["flows"] if isinstance(data, dict) else data
    results = [analyze_flow(f, min_attempts, max_window) for f in flows]

    os.makedirs(outdir, exist_ok=True)
    tsv = os.path.join(outdir, "otp_flow.tsv")
    with open(tsv, "w", encoding="utf-8") as fh:
        fh.write("flow\twrong_probes\tok_verifies\tflags\n")
        for r in results:
            fh.write("%s\t%d\t%d\t%s\n" % (
                r["flow"], r["counts"]["wrong_code_probes"],
                r["counts"]["successful_verifies"], ",".join(r["flags"]) or "-"))
    report = os.path.join(outdir, "otp_flow_report.json")
    with open(report, "w", encoding="utf-8") as fh:
        json.dump({"results": results,
                   "probe_cap": min_attempts,
                   "note": ("live probing is capped at %d distinct wrong codes per flow by "
                            "house rules; a full code-space sweep requires explicit written "
                            "program authorization" % min_attempts)},
                  fh, indent=1)
    print("flows analyzed: %d" % len(results))
    print("tsv: %s" % tsv)
    print("report: %s" % report)
    for r in results:
        print("%-24s %s" % (r["flow"], ",".join(r["flags"]) or "-"))
    return 0


def selftest():
    def ex(step, status, body="", code=None, ts=None, req_body=None):
        d = {"step": step, "status": status, "resp_body": body}
        if code is not None:
            d["code_submitted"] = code
        if ts is not None:
            d["ts"] = ts
        if req_body is not None:
            d["req_body"] = req_body
        return d

    # missing attempt limit: 6 distinct wrong codes, no lockout signal
    flow_ok = {"name": "no-limit", "exchanges":
               [ex("request-code", 200, '{"message":"sent"}')]
               + [ex("verify-code", 400, '{"error":"invalid"}', code="%06d" % i)
                  for i in range(6)]}
    r = analyze_flow(flow_ok, min_attempts=5, max_window=900)
    assert "MISSING_ATTEMPT_LIMIT" in r["flags"], r["flags"]
    assert r["counts"]["wrong_code_probes"] == 6

    # lockout present: positive control
    flow_lock = {"name": "locked", "exchanges":
                 [ex("request-code", 200, '{"message":"sent"}')]
                 + [ex("verify-code", 400, '{"error":"invalid"}', code="%06d" % i) for i in range(4)]
                 + [ex("verify-code", 429, '{"error":"too many attempts"}', code="999999")]}
    r = analyze_flow(flow_lock, min_attempts=5, max_window=900)
    assert "ATTEMPT_LIMIT_PRESENT" in r["flags"], r["flags"]
    assert "MISSING_ATTEMPT_LIMIT" not in r["flags"]

    # code echoed in the issue response
    flow_leak = {"name": "leak", "exchanges": [
        ex("request-code", 200, '{"message":"sent","otp":"123456"}'),
        ex("verify-code", 200, '{"success":true}', code="123456"),
        ex("consume", 200, '{"ok":true}')]}
    r = analyze_flow(flow_leak, 5, 900)
    assert "CODE_IN_RESPONSE" in r["flags"], r["flags"]

    # client decided: verify 400, consume 200, nothing between
    flow_client = {"name": "client-decided", "exchanges": [
        ex("request-code", 200, '{"message":"sent"}'),
        ex("verify-code", 400, '{"error":"bad code"}', code="000000"),
        ex("consume", 200, '{"next":"/new-password"}')]}
    r = analyze_flow(flow_client, 5, 900)
    assert "CLIENT_DECIDED_SUSPECTED" in r["flags"], r["flags"]

    # server token between failed verify and consume -> not flagged
    flow_token = {"name": "token-bound", "exchanges": [
        ex("request-code", 200, '{"message":"sent"}'),
        ex("verify-code", 400, '{"error":"bad code"}', code="000000"),
        ex("consume", 403, '{"error":"verification required"}')]}
    r = analyze_flow(flow_token, 5, 900)
    assert "CLIENT_DECIDED_SUSPECTED" not in r["flags"], r["flags"]

    # replay accepted
    flow_replay = {"name": "replay", "exchanges": [
        ex("request-code", 200, '{"message":"sent"}'),
        ex("verify-code", 200, '{"success":true}', code="654321"),
        ex("verify-code", 200, '{"success":true}', code="654321")]}
    r = analyze_flow(flow_replay, 5, 900)
    assert "CODE_REPLAY_ACCEPTED" in r["flags"], r["flags"]

    # enumeration oracle: two different invalid responses
    flow_enum = {"name": "enum", "exchanges": [
        ex("request-code", 200, '{"message":"sent"}'),
        ex("verify-code", 404, '{"error":"no pending code"}', code="000000"),
        ex("verify-code", 400, '{"error":"invalid code"}', code="000001")]}
    r = analyze_flow(flow_enum, 5, 900)
    assert "ENUMERATION_ORACLE" in r["flags"], r["flags"]

    # unbound identifier hint
    flow_bind = {"name": "unbound", "exchanges": [
        ex("request-code", 200, '{"message":"sent"}'),
        ex("verify-code", 200, '{"success":true}', code="111111",
           req_body='{"code":"111111","email":"victim@example.com"}')]}
    r = analyze_flow(flow_bind, 5, 900)
    assert "UNBOUND_IDENTIFIER_HINT" in r["flags"], r["flags"]

    # validity window
    flow_window = {"name": "window", "exchanges": [
        ex("request-code", 200, '{"message":"sent"}', ts=1700000000),
        ex("verify-code", 200, '{"success":true}', code="222222", ts=1700002000)]}
    r = analyze_flow(flow_window, 5, 900)
    assert "LONG_VALIDITY_SUSPECTED" in r["flags"], r["flags"]

    # redaction: email and code masked in evidence lines
    line = evidence_line({"step": "verify-code", "status": 400,
                          "code_submitted": "123456",
                          "resp_body": '{"error":"invalid for bob@example.com","req":"abcdefghij123456789"}'})
    assert "123456" not in line and "bob@example.com" not in line, line
    assert "******" in line, line

    # repeated wrong code is not counted as a new attempt
    flow_dupe = {"name": "dupe", "exchanges": [
        ex("request-code", 200, "{}"),
        ex("verify-code", 400, '{"error":"invalid"}', code="000000"),
        ex("verify-code", 400, '{"error":"invalid"}', code="000000"),
        ex("verify-code", 400, '{"error":"invalid"}', code="000001")]}
    r = analyze_flow(flow_dupe, 5, 900)
    assert "MISSING_ATTEMPT_LIMIT" not in r["flags"], r["flags"]
    assert r["counts"]["wrong_code_probes"] == 3

    print("selftest: OK")
    return 0


def main():
    ap = argparse.ArgumentParser(description="Offline verification-flow (OTP/2FA) analyzer")
    ap.add_argument("flows", nargs="?", help="FLOWS.json recorded via the traffic recorder")
    ap.add_argument("outdir", nargs="?", help="output directory")
    ap.add_argument("--min-probe-attempts", type=int, default=5)
    ap.add_argument("--max-window-secs", type=int, default=900)
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        return selftest()
    if not args.flows or not args.outdir:
        ap.error("FLOWS.json and OUTDIR are required (or --selftest)")
    return run(args.flows, args.outdir, args.min_probe_attempts, args.max_window_secs)


if __name__ == "__main__":
    sys.exit(main())
