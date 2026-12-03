# OTP Auth Flow — reference

Reference companion to SKILL.md: trace JSON template, verdict rubric, probe recipes, TOTP notes, evidence format.

## A. Trace JSON template

The analyzer consumes one JSON file. Steps must use the vocabulary
`request-code | resend | verify-code | consume`; unknown steps are ignored by
the checks but kept in the output.

```json
{"flows": [
  {"name": "login-otp",
   "exchanges": [
     {"step": "request-code", "ts": 1730000000, "status": 200,
      "req_body": "{\"email\":\"acct1@example.com\"}",
      "resp_body": "{\"message\":\"code sent\"}", "traffic_id": "1234"},
     {"step": "verify-code", "ts": 1730000010, "status": 400, "code_submitted": "000000",
      "req_body": "{\"code\":\"000000\"}",
      "resp_body": "{\"error\":\"invalid code\"}", "traffic_id": "1235"},
     {"step": "verify-code", "ts": 1730000020, "status": 200, "code_submitted": "482913",
      "req_body": "{\"code\":\"482913\"}",
      "resp_body": "{\"success\":true,\"token\":\"…\"}", "traffic_id": "1236"},
     {"step": "consume", "ts": 1730000030, "status": 200,
      "req_body": "{\"next\":\"/dashboard\"}",
      "resp_body": "{\"ok\":true}", "traffic_id": "1237"}]}]}
```

Notes:
- `ts` is optional but unlocks the validity-window check (unix seconds).
- `code_submitted` is masked in all outputs; keep the real value only in the
  OUTDIR trace, never in chat or `report_finding` notes.
- One cookie jar per account; if a flow was tested with two task accounts
  (binding check), record it as **two flows** with the account named.

## B. Analyzer flags → report framing

| Flag | Severity hint | Evidence needed | Report sentence pattern |
|---|---|---|---|
| `CODE_IN_RESPONSE` | critical | issue response body | "The verification code is returned in the `POST /x` response, so any party able to read the response (logs, proxies, referers) holds the code." |
| `CLIENT_DECIDED_SUSPECTED` | critical | failed verify + succeeding consume pair | "The server rejected the code (HTTP 4xx) but `POST /y` completed the flow without any server-issued token — success is decided client-side." |
| `MISSING_ATTEMPT_LIMIT` | high | N distinct wrong codes + zero lockout signals | "N distinct wrong codes were accepted with no throttle; with a 6-digit code the space (10^6) is sweepable within the code lifetime." |
| `CODE_REPLAY_ACCEPTED` | high | two 2xx verifies for one code | "The same code verified twice; codes are not single-use." |
| `ENUMERATION_ORACLE` | medium | ≥2 distinct invalid responses | "Invalid-code responses distinguish account states (`no pending code` vs `invalid code`), enabling user enumeration via the verify endpoint." |
| `UNBOUND_IDENTIFIER_HINT` | medium | verify body carrying an identifier | "The verify request accepts the account identifier in the body; binding to the issuing session could not be confirmed from the recorded flow." |
| `LONG_VALIDITY_SUSPECTED` | medium | issue→verify timestamps | "The code remained valid ≥ Xs after issue (cap Ys), widening the brute-force and phishing windows." |
| `ATTEMPT_LIMIT_PRESENT` | info (positive) | lockout response | "Positive control: the endpoint throttles after N attempts — the defense to keep." |

A flag is **dropped** (not reported) only with a written reason in the report
(e.g. `ENUMERATION_ORACLE` where the "distinct" bodies are one generic error
rendered differently by truncation).

## C. Probe recipes (all capped)

| Recipe | Requests | Notes |
|---|---|---|
| Missing-code field | 1 | submit verify without the code field; a 2xx is an immediate finding (`HT-2FA-BYPASS` "direct endpoint" class) |
| Null/empty code | 2 | `""`, `null`, `0`; watch loose comparisons (`PAT-TYPE-JUGGLING`) |
| Sequential wrong codes | ≤ 10 | distinct values, ≥ 1 s apart, stop at first lockout |
| Resend / old-code validity | ≤ 3 resends | after a resend, the *old* code still verifying = single-use enforcement gap |
| Response-field manipulation (client-decision) | 0 extra | proven from recorded traffic: failed verify + succeeding consume; browser-side boolean flips are where to look, not evidence |
| Blank code (2FA step) | 1 | empty `code` on the 2FA submit (`H1-897385` pattern) |
| Parameter-hidden verify | arjun, one run | only if the verify endpoint 400s ambiguously; never against consume endpoints |

## D. Multi-step flow inspection checklist

1. Map the chain: `request → verify → consume` and *what the next request
   needs* (a token from verify? only the session cookie?).
2. If verify's 2xx returns a token and consume requires it → server-enforced
   (good); confirm consume **rejects** without it (that negative probe is 1
   request).
3. If verify returns no token and consume only needs the session → the verify
   state must live server-side; test that a *failed* verify still lets consume
   through (the client-decided pattern).
4. Watch for state confusion across flows (`WSTG-SESS-08` session puzzling):
   a code from flow A (e.g. email-change) accepted by flow B (e.g. login 2FA)
   is a strong finding — test only between your own accounts' flows.

## E. TOTP / authenticator flows

Out of reach: no seed, no emulator. Testable surface:
- response logic (client-decided, replay) via the analyzer,
- backup-code handling (single-use? attempt-limited? — same capped probes),
- disable-2FA without confirming the current factor (`H1-667739` pattern:
  sessions surviving MFA changes — requires re-login checks, 2 requests).
State clearly in the report: "TOTP seed generation and code correctness were
not tested; the API surface around them was."

## F. Evidence format (`report_finding`)

```json
{"traffic_refs": [
  {"traffic_id": "<id>", "role": "baseline", "note": "happy path, real code accepted"},
  {"traffic_id": "<id>", "role": "proof",
   "note": "10 distinct wrong codes, zero throttle signal (cap reached)"}]}
```

Every `traffic_id` verified with `traffic_search`/`traffic_get` first; notes
redacted (no codes, no emails). Quote ≤ 20 lines per finding.

## G. Negative-result report shape

A clean flow is part of the deliverable: report `ATTEMPT_LIMIT_PRESENT`,
single-use codes enforced, generic errors, server token binding — each with
its baseline/probe pair. State: flows not tested (e.g. TOTP seeds), probe caps
used, accounts used (from `list_task_credentials`/`save_task_credential`).

## H. Account creation with disposable mail (`tempmail_*`)

Recipe — every request through the recording proxy, so the signup is a trace:

```
tempmail_create                     → address (one mailbox per task; password never shown)
save_task_credential                → domain=target, username=<address>,
                                      password=<strong unique target password>   ← before the signup
register on the target              → POST /signup {email: <address>, ...}        (baseline capture)
tempmail_inbox {wait_seconds: 90}   → messages[] with otp_codes[] / verification_links[]
tempmail_read {id}                  → capped full body, only if candidates are ambiguous
verify-code / consume               → submit the code or follow the link (captured)
```

- `otp_codes` are **candidates** (standalone 4–8 digit runs on a line mentioning code/otp/verify/confirm, or on the ≤24-char line right after one); `verification_links` are URLs containing verify|confirm|activate|reset|token. The recorded flow decides, not the regex.
- mail.tm is rate-limited (~8 req/s): one inbox call with `wait_seconds` (≤ 120, polls every 5 s) — never a fast `tempmail_inbox` loop.
- Disposable domains are detectable; a target that refuses the address is a defense — fall back to a task-provided account, note it as not-tested-by-signup.
- With `ARTEX_EGRESS_ALLOWLIST` set, add `mail.tm` and `api.mail.tm` or the tools fail (fail-closed is correct).
- The mailbox is in-memory per task and does not survive a worker restart: `save_task_credential` the address **before** the signup request.
