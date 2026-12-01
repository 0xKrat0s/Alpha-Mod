# WebSocket Testing — reference

Reference companion to SKILL.md: origin variant table, socket.io notes, verdict rubric, CSWSH confirmation recipe, evidence format.

## A. Origin variant table (what each handshake isolates)

| Variant | Origin header sent | Check it defeats |
|---|---|---|
| `baseline` | `https://<host>` | sanity — a 101 here is expected and proves nothing about security |
| `none` | *(header omitted)* | allowlists that treat a missing Origin as same-origin; non-browser clients |
| `hostile` | `https://evil.example` | no check at all, or a reflected-Origin "check" (echoing the request Origin) |
| `null` | `null` | allowlists containing `null` (sandboxed iframe / `data:` contexts) |
| `prefix-bypass` | `https://<host>.evil.example` | `origin.startsWith("https://<host>")` |
| `suffix-bypass` | `https://evil<registrable-host>` | `origin.endsWith("<registrable>")` (e.g. `endsWith("example.com")` accepts `evilexample.com`) |
| `scheme-downgrade` | `http://<host>` | loose scheme handling / string compares that ignore the scheme |

Reading combinations:
- rejected `hostile` but accepted `prefix-bypass`/`suffix-bypass` → a check exists and is bypassable — report it (the bypass origin goes in the report).
- accepted `none` but rejected `hostile` → missing-Origin tolerance; lower severity (browsers always send Origin) unless `null` is also accepted.
- all rejected → positive control; quote the 403 row.
- `hostile` accepted → **candidate** (see section D before reporting).

Extending the OUTDIR copy: add variants for the target's exact allowlist logic if the JS reveals it (e.g. `origin.includes("app.example")` → variant `https://app.example.evil.test`), note in `CHANGES.md`.

## B. Handshake template (what the probe sends)

```http
GET /socket HTTP/1.1
Host: realtime.example.com
Upgrade: websocket
Connection: Upgrade
Sec-WebSocket-Key: <16 random bytes, base64>
Sec-WebSocket-Version: 13
Origin: https://evil.example        ← variant-controlled (raw socket only)
Cookie: session=<task account>      ← task-provided credentials only
```

- Client WebSocket APIs (browser, Node `WebSocket`) refuse to set `Origin` —
  the raw `tls`/`net` socket is the only clean way; do not "simplify" the probe
  to a client library.
- RFC 6455 requires client frames to be masked; the probe's one benign message
  is sent masked (covered by `--selftest` round-trip).
- Response classes: `101` upgrade completed; `403/400/404` rejected (quote the
  status); no response within the window → recorded as `no-response`, not retried.

## C. Frame JSON shape (recorder export → analyzer)

`traffic_messages` gives frames per captured exchange; export as:

```json
[{"direction": "in", "ts": 1730000000, "payload": "{\"user_id\":\"u-9\",\"msg\":\"hi\"}"},
 {"direction": "out", "ts": 1730000001, "payload": "{\"type\":\"auth\",\"token\":\"…\"}"}]
```

- `direction` from the victim side: `out` = what the app sent, `in` = what the
  server pushed (this orientation matters for `AUTH_NOT_REQUIRED_HINT`).
- One file per socket; the analyzer masks JWTs/bearer/api-key/email values in
  all output — raw payloads stay in OUTDIR only.

## D. CSWSH confirmation recipe (candidate → verdict)

1. **Candidate**: probe shows a foreign-origin 101 *with the task account's
   cookies attached*.
2. **In-band evidence**: the recorder's frame log (Phase 1) shows the same
   socket pushing the task account's data — user ids, messages, tokens — with
   no per-connection token (no `?token=` in the URL, no auth subprotocol, no
   auth-required first frame). That is exactly what an attacker's page would
   receive.
3. **Verdicts**:
   - confirmed: candidate + in-band data (`AUTH_NOT_REQUIRED_HINT` /
     `SECRETS_IN_FRAMES` / `SNAPSHOT_ON_CONNECT` corroborating);
   - downgraded: 101 but frames show an auth-token handshake the attacker
     cannot obtain — report "Origin not enforced; exploitation blocked by
     first-frame token" (still worth reporting: the check is absent);
   - inconclusive: 101 but no frames captured — say the recorder evidence was
     insufficient; do **not** re-open the socket to collect more.
4. Never write "CSWSH" on a 101 alone. Severity ladder: read-only leak (high) →
   credentials in stream (critical) → write-capable frames acknowledged
   (critical; the acknowledgement frame is the evidence, not a successful write).

## E. socket.io / engine.io notes

- Framing: `0` open/probe, `40` namespace connect, `41` disconnect, `42[...]`
  event, `4x/admin,` namespace-prefixed packets.
- Authorization gaps to *look for* (and hand off, not exploit): connecting to a
  privileged namespace (`40/admin,`), joining rooms named after object ids,
  event handlers without per-message authz (`PER_MESSAGE_IDOR_HINT` flags these).
- Watch only frames the recorder captured. Subscribing to live rooms is out of
  bounds (SKILL.md boundaries table).

## F. Non-TLS transport (`ws://`)

`ws://` frames are readable/writable by any network intermediary (same exposure
class as plain HTTP, minus HSTS protection). Report as a transport finding with
`NON_TLS_TRANSPORT`, cite `HT-WEBSOCKET-ATTACKS`; check whether the app downgrades
an `https://` page to `ws://` (mixed-content risk browsers may or may not block).

## G. Evidence format (`report_finding`)

```json
{"traffic_refs": [
  {"traffic_id": "<upgrade exchange>", "role": "baseline",
   "note": "app-origin handshake captured from real usage"},
  {"traffic_id": "<same/related exchange>", "role": "proof",
   "note": "foreign-origin 101 (variant prefix-bypass); frames push account data, no auth frame (redacted)"}]}
```

- Verify ids with `traffic_search`/`traffic_get` before binding.
- Notes: no tokens, no emails, no raw payloads; quote ≤ 20 redacted lines.
- Frame-fuzzing, injection-via-frames, and live-subscription testing are
  **not covered** by this skill — name them as not-tested if the task expects them.

## H. Negative-result report shape

A clean endpoint is part of the deliverable: origin enforced (quote the 403
rows for all bypass variants), first-frame token required, wss only, no secrets
in frames. Each with its baseline/probe pair. State endpoints found but
unreachable (auth-walled), and which app features were exercised to capture frames.
