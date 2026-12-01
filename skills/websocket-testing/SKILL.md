---
name: websocket-testing
description: "Invoke this skill when a hunt task targets WebSocket endpoints: discovering ws/wss surfaces (JS bundles, recorder frame logs), testing handshake origin enforcement (CSWSH), first-frame/per-message authentication, socket.io namespace exposure, or clear-text and data-dump frames. Handshake replays use a raw socket with fully controlled headers; frame analysis is offline. It never holds streams open, never subscribes to live events, and treats a foreign-origin 101 as a candidate, never a confirmed finding."
---

# WebSocket Testing (origin enforcement, frame exposure, per-message authz surface)

Under an **authorized** engagement, find the target's WebSocket endpoints, replay the upgrade handshake with controlled origins to decide whether the server enforces `Origin` (the only cross-origin gate on a WS handshake — no CORS preflight applies), classify recorded frames offline (secrets pushed to the client, auth-before-data, snapshot-on-connect, socket.io framing), and package evidence-bound verdicts. This skill ends at *classified, evidence-bound WebSocket surface findings*; holding streams open, subscribing to live events, and cross-role per-message testing (hand off to authz-matrix) stay out of bounds.

**Platform facts this skill relies on** (verified on the current build):

- The recording proxy captures WebSocket/SSE frames: after browsing the app through the proxy, `traffic_messages` returns the frame log for a captured exchange (the recorder stores the 101 upgrade and both directions of frames). `traffic_search` (host required) + `traffic_get` locate the exchange id first. Verify ids before binding findings — `report_finding` with `traffic_refs` rolls back on any bad ref.
- `node` (v22 in the platform image) is the handshake tool: a raw `tls`/`net` socket crafts the upgrade request so **every header including `Origin` is controlled**. Browser-style WebSocket clients (including Node's global `WebSocket`) forbid setting `Origin` and cannot be used for this probe — do not try.
- `wscat`/`websocat`/`wsrepl` are **not** in the image; the probe script replaces them. `python3` (stdlib only) runs the offline frame analyzer. `curl` cannot speak WebSocket (bookworm's curl 7.88 has no `--ws`).
- Analysis is offline: `scripts/ws_handshake_probe.js --selftest` and `scripts/ws_frame_analyzer.py --selftest` both run without network.

---

## Boundaries and prohibitions (agents must read · violation means going out of bounds)

This skill **probes the WebSocket attack surface**; it is not the data-exfiltration or cross-role testing phase.

### Task boundaries

| Scope | Allowed | Prohibited |
|---|---|---|
| **Discovery** | `ws://`/`wss://` strings from JS bundles (api-recon/js-secrets outputs), `katana -f` output, recorder frame logs on in-scope origins | Port-scanning for WS servers the app never references; probing out-of-scope origins |
| **Handshake** | One upgrade replay per origin variant (7 variants default), with the task account's cookie jar attached; closing immediately after classification | Holding sockets open, parallel handshake floods, re-running variants that already answered |
| **Frames** | Reading frames the recorder already captured; sending at most **one benign message** after a 101 (`--message`, e.g. a ping) to check the socket is live | Subscribing to live event streams, watching other users' data flow, sending state-changing or destructive frames |
| **Authz** | Flagging frames that reference object/user ids for manual review | Cross-role per-message testing — hand the confirmed surface to the **authz-matrix** skill |
| **Evidence** | Probe JSON/TSV, offline frame analysis, `report_finding` with verified `traffic_refs` | Pasting raw frame payloads with PII into the report (analyzer output is redacted), inventing traffic ids |

### Scope verification FIRST — before every phase, every time

1. Establish the authorized origins and set `SCOPE_ORIGINS` (comma-separated). **If the task does not state the scope, stop and ask the operator.** The probe enforces it (exit 4 unset / exit 3 out-of-scope); an aborted run is a stop-and-think signal.
2. WS endpoints frequently live on different origins than the web app (`ws://realtime.example.com`, same-host paths like `/ws`, `/socket`, `/graphql` subscriptions). An origin is in scope only if the task lists it — or an in-scope page demonstrably opens it (record the referencing page).
3. Cookies attached to a handshake belong to the task's own account only. Never attach credentials the task did not provide.

### Hard process prohibitions

| Prohibited | Do this instead |
|---|---|
| Reporting CSWSH from a foreign-origin 101 | A 101 is a **candidate**. Confirmation needs in-band proof: the socket accepts the task account's cookie jar *and* pushes that account's data with no auth frame the attacker's page could not read. Pair probe + frame evidence |
| Subscribing to live streams "to see what arrives" | Read what the recorder already captured; the one allowed `--message` is a ping-class frame |
| Trying to probe with a browser/Node `WebSocket` client | The client API forbids setting `Origin` — the raw-socket probe exists for exactly this reason |
| Flood-probing variants in parallel | Sequential, one handshake per variant, 500 ms spacing baked in |
| Sending privileged or state-changing frames "to test per-message authz" | Per-message authz is *surfaced* here (IDOR-hint flags) and *tested* by authz-matrix with task accounts |
| Leaving sockets open during long analysis | The probe closes every socket after its read window (default 3 s); long-lived sessions are never needed |
| Pasting raw frames into the report | Run `ws_frame_analyzer.py`; quote its redacted evidence lines only |
| Reporting `wss://` issues on sockets the app never opens | Endpoint inventory comes from JS/recorder evidence; a guessed URL is not an endpoint |

**In one sentence**: inventory from real traffic, replay the handshake with controlled origins, analyze frames offline, prove in-band before claiming CSWSH — and **never hold streams open or watch other users' data**.

---

## Phase ordering (each phase consumes the previous phase's output)

| Phase | Goal | Tool / script | Gate to proceed |
|---|---|---|---|
| **0. Scope + endpoint inventory** | `SCOPE_ORIGINS`; ws/wss endpoint list with evidence | api-recon `api_static.txt`, js-secrets `endpoints.txt`, `katana`, `traffic_search` | Endpoint list, each with a source reference |
| **1. Recorder frame capture** | Real frames from the app's own usage, exchange ids verified | browser through the proxy, `traffic_messages` | Frame log per endpoint with a verified exchange id |
| **2. Handshake origin probe** | Origin-enforcement verdict per endpoint | `scripts/ws_handshake_probe.js` (node) | `ws_probe.tsv` with one row per variant |
| **3. Frame classification** | Offline verdicts from the captured frames | `scripts/ws_frame_analyzer.py` | `ws_frames.tsv` complete; flags resolved |
| **4. CSWSH confirmation / handoff** | Candidate verdicts confirmed in-band, or downgraded; per-message authz handed off | probe JSON + frame evidence; authz-matrix for cross-role | Every `CANDIDATE` resolved as confirmed / downgraded / inconclusive |
| **5. Evidence + report** | Findings bound to real traffic pairs | `report_finding` with `traffic_refs` | Every finding cites the upgrade exchange + frame evidence |

---

## Definition of done

- [ ] **Scope**: `SCOPE_ORIGINS` set; every probed ws/wss URL's origin is in scope
- [ ] **Inventory**: every endpoint has a source (JS string, recorder exchange, katana row); guessed URLs marked as unverified and not reported
- [ ] **Recorder**: frame logs read via `traffic_messages` for every endpoint the app actually opens (or a documented negative)
- [ ] **Handshake**: all 7 origin variants probed once per endpoint (or a documented subset); `ws_probe.tsv` rows verified with `wc -l`; sockets closed after each probe
- [ ] **Verdicts**: no reported finding rests on a 101 alone; every CSWSH claim carries in-band frame evidence; `CANDIDATE` rows resolved or explained
- [ ] **Frame analysis**: `ws_frame_analyzer.py` ran on every frame log; flags resolved; redacted evidence only in the report
- [ ] **No stream abuse**: zero subscriptions, zero state-changing frames, ≤ 1 benign message per socket, no socket held > 5 s
- [ ] **Report**: verdicts cite `knowledge_lookup` ids (`HT-WEBSOCKET-ATTACKS`, `PAT-WEB-SOCKETS`, plus a precedent per impact claim), redacted frame quotes (≤ 20 lines), tools unavailable (`wscat`/`websocat` — raw-socket probe used) noted in the header

---

## Scripts and gates

Every file in `scripts/` is a **reference template**: copy it into the task OUTDIR, extend `ORIGIN_VARIANTS`/sensitive-data patterns for the target, note changes in `CHANGES.md`.

| Script | Needs | Tool availability in the platform image | Notes |
|---|---|---|---|
| `ws_handshake_probe.js` | node ≥ 18 (stdlib: tls/net/crypto) | ✅ shipped (node 22 in image) | Raw-socket upgrade replay with 7 origin variants, scope gate (exit 3/4), one optional benign frame, offline `--selftest` |
| `ws_frame_analyzer.py` | python3 (stdlib only) | ✅ shipped (python:3.12 base image) | Offline frame classifier: secrets-in-frames, auth-before-data, IDOR hints, socket.io framing, snapshot-on-connect, non-TLS; redacted evidence; `--selftest` |

**Corroborating tooling**: `katana` pulls JS-referenced endpoints (`katana -u <url> -f url -d 2 | grep -iE 'ws[s]?://'`); `nuclei` has websocket templates but they fire live subscriptions — prefer the offline path; the recorder is the primary frame source.

**Prerequisites — tools NOT in the image (do not assume them):** no `wscat`, no `websocat`, no `wsrepl`, no Burp WebSocket Turbo Intruder. The raw-socket probe replaces handshake replay; there is no scripted frame-fuzzing tool — frame-level injection testing is out of scope for this skill (note it as not-tested if the task expects it).

**Gates**: Gate A — before Phase 2, confirm every target origin is in `SCOPE_ORIGINS` and the cookie jar belongs to a task account; confirm the socket plan (7 handshakes, ≤ 1 benign message, closed within 5 s). Gate B — before `report_finding`: the exchange id verified via `traffic_search`/`traffic_get`, the CSWSH claim carries in-band frame evidence, evidence redacted.

---

## Tooling and output constraints

| Constraint | Details |
|---|---|
| Output discipline | One OUTDIR (e.g. `recon_ws/`): `ws_probe.json`, `ws_probe.tsv`, frames JSON, `ws_frames.tsv`, `ws_frame_report.json`, `evidence.md` |
| Verification | `wc -l recon_ws/ws_probe.tsv` vs variants; every reported exchange re-checked in `traffic_get` |
| In-context volume | Quote probe verdict rows and redacted frame evidence (≤ 20 lines); raw payloads stay in OUTDIR |
| Socket hygiene | Sequential handshakes, 500 ms spacing, read window 3 s, close immediately; never parallelize |
| Redaction | JWTs, bearer tokens, API keys, emails redacted by the analyzer; upgrade responses may quote headers minus `Cookie` values |
| reference | Origin variant table, socket.io notes, verdict rubric: [reference.md](reference.md); the authoritative technique page is the knowledge pack |

---

## Execution roadmap

```
Phase 0 SCOPE_ORIGINS + ws/wss endpoint inventory (JS, katana, recorder)
  → Phase 1 recorder frame capture → verified exchange ids
  → Gate A → Phase 2 ws_handshake_probe.js origin variants → ws_probe.tsv
  → Phase 3 ws_frame_analyzer.py → ws_frames.tsv
  → Phase 4 candidate resolution / authz-matrix handoff
  → Gate B → Phase 5 report_finding with traffic_refs (redacted)
```

1. [ ] **Phase 0**: endpoints inventoried with sources → [Phase 0](#phase-0--scope-and-endpoint-inventory)
2. [ ] **Phase 1**: frame logs captured with ids → [Phase 1](#phase-1--recorder-frame-capture)
3. [ ] **Gate A + Phase 2**: handshake verdicts recorded → [Phase 2](#phase-2--handshake-origin-probe)
4. [ ] **Phase 3**: frame flags resolved → [Phase 3](#phase-3--frame-classification)
5. [ ] **Phase 4**: candidates resolved; handoffs packaged → [Phase 4](#phase-4--candidate-resolution-and-handoff)
6. [ ] **Gate B + Phase 5**: findings reported and bound → [Phase 5](#phase-5--evidence-and-report)

---

## Phase 0 — Scope and endpoint inventory

WebSocket endpoints surface in three places; merge them:

```bash
grep -ihoE '(wss?://[^"'\'' ]+)' recon/js/*.js recon_jssecrets/endpoints.txt 2>/dev/null | sort -u | head -20
grep -ihoE '"[^"]*(socket|websocket|realtime|channel|subscribe)[^"]*"' recon/api_static.txt | sort -u | head -20
katana -u https://app.example.com -f url -d 2 -silent | grep -iE 'wss?://' | head -10
```

Then browse the app briefly through the proxy and check `traffic_search` for captured upgrade exchanges (the recorder stores the 101). An endpoint the app *actually opens* outranks a string in a bundle. Record per endpoint: URL, transport (ws/wss), auth model visible in the handshake (cookie? token query param? first-frame token?), and the source reference.

---

## Phase 1 — Recorder frame capture

With the task account logged in, use the app's realtime features briefly (open the chat/dashboard/notifications page once). Then read frames back:

- `traffic_search` (host required) → locate the upgrade exchange (status 101) → `traffic_get` for the handshake request/response → `traffic_messages` for the frame log (both directions).
- Export the frames to `recon_ws/frames_<name>.json` as `[{"direction": "in|out", "ts": ..., "payload": "..."}]` (shape consumed by `ws_frame_analyzer.py`).

Do not keep the page open to "collect more" — one session's frames are enough for classification.

---

## Phase 2 — Handshake origin probe

```bash
export SCOPE_ORIGINS="https://app.example.com,https://realtime.example.com"   # verbatim from the task
node recon_ws/ws_handshake_probe.js wss://realtime.example.com/socket recon_ws \
    --cookie "session=<task-account-session>" --wait-ms 3000
wc -l recon_ws/ws_probe.tsv
```

Read `ws_probe.tsv` as a decision table:

| Row shape | Interpretation | Next |
|---|---|---|
| `baseline` → `101` | endpoint live, handshake sane | proceed |
| `baseline` → `4xx/404` | path wrong or handshake needs headers/tokens | revisit Phase 0 inventory; do not guess URLs |
| `hostile`/`null`/`prefix`/`suffix`/`scheme` → `101` | **candidate**: foreign origin accepted | Phase 4 confirmation required |
| any variant → `403` | Origin is enforced (at least against that string) | record as a positive; note which variants failed |
| `no-response` | origin did not answer | record; do not retry in a loop |

The probe attaches the task account's cookies so the candidate verdict means "an attacker page's origin opens an *authenticated* socket" — the condition CSWSH needs. A 101 without cookies is weaker evidence (say which variant ran cookie-less in the report).

---

## Phase 3 — Frame classification

```bash
python3 recon_ws/ws_frame_analyzer.py recon_ws/frames_chat.json recon_ws
wc -l recon_ws/ws_frames.tsv
```

| Flag | Meaning | Report angle |
|---|---|---|
| `SECRETS_IN_FRAMES` | server pushes JWTs/keys/emails | the socket leaks credentials — combine with any origin weakness |
| `AUTH_NOT_REQUIRED_HINT` | sensitive data before any auth-shaped frame | socket may authenticate on cookie alone; CSWSH-relevant |
| `SNAPSHOT_ON_CONNECT` | >2KB data dump on connect | makes CSWSH high-impact (bulk read) |
| `PER_MESSAGE_IDOR_HINT` | frames reference object/user ids | per-message authz surface → authz-matrix handoff |
| `SOCKETIO_PROTOCOL` | socket.io framing | namespace/room authz checks (reference D) |
| `NON_TLS_TRANSPORT` | `ws://` | clear-text frames; network-position exposure |

---

## Phase 4 — Candidate resolution and handoff

A foreign-origin 101 becomes **confirmed CSWSH** only with in-band proof from the recorded frames: the socket pushes the task account's data (user ids, messages, tokens) with no per-connection token the attacker's page could not obtain. Downgrade to "origin not enforced (no sensitive data observed)" when the socket opens but pushes nothing sensitive without an auth frame. Mark **inconclusive** when the read window saw no frames but the app clearly uses the socket live — say the recorder evidence was insufficient, do not re-subscribe.

Per-message authorization is a *different finding* with a *different method*: the cross-role, per-frame matrix belongs to the **authz-matrix** skill (two task accounts, per-message replay). Hand over the endpoint, the frame log, and the flagged id fields.

---

## Phase 5 — Evidence and report

**Gate B**, then per finding: `report_finding` with redacted details and

```json
{"traffic_refs": [
  {"traffic_id": "<upgrade exchange id>",   "role": "baseline", "note": "101 upgrade captured from app usage"},
  {"traffic_id": "<frame-bearing exchange>", "role": "proof",
   "note": "foreign-origin handshake accepted; socket pushes account data with no auth frame (redacted)"}]}
```

Report per finding: verdict + redacted evidence + impact sentence citing the pack (`knowledge_lookup hacktricks HT-WEBSOCKET-ATTACKS` for method, `pat PAT-WEB-SOCKETS`, `HT-CSRF-CROSS-SITE-REQUEST-FORGERY` for the CSWSH/CSRF relationship, `HT-IDOR` for per-message object access, `HT-SENSITIVE-INFORMATION-EXFILTRATION` for frame leaks, `wstg WSTG-ATHZ-04` (IDOR) and `WSTG-SESS-05` (CSRF model)) and one precedent: `knowledge_lookup h1 H1-395729` (data sent over WebSockets to arbitrary origins). Remediation: exact-match Origin allowlist at the upgrade handler (never `startsWith`/`endsWith`/`includes`, never reflected-Origin), per-connection token in the handshake or first frame, per-message authorization, wss everywhere.

Header states: scope used, endpoint sources, variants probed per endpoint, sockets opened/closed counts, candidate→verdict reasoning, tools unavailable (`wscat`/`websocat`/`wsrepl` absent — raw-socket probe used), what was not tested (frame-fuzzing, live subscriptions).

---

## General notes

- **The handshake is a credentialed, preflight-free GET**: browsers attach cookies to it regardless of origin, and `Origin` is set by the browser, not forgeable from script — that asymmetry is the entire CSWSH model (`PAT-WEB-SOCKETS`).
- **101 ≠ finding**: servers routinely accept the upgrade and then stream nothing to unauthenticated callers. The candidate discipline exists because the cheapest report is also the falsest one.
- **Subscriptions are persistent**: a socket that echoes other users' events is a stored-leak vector, not just a read. Proving it requires subscribing — out of bounds; describe the frame evidence you already hold instead.
- **Origin checks fail by substring**: `startsWith`/`endsWith`/`includes` bypasses are the first variants for a reason; a server passing `hostile` but rejecting `prefix-bypass` still has a bypassable check if it uses loose matching — the variant table isolates which.
- **One probe pass per endpoint**: rerun only after a concrete change (new deploy, new endpoint), not to "double-check".

---

## Additional resources

- Origin variant table, socket.io namespace notes, verdict rubric, confirmation recipe: **[reference.md](reference.md)**
- Technique depth: `knowledge_lookup hacktricks HT-WEBSOCKET-ATTACKS` (full technique page), `knowledge_lookup pat PAT-WEB-SOCKETS`
- Related pack pages: `knowledge_lookup hacktricks HT-CSRF-CROSS-SITE-REQUEST-FORGERY` (CSWSH model), `HT-IDOR` (per-message object access), `HT-SENSITIVE-INFORMATION-EXFILTRATION`, `knowledge_lookup wstg WSTG-ATHZ-04`, `WSTG-SESS-05`
- Precedent: `knowledge_lookup h1 H1-395729` (WebSockets to arbitrary origins)
- Endpoint strings from JS: the **js-secrets** skill · API surface: the **api-recon** skill · per-message cross-role matrix: the **authz-matrix** skill · GraphQL subscriptions surface: the **graphql** skill (Phase 4)
