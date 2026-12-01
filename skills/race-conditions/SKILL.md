---
name: race-conditions
description: "Invoke this skill when a hunt task covers race conditions: single-endpoint limit bypasses (redeem-once coupons, one gift per user, single-use tokens), multi-endpoint limit races (parallel different endpoints sharing one quota), or session/limit races. Single synchronized waves with a raw-socket last-byte mode; it confirms the surface and never floods or re-runs waves."
---

# Race Conditions (single-wave limit-bypass confirmation)

Under an **authorized** engagement, confirm that a server-side check is not atomic: a check-then-act window where N synchronized requests all pass the same check. Fire **one wave** of N identical requests (single-endpoint) or one request to each of several endpoints (multi-endpoint), synchronized either by a thread barrier or by last-byte synchronization over raw sockets, and package the response evidence (`RACE_HIT` = two or more successes where exactly one was legitimate). This skill ends at *confirmed, evidenced race surface*; exploiting the confirmed window for damage (mass redemption, inventory drain, wallet drain) is out of bounds — one wave is the proof.

---

## Boundaries and prohibitions (agents must read · violation means going out of bounds)

This skill **only fires single synchronized waves against one in-scope endpoint set**; it is not the exploitation or enumeration phase.

### Task boundaries

| Scope | Allowed | Prohibited |
|---|---|---|
| **Waves** | ONE wave of ≤ 50 requests (`--n`, cap enforced); one wave per verdict | Re-running waves "to make it more likely"; raising N past the cap; looping the script |
| **Targets** | The one endpoint named by the operator task (or ≤ 20 endpoints in `--endpoints`), all in `SCOPE_ORIGINS` | Shooting every mutating endpoint you can find hoping one races; out-of-scope origins |
| **Methods** | Whatever the target uses, behind `--confirm`: the operator must OK double-firing that endpoint (your own test account, a single-use token you own) | Fire-and-hope POSTs against production coupons/wallets you don't own; DELETE/irreversible ops |
| **Impact** | `RACE_HIT` evidence + one-sentence impact from the confirmed count (e.g. "2 redemptions from a 1-per-user limit") | Draining balances, mass-creating entities, exhausting inventory to "size" the window |
| **Timing** | Barrier mode and last-byte mode as shipped | HTTP/2 single-packet attacks (not available in this toolchain — see reference.md) |

### Scope verification FIRST — before every phase, every time

1. `SCOPE_ORIGINS` (comma-separated) from the task assets; **if the task does not state the scope, stop and ask the operator.** Exit 4 = unset, exit 3 = out of scope; both are stop-and-think signals, not errors to work around.
2. Default ports are normalized, so `http://api.example.com` and `http://api.example.com:80` match the same scope entry.
3. `--confirm` is a **separate** gate from scope: scope says *where* you may shoot, `--confirm` says the *operator accepted double-firing this specific endpoint*. Never pass both from your own judgment.

### Hard process prohibitions

| Prohibited | Do this instead |
|---|---|
| Re-running a wave because "timing felt off" | Analyze the one wave: `LIKELY_SINGLE` + lock-timing analysis says the endpoint is serialized server-side (reference.md § interpreting verdicts); say so, don't retry |
| Firing a state-changing endpoint without `--confirm` | Exit 5 stops the script; get the operator OK, then pass `--confirm` |
| Racing an endpoint whose double-fire damages other users (payments to third parties, inventory others can buy) | Choose a victim artifact you own (own coupon, own account flag) or a read-only equivalent; if none exists, report the suspected window unconfirmed |
| Claiming `RACE_HIT` from identical 200s on an endpoint where several successes are legitimate | Set `--expected multi` and report the observed count (e.g. `OK_COUNT_3` vs a documented limit of 1) |
| Treating `NO_HIT` as "not vulnerable" | `NO_HIT` means this wave didn't win — record server hints (connection reuse, serialization markers) and report the window as unconfirmed |
| Racing with the target's rate limiter as the clock | If the limiter answers 429 to the whole wave, the race test is invalid; report that the endpoint throttles first (`WSTG-APIT-06`), don't count it as evidence either way |
| Dumping every response body into the conversation | `race_results.json` holds all bodies; quote ≤ 8 evidence lines (the script's `evidence` block) |
| Using ARTEX `POST /api/traffic/replay` as the racer | Replay is operator-driven and sequential — one request at a time; use it to build the exact request, then hand it to `race_probe.py` (reference.md § integration with ARTEX) |

**In one sentence**: one synchronized wave, one endpoint set, `--confirm` behind every mutating request, `RACE_HIT` or an honest `LIKELY_SINGLE`/`NO_HIT` — and **never loop, never flood, never exploit past the proof**.

---

## Phase ordering (each phase consumes the previous phase's output)

| Phase | Goal | Tool / script | Gate to proceed |
|---|---|---|---|
| **0. Victim + scope** | Pick the single-use artifact the operator OK'd; set `SCOPE_ORIGINS` | task assets, ARTEX Traffic page (find the real request) | Scope in writing; `--confirm` OK recorded |
| **1. Build the request** | Exact bytes of the request that must succeed exactly once | ARTEX traffic detail / `POST /api/traffic/replay` (build + single-shot verification) | A request whose single send gets the expected success response |
| **2. One wave** | Barrier or last-byte wave of N ≤ 50 | `scripts/race_probe.py` | `race_results.json` with all N responses |
| **3. Verdict** | `RACE_HIT` / `LIKELY_SINGLE` / `NO_HIT` (+ `--expected multi` counts) | same script (`summarize()` in the output) | Verdict + evidence lines quoted |
| **4. Report** | Impact tied to the confirmed count; citations | — | Report cites `knowledge_lookup` ids; wave count = 1 stated |

This skill starts from an existing authenticated request (the victim flow); capturing that request is the MITM proxy / Traffic page's job — do not re-capture here.

---

## Definition of done

- [ ] **Scope**: `SCOPE_ORIGINS` set from task assets; the wave's target origin matches
- [ ] **Confirm**: operator OK for double-firing recorded in the report *before* the wave (exit 5 exists so this is never skipped)
- [ ] **Baseline**: one single-shot send (replay or `--n 1`) got the expected success — you are racing a request that legitimately succeeds once
- [ ] **One wave**: exactly one `race_probe.py` run produced `race_results.json`; `n` in the record equals the wave size; re-runs are absent from the evidence (or explicitly explained as a *changed* request, e.g. mode switch after a lock hypothesis)
- [ ] **Verdict**: `RACE_HIT` (≥ 2 successes) or `LIKELY_SINGLE`/`NO_HIT` with the honest interpretation; `--expected multi` used whenever several successes are legitimate
- [ ] **Evidence**: `race_results.json` kept; ≤ 8 evidence lines quoted; per-response status + timing + body hash compared (identical hashes on a redeem endpoint = the SAME coupon state, not independent wins)
- [ ] **No exploitation**: zero waves beyond the confirmed verdict; zero automated attempts to redeem/drain/enumerate the confirmed window
- [ ] **Report**: impact phrased from the confirmed count ("N redemptions where 1 was allowed"), `knowledge_lookup` citations per finding (`HT-RACE-CONDITION`, `PAT-RACE-CONDITION`, `WSTG-BUSL-06`, plus an `h1` precedent per impact claim), tools unavailable (Turbo Intruder, race-the-web, HTTP/2 tooling — inline script used instead) noted

---

## Scripts and gates

Every file in `scripts/` is a **reference template**: copy it into the task OUTDIR, adapt headers/auth/body to the target's request shape, note changes in `CHANGES.md`.

| Script | Needs | Tool availability in the platform image | Notes |
|---|---|---|---|
| `race_probe.py` | python3 (stdlib only) | ✅ shipped (python:3.12 base image) | Single-wave racer: `parallel` (thread barrier) and `last-byte` (raw sockets, final-byte release) modes, `--endpoints` multi-endpoint mode, scope gate (exit 3/4), confirm gate (exit 5), `--selftest` runs offline |

**Corroborating tooling**: the ARTEX MITM proxy records the whole wave automatically when the target routes through it (the recorded exchange is per-request evidence, same as any traffic); `POST /api/traffic/replay` single-shots a request to validate the baseline in Phase 1.

**Prerequisites — tools NOT in the image (do not assume them):** there is no Burp Turbo Intruder, no `race-the-web`, no h2spc/HTTP-2 single-packet tooling, no Burp Repeater group tabs. Last-byte synchronization over raw stdlib sockets replaces Turbo Intruder's sync; HTTP/1.1-level sync is what this script ships (HTTP/2 DATA-frame packing is out of reach — say so in the report when a target needs it).

**Gates**: Gate A — before Phase 2, scope + `--confirm` both true and the Phase 1 baseline succeeded. Gate B — before quoting a `RACE_HIT` as exploitable: the successes must be **independent artifacts** (distinct bodies/hashes or distinct entity ids), not one shared side effect; identical bodies across "wins" go back to analysis (reference.md § false-positive patterns).

---

## Tooling and output constraints

| Constraint | Details |
|---|---|
| Output discipline | One OUTDIR (e.g. `race_hunt/`); `race_probe.py` writes `race_results.json` there; never write into the skill's `scripts/` |
| Evidence sizes | Full bodies stay in `race_results.json`; ≤ 8 evidence lines in the conversation (the script's `evidence` block already caps this) |
| Wave size | Start `--n 10` (single-endpoint) / ≤ 20 lines (`--endpoints`); the cap is 50 and is a ceiling, never a target |
| Timing | One wave. The only sanctioned second run is a mode switch (`parallel` → `last-byte`) after a lock hypothesis — and then only with the operator's OK, counted in the report |
| TLS | Self-signed targets accepted (`CERT_NONE`) — these are evidence probes against the authorized origin |
| reference | Last-byte theory, verdict interpretation, false positives, ARTEX integration: [reference.md](reference.md) |

---

## Execution roadmap

```
Phase 0 victim + SCOPE_ORIGINS + operator confirm
  → Gate A → Phase 1 build + single-shot baseline (ARTEX replay / --n 1)
  → Phase 2 race_probe.py one wave (--mode last-byte preferred)
  → Gate B → Phase 3 verdict + evidence check
  → Phase 4 report (citations, wave count, no exploitation)
```

Check items off in order; **do not fire the wave before Phase 1's baseline succeeded** — racing an endpoint that 401s or 400s proves nothing.

1. [ ] **Phase 0**: victim artifact chosen (you own it), `SCOPE_ORIGINS` exported, operator confirm noted → gates below
2. [ ] **Gate A + Phase 1**: capture the request from ARTEX traffic; single-shot it; expected success observed → [Phase 1](#phase-1--build-and-baseline-the-request)
3. [ ] **Phase 2**: `race_probe.py --mode last-byte --n 10 --confirm ...` → `race_results.json` → [Phase 2](#phase-2--fire-one-wave)
4. [ ] **Gate B**: independent-artifact check on the successes → [Phase 3](#phase-3--verdict-and-evidence)
5. [ ] **Phase 4**: report with citations and impact from the confirmed count → [Phase 4](#phase-4--report)

---

## Phase 0 — Victim, scope, confirm

Pick the endpoint where a server-side check guards a one-time action, and pick **your own** instance of the artifact:

| Victim pattern | Example | Typical check to race |
|---|---|---|
| Single-use token redemption | gift card, coupon, invite code | `if (token.redeemed) reject; token.redeemed = true` |
| One-per-user claim | signup bonus, one review per product | `if (user.claimed) reject; user.claimed = true` |
| Ceiling limits | withdrawal cap, API quota decrement | read-modify-write on a counter |
| Multi-endpoint quota | email-verify + use-verified-flag across two endpoints | shared flag written/read in parallel |
| Session fixation | login re-use of a pre-auth session id | session set after auth check |

```bash
export SCOPE_ORIGINS="https://api.example.com"
# operator confirm for double-firing POST /x/redeem with YOUR test coupon: recorded in the report
```

## Phase 1 — Build and baseline the request

Use the ARTEX Traffic page (or replay) to lift the exact request — method, path, headers, body — for the flow that succeeds once:

```bash
# single-shot baseline through replay (operator UI), or straight from the probe:
SCOPE_ORIGINS="$SCOPE_ORIGINS" python3 race_probe.py https://api.example.com/x/redeem race_hunt/ \
  --n 1 --mode parallel --confirm \
  --header "Authorization: Bearer <your-token>" \
  --header "Content-Type: application/json" \
  --data '{"coupon":"<your-test-coupon>"}'
```

Baseline must be the expected success (200 + redemption body). Reset the artifact between baseline and wave (new coupon id) — the wave's first request also "spends" the token, so the baseline spend must be refunded/replaced, not reused.

## Phase 2 — Fire one wave

```bash
SCOPE_ORIGINS="$SCOPE_ORIGINS" python3 race_probe.py https://api.example.com/x/redeem race_hunt/ \
  --mode last-byte --n 10 --confirm \
  --header "Authorization: Bearer <your-token>" \
  --header "Content-Type: application/json" \
  --data '{"coupon":"<your-test-coupon-2>"}'
```

Mode choice:

| Situation | Mode |
|---|---|
| Default, HTTPS or HTTP target | `last-byte` (raw sockets, final-byte release — tightest sync) |
| Target keeps per-connection state that raw sockets disturb (pinned sessions, mTLS) | `parallel` (thread barrier, stdlib HTTP clients) |
| The limit spans several endpoints (verify + spend) | `--endpoints file` (one barrier across lines) |

`--endpoints` file format: `METHOD URL [@bodyfile]` per line, `#` comments allowed.

## Phase 3 — Verdict and evidence

Read `race_results.json` (and the script's stdout): `summary.verdict` plus per-response `body_sha16`.

- `RACE_HIT`: ≥ 2 successes on a `--expected single` target → Gate B: hashes (or entity ids) must differ per success; identical bodies = one shared effect, not independent wins. Quote the evidence lines, then stop — the surface is proven.
- `LIKELY_SINGLE`: exactly 1 success — either the check is serialized or sync wasn't tight enough. Record server hints (proxy connection reuse, per-request timings, 409 wording) and report as unconfirmed; do NOT auto-retry.
- `NO_HIT`: 0 successes — often the rate limiter ate the wave (429 everywhere) or auth tripped. Interpret against the status counts; a 429-per-wave endpoint is a throttling finding (`WSTG-APIT-06`), not a race result.
- `OK_COUNT_k` (`--expected multi`): k succeeded; compare against the documented limit — count > limit is the finding.

## Phase 4 — Report

1. Baseline evidence: the single-shot success (status + body excerpt, ≤ 8 lines)
2. Wave evidence: `summary.status_counts`, verdict, evidence lines verbatim
3. Impact from the confirmed count: "2 coupons redeemed from a strict 1-per-user limit" cites `H1-759247` (multi-redeem gift cards) or `H1-509629` (duplicate-activation currency) as the precedent class; workflow bypass shapes cite `WSTG-BUSL-06`; payment/retest duplication shapes cite `H1-429026`
4. Method note: `last-byte` HTTP/1.1 waves (Turbo Intruder-class sync unavailable in the image); exactly one wave fired; remediation: atomic compare-and-set / unique constraint / lock (per `HT-RACE-CONDITION`, `CWE-367`)

---

## General notes

- **Why one wave is enough**: a race is won by synchronization, not statistics. If a well-synchronized wave never yields ≥ 2 independent successes while the baseline succeeds alone, the check is most likely serialized (DB row lock, advisory lock, queue); report that honestly — it is a *negative* result with value, and `LIKELY_SINGLE` is a complete answer.
- **Last-byte synchronization in one paragraph**: build the full HTTP/1.1 request bytes; open N raw sockets, send every request *except the final byte*; once all prefixes are out, send the last byte to each socket back-to-back. The server cannot parse any request before its final byte arrives, so all N handlers start within microseconds of each other — the check-then-act window is sampled at its tightest without any HTTP/2 trickery.
- **ARTEX integration**: the MITM proxy records race traffic like any other traffic — after the wave, the Traffic page holds every request/response pair of the wave as per-request evidence. `POST /api/traffic/replay` is single-shot and sequential by design (operator-driven); it is the baseline and request-builder, never the racer.
- **Concurrency ≠ race**: 2xx from N threads without synchronization (no barrier, sequential `curl` loops) is just parallel load; the harness gates (barrier / last-byte release) are what make a `RACE_HIT` meaningful — keep them intact when adapting the template.

---

## Additional resources

- Last-byte theory, verdict interpretation, false positives, ARTEX integration: **[reference.md](reference.md)**
- Method + single-packet attack notes: `knowledge_lookup hacktricks HT-RACE-CONDITION`
- Pattern view (check-then-act shapes): `knowledge_lookup pat PAT-RACE-CONDITION`
- Rate-limit bypass (adjacent surface, different skill boundary): `knowledge_lookup hacktricks HT-RATE-LIMIT-BYPASS`, `knowledge_lookup pat PAT-BRUTE-FORCE-RATE-LIMIT`
- Test definitions: `knowledge_lookup wstg WSTG-BUSL-06` (workflow bypass), `knowledge_lookup wstg WSTG-APIT-06` (rate limiting)
- Precedents: `knowledge_lookup h1 H1-759247` (gift card multi-redeem), `knowledge_lookup h1 H1-429026` (duplicate payments via retest race), `knowledge_lookup h1 H1-509629` (duplicate-activation currency), `knowledge_lookup h1 H1-723974` (rate-limit bypass by parallelism)
- Root-cause class: `knowledge_lookup cwe CWE-367` (TOCTOU)
