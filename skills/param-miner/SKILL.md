---
name: param-miner
description: "Invoke this skill when a hunt task needs hidden-parameter discovery on web endpoints: arjun wordlist runs, GET/POST/JSON parameter brute-forcing, or manual header-parameter testing as follow-up for web cache poisoning and web cache deception. Baseline capture, candidate validation, cache-behavior probes, and evidence packaging; it never deploys a working cache poison against other users."
---

# Param Miner (hidden parameters and cache-behavior follow-ups)

Under an **authorized** engagement, discover **hidden parameters** on in-scope endpoints (forgotten debug flags, undocumented filters, internal-only switches) with `arjun`, validate candidates with response differentials, and run **manual header-parameter tests** as the follow-up that web cache poisoning and web cache deception need — packaging evidence with citations, without ever leaving a malicious cached response for other users to hit. This skill ends at *validated hidden parameters and observed cache behavior*; weaponizing an unkeyed input into a working poison is an operator-approved escalation, not this skill's default.

---

## Boundaries and prohibitions (agents must read · violation means going out of bounds)

This skill **only enumerates parameters and observes cache behavior**; it does not deploy cache attacks that affect other users' responses.

### Task boundaries

| Scope | Allowed | Prohibited |
|---|---|---|
| **Target** | In-scope endpoints and hosts from the task assets | Any adjacent/out-of-scope host; endpoints found only by directory brute-force (that is ffuf's job, not parameter discovery) |
| **Parameters** | `arjun` GET/POST/JSON wordlist runs; candidate validation via benign marker values (`tNN` test tags) | Destructive parameter values (`?debug=delete`, `?admin=escalate` with real effect); parameter values that write state; auth-bypass attempts with found flags |
| **Headers** | Manual header parameter tests (`X-Forwarded-Host`, `X-Original-URL`, ...) with **unique markers** (`tNN-<random>`) and immediate cache-buster cleanup probes | Serving attacker-chosen content to other users (a working poison left in cache); host-header injection against email/SSRF surfaces (separate skills) |
| **Cache probes** | Detection-only: cache-busters, `Age`/`X-Cache` observation, keyed-vs-unkeyed determination with markers that self-identify | Chained exploitation (DoS via cache filling, session fixation via deception), poisoning with third-party content |
| **Rate** | arjun `-t 5 --stable` on rate-limited programs; `-t 25` ceilings only where no rate limits are stated | Removing rate flags to "speed up"; re-running full wordlists to "double-check" |

### Scope verification FIRST — before every phase, every time

1. Establish the authorized targets from the task assets and set `SCOPE_URLS` (comma-separated base URLs or host list). **If the task does not state the scope, stop and ask the operator — do not infer it from a JS bundle or a candidate parameter name.**
2. Re-read `SCOPE_URLS` before each arjun run; the scripts enforce it, but *you* must keep it true: a parameter discovered on an in-scope endpoint is in scope; a whole new host discovered via redirect is not.
3. Cache probes read **shared** infrastructure: a marker you inject may be served to other users while it sits in cache. Markers must be unique, self-identifying (`tNN-<token>`), inert (a benign string, never HTML/JS), and each detection probe is followed by a cache-buster cleanup row in the log. A probe that would store attacker-chosen HTML is already exploitation — stop and report.
4. The scripts abort (exit 3/4) on out-of-scope input. An aborted run is a stop-and-think signal, not an error to work around.

### Hard process prohibitions

| Prohibited | Do this instead |
|---|---|
| Treating every arjun candidate as a working hidden parameter | Phase 3 differential validation: response change vs baseline with a benign marker value; cite the diff |
| Sending destructive or state-writing values for discovered parameters (`?debug=1` → try `?wipe=1`) | Validation uses inert markers; impact statements describe what the parameter *appeared* to control, with citations |
| Leaving a poisonable cache entry populated with your marker | Cleanup row after every detection probe: same path with a cache-buster (`?cb=<unique>`) and a note that the marker aged out or was purged |
| Raising arjun threads/rate on a program with stated rate limits | `-t 5 --stable --rate-limit <policy-value>`; slower and complete beats fast and banned |
| Claiming cache deception from one `.js` suffix request | Phase 4 two-signal rule: (a) cacheable response header shape AND (b) the response contained the requester's own private data — both, or verdict is `CHECK` |
| Grepping huge wordlists into chat | arjun `-q` with `-o` output files; ≤ 20 candidate lines in conversation |
| Re-running a full arjun wordlist after 2 identical failures | Switch strategy: shrink the wordlist, change method, or consult [reference.md](reference.md) § troubleshooting |

**In one sentence**: baseline first, let arjun sweep with paced wordlists, validate every candidate with a benign marker diff, probe cache behavior self-identifyingly, clean up, cite precedents — and never poison for real.

---

## Phase ordering (each phase consumes the previous phase's output)

| Phase | Goal | Tool / script | Gate to proceed |
|---|---|---|---|
| **0. Scope + baseline** | `SCOPE_URLS` set; baseline responses captured per endpoint | `curl -s`, headers + body to files | `baselines/` exists, one pair per endpoint |
| **1. arjun sweep** | Hidden parameter candidates per endpoint | `arjun` (pinned in the Dockerfile) | `arjun_<endpoint>.json` outputs |
| **2. Candidate validation** | Response differential with benign markers | `curl` + diff, or `scripts/cache_probe.py --compare` | `validated.tsv` (candidate · method · diff-evidence) |
| **3. Cache-behavior probes** | Keyed vs unkeyed inputs; deception suffix probes | `scripts/cache_probe.py` + manual header tests | `cache_behavior.tsv` with header evidence |
| **4. Evidence + report** | Redacted evidence lines, citations | — | Report cites knowledge ids |

Hidden-parameter candidates already collected by other skills enter at Phase 2 directly — api-recon's `param_candidates.json` (static field candidates) and js-secrets' `endpoints.txt` (unlinked endpoints that never made it into the UI) are exactly the surfaces this skill validates.

---

## Definition of done

- [ ] **Scope**: `SCOPE_URLS` set from task assets; rate policy recorded (stated limit or "unstated → conservative")
- [ ] **Baseline**: every endpoint probed has a stored baseline pair (headers + body) before any parameter traffic
- [ ] **arjun sweep**: every in-scope endpoint ran with a recorded wordlist, method, and thread/rate settings; outputs in `arjun_*.json` (verify with `jq length` vs endpoint count)
- [ ] **Validation**: every reported candidate has a differential row — marker value, what changed in the response, verbatim excerpt (≤ 20 lines); candidates with no diff are logged to `rejected.txt`, not reported
- [ ] **Cache probes**: every probe row shows the marker used and the cache-evidence header line verbatim (`Age`, `X-Cache`, `CF-Cache-Status`, ...); keyed-vs-unkeyed verdicts backed by two different values of the same header
- [ ] **Cleanup**: cache-populating probes followed by a cache-buster row; no `tNN-` marker remains servable at report time
- [ ] **No weaponization**: zero poisoned responses with attacker-chosen content; zero state-writing parameter values; zero auth bypasses executed
- [ ] **Report**: per finding — endpoint, parameter/header, evidence excerpt, cache verdict, impact language with citations (`HT-CACHE-DECEPTION`, `WSTG-CONF-14`, ≥ 1 `h1` precedent), remediation

---

## Scripts and gates

Every file in `scripts/` is a **reference template**: copy it into the task OUTDIR, extend the header table / suffix list for the target's CDN stack, note changes in `CHANGES.md`.

| Script | Needs | Tool availability in the platform image | Notes |
|---|---|---|---|
| `cache_probe.py` | python3 (stdlib only) | ✅ shipped (python:3.12 base image) | Header-only cache verdicts (offline `--parse` mode) and probe-response comparison (keyed/unkeyed detection); `--selftest` runs offline against fixture headers/bodies |

**Discovery tooling**: `arjun` is pinned in the Dockerfile and shipped — `arjun -u <url> -m GET -t 5 --stable -o arjun_get.json -q` (flags verified in [reference.md](reference.md)). Wordlists: arjun ships built-in defaults; `-w` points at a custom list (strategy in [reference.md](reference.md) § wordlists — param-miner-style names, framework debug params, regional SaaS params).

**Prerequisites — tools NOT in the image (do not assume them):** no Burp param-miner extension, no `wfuzz`, no `ffuf` header-mode wrappers for this workflow (ffuf ships in the image but path/param fuzzing belongs to other skills), no CDN cache-key analyzer. Cache verdicts come from response headers + marker differentials via the python script; say so in the report.

**Gates**: Gate A — before Phase 3, confirm the program allows cache-behavior probes (some CDNs/WAFs treat marker injection as attack traffic; passive-only programs keep Phase 3 to header-only observation of already-captured responses). Gate B — before any deception suffix probe on authenticated pages, confirm the session used is a task-provided test account, never a real user's.

---

## Tooling and output constraints

| Constraint | Details |
|---|---|
| Output discipline | One OUTDIR (e.g. `recon_params/`); never write into the skill's `scripts/` |
| Verification | `jq length arjun_*.json`; `wc -l` on `validated.tsv`, `cache_behavior.tsv`; candidate count vs validated count reconciled |
| Chat excerpts | ≤ 20 diff lines per candidate; header evidence lines verbatim; wordlist contents never pasted |
| Rate | arjun `-t 5 --stable` default, `-t 25` hard ceiling; `--rate-limit` set from program policy; ≥ 1 s between cache probes on shared CDN edges |
| Markers | Every injected value contains `tNN-` and a random token; HTML/JS payloads are prohibited (detection only) |
| reference | arjun flag table, wordlist strategy, header parameter table, deception suffixes, cache decision tables, false positives live in [reference.md](reference.md) |

---

## Execution roadmap

```
Phase 0 SCOPE_URLS + rate policy + baselines/
  → Phase 1 arjun sweep per endpoint (-o json)
  → Phase 2 marker differentials → validated.tsv
  → Gate A → Phase 3 cache probes (keyed/unkeyed + deception suffixes) → cache_behavior.tsv
  → Phase 4 evidence bundle + cited report
```

Check items off in order; **do not move to the next phase before the previous one completes**.

1. [ ] **Phase 0**: `SCOPE_URLS` set; baselines captured → [Phase 0](#phase-0--scope-and-baseline)
2. [ ] **Phase 1**: arjun sweep, per-endpoint outputs → [Phase 1](#phase-1--arjun-sweep)
3. [ ] **Phase 2**: every candidate diffed with a benign marker → [Phase 2](#phase-2--candidate-validation)
4. [ ] **Gate A + Phase 3**: cache probes + manual header tests, cleanup rows → [Phase 3](#phase-3--cache-behavior-probes)
5. [ ] **Phase 4**: evidence + citations → [Phase 4](#phase-4--evidence-and-report)

---

## Phase 0 — Scope and baseline

```bash
export SCOPE_URLS="https://app.example.com/api/v2/list,https://app.example.com/api/v2/profile"
mkdir -p recon_params/baselines
# one baseline pair per endpoint, BEFORE any parameter traffic
curl -s -D recon_params/baselines/list.hdr  recon_params/baselines/list.body  "https://app.example.com/api/v2/list"
curl -s -D recon_params/baselines/profile.hdr recon_params/baselines/profile.body "https://app.example.com/api/v2/profile"
```

The baseline is the reference for every later diff — a missing baseline invalidates Phase 2 verdicts.

---

## Phase 1 — arjun sweep

```bash
arjun -u "https://app.example.com/api/v2/list" -m GET  -t 5 --stable -o recon_params/arjun_list_get.json  -q
arjun -u "https://app.example.com/api/v2/list" -m POST -t 5 --stable -o recon_params/arjun_list_post.json -q
jq length recon_params/arjun_list_get.json
```

| Knob | Default rule |
|---|---|
| Method | GET first, then POST; JSON method (`-m JSON`) for endpoints api-recon marked `transport: json` |
| Wordlist | built-in default; `-w` custom list per [reference.md](reference.md) § wordlists when the default misses domain vocabulary |
| Threads/rate | `-t 5 --stable` on any program with stated limits; `-t 25` ceiling otherwise; `--rate-limit N` when the policy names a number |
| Passive | `--passive 1` first on API endpoints — it harvests parameter names from public archives before any active fuzzing |

Never widen threads or drop `--stable` mid-engagement to chase a failing run; record the settings per endpoint in the report.

---

## Phase 2 — Candidate validation

For each arjun candidate, replay the request with a benign marker and diff against the baseline:

```bash
tok="t01-$RANDOM-$RANDOM"
curl -s -D - -o recon_params/probe.body "https://app.example.com/api/v2/list?$tok=1" | head -20
diff <(cat recon_params/baselines/list.body) recon_params/probe.body | head -20
```

Ruling table:

| Observation | Ruling |
|---|---|
| Status/body/headers change vs baseline (filter applied, extra field, debug block) | validated hidden parameter — record what changed, verbatim excerpt |
| Diff only in `Date`/`Set-Cookie`/timing jitter | noise → `rejected.txt` |
| 500 error carrying a stack trace naming the parameter | validated (error-differential); quote ≤ 20 lines, redact paths/secrets |
| Auth/role change implied (`?admin=1` flips access) | **stop** — record the observation as report text; do not escalate into a session, and never chain it |
| Parameter only reacts to a specific value type (int, bool) | retry once with that type via a benign value; still inert |

---

## Phase 3 — Cache-behavior probes

Gate A: cache probing allowed. Two families, both detection-only:

**Keyed vs unkeyed headers** (the web cache poisoning prerequisite): send the same request twice with different marker values of one header — if the cache serves responses keyed without that header but the origin reflects it, the marker lands in a shared response.

```bash
tok="t03-$RANDOM-$RANDOM"
curl -s -D - -o /dev/null -H "X-Forwarded-Host: ${tok}.example.com" "https://app.example.com/" | grep -iE "x-cache|age|cf-cache"
curl -s -D - -o probe.body -H "X-Forwarded-Host: ${tok}.example.com" "https://app.example.com/?cb=$tok" | head -5
grep -c "$tok" probe.body
```

**Web cache deception** (does the cache store per-path, authenticated responses?): authenticated session, a private path with a cacheable-looking suffix (`/api/v2/profile/t03token.js`). The two-signal rule decides:

| Signal | Evidence |
|---|---|
| (a) cacheable shape | `X-Cache: hit` / `Age` > 0 / `CF-Cache-Status: HIT` on the suffixed path |
| (b) private data present | response body equals the authenticated profile response (diff vs `baselines/profile.body`) |

Both → `DECEPTION-CHECK` finding (still detection: no second account is used to fetch the cached entry — that retrieval test is the operator's decision). Header table and suffix table: [reference.md](reference.md).

Cleanup: after any probe that could populate a cache entry, log a cache-buster row (`?cb=<token>`) and a note; never leave a marker-bearing entry live.

---

## Phase 4 — Evidence and report

Per finding:

1. Endpoint + method + the exact request carrying the marker (or header)
2. Differential evidence verbatim (≤ 20 lines) against the stored baseline
3. Cache evidence header line(s) verbatim, plus the cleanup row
4. Impact language with citations: `knowledge_lookup hacktricks HT-CACHE-DECEPTION` (poisoning + deception methodology), `knowledge_lookup wstg WSTG-CONF-14` (web cache poisoning test definition), `knowledge_lookup pat PAT-HIDDEN-PARAMETERS` / `PAT-WEB-CACHE-DECEPTION` / `PAT-HTTP-PARAMETER-POLLUTION`, and one `h1` precedent per impact claim — e.g. `H1-488147` (stored XSS via cache poisoning), `H1-492841` (cache poisoning → user information), `H1-591302` (CORS header cache poisoning DoS), `H1-622122` (cache poisoning DoS)
5. Remediation: include headers in the cache key, strip unknown params at the edge, cache-control on private paths, `Vary` discipline

Report header states: scope used, wordlists and rate settings per endpoint, baseline count, whether Phase 3 ran (and Gate A outcome), markers used, tools unavailable (Burp param-miner absent — arjun + curl + python used instead).

---

## General notes

- **Rejected candidates are part of the evidence**: `rejected.txt` with the diff reason prevents the next engagement from re-testing the same noise.
- **Header parameters beat wordlists** for cache attacks: caches rarely key on `X-Forwarded-*` family headers, so the highest-value follow-ups are manual, not brute-forced.
- **Deception suffixes are CDN-dependent**: `.js`, `.css`, `.png` behave differently per cache vendor — try the suffix table in order, but a CDN that keys on extension-only for static patterns is itself the finding.
- **Noise budget**: one arjun sweep per endpoint per method + one validation pass + one cache probe pass. Re-runs only after a concrete change (new endpoint, cache config change).

---

## Additional resources

- arjun flags, wordlist strategy, header parameter table, deception suffixes, cache decision tables, false positives: **[reference.md](reference.md)**
- Methodology: `knowledge_lookup hacktricks HT-CACHE-DECEPTION` · Test definition: `knowledge_lookup wstg WSTG-CONF-14`
- Technique summaries: `knowledge_lookup pat PAT-HIDDEN-PARAMETERS`, `knowledge_lookup pat PAT-WEB-CACHE-DECEPTION`, `knowledge_lookup pat PAT-HTTP-PARAMETER-POLLUTION`
- Precedents: `knowledge_lookup h1 H1-488147` (stored XSS via cache poisoning), `knowledge_lookup h1 H1-492841` (cache poisoning → user information), `knowledge_lookup h1 H1-591302` (CORS-header cache poisoning DoS), `knowledge_lookup h1 H1-622122` (cache poisoning DoS, PayPal)
