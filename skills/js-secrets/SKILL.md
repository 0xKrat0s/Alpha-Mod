---
name: js-secrets
description: "Invoke this skill when a hunt task needs frontend JavaScript analysis for leaked secrets and hidden endpoints: crawling JS bundles, extracting API keys/tokens and unlinked API paths from JS, checking sourcemaps, or recording CSP header notes. Read-only extraction with mandatory redaction; it never uses found keys."
---

# JS Secrets (frontend secret and endpoint extraction)

Under an **authorized** engagement, crawl the target's JavaScript, extract **secret candidates** (API keys, tokens, credentials) and **unlinked endpoints**, check for exposed **sourcemaps**, and package evidence with **mandatory redaction** — without ever validating or using a found key against a live service. This skill ends at *candidate secrets with provenance*; confirming a key works is exploitation, not recon.

---

## Boundaries and prohibitions (agents must read · violation means going out of bounds)

This skill **only reads and extracts from JS the target already serves**; it is not the exploitation phase, and found credentials are never used.

### Task boundaries

| Scope | Allowed | Prohibited |
|---|---|---|
| **Crawl** | `katana` on in-scope origins, capped depth; JS served by in-scope pages (including CDN-hosted bundles) | Crawling out-of-scope origins, uncapped depth, brute-forcing paths found in JS |
| **Extraction** | Regex/structure extraction from fetched JS, sourcemap GET probes, CSP header reads | Calling any API with a found key "to check if it works", password/reset flows, POST probes with extracted tokens |
| **Evidence** | Redacted findings (first chars + hash prefix), file + line provenance | Pasting full secrets into the chat, the report, or a commit |
| **Auth** | Crawl with task-provided cookies for the in-scope app, if stated | Attempting login, registering accounts, token refresh flows |

### Scope verification FIRST — before every phase, every time

1. Establish the authorized origins from the task assets and set `SCOPE_ORIGINS` (comma-separated, e.g. `https://app.example.com,https://example.com`). **If the task does not state the scope, stop and ask the operator.**
2. JS bundles are often served from CDNs (`cdn.example.com`, `*.cloudfront.net`). A bundle is in scope when an **in-scope page references it** — record the origin host in the findings; the *referencing page* decides scope, not the bundle host.
3. `SCOPE_ORIGINS` is enforced by the scripts (exit 3/4); an aborted run is a stop-and-think signal.

### Hard process prohibitions

| Prohibited | Do this instead |
|---|---|---|
| Validating a found key against the provider API | Report as redacted candidate with confidence from the pattern table ([reference.md](reference.md)) |
| Unredacted secrets anywhere in the conversation or report | The scanner redacts automatically; quote only its output |
| Treating every regex hit as a live credential | Confidence classes: `high` (provider-prefixed), `medium`, `low` (generic assignments); report low-confidence hits as noise, at most |
| Deep/uncapped crawls on rate-limited programs | Cap `katana -d 3`; passive-only programs skip the crawl and scan already-collected bundle lists (e.g. from the api-recon skill) |
| Re-grepping huge bundles into the conversation | Extract with the script; keep ≤ 20 lines per file in context |
| Claiming "no secrets" after scanning only the main bundle | Sourcemaps + lazy chunks + `.map` probes all checked, or the report says which were not |

**In one sentence**: crawl in scope, extract with the scanner, redact everything, classify confidence, cite precedents — **never use a key**.

---

## Phase ordering (each phase consumes the previous phase's output)

| Phase | Goal | Tool / script | Gate to proceed |
|---|---|---|---|
| **0. Scope + crawl config** | `SCOPE_ORIGINS` set; rate policy noted | — | Scope in writing |
| **1. Crawl / bundle list** | JS URLs the in-scope app serves | `katana -d 3 -jc -kf all`, or api-recon's `harvest_static.py` output | `js_urls.txt` |
| **2. Extract endpoints + secrets** | Redacted candidates with provenance | `scripts/js_secret_scan.py` | `js_findings.json`, `endpoints.txt`, `secrets_redacted.txt` |
| **3. Sourcemaps** | `.map` probes; original sources when exposed | same script (automatic) | `sourcemaps.txt` |
| **4. CSP notes + report** | Header observations, citations | `curl -sI` / script output | Report with `WSTG-INFO-05`, `HT-*`, `h1` citations |

Secrets found in already-crawled material (bbot-recon, api-recon harvest) can enter at Phase 2 directly — do not re-crawl.

---

## Definition of done

- [ ] **Scope**: `SCOPE_ORIGINS` set from task assets; every scanned bundle's origin host recorded
- [ ] **Extraction**: Phase 2 ran over **every** JS URL in `js_urls.txt` (verify with `wc -l js_findings.json` vs the URL count)
- [ ] **Redaction**: no full secret value appears in any output, log, or message — only the scanner's redacted form
- [ ] **Confidence**: every secret candidate classified high/medium/low; low-confidence generic hits explicitly marked as noise
- [ ] **Sourcemaps**: every bundle checked for `sourceMappingURL` and a `<url>.map` probe result, or the report lists it as not-checked and why
- [ ] **CSP**: header noted when reachable; bypass discussion is a *report note* citing `HT-CONTENT-SECURITY-POLICY-CSP-BYPASS`, not a tested exploit
- [ ] **No key use**: zero API calls carrying any extracted credential
- [ ] **Report**: per finding — bundle URL, match line context, redacted value, confidence, remediation; precedent citation (`h1 H1-983331` for JS-sourced API keys)

---

## Scripts and gates

Every file in `scripts/` is a **reference template**: copy into the task OUTDIR, extend the pattern lists for the target's stack (e.g. regional SaaS keys), note changes in `CHANGES.md`.

| Script | Needs | Tool availability in the platform image | Notes |
|---|---|---|---|
| `js_secret_scan.py` | python3 (stdlib only) | ✅ shipped (python:3.12 base image) | Fetches or reads local JS, extracts endpoints + secret candidates (redacted), probes sourcemaps; `--selftest` runs offline |

**Crawl tooling**: `katana` is pinned in the Dockerfile and shipped — use `katana -u <origin> -d 3 -jc -kf all -silent -o js_urls.txt` (`-jc` crawls JS-driven links, `-kf all` probes known files incl. `.map`). For a single SPA behind heavy auth, the api-recon skill's `harvest_static.py` output (its `js/` directory) is an equally valid Phase 1 result; scan those files with `--local`.

**Prerequisites — tools NOT in the image (do not assume them):** no `gitleaks`, no `trufflehog`, no `LinkFinder`, no `jsluicer`. The regex scanner replaces the secret-detection tools; endpoint extraction replaces LinkFinder. Say so in the report if a task seems to need them.

**Gate**: before Phase 1, confirm the program's crawler policy — scanner-banned programs get the passive variant (scan already-downloaded bundles only; no `katana`, no `.map` probes beyond what the program allows).

---

## Tooling and output constraints

| Constraint | Details |
|---|---|
| Redaction | All secret output goes through the scanner's `redact()` (first 6 chars + sha256 prefix); never `grep` raw secret patterns into the conversation |
| Output discipline | One OUTDIR (e.g. `recon_jssecrets/`); never modify the skill's `scripts/` |
| Large bundles | >100KB JS is read by the script, not by Read/grep; body excerpts ≤ 20 lines |
| Verification | `wc -l` / `jq length` on outputs; cross-check URL count vs findings count |
| Rate | Sequential fetches in the script; `katana` default rate; no `-c` (concurrency) increases |

---

## Execution roadmap

```
Phase 0 SCOPE_ORIGINS + crawler policy
  → Phase 1 katana (or api-recon bundle list) → js_urls.txt
  → Phase 2 js_secret_scan.py → redacted findings + endpoints
  → Phase 3 sourcemap results (automatic in Phase 2)
  → Phase 4 CSP notes + cited report
```

1. [ ] **Phase 0**: `SCOPE_ORIGINS` set; crawler policy recorded
2. [ ] **Phase 1**: crawl capped at `-d 3`, output `js_urls.txt`; or bundle list from api-recon
3. [ ] **Phase 2**: copy `js_secret_scan.py` → OUTDIR → run → verify counts → [decision table](#phase-2--extract-endpoints-and-secrets)
4. [ ] **Phase 3**: read `sourcemaps.txt`; exposed sources go into the report with original-file provenance
5. [ ] **Phase 4**: report with citations; low-confidence noise triaged out

---

## Phase 2 — Extract endpoints and secrets

```bash
katana -u https://app.example.com -d 3 -jc -kf all -silent -o recon_jssecrets/js_urls.txt
SCOPE_ORIGINS="https://app.example.com" python3 recon_jssecrets/js_secret_scan.py \
    recon_jssecrets/js_urls.txt recon_jssecrets
```

Point `--local <dir>` at a directory of already-downloaded bundles (api-recon's `js/`) to skip fetching. For every finding the script records: bundle URL, byte offset context line, redacted value, pattern name, confidence.

| Situation | Ruling |
|---|---|
| `high`-confidence provider pattern (e.g. `AKIA…`, `AIza…`, `xox[pbr]-…`, `sk_live_…`) | report as a finding; do **not** call the provider |
| `low`-confidence generic assignment (`apiKey = "…"` in a frontend config) | noise unless the value is client-secret-shaped; note at most |
| Firebase config block | a **published web API key is not by itself a secret** — report only when the knowledge-pack page's risky services (Realtime DB rules, Firestore open rules) are plausibly in play; cite `HT-FIREBASE-REALTIME-DATABASE` |
| Endpoint in JS but unlinked from the UI | add to `endpoints.txt`; testing it is another skill's job |
| Bundle from a CDN host | scan; record origin; scope it by the referencing page (see Scope verification) |
| Pattern list misses the target's stack | extend the OUTDIR copy's pattern table, note it in `CHANGES.md`, rerun |

---

## Phase 3 — Sourcemaps

The script probes each bundle for an inline `sourceMappingURL` and a sibling `<bundle>.map`; exposed maps are fetched and scanned too (`sourcesContent` often carries unminified secrets). Report an exposed sourcemap as its own finding: original source paths, env-var names, comment blocks — impact precedent `h1 H1-783360` (leaked secrets via exposed internals). Missing maps on minified production bundles are the normal case; record, don't chase.

---

## Phase 4 — CSP notes and report

`curl -sI <origin>` → note `Content-Security-Policy` presence and shape. This skill **records** CSP observations for the report; actually exploiting a weak CSP is out of bounds here — when the report needs the angle, cite `knowledge_lookup hacktricks HT-CONTENT-SECURITY-POLICY-CSP-BYPASS` for the bypass families.

Report structure per finding:

1. Provenance: bundle URL + matched line (redacted), sourcemap original file when applicable
2. Classification: pattern name + confidence (reference.md table)
3. Abuse potential: one sentence, citing `knowledge_lookup` (`wstg WSTG-INFO-05`, `hacktricks HT-SENSITIVE-INFORMATION-EXFILTRATION`), precedent `h1 H1-983331` where it fits
4. Remediation: rotate the key, move the call server-side, drop the sourcemap

Header states: scope used, crawl depth, bundles scanned (count), maps found, patterns extended, tools unavailable (`gitleaks`/`trufflehog`/`LinkFinder` absent — python scanner used instead).

---

## General notes

- **Secrets in public frontends have a ceiling**: anything intentionally shipped to browsers (Stripe publishable keys, Firebase web API keys, Google Maps keys restricted by referrer) is not a finding by itself — the finding is the *missing server-side restriction*, and the report must say which restriction is absent.
- **Noise sources to triage out**: test fixtures, `.storybook`/docs bundles, i18n files, GraphQL query strings that merely look like endpoints.
- **Minified context**: when the matched line is unreadable minified code, pull ±200 bytes around the match with the script (it stores this in `js_findings.json`) instead of grepping the bundle.
- **One pass**: crawl once, scan once; rerun only when new bundles appear (new deploy, new chunk set).

---

## Additional resources

- Pattern table (providers, confidence classes), redaction format, sourcemap and CSP notes: **[reference.md](reference.md)**
- Technique depth: `knowledge_lookup hacktricks HT-SENSITIVE-INFORMATION-EXFILTRATION`, `knowledge_lookup hacktricks HT-CONTENT-SECURITY-POLICY-CSP-BYPASS`
- Test definition: `knowledge_lookup wstg WSTG-INFO-05` · Precedents: `knowledge_lookup h1 H1-983331`, `knowledge_lookup h1 H1-783360`
- SPA bundle harvesting: the **api-recon** skill · breadth crawling under policy gates: the **bbot-recon** skill
