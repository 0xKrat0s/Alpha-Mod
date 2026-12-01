---
name: ssrf-oob
description: "Invoke this skill when a hunt task covers server-side request forgery: URL-parameter fetchers, importers, webhooks, PDF/HTML generators, or when a blind response hints at an outbound request the server makes. Candidate discovery, in-band probes, out-of-band callback confirmation with interactsh-client, internal-service probing through the target, and evidence packaging; it never pivots into what an internal service exposes."
---

# SSRF with OOB Confirmation (blind server-side request forgery)

Under an **authorized** engagement, find handlers on the target that make **server-side HTTP(S) requests from attacker-controlled input** (URL parameters, importers, webhooks, document generators), confirm them with **out-of-band callbacks** via `interactsh-client`, probe internal services **through the target's own fetch**, and package evidence with citations — without ever pivoting into, authenticating to, or dumping data from an internal service beyond a minimal evidence excerpt. This skill ends at *confirmed SSRF with correlated callbacks*; what an exposed internal service could then be made to do is a separate, operator-approved step.

---

## Boundaries and prohibitions (agents must read · violation means going out of bounds)

This skill **only proves that the target's server fetches attacker-controlled URLs**; it is not the exploitation phase, and internal findings are never escalated.

### Task boundaries

| Scope | Allowed | Prohibited |
|---|---|---|
| **Target** | In-scope URLs of the authorized program whose handlers perform server-side fetches; reading their HTTP responses for in-band signals | Any host the program has not authorized; chaining SSRF into internal auth, file read beyond a one-line evidence excerpt, or RCE attempts |
| **OOB** | One `interactsh-client` session per engagement with a session file; a **unique callback subdomain per test** so a callback names its test | One shared payload reused across tests (correlation collapses); payloads that impersonate other tools or people; leaving a callback session running after wrap-up |
| **Internal probing** | Fingerprinting internal services **through the target's fetch** with GET-shaped payloads from the reference table; one evidence line per confirmed internal service | Port-scanning internal ranges wholesale through the SSRF; POST/PUT/DELETE to internal endpoints; authenticating to anything found |
| **Metadata** | SSRF payloads that make the **target** fetch its cloud metadata endpoint (`169.254.169.254`, `metadata.google.internal`, ...) are normal SSRF tests — the request goes to the target, and the target does the fetching | The agent's **own** requests to metadata/private addresses: the platform's egress guard refuses these, and that refusal is correct — never tunnel or work around it to "test directly". The guard governs the agent, not the target: it does not apply to what the *target* fetches |
| **Evidence** | Callback log lines quoted verbatim, response excerpts ≤ 20 lines, one line of metadata output at most, credentials/keys always redacted | Full metadata dumps, IAM tokens, or internal service output pasted into chat, reports, or commits |

### Scope verification FIRST — before every phase, every time

1. Establish the authorized targets from the task assets and set `SCOPE_URLS` (comma-separated base URLs). **If the task does not state the scope, stop and ask the operator — do not infer it from a callback payload or a JS file.**
2. Re-read `SCOPE_URLS` before each probe batch; the scripts enforce it, but *you* must keep it true: a webhook target that forwards to a third-party URL is in scope only if the **in-scope handler** is on the target.
3. SSRF payloads make the target's server contact hosts the task never named (its own internal network, the cloud metadata service). Authorization for those payloads comes from the program's rules — most cover "the target's own infrastructure", some explicitly exclude internal scanning. **When the policy bans internal probing: stop after Phase 4 (OOB confirmation) and report; the internal-probing phase is skipped, not worked around.**
4. The scripts abort (exit 3/4) on out-of-scope input. An aborted run is a stop-and-think signal, not an error to work around.

### Hard process prohibitions

| Prohibited | Do this instead |
|---|---|
| Proving SSRF by making the target hit a personal/webhook.site URL you control informally | `interactsh-client` with a per-engagement session; record the correlation domain in the report |
| One payload for every test | Unique subdomain per test (Phase 3 payload table); a callback must name its exact test |
| Declaring "no SSRF" because one callback never arrived | Phase 4 no-callback ruling: retry once, check the handler's egress (DNS pinning, allowlists), report as inconclusive — never as clean |
| Raising arjun/httpx/interactsh rates or blasting an internal CIDR through the SSRF | One payload per candidate per phase, paced; internal probing follows the fingerprint table in [reference.md](reference.md), not a port scan |
| Pasting metadata contents (IAM keys, user-data) into evidence | One redacted evidence line proving reachability (e.g. `ami-id` key present), per the redaction rule |
| Chaining into an exposed internal service (Jenkins scripts, Redis commands, ES `_search` dumps) to "show impact" | Fingerprint + reachability evidence; impact described as report text with an `h1` precedent citation |
| Testing the platform egress guard by requesting metadata endpoints from the agent itself | That request is refused by design; SSRF payloads are delivered **through the target**, which is the only path this skill uses |

**In one sentence**: find fetchers, probe in-band, confirm out-of-band with a unique callback per test, fingerprint internals politely through the target, redact everything — and never pivot.

---

## Phase ordering (each phase consumes the previous phase's output)

| Phase | Goal | Tool / script | Gate to proceed |
|---|---|---|---|
| **0. Scope + payload plan** | `SCOPE_URLS` set; policy check on internal probing; OUTDIR created | — | Scope in writing; policy noted |
| **1. Candidate discovery** | List of handlers that fetch URLs server-side | api-recon / js-secrets outputs, manual review | `candidates.tsv` (url · param · type · why) |
| **2. In-band probes** | Response differentials, error messages, timing | `curl -s -o /dev/null -w`, diff of bodies | `inband.tsv` rows per candidate |
| **3. OOB session** | interactsh-client running with session file + payload store | `interactsh-client` (pinned in the Dockerfile) | correlation domain + `payloads.txt` captured |
| **4. OOB correlation** | Callbacks matched back to individual tests | `scripts/oob_correlate.py` | `correlations.json` with per-test verdicts |
| **5. Internal probing** (if policy allows) | Fingerprint internal services through the target | payload table in [reference.md](reference.md) | `internal.tsv`, one evidence line each |
| **6. Evidence + report** | Verbatim callback lines, citations, remediation | — | Report cites knowledge ids |

Candidate material already collected by other skills enters at Phase 1 directly — do not re-crawl: api-recon's `params_merged.json` (parameter fields), js-secrets' `endpoints.txt` (unlinked endpoints), bbot-recon's webhooks/URLs.

---

## Definition of done

- [ ] **Scope**: `SCOPE_URLS` set from task assets; internal-probing policy recorded (allowed / skipped + why)
- [ ] **Candidates**: every candidate in `candidates.tsv` has a source (param name, endpoint, JS reference) — no candidate invented
- [ ] **In-band**: every candidate probed once in-band; results in `inband.tsv` (even "no signal" rows)
- [ ] **OOB session**: `interactsh-client` ran with `-sf` (session file) and `-ps -psf` (payload store); correlation domain and payload list recorded in the report
- [ ] **Correlation**: every OOB-confirmed test traces to a unique payload subdomain in `correlations.json`; no test shares a payload; `wc -l` of payload store ≥ test count
- [ ] **No-callback handling**: every unanswered test has a phase-4 ruling row (retry / egress-pinning / inconclusive), none silently dropped
- [ ] **Internal probing**: only GET-shaped fingerprint payloads from the reference table; ≤ 1 evidence line per confirmed service; zero authentication attempts, zero write verbs
- [ ] **Redaction**: no metadata content, internal credential, or token beyond the redacted evidence line in any output
- [ ] **Report**: per finding — candidate, in-band signal (if any), callback log line verbatim, internal reachability, remediation; citations (`HT-SSRF-SERVER-SIDE-REQUEST-FORGERY`, `PAT-SERVER-SIDE-REQUEST-FORGERY`, ≥ 1 `h1` precedent)

---

## Scripts and gates

Every file in `scripts/` is a **reference template**: copy it into the task OUTDIR, adapt (extra payload types for the target's stack, a private interactsh server if the operator runs one), note changes in `CHANGES.md`.

| Script | Needs | Tool availability in the platform image | Notes |
|---|---|---|---|
| `oob_correlate.py` | python3 (stdlib only) | ✅ shipped (python:3.12 base image) | Matches interactsh-client JSON-lines interaction logs back to per-test payload subdomains; schema-tolerant (any JSON object line is scanned for the test tokens); `--selftest` runs offline |

**OOB tooling**: `interactsh-client` is pinned in the Dockerfile and shipped — run `interactsh-client -sf session.json -ps -psf payloads.txt -o interactions.json -json -duc`. `-sf` keeps the same correlation domain across restarts (essential: a restarted client without the session file mints a new domain and every earlier payload goes deaf); `-ps -psf` writes the generated payload URLs so Phase 4 can enumerate them; `-o -json` is the interaction log `oob_correlate.py` parses. Default servers are ProjectDiscovery's public instances (`oast.pro,oast.live,...`); a self-hosted server (`-s`) is an operator decision, never a worker default.

**Prerequisites — tools NOT in the image (do not assume them):** no Burp Collaborator, no SSRFmap, no `ssrf-sheriff`, no DNS-rebinding toolkit. In-band probing is `curl` + diff; OOB is interactsh-client; correlation is the python script. Say so in the report if a task seems to need them.

**Gates**: Gate A — before Phase 3, confirm the policy allows OOB callbacks (payloads make the target contact a third-party OAST service; passive-only programs skip Phases 3–4 and report in-band evidence only, marked inconclusive). Gate B — before Phase 5, confirm the program's rules cover the target's internal infrastructure.

---

## Tooling and output constraints

| Constraint | Details |
|---|---|
| Output discipline | Everything lands in one OUTDIR (e.g. `recon_ssrf/`); never write into the skill's `scripts/` |
| Redaction | Internal output goes through the one-evidence-line rule; keys/tokens/IPs of internal hosts are hashed or trimmed before they enter chat or report |
| Verification | `wc -l` on `candidates.tsv`, `payloads.txt`, `interactions.json`; `jq length` on `correlations.json`; test count vs payload count must match |
| Rate | One payload per candidate per phase; wait ≥ 1 phase-poll interval (interactsh default 5 s) before judging a callback missing; no concurrency increases |
| Chat excerpts | Callback log lines verbatim (they are short); target response excerpts ≤ 20 lines; internal output ≤ 1 line, redacted |
| reference | Payload tables, metadata endpoints, internal fingerprints, false positives, flag reference live in [reference.md](reference.md) |

---

## Execution roadmap

```
Phase 0 SCOPE_URLS + internal-probing policy
  → Phase 1 candidates.tsv (api-recon/js-secrets material + manual review)
  → Phase 2 in-band probes → inband.tsv
  → Gate A → Phase 3 interactsh-client session + payload store
  → Phase 4 per-test payloads → oob_correlate.py → correlations.json
  → Gate B → Phase 5 internal fingerprints through the target (policy permitting)
  → Phase 6 evidence bundle + cited report
```

Check items off in order; **do not move to the next phase before the previous one completes**.

1. [ ] **Phase 0**: `SCOPE_URLS` set; internal-probing policy recorded → [Phase 0](#phase-0--scope-and-policy)
2. [ ] **Phase 1**: `candidates.tsv` assembled with per-candidate source → [Phase 1](#phase-1--candidate-discovery)
3. [ ] **Phase 2**: in-band probes; every candidate has a row → [Phase 2](#phase-2--in-band-probes)
4. [ ] **Gate A + Phase 3**: OOB session up; payload store captured → [Phase 3](#phase-3--oob-session)
5. [ ] **Phase 4**: one unique payload per test; `oob_correlate.py` verdicts; no-callback rulings → [Phase 4](#phase-4--oob-correlation)
6. [ ] **Gate B + Phase 5**: internal fingerprints (or policy-skip note) → [Phase 5](#phase-5--internal-service-probing-through-the-target)
7. [ ] **Phase 6**: evidence bundle + report with citations → [Phase 6](#phase-6--evidence-and-report)

---

## Phase 0 — Scope and policy

```bash
export SCOPE_URLS="https://app.example.com,https://api.example.com"   # verbatim from the task
mkdir -p recon_ssrf/oob
```

Record in the report: the program's stance on internal scanning (from its policy page or the task brief) and whether the agent runs behind the platform egress guard. Both decide later gates; guessing them at Gate B wastes a phase.

---

## Phase 1 — Candidate discovery

Collect handlers that take a URL-ish input and fetch it server-side:

| Candidate class | Typical parameters / surfaces | Where it surfaces |
|---|---|---|
| URL fetch parameters | `url=`, `fetch=`, `src=`, `target=`, `proxy=`, `redirect=`, `next=`, `image=` | api-recon `params_merged.json`, manual param review |
| Importers | "import from URL", avatar/logo by URL, feed/RSS import, "add link" previews | UI review, js-secrets `endpoints.txt` |
| Webhooks | webhook URL registration, outbound integration config, OAuth redirect validators | settings pages, api-recon endpoint list |
| Document / HTML generators | PDF or image export of a URL, HTML→PDF, "print page" features | product features, `?url=` on export endpoints |
| Headless fetchers | link checkers, OpenGraph preview builders, cache warmers | observed endpoints, error messages |
| Indirect | XML imports (XXE→SSRF), SAML metadata URL fields, CSV/API import by URL | api-recon transport notes |

Emit `candidates.tsv`: `url · param · class · source (recon file or "manual")`. A candidate with no source is not a candidate.

---

## Phase 2 — In-band probes

For each candidate, one GET (or the handler's natural verb) shaped per its class, and diff the response against the baseline:

```bash
curl -s -o /tmp/base -w '%{http_code} %{time_total}\n' "https://app.example.com/import?url=https://example.com/ok"
curl -s -o /tmp/probe -w '%{http_code} %{time_total}\n' "https://app.example.com/import?url=https://example.invalid/nope"
diff /tmp/base /tmp/probe | head -20
```

Signals worth a Phase 3 payload (record per candidate in `inband.tsv`):

| Signal | Reading | Confidence direction |
|---|---|---|
| Error names the fetched URL / resolver output ("could not resolve", upstream 4xx/5xx echoed) | handler really fetches | strong |
| Timing delta ≈ DNS/HTTP round-trip on valid vs `.invalid` targets | fetch attempted, result hidden | medium |
| Response embeds fetched content or its title/size | full-response SSRF (in-band) | strong, may not need OOB |
| Identical canned error for everything | blind | OOB decides (Phase 3) |

Blind is the common case — that is what the OOB phase is for. Full-response SSRF still gets an OOB payload: it corroborates and covers DNS-level-only fetches.

---

## Phase 3 — OOB session

Gate A: policy allows OOB callbacks. Start **one** session per engagement and leave it running for the whole phase:

```bash
cd recon_ssrf/oob
interactsh-client -sf session.json -ps -psf payloads.txt -o interactions.json -json -duc
```

| Output | Content | Used by |
|---|---|---|
| stdout | the correlation domain (`<id>.oast.pro`-style) — copy it into the report | payload construction |
| `payloads.txt` (`-psf`) | payload URLs the client minted (one per `-n` generation call) | Phase 4 test table |
| `interactions.json` (`-o -json`) | JSON-lines interaction log (DNS/HTTP/SMTP callbacks) | `oob_correlate.py` |
| `session.json` (`-sf`) | session key — same domain across restarts | correlation continuity |

Important DNS fact (see reference): **every** DNS query for any subdomain under the correlation domain is logged, including queries the target's own infrastructure makes incidentally. Attribution to a specific test therefore comes from the unique per-test subdomain, not from "a callback appeared".

---

## Phase 4 — OOB correlation

Build one payload per test. Embed the test id in a subdomain label so the callback names the test:

```bash
D=$(head -1 payloads.txt | awk -F'.' '{print $2"."$3"."$4}')   # correlation domain from the store
curl -s "https://app.example.com/import?url=https://t01-import-basic.${D}"
curl -s "https://app.example.com/import?url=https://t02-import-redirect.${D}"
```

Keep the mapping in `tests.tsv` (`test_id · payload · what it varies`) — `oob_correlate.py` consumes it:

```bash
python3 recon_ssrf/oob_correlate.py recon_ssrf/oob/interactions.json \
    recon_ssrf/oob/tests.tsv --out recon_ssrf/oob/correlations.json
jq length recon_ssrf/oob/correlations.json
```

Ruling table:

| Observation | Ruling |
|---|---|
| DNS callback for the exact test subdomain | handler resolved the attacker URL — blind SSRF confirmed (`CONFIRMED`) |
| HTTP callback (method/path echo the payload's URL shape) | full request executed — stronger than DNS-only; note scheme/redirects followed |
| DNS for the correlation domain but not the test subdomain | noise or wildcard resolution — `CHECK`, re-run the single test with a fresh id |
| No callback after two poll intervals, one retry also silent | `INCONCLUSIVE` — record likely cause (DNS pinning, egress allowlist, resolver cache) in the ruling column; not a clean negative |
| Callback arrives with long delay (> 1 min) | still valid; queueing/delayed job — note latency, do not discount |
| Callbacks for tests you never sent | another party's payloads on a shared correlation domain — the session file prevents this; if it happens anyway, rotate the domain and re-run affected tests |

---

## Phase 5 — Internal service probing through the target

Gate B: policy covers the target's internal infrastructure. **Every payload is delivered through the in-scope handler; the agent itself never connects to any internal or metadata address** (the platform egress guard refuses such direct requests, and that refusal stands — the guard governs the agent, not what the target fetches).

Probe order, one payload each, GET-shaped: reference payloads and the fingerprint table (metadata endpoints per cloud, internal service defaults) are in [reference.md](reference.md) § internal fingerprints. For each confirmed internal service record exactly one redacted evidence line, e.g. `t12-metadata: keys of AWS metadata 2009-04-04 response present (values redacted)` — never the values themselves.

What must stay out of this phase: authentication to a found service, POST/PUT/DELETE-shaped payloads, whole-range sweeping (`10.0.0.0/8` through the SSRF is a port scan with extra steps and is prohibited), and any attempt to demonstrate what an exposed service could be made to do. Impact language in the report cites precedent (`h1` ids) instead of a live demo.

---

## Phase 6 — Evidence and report

Per finding, the bundle is:

1. The candidate row (URL · param · class · source) and the exact request that carried the payload
2. The interaction log line(s) verbatim from `interactions.json` (they are one line each)
3. The `correlations.json` verdict with the test id mapping
4. Internal evidence line (≤ 1, redacted) if Phase 5 ran
5. Impact language with citations: `knowledge_lookup hacktricks HT-SSRF-SERVER-SIDE-REQUEST-FORGERY` (methodology + defense notes), `knowledge_lookup pat PAT-SERVER-SIDE-REQUEST-FORGERY` (technique summary), and one `h1` precedent per impact claim — e.g. `knowledge_lookup h1 H1-508459` (SSRF in webhooks → AWS keys), `H1-885975` (expense-report import SSRF), `H1-923132` (SSRF → AWS private keys), `H1-398799` (unauthenticated blind SSRF via OAuth flow)
6. Remediation: allowlist egress, resolve+pin IPs, block metadata from workloads, strip redirects on outbound fetches

Report header states: scope used, payload-domain and session handling, poll interval, whether Phase 5 ran (and the policy citation), tools unavailable (Burp Collaborator / SSRFmap absent — curl + interactsh-client + python used instead).

---

## General notes

- **DNS-only callbacks still count**: many vulnerable handlers fetch and discard the body. The DNS interaction proves the resolution happened from the target's egress; the report should say "DNS-confirmed" vs "HTTP-confirmed".
- **Metadata versions matter**: AWS IMDSv2 refuses plain GETs (token via PUT first) — a failed IMDSv1 read is not evidence of no-metadata SSRF; record the version behavior in the report note instead of escalating the payload to a PUT chain (that is out of this skill's GET-shaped boundary).
- **Noise budget**: one in-band pass + one OOB pass + one internal fingerprint pass. Re-runs happen only after a concrete change (new candidates, handler deployed).
- **Shared public OAST servers**: collisions are possible by design; the session file and unique subdomains are the two controls this skill mandates.

---

## Additional resources

- Payload tables, metadata endpoints, internal fingerprints, false-positive patterns, interactsh flag reference: **[reference.md](reference.md)**
- Deepest reference page: `knowledge_lookup hacktricks HT-SSRF-SERVER-SIDE-REQUEST-FORGERY`
- Technique summary: `knowledge_lookup pat PAT-SERVER-SIDE-REQUEST-FORGERY`
- Precedents: `knowledge_lookup h1 H1-508459` (webhook SSRF → AWS keys), `knowledge_lookup h1 H1-885975` (import SSRF, Lyft), `knowledge_lookup h1 H1-923132` (SSRF → AWS private keys), `knowledge_lookup h1 H1-398799` (blind SSRF, OAuth)
