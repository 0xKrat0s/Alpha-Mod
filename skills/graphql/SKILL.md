---
name: graphql
description: "Invoke this skill when a hunt task targets a GraphQL API: discovering graphql endpoints (paths, alt content-types), fingerprinting the engine, introspection enabled/blocked checks, batching/alias abuse, subscription endpoints, or injection via variables. Read-only probing and evidence collection; it flags the abuse surface and never mass-enumerates or runs destructive mutations."
---

# GraphQL (endpoint discovery, fingerprinting, abuse-surface confirmation)

Under an **authorized** engagement, find the target's GraphQL endpoints, fingerprint the engine, decide whether introspection is open/blocked/closed (and which workaround works), confirm batching/alias acceptance (the brute-force and BOLA-amplification surface), check subscription transports, and probe the variable-injection surface benignly — packaging each verdict with the response evidence. This skill ends at *confirmed, evidenced abuse surface*; large-scale enumeration (field-by-field data dumping) and actual cross-role replay are out of bounds here (the authz-matrix skill owns role replay).

---

## Boundaries and prohibitions (agents must read · violation means going out of bounds)

This skill **only probes for the GraphQL attack surface**; it is not the data-exfiltration or exploitation phase.

### Task boundaries

| Scope | Allowed | Prohibited |
|---|---|---|
| **Discovery** | POST probes (`application/json`, `application/graphql`), GET `?query=` probes, candidate-path walks on in-scope origins | Full-path dir-busting with `ffuf` against unrelated paths; probing out-of-scope origins; scanning ports the task did not list |
| **Probing** | Tiny `__typename`/`__schema` queries, introspection variants, 2-element array-batching check, 10-alias acceptance check, WebSocket upgrade handshakes | Alias floods (100+ aliases), deep object enumeration, dumping `__schema` field-by-field into the conversation, brute-forcing object IDs through aliases |
| **Mutations** | Observing that a mutation exists (schema/suggestion evidence); read-only `__typename` checks | Running destructive or state-changing mutations "to prove" the surface; no-op writes without an explicit program OK |
| **Injection** | Benign variable probes (`true`/`false` conditions, no payload chains) to confirm injection interpretation | `sqlmap`-style automated injection without the Phase 5 gate; payload chains, time-based blasting, stacking |
| **Subscriptions** | WebSocket upgrade handshake (`graphql-transport-ws`, `graphql-ws`) | Holding long-lived sockets open, subscribing to live event streams to watch other users' data |

### Scope verification FIRST — before every phase, every time

1. Establish the authorized origins from the task assets and set `SCOPE_ORIGINS` (comma-separated, e.g. `https://api.example.com`). **If the task does not state the scope, stop and ask the operator.**
2. GraphQL endpoints often live on a different origin than the web app (`api.example.com/graphql`, `gateway.example.com/api/graphql`). An origin is in scope only if the task lists it (or an in-scope page demonstrably calls it — record the referencing page in that case).
3. `SCOPE_ORIGINS` is enforced by `graphql_probe.py` (exit 4 unset / exit 3 out-of-scope). An aborted run is a stop-and-think signal, not an error to work around.

### Hard process prohibitions

| Prohibited | Do this instead |
|---|---|
| Dumping the full introspection schema into the report or chat | Save the schema query's raw response to OUTDIR; quote only the verdict + evidence line (≤ 20 lines) |
| Treating "no endpoint at `/graphql`" as "no GraphQL" | The probe walks 14 candidate paths plus alt content-types; record negative rows in `endpoints.tsv` and note which paths were NOT tried if any were skipped |
| Blind alias/batching floods to "measure" rate limits | The acceptance check is 2-array + 10-alias, once; rate-limit *measurements* belong to a dedicated rate-limiting test citing `WSTG-APIT-06`, not to this skill |
| Claiming "introspection blocked" from one error string | The probe tries GET-method, `__type`, unicode-escape, form-encoded, and field-suggestion workarounds; a blocked verdict cites which ones failed |
| Using field suggestions to reconstruct the schema "because it's easy" | Record that suggestions leak the schema shape (evidence line), describe the impact — do not enumerate every field |
| Reporting BOLA through GraphQL aliases after testing with only one role | Alias-BOLA needs two accounts; hand the confirmed surface to the **authz-matrix** skill for the role replay |
| Raising pacing/thread defaults to "go faster" | Sequential probes, 0.3 s pacing baked in; GraphQL endpoints sit on the origin's API tier |
| Running mutations found via introspection "to check auth" | Surface detection only; cross-role mutation testing is the authz-matrix skill's job |

**In one sentence**: find the endpoint, fingerprint the engine, decide introspection, confirm batching/subscriptions benignly, cite the evidence — and **never enumerate data or run mutations**.

---

## Phase ordering (each phase consumes the previous phase's output)

| Phase | Goal | Tool / script | Gate to proceed |
|---|---|---|---|
| **0. Scope + surface inventory** | `SCOPE_ORIGINS` set; candidate paths from recon/js bundles | task assets, api-recon `harvest_static.py`, js-secrets `endpoints.txt` | Scope in writing; candidate list exists |
| **1. Endpoint discovery** | Confirm which candidate URLs speak GraphQL | `scripts/graphql_probe.py` (+ `httpx`, `nuclei graphql-detect` corroboration) | `endpoints.tsv` with ≥ 1 GQL row, or a documented negative |
| **2. Fingerprinting** | Engine + error-wording evidence | same script (`fingerprint()` inline; graphw00f NOT in the image) | `graphql_probe.json` per-endpoint engine verdict |
| **3. Introspection decision** | OPEN / BLOCKED / CLOSED + working workaround | same script (`introspection_verdict()`) | Verdict with evidence line per endpoint |
| **4. Abuse surface** | Array/alias batching acceptance; subscription transports | same script (`batching_check()`, `subscription_check()`) | Acceptance flags + ws handshake evidence |
| **5. Injection surface + report** | Benign variable probes; cited report | manual probes, `sqlmap` **only behind Gate B** | Report with `knowledge_lookup` citations |

Recon outputs feed Phase 0 directly (api-recon's harvested `/graphql` strings, js-secrets' `endpoints.txt`) — do not re-crawl.

---

## Definition of done

- [ ] **Scope**: `SCOPE_ORIGINS` set from task assets; every probed URL's origin recorded in `endpoints.tsv`
- [ ] **Discovery**: every candidate path probed with `application/json` POST; hints re-probed with `application/graphql` and GET; rows verified with `wc -l endpoints.tsv`
- [ ] **Fingerprint**: every confirmed endpoint has an engine verdict (or `unknown` with the error-wording evidence saved) in `graphql_probe.json`
- [ ] **Introspection**: every confirmed endpoint has OPEN / BLOCKED / CLOSED; BLOCKED names the workaround that worked or says all 5 failed; evidence lines quoted
- [ ] **Batching**: array and alias acceptance flags recorded per endpoint; an `accepted` flag cites the exact response evidence
- [ ] **Subscriptions**: both subprotocols handshake-probed or the report says why not (no ws endpoint / program bans ws)
- [ ] **No enumeration**: zero field-dumps, zero object-ID brute-force, zero destructive mutations; the probe ran once per endpoint
- [ ] **Report**: verdicts cite `knowledge_lookup` ids (`HT-GRAPHQL`, `WSTG-APIT-99`, plus a precedent per impact claim), request/response pairs quoted verbatim (≤ 20 lines), tools unavailable (`graphw00f`, `inql`, `clairvoyance` — inline probes used instead) noted in the header

---

## Scripts and gates

Every file in `scripts/` is a **reference template**: copy it into the task OUTDIR, extend `CANDIDATE_PATHS` / `ENGINE_SIGNATURES` / `INTROSPECTION_WORKAROUNDS` for the target's stack, note changes in `CHANGES.md`.

| Script | Needs | Tool availability in the platform image | Notes |
|---|---|---|---|
| `graphql_probe.py` | python3 (stdlib only) | ✅ shipped (python:3.12 base image) | Endpoint + introspection + batching + ws probe with scope gate (exit 3/4) and evidence capture; `--selftest` runs offline |

**Corroborating tooling**: `nuclei` is pinned and ships with the baked template set (`NUCLEI_TEMPLATES_DIR=/opt/nuclei-templates`, v10.5.1): `nuclei -l endpoints.txt -t http/misconfiguration/graphql/ -silent` (introspection/playground/aliasing/array-batching/field-suggestion templates) and `-t http/technologies/graphql-detect.yaml` (detection corroboration). `httpx -l candidate_urls.txt -json` can pre-screen live candidates cheaply. `katana` finds GraphQL endpoints referenced from JS (`-f graphql`).

**Prerequisites — tools NOT in the image (do not assume them):** there is no `graphw00f`, no `inql`, no `clairvoyance`, no `graphql-cop`, no Altair/Burp GraphQL plugins. The inline fingerprint table replaces graphw00f's engine matrix; schema reconstruction when introspection is closed stays manual (field suggestions only — no wordlist brute-force). If a task seems to need them, solve it with the probe script and say so in the report.

**Gates**: Gate A — before Phase 1, confirm every candidate origin is in `SCOPE_ORIGINS` (the script enforces it, but you keep it true). Gate B — before any `sqlmap` run against a GraphQL endpoint (Phase 5): the injection surface must already be evidenced by a benign probe, the program must allow automated injection testing, and the run must be single-threaded with `--risk=1 --level=2` caps; without all three, report the surface manually and stop.

---

## Tooling and output constraints

| Constraint | Details |
|---|---|
| Output discipline | One OUTDIR (e.g. `recon_graphql/`); never write into the skill's `scripts/` |
| Evidence sizes | Raw probe responses stay in `graphql_probe.json`; ≤ 20 lines per endpoint quoted in the conversation |
| Verification | `wc -l` / `jq length` on outputs; cross-check confirmed-endpoint count vs `endpoints.tsv` GQL rows |
| Pacing | Sequential probes, 0.3 s sleep in-script; never raise it to "go faster" |
| Schemes | Probe `https` first; fall back to `http` only when the task lists a plain-HTTP API origin |
| reference | Engine fingerprint table, introspection workaround table, batching abuse patterns: [reference.md](reference.md); the authoritative technique page is the knowledge pack, not this skill |

---

## Execution roadmap

```
Phase 0 SCOPE_ORIGINS + candidate paths (recon/js-secrets outputs)
  → Gate A → Phase 1 graphql_probe.py discovery → endpoints.tsv
  → Phase 2 fingerprint → Phase 3 introspection verdict
  → Phase 4 batching + subscriptions → Gate B → Phase 5 injection surface + cited report
```

1. [ ] **Phase 0**: `SCOPE_ORIGINS` set; candidate paths merged from recon outputs → [Phase 0](#phase-0--scope-and-candidate-list)
2. [ ] **Gate A + Phase 1**: copy `graphql_probe.py` → run → verify `endpoints.tsv` rows → [Phase 1](#phase-1--endpoint-discovery)
3. [ ] **Phase 2**: read engine verdicts; check the engine-specific notes in [reference.md](reference.md) → [Phase 2](#phase-2--fingerprinting)
4. [ ] **Phase 3**: introspection verdict + workaround; evidence quoted → [Phase 3](#phase-3--introspection-decision)
5. [ ] **Phase 4**: batching + subscription flags; BOLA amplification handed to authz-matrix → [Phase 4](#phase-4--batching-and-subscriptions)
6. [ ] **Gate B**: injection gate confirmed (or Phase 5 reported manually)
7. [ ] **Phase 5**: benign variable probes + cited report → [Phase 5](#phase-5--injection-surface-and-report)

---

## Phase 0 — Scope and candidate list

```bash
export SCOPE_ORIGINS="https://api.example.com,https://app.example.com"   # verbatim from the task
grep -iE "graphql|gql" recon/api_static.txt recon_jssecrets/endpoints.txt > recon_graphql/candidates.txt
```

Merge: the probe's built-in 14 candidate paths, JS-extracted endpoint strings (api-recon/js-secrets outputs), and any `graphiql`/`altair`/`playground` references. If the JS bundle shows a *different* GraphQL path prefix (e.g. `/api/2024-01/graphql` — Shopify-style dated paths), add it to the OUTDIR copy's `CANDIDATE_PATHS` and note it in `CHANGES.md`.

---

## Phase 1 — Endpoint discovery

```bash
SCOPE_ORIGINS="$SCOPE_ORIGINS" python3 recon_graphql/graphql_probe.py \
    https://api.example.com recon_graphql
wc -l recon_graphql/endpoints.tsv
```

Read `endpoints.tsv` as a decision table:

| Row shape | Interpretation | Next |
|---|---|---|
| `GQL` with `200` + `__typename` | confirmed endpoint | Phases 2–4 |
| `GQL` via `application/graphql` or `get-method` | confirmed, non-standard transport | same + note the quirk (some WAFs only filter the JSON path) |
| `hint` (graphql signature, no clean confirm) | endpoint behind auth/CSRF/operation-name checks | inspect the saved response; retry with task credentials if the task provides them, else report as suspected |
| `-` with 404/405 | not a GraphQL endpoint | keep the row (negative evidence) |
| `no-response` | origin did not answer | record; do not retry in a loop |

Corroborate confirmed endpoints once with nuclei: `nuclei -l <(awk -F'\t' '$3=="GQL"{print $1}' recon_graphql/endpoints.tsv) -t http/misconfiguration/graphql/ -silent -o recon_graphql/nuclei_graphql.txt`. nuclei hits are **corroboration**, not the verdict — the probe's saved responses are the evidence.

---

## Phase 2 — Fingerprinting

The engine verdict comes from error-wording signatures over three tiny probes (valid, syntax error, unknown field). Why it matters: the engine decides which introspection blockings, batching limits, and error-leak behaviors to expect.

| Verdict | Report use |
|---|---|
| `hasura` | root-type wording leaks schema info; permission errors name roles — check role wording for authz hints (`WSTG-APIT-04`) |
| `graphql-java` | verbose validation errors; often distinguishes "field undefined" vs "not authorized" — an authz oracle |
| `apollo-server` | `extensions.code` machine-readable errors; check for `introspection` codes on the blocked verdict |
| `graphql-js-family` | most common (express-graphql, apollo, yoga); error wording differences downstream |
| `unknown` | evidence still saved — extend the OUTDIR copy's `ENGINE_SIGNATURES` with the observed wording, note in `CHANGES.md`, cite `HT-GRAPHQL` |

---

## Phase 3 — Introspection decision

| Verdict | Evidence | Report |
|---|---|---|
| `OPEN` | `200` + `"__schema"` data | confirm the schema exposes sensitive operations; note which (queries/mutations/subscriptions lists stay in OUTDIR) |
| `BLOCKED` + workaround | `200` via `get-method` / `__type-single` / `unicode-escape` / `form-encoded` | **this is a finding**: the block is bypassable — quote the working request/response pair; cite `HT-GRAPHQL` |
| `BLOCKED` + `field-suggestion` | `Did you mean` in error | schema shape leaks via suggestions; describe impact, do not enumerate |
| `CLOSED` | block error + all 5 workarounds failed | properly hardened; positive note in the report |
| `UNKNOWN` | no block signature matched | read the raw evidence manually; never guess |

---

## Phase 4 — Batching and subscriptions

| Flag | Meaning | Report angle |
|---|---|---|
| `array_batching: accepted` | server runs `[query, query]` batches | brute-force/BOLA amplification: N attempts per request evades per-request rate limits — cite `WSTG-APIT-06` |
| `alias_batching: accepted` | server runs `{a0:x a1:x …}` aliases | the classic alias-amplification (same intent as the nuclei `graphql-alias-batching` template) — cite `HT-GRAPHQL` |
| both `false` | server rejects batches/aliases (4xx or partial errors) | note the defense as a positive |
| `subscriptions` ws `accepted` | 101 on `graphql-transport-ws` or `graphql-ws` | live-stream surface; note that unauthenticated ws endpoints are a common takeover/leak vector — do **not** subscribe |

When alias batching is accepted and the task has ≥ 2 roles, the amplification test belongs to the **authz-matrix** skill (its Phase on GraphQL aliases); hand over the endpoint + evidence, do not test it solo here.

---

## Phase 5 — Injection surface and report

**Gate B** first. Without the gate, this phase is manual benign probes only:

- variables carrying a boolean/string where a filter is expected (`{"userId":"1 OR 1=1"}`-style single benign probes, response diffed, nothing automated)
- query-string query parameters if the engine accepts GET (inject into the `?query=` argument)
- **never** chain payloads or run time-based probes

Report structure per finding:

1. Evidence: verbatim request (method, path, content-type, body ≤ 20 lines) + verbatim response excerpt
2. Verdict: confirmed endpoint / introspection state / batching / subscription, one line each with the probe evidence
3. Impact: concrete abuse sentence citing the pack (`knowledge_lookup hacktricks HT-GRAPHQL` for method, `wstg WSTG-APIT-99` for the test definition, `WSTG-APIT-02` for object-level authz, `WSTG-APIT-06` for rate-limit evasion) and one precedent: `knowledge_lookup h1 H1-489146` (GraphQL data disclosure), `H1-707433` (payment transactions via GraphQL query), `H1-792927` (PII via GraphQL type), `H1-435066` (SQLi through a GraphQL parameter)
4. Remediation: disable introspection server-side *and* at any proxy layer, cap batch/alias complexity, authenticate ws upgrades

Header states: scope used, candidate-path source, engines identified, tools unavailable (`graphw00f`/`inql`/`clairvoyance` absent — inline probe table used), whether Gate B ran.

---

## General notes

- **One pass per endpoint**: the probe sends ~10 small requests per confirmed endpoint. Rerun only after a concrete change (new deploy, new endpoint found), not to "double-check".
- **GraphQL BOLA ≠ different tooling**: object-level authz in GraphQL looks like REST BOLA with aliases; the *detection* (alias acceptance) is this skill's, the *proof* (two roles, diffed responses) is authz-matrix's.
- **Subscriptions are persistent**: an open ws endpoint can push other users' events to a subscribed client. Prove with the handshake only; watching streams is out of bounds.
- **Engine errors are an oracle**: "field undefined" vs "field not authorized" wording differences let attackers map the schema without introspection — worth reporting even when introspection is closed.
- **Field suggestions**: `Did you mean` is the most common introspection-*equivalent* leak; servers disable `__schema` but leave `suggestionLeak` on. One probe, one evidence line, no enumeration.

---

## Additional resources

- Engine fingerprint table, introspection workaround recipes, batching abuse patterns, error-oracle notes: **[reference.md](reference.md)**
- Technique depth: `knowledge_lookup hacktricks HT-GRAPHQL` (full technique page), `knowledge_lookup hacktricks HT-WEB-API-PENTESTING` (API-wide context)
- Test definition: `knowledge_lookup wstg WSTG-APIT-99` (GraphQL) · related: `WSTG-APIT-02` (BOLA), `WSTG-APIT-04` (BFLA), `WSTG-APIT-06` (rate limiting)
- Precedents: `knowledge_lookup h1 H1-489146`, `knowledge_lookup h1 H1-707433`, `knowledge_lookup h1 H1-792927`, `knowledge_lookup h1 H1-435066`
- Endpoint strings from JS: the **js-secrets** skill (`endpoints.txt`) · API surface inventory: the **api-recon** skill · cross-role replay of a confirmed GraphQL authz surface: the **authz-matrix** skill
