---
name: authz-matrix
description: "Invoke this skill when a hunt task asks for multi-role authorization testing: building a role matrix from the task's test accounts, replaying key requests per role through the traffic recorder, diffing responses to find IDOR/BOLA, privilege escalation or broken access control, and packaging request/response evidence pairs. Offline differ; it never brute-forces or destroys cross-role data."
---

# Authz Matrix (multi-role authorization testing with recorded-traffic diffing)

Under an **authorized** engagement, take the task's credential set (one account per role), define the role × object/function matrix, replay the target's key requests under every role's session, diff the recorded responses (status, fields, sensitive data) with an offline differ, classify what comes back (IDOR/BOLA, BFLA/privilege escalation, excessive data exposure, consistent), and package each finding as request/response pairs bound to real recorded traffic — without destructive cross-role writes and without ID brute-forcing. This skill ends at *classified, evidence-bound findings*; exploitation beyond confirmation stays out of bounds.

**Platform facts this skill relies on** (verified on the current build):

- Task credentials come from `list_task_credentials` (user-declared accounts appear in the graph overview; an entry with an **empty password** is an instruction: register an account on that domain and record it with `save_task_credential`). Accounts you register yourself MUST be recorded via `save_task_credential` or they are lost on context rollover.
- Session *attachment* per role is done the plain way: one login per role, one cookie jar / token per role. There is **no** access-session tooling on the current build (the `apply_access` / `list_access` pair exists only on the unreleased `opt/postex-p1` branch — do not assume it).
- The recording proxy captures every HTTP exchange; `traffic_search` (host required; returns an id/method/url/status/resp_len index), `traffic_get` (raw request/response by id; shows a `REWRITTEN` line when proxy rewrite rules altered the exchange), `traffic_messages` (WebSocket/SSE frames) read that back. Verify real ids with `traffic_search`/`traffic_get` before binding.
- Evidence binding: `report_finding` accepts `traffic_refs`: `[{"traffic_id": "<real id>", "role": "baseline|proof|verification|supporting", "note": "..."}]`. IDs must exist with complete bodies; any single failed ref rolls back the whole report — verify first, never guess ids, and never re-probe just to obtain a capture.

---

## Boundaries and prohibitions (agents must read · violation means going out of bounds)

This skill **diffs recorded traffic and reports authorization verdicts**; it is not the data-exfiltration or account-takeover phase.

### Task boundaries

| Scope | Allowed | Prohibited |
|---|---|---|
| **Credentials** | Task-provided accounts via `list_task_credentials`; registering the stated number of role accounts | Guessing credentials, credential stuffing, registering more accounts than the matrix needs, touching accounts the task did not provide |
| **Replay** | Re-issuing key requests with each role's own session against ids owned by *task accounts* | Replaying against other users' real data beyond the task accounts; ID brute-force; automated scanners replaying the whole surface |
| **Writes** | Read-only requests by default; benign no-op writes (same-value update) only when a write authz check must be proven and the program allows it | Cross-role destructive writes (delete, password/email change, role grant, transfer); anything irreversible |
| **Evidence** | `traffic_search`/`traffic_get` reads, offline `authz_diff.py`, `report_finding` with verified `traffic_refs` | Inventing/dummy traffic ids, binding unverified captures, pasting other users' full PII into the report |
| **Rate** | One replay per case per role | Parallel replay floods, alias-batching amplification against live endpoints without the graphql skill's acceptance evidence |

### Scope verification FIRST — before every phase, every time

1. Establish the authorized origins and set `SCOPE_ORIGINS` (comma-separated). **If the task does not state the scope, stop and ask the operator.**
2. Confirm the credential set: `list_task_credentials` must return one account per role you plan to test. If a needed role is missing, note it and either register it (only if the task permits registration) or drop the role and say so — never invent credentials.
3. Objects you probe belong to **your task accounts only**. Findings generalize; the evidence must not expose real third-party users' data.

### Hard process prohibitions

| Prohibited | Do this instead |
|---|---|
| Declaring BOLA from a single status code | The differ requires body-level evidence: owner's fields/sensitive values returned to a non-owner; status-only hits are `UNVERIFIED` until corroborated |
| Treating a 404 as consistent (or as broken) | `UNVERIFIED` by default: run the nonexistent-id probe (same 404 shape = probably hiding done right; different shape = escalate) |
| Keeping role sessions entangled (cookies shared between roles) | One cookie jar per role, replay labeled role + case; an entangled session voids the whole matrix — rerun |
| Reporting a finding whose traffic ids were never verified with `traffic_search`/`traffic_get` | Verify ids first; `report_finding` rolls back on any bad ref |
| Diffing by hand across dozens of responses in-context | Save exchanges to the pairs JSON and run `authz_diff.py`; read only its verdict table |
| Locking out the task's own accounts (failed logins, rate walls) | Reuse saved sessions; re-login only when a session genuinely expired |
| Testing roles the task did not authorize (e.g. `admin` via guessable paths) | The matrix covers the provided roles; untested tiers are named in the report as not-tested |
| Running graphql alias floods to amplify the probe | Confirmed alias batching (graphql skill) can *double request throughput* only within the task's own rate envelope; document instead of blasting |

**In one sentence**: one session per role, replay the key requests, diff the recordings offline, verify the ids, bind baseline + proof pairs — and **never write destructively across roles**.

---

## Phase ordering (each phase consumes the previous phase's output)

| Phase | Goal | Tool / script | Gate to proceed |
|---|---|---|---|
| **0. Scope + role matrix** | `SCOPE_ORIGINS`; roles × key-requests grid drafted | task assets, `list_findings`, prior recon (`record_fact` notes) | Matrix written: role, object ids owned, requests to test |
| **1. Credential inventory** | One session per role, recorded | `list_task_credentials`, `save_task_credential` | Every matrix role has a session + credential entry |
| **2. Owner baseline capture** | Owner-role request + response per case, traffic ids recorded | curl/browser through the recording proxy, `traffic_search`/`traffic_get` | Baseline exchange per case with a verified traffic id |
| **3. Cross-role replay** | Same request under every other role's session | same + pairs JSON assembled | exchanges JSON: every case × role row present |
| **4. Diff + classify** | Verdicts per case × role | `scripts/authz_diff.py` | `authz_matrix.tsv` complete; `UNVERIFIED` cells resolved or annotated |
| **5. Evidence + report** | Findings bound to real traffic pairs | `report_finding` with `traffic_refs` | Every finding cites baseline (owner) + proof (cross-role) pairs |

---

## Definition of done

- [ ] **Matrix**: role × case grid written before replay; every case names its owner role and the object id *owned by a task account*
- [ ] **Credentials**: `list_task_credentials` read first; every account used (or registered) has a `save_task_credential` entry with its role noted
- [ ] **Sessions**: one session per role, kept separate; session labels (`role_session`) recorded per exchange
- [ ] **Coverage**: every matrix cell has a recorded exchange in the pairs JSON (verify: row count in `authz_matrix.tsv` == cases × roles + header)
- [ ] **Classification**: every cell has a verdict; `UNVERIFIED` cells carry the reason and (for 404s) the nonexistent-id probe result
- [ ] **Evidence**: every finding names a baseline ref (owner session) and a proof ref (cross-role session), both ids verified via `traffic_search`/`traffic_get` before `report_finding`
- [ ] **No destructive writes**: zero state-changing cross-role requests, or each one explicitly justified in the report as a same-value no-op the program allows
- [ ] **Report**: classification refs cited per finding (`WSTG-APIT-02`, `WSTG-APIT-04`, `WSTG-ATHZ-03`, `WSTG-ATHZ-04`), one precedent per impact claim (`H1-415081`, `H1-751577`, `H1-915114`, `H1-723118`), not-tested tiers named

---

## Scripts and gates

Every file in `scripts/` is a **reference template**: copy it into the task OUTDIR, tune `SENSITIVE_DEFAULTS` and the admin-path hints for the target, note changes in `CHANGES.md`.

| Script | Needs | Tool availability in the platform image | Notes |
|---|---|---|---|
| `authz_diff.py` | python3 (stdlib only) | ✅ shipped (python:3.12 base image) | Offline request-pair differ: status + field-level body diff, sensitive-field check, verdict classification, evidence.md rendering; `--selftest` runs offline |

**Platform agent tools used** (present in hunt tasks — not bash binaries): `list_task_credentials`, `save_task_credential`, `traffic_search`, `traffic_get`, `traffic_messages`, `report_finding` (with `traffic_refs`), `bind_finding_traffic` (late binding), `get_finding_traffic` (read-back), `record_fact`, `knowledge_lookup`.

**Prerequisites — tools NOT in the image (do not assume them):** no `apply_access`/`list_access` (unreleased `opt/postex-p1`), no Burp Autorize/Authz plugins, no dedicated authz scanners. The differ replaces Autorize-style automation: capture the pairs, diff offline. If the operator's build grows access-session tools, re-evaluate this section before use.

**Gates**: Gate A — before Phase 3, confirm every case's object id belongs to a task account (not a discovered third-party id) and every write-shaped request was dropped from the replay list unless the no-op rule applies. Gate B — before binding: every `traffic_id` in the refs verified with `traffic_search`/`traffic_get`, roles set (`baseline` for owner session, `proof` for cross-role), notes phrased.

---

## Tooling and output constraints

| Constraint | Details |
|---|---|
| Output discipline | One OUTDIR (e.g. `recon_authz/`): pairs JSON, `authz_matrix.tsv`, `authz_diff.json`, `evidence.md` |
| Verification | `wc -l authz_matrix.tsv` vs cases × roles; `jq length` on verdicts; every finding re-checked in `traffic_get` output |
| In-context volume | Read the differ's verdict table, not raw bodies; quote ≤ 20 lines per finding |
| Rate | One replay per case per role; no concurrency; re-login only on real session expiry |
| PII discipline | Other-task-user data is quoted only as field names + masked values; full values stay in the OUTDIR evidence file |
| reference | Classification rubric, replay templates, UNVERIFIED-resolution recipes: [reference.md](reference.md); authoritative technique pages are the knowledge pack |

---

## Execution roadmap

```
Phase 0 SCOPE_ORIGINS + role matrix (roles, owned ids, key requests)
  → Phase 1 list_task_credentials → sessions per role (save_task_credential)
  → Phase 2 owner baseline per case → verified traffic ids
  → Gate A → Phase 3 cross-role replay → pairs.json
  → Phase 4 authz_diff.py → authz_matrix.tsv (+ UNVERIFIED resolution)
  → Gate B → Phase 5 report_finding with traffic_refs (baseline + proof)
```

1. [ ] **Phase 0**: matrix drafted (roles × cases) → [Phase 0](#phase-0--scope-and-the-role-matrix)
2. [ ] **Phase 1**: sessions live; credentials recorded → [Phase 1](#phase-1--credential-inventory-and-sessions)
3. [ ] **Phase 2**: baselines captured with ids → [Phase 2](#phase-2--owner-baseline-capture)
4. [ ] **Gate A + Phase 3**: replay complete → pairs.json → [Phase 3](#phase-3--cross-role-replay)
5. [ ] **Phase 4**: differ run; UNVERIFIED resolved → [Phase 4](#phase-4--diff-and-classify)
6. [ ] **Gate B + Phase 5**: findings reported and bound → [Phase 5](#phase-5--evidence-and-report)

---

## Phase 0 — Scope and the role matrix

Write the matrix before touching the network:

| Column | Example |
|---|---|
| Role | `admin`, `editor`, `viewer` — from the task's account list |
| Case | `order-9001 (owned by editor)` — one object or function per row |
| Request | `GET /api/orders/9001` — method + path + needed body |
| Expectation | viewer denied (403/404); editor allowed (owner) |

Key-request selection: the object-reads the UI does (orders, profiles, documents), one object-write you may need to *prove* a check on (kept for Gate A review), one function-tier request per privilege boundary (user management, exports, settings). 5–15 cases is a working matrix; more usually means you are enumerating, not testing.

---

## Phase 1 — Credential inventory and sessions

`list_task_credentials` → one login per role (curl with a cookie jar per role, or the browser profile the task provides) → save the session artifact path next to the role name. Empty-password entries mean *register and record*: register via the target's own signup with a strong unique password, then `save_task_credential` immediately (domain, username, password, note = role name + registration flow). A dead account (expired, locked) is recorded in the matrix as `role unavailable` — never re-rolled with guessed data.

---

## Phase 2 — Owner baseline capture

For each case, the owner role issues its request **through the recording proxy**. Then `traffic_search` (host is required) + `traffic_get` verify the capture exists with a complete body and give you the `traffic_id` — that id is the future `baseline` ref. Record: method, url, status, role_session, traffic_id in the pairs JSON. If a capture is missing (proxy bypassed, body truncated), re-issue the request once properly — do not proceed on an id-less baseline.

---

## Phase 3 — Cross-role replay

Same request, different session: re-issue each case under every non-owner role's session. Label every exchange `role` + `case` (+ `role_session`). Rules of engagement: GETs first; one replay per cell; stop and re-read the matrix if a non-owner role starts receiving 200s with other users' *real* (non-task) ids in bodies — that is a finding about scoping, capture it and keep the volume minimal.

Pairs JSON shape (consumed by `authz_diff.py`):

```json
{"roles": [{"name": "viewer"}, {"name": "editor"}],
 "exchanges": [
   {"role": "editor", "owner": true, "case": "order-9001", "method": "GET",
    "url": "https://app.example.com/api/orders/9001", "status": 200,
    "resp_body": "{\"id\":9001,\"email\":\"editor@example.com\"}",
    "role_session": "editor-jar.txt", "traffic_id": "<verified id>"},
   {"role": "viewer", "case": "order-9001", "method": "GET",
    "url": "https://app.example.com/api/orders/9001", "status": 200,
    "resp_body": "{\"id\":9001,\"email\":\"editor@example.com\"}",
    "role_session": "viewer-jar.txt", "traffic_id": "<verified id>"}]}
```

Save the raw `traffic_get` output for each replay into the OUTDIR as well — the differ reads the JSON you assemble, the report quotes the raw captures.

---

## Phase 4 — Diff and classify

```bash
python3 recon_authz/authz_diff.py recon_authz/pairs.json recon_authz
wc -l recon_authz/authz_matrix.tsv
```

| Verdict | Meaning | Cite |
|---|---|---|
| `BOLA_IDOR` | non-owner 2xx with the owner's data (incl. sensitive fields) | `WSTG-APIT-02`, `WSTG-ATHZ-04`, `HT-IDOR` |
| `PRIVILEGE_ESCALATION` | lower role 2xx on an admin-tier function/path | `WSTG-ATHZ-03`, `WSTG-APIT-04`, `WSTG-ATHZ-02` |
| `EXCESSIVE_DATA_EXPOSURE` | non-owner 2xx, partial owner fields, no sensitive overlap | `WSTG-APIT-03` |
| `CONSISTENT` | denied (401/403) or no owner data returned | — (positive control) |
| `UNVERIFIED` | 404-on-both, empty bodies, no baseline | resolve below |

**UNVERIFIED resolution**: a 404 given to the non-owner is a verdict only after the nonexistent-id probe — request a made-up id (`order-000000`) under both roles: identical 404 shape = consistent hiding (record as CONSISTENT with the probe evidence); different shape (403 vs 404, timing, body) = the id is being validated, escalate and re-classify. Empty 2xx bodies: compare against the owner's empty state before concluding.

---

## Phase 5 — Evidence and report

**Gate B**, then per finding: `report_finding` with the details and

```json
{"traffic_refs": [
  {"traffic_id": "<owner session capture>",  "role": "baseline", "note": "editor reads own order"},
  {"traffic_id": "<viewer session capture>", "role": "proof",    "note": "viewer reads editor's order"}]}
```

Classification rubric and the full recipe tables: [reference.md](reference.md). Report per finding: verdict + refs cited (`knowledge_lookup hacktricks HT-IDOR`, `wstg WSTG-APIT-02` / `WSTG-APIT-04` / `WSTG-ATHZ-03`), one precedent (`knowledge_lookup h1 H1-415081` IDOR to add users, `H1-751577` IDOR to any user's payments, `H1-915114` IDOR to account takeover, `H1-723118` API endpoint leaking user data), remediation (object ownership check server-side, deny-by-default, no id-based access decisions).

Header states: scope used, roles tested and their sources, roles/tiers not tested, destructive writes skipped, counts (`findings / consistent / unverified`), tooling notes (differ offline; no Autorize-class tools in image).

---

## General notes

- **Status codes lie; bodies don't**: many APIs return 200 with an empty/error body instead of 403. The differ keys on body content — a 200-empty against an owner-200-full is CONSISTENT (no data crossed), a 200-full is a finding.
- **Consistent denials are part of the report**: they prove the matrix and give the remediation section its "keep this" positives.
- **GraphQL surfaces**: alias/array batching accepted on the endpoint (graphql skill Phase 4) means one request could carry the whole cross-role sweep — but the *matrix* verdicts still come from individually recorded, individually bound exchanges.
- **Role-session hygiene beats tooling**: most false matrices come from one session leaking into another role's replay (shared cookie jar, cached token). The `role_session` label on every exchange exists so the differ output can prove hygiene.
- **One replay pass**: rerun only after a concrete change (new build, new case) — not to "double-check" a verdict.

---

## Additional resources

- Classification rubric, replay templates, UNVERIFIED-resolution recipes, evidence.md format: **[reference.md](reference.md)**
- Technique depth: `knowledge_lookup hacktricks HT-IDOR` (IDOR/BOLA method), `knowledge_lookup hacktricks HT-WEB-API-PENTESTING`
- Test definitions: `knowledge_lookup wstg WSTG-APIT-02` (BOLA), `WSTG-APIT-03` (excessive data exposure), `WSTG-APIT-04` (BFLA), `WSTG-ATHZ-02` (authorization schema), `WSTG-ATHZ-03` (privilege escalation), `WSTG-ATHZ-04` (IDOR)
- Precedents: `knowledge_lookup h1 H1-415081`, `knowledge_lookup h1 H1-751577`, `knowledge_lookup h1 H1-915114`, `knowledge_lookup h1 H1-723118`
- Endpoint + batching acceptance surface: the **graphql** skill · API endpoint inventory to choose key requests from: the **api-recon** skill
