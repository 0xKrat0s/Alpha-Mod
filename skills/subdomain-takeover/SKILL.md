---
name: subdomain-takeover
description: "Invoke this skill when a hunt task covers subdomain takeover: dangling DNS records (CNAME/A pointing at decommitted third-party services), takeover fingerprinting and verification, or when recon surfaced NXDOMAIN CNAME targets. Read-only detection and evidence collection; it never claims the record."
---

# Subdomain Takeover (dangling DNS detection and verification)

Under an **authorized** engagement, find subdomains whose DNS records point at third-party services that are no longer provisioned (dangling CNAME/A), fingerprint the target service, verify takeoverability with corroborating evidence, and package a **safe PoC** — without ever claiming the record. This skill ends at *verified, evidenced takeoverability*; executing the takeover (registering the dangling endpoint) is an operator decision, never the worker's default.

---

## Boundaries and prohibitions (agents must read · violation means going out of bounds)

This skill **only performs DNS-record and HTTP-response verification**; it is not the exploitation phase, and it never performs the takeover itself.

### Task boundaries

| Scope | Allowed | Prohibited |
|---|---|---|
| **DNS** | Read-only `dig` queries (CNAME, A, AAAA, NS, SOA) against in-scope domains | Zone transfer (AXFR) unless the program explicitly authorizes it; recursive brute-force DNS blasting; any record *write*; queries about out-of-scope domains |
| **HTTP** | Polite GET probes of in-scope hosts, response-signature matching, nuclei `http/technologies/takeover/` templates | Fuzzing, injection payloads, dir-busting the dangling host, aggressive thread/rate settings, POST/PUT/DELETE probes |
| **Claim path** | Describe *how* the record could be claimed (from the knowledge pack) as report text | Registering/creating the dangling endpoint (S3 bucket, GitHub repo/Pages site, Heroku app, Azure slot, …) to "prove" takeover; modifying any DNS record anywhere |
| **Target** | Subdomains of the apex domains in the task scope | Subdomains of lookalike/adjacent domains (`.com.au`, partner domains) that are not in scope; third-party shared infrastructure outside the record |

### Scope verification FIRST — before every phase, every time

1. Establish the authorized apex domains from the task/engagement assets and set `SCOPE_DOMAINS` (comma-separated). **If the task does not state the domain scope, stop and ask the operator — do not infer it from a CNAME target or a certificate.**
2. Re-read `SCOPE_DOMAINS` before each script run; the scripts enforce it, but *you* must keep it true: a dangling record that points **at** `*.s3.amazonaws.com` is in scope only if **the record's own domain** is in scope.
3. A found takeoverable subdomain is a **finding to report**, not an invitation to act on the third-party provider. Shared infrastructure (S3, CloudFront, Fastly) means proof-of-concept by claiming can collide with other tenants — this is why claiming is out of bounds.
4. Both scripts abort (exit 3/4) on out-of-scope input. An aborted run is a stop-and-think signal, not an error to work around.

### Hard process prohibitions

| Prohibited | Do this instead |
|---|---|
| Claiming a takeoverable endpoint (create the bucket/repo/app) "to complete the PoC" | Evidence bundle: resolution record + service signature + claim-path description, cite `HT-DOMAIN-SUBDOMAIN-TAKEOVER` |
| Trusting a single nuclei hit as takeoverable | **Two-source rule** (Phase 3): fingerprint signature AND resolution evidence must agree; nuclei is only a third corroborator |
| Reporting takeoverability on a wildcard domain without a nonce baseline | Phase 0 wildcard check; re-test candidates against the baseline |
| AXFR attempts, mass brute-force, or any active DNS probing under a "passive only" program policy | Passive enumeration only (`subfinder -passive`, already-collected recon lists); say so in the report |
| Raising httpx/nuclei thread or rate defaults to "go faster" | Keep `-threads 10 -rate-limit 20`; dangling targets often sit on shared hosting |
| Treating a bare NXDOMAIN (no CNAME) as takeoverable | That is usually just a decommissioned record; log to `nodata.txt`, do not report |
| Skipping the CSP/CNAME cross-check on CloudFront/Fastly pairs | Signature table distinguishes "distribution exists but unclaimed" vs "distribution gone"; see reference.md |

**In one sentence**: read DNS, probe politely, match signatures, corroborate twice, report with citations — and **never touch the provider**.

---

## Phase ordering (each phase consumes the previous phase's output)

| Phase | Goal | Tool / script | Gate to proceed |
|---|---|---|---|
| **0. Scope + input list** | Confirm scope; assemble candidate subdomains; wildcard baseline | `subfinder -passive`, task asset lists, `dig` nonce check | `SCOPE_DOMAINS` in writing; `subs.txt` exists |
| **1. Resolve + dangling detection** | CNAME/A resolution; flag records whose target has no address | `scripts/dangling_check.sh` | `cnames.tsv`, `dangling.txt`, `nodata.txt` |
| **2. Probe + fingerprint** | HTTP(S) response signature vs the service table | `httpx`, then `scripts/fingerprint_takeover.py` | `fingerprints.json` with per-host verdicts |
| **3. Verify (two-source rule)** | Corroborate fingerprint with resolution evidence; nuclei as third source | `nuclei -t http/technologies/takeover/` | `verified.tsv`, false-positive pass done |
| **4. Report + safe PoC** | Evidence bundle with citations; remediation notes | — | Report cites knowledge ids; no claim executed |

Breadth-first subdomain enumeration for Phase 0 is the **bbot-recon** skill's job (its Mode P passive sweep); this skill starts from whatever list that produces. Do not re-run bbot here.

---

## Definition of done

The engagement step may only be declared complete when all of the following hold:

- [ ] **Scope**: `SCOPE_DOMAINS` set from task assets; the source of `subs.txt` recorded in the report
- [ ] **Resolution**: Phase 1 ran; outputs verified with `wc -l`; every CNAME-bearing sub has a row in `cnames.tsv`
- [ ] **Fingerprint**: every host in `dangling.txt` probed on **both** `http` and `https`; verdicts in `fingerprints.json`
- [ ] **Two-source rule**: every `VULNERABLE` verdict has (a) a matching service signature **and** (b) a CNAME whose target matches that service's pattern; nuclei hit recorded only as corroboration
- [ ] **False positives**: wildcard baseline applied; soft-404 and "distribution exists but claimed" signatures ruled out (reference.md § false-positive patterns)
- [ ] **No claim executed**: zero create/register/write actions against any provider or DNS zone
- [ ] **Report**: evidence lines quoted verbatim (dig output, HTTP body excerpt), `knowledge_lookup` ids cited (`HT-DOMAIN-SUBDOMAIN-TAKEOVER`, `WSTG-CONF-08`, precedent `H1-335330`), remediation path per finding

---

## Scripts and gates

Every file in `scripts/` is a **reference template**: copy it into the task OUTDIR, adapt to the target (scope, service list, extra signatures for regional providers), then run. All scripts: scope enforcement (exit 3 out-of-scope, exit 4 unset), read-only by design, polite pacing.

| Script | Needs | Tool availability in the platform image | Notes |
|---|---|---|---|
| `dangling_check.sh` | dig | ✅ shipped (`dnsutils` in the Dockerfile apt list) | CNAME → target resolution; emits `cnames.tsv`, `dangling.txt`, `nodata.txt`; requires `SCOPE_DOMAINS` |
| `fingerprint_takeover.py` | python3 (stdlib only) | ✅ shipped (python:3.12 base image) | Signature matcher with built-in two-source rule; `--selftest` runs offline against fixture bodies |

**Prerequisites — tools NOT in the image (do not assume them):** there is no `dnsx`, no `subzy`, no `amass`, no `can-i-take-over-xyz` clone. Record-level resolution is `dig`'s job; enumeration is `subfinder`'s or the bbot-recon skill's; template-based verification is `nuclei`'s. If a task seems to need a missing binary, solve it with dig/python and say so in the report.

**Gates**: Gate A — before Phase 1, copy `dangling_check.sh` into OUTDIR and confirm the apex-domain list matches `SCOPE_DOMAINS` exactly. Gate B — before Phase 3's nuclei run, confirm the program allows active HTTP probing of the candidate hosts (dangling hosts are usually third-party pages; passive-mode programs skip this phase and report on fingerprint + resolution alone).

---

## Tooling and output constraints

| Constraint | Details |
|---|---|
| Output discipline | Everything lands in one OUTDIR (e.g. `recon_takeover/`); never write into the skill's `scripts/` |
| Verification | Use `wc -l`, `awk -F'\t' '{print $NF}' \| sort \| uniq -c` on TSVs; do not Read whole directories |
| Body excerpts | Keep ≤ 20 lines per host in the conversation; full bodies stay in `fingerprints.json` |
| Rate | `dig` paced 0.2 s/query inside the script; `httpx -threads 10 -rate-limit 20`; nuclei default rate |
| Schemes | Always probe `http://` and `https://`; some providers (Surge, Readme) answer on only one |
| reference | Fingerprint table, claim-path notes, false-positive patterns live in [reference.md](reference.md); the authoritative per-service table is the knowledge pack, not this skill |

---

## Execution roadmap

```
Phase 0 scope + subs.txt + wildcard baseline
  → Gate A → Phase 1 dangling_check.sh
  → Phase 2 httpx probe + fingerprint_takeover.py
  → Gate B → Phase 3 nuclei corroboration + two-source rule
  → Phase 4 evidence bundle + report (citations, no claim)
```

Check items off in order; **do not move to the next phase before the previous one completes**.

1. [ ] **Phase 0**: `SCOPE_DOMAINS` set; `subs.txt` assembled (bbot-recon output or `subfinder -d <apex> -passive -silent`); nonce subdomain checked for a wildcard → [Phase 0](#phase-0--scope-input-list-wildcard-baseline)
2. [ ] **Gate A + Phase 1**: copy `dangling_check.sh` → run → verify row counts → [Phase 1](#phase-1--resolve-and-detect-dangling-records)
3. [ ] **Phase 2**: `httpx` probe → `fingerprint_takeover.py` → verdicts → [Phase 2](#phase-2--probe-and-fingerprint)
4. [ ] **Gate B**: active-probe authorization confirmed (or Phase 3 skipped with a note)
5. [ ] **Phase 3**: nuclei takeover templates; apply the two-source rule; false-positive pass → [Phase 3](#phase-3--verify-with-the-two-source-rule)
6. [ ] **Phase 4**: evidence bundle + report with citations → [Phase 4](#phase-4--report-and-safe-poc)

---

## Phase 0 — Scope, input list, wildcard baseline

```bash
export SCOPE_DOMAINS="example.com,example.org"   # from the task's authorized scope, verbatim
subfinder -d example.com -passive -silent -o recon_takeover/subs.txt
wc -l recon_takeover/subs.txt
```

**Wildcard baseline (mandatory when it changes every later verdict):**

```bash
dig +short A "nx-$(date +%s)-$RANDOM.example.com"
```

| Result | Meaning | Effect on later phases |
|---|---|---|
| empty | no wildcard | `dangling.txt` is trustworthy as-is |
| address returned | wildcard resolves | every "NXDOMAIN" verdict must be re-read: compare candidate output against this nonce baseline; wildcard hits are **not** dangling |
| CNAME returned | wildcard → chain | same, and Phase 1 status column must record the chain |

If the program bans active scanning, Phase 0 also records that: Phase 2/3 stay passive (fingerprints come from the resolution evidence and any already-captured HTTP data; skip live probes).

---

## Phase 1 — Resolve and detect dangling records

```bash
SCOPE_DOMAINS="$SCOPE_DOMAINS" OUTDIR=recon_takeover ./dangling_check.sh recon_takeover/subs.txt
wc -l recon_takeover/cnames.tsv recon_takeover/dangling.txt recon_takeover/nodata.txt
```

Read the status column as a decision table, not a single bucket:

| `cnames.tsv` row shape | Interpretation | Next |
|---|---|---|
| `CNAME → target, NO_ADDR` | classic dangling record: victim points at a decommitted third-party host | Phase 2 fingerprint |
| `CNAME → target, RESOLVES` | target live; could be a configured-but-unclaimed service (provider parking page) | Phase 2 fingerprint (parked pages carry signatures) |
| `CNAME → apex's own domain` | internal alias, not takeover surface | drop, keep row for the report |
| no CNAME, A `NO_ADDR` | bare decommissioned record | `nodata.txt`; not takeover surface |
| `NS` in notes: apex NS at a decommitted zone | zone-level takeover (much rarer, higher impact) | escalate to operator; do not probe further without approval |

---

## Phase 2 — Probe and fingerprint

```bash
httpx -l recon_takeover/dangling.txt -sc -title -tech-detect -follow-redirects \
      -no-color -threads 10 -rate-limit 20 -o recon_takeover/httpx.txt
python3 recon_takeover/fingerprint_takeover.py recon_takeover/dangling.txt recon_takeover \
      --cnames recon_takeover/cnames.tsv
```

The script walks `dangling.txt`, probes both schemes politely, matches response signatures against the built-in service table (the same table summarized in [reference.md](reference.md), backed by `HT-DOMAIN-SUBDOMAIN-TAKEOVER`), and applies the **CNAME-pattern gate**: a body signature without a matching CNAME target is downgraded `VULNERABLE → CHECK` — signature alone is how soft-404 false positives happen.

Decision points:

| Situation | Ruling |
|---|---|
| Body signature `VULNERABLE`, CNAME pattern matches | keep `VULNERABLE`; Phase 3 corroboration |
| Body signature `VULNERABLE`, CNAME pattern missing or mismatched | downgrade `CHECK`; hunt for a second signature or drop |
| Both schemes time out but CNAME target is a known provider host | `CHECK` — provider may serve only on specific vhosts; note the provider name |
| `httpx.txt` shows a redirect to the apex | configured record, not takeover surface; mark `NOT_VULNERABLE` |
| Signature table has no match but the page is clearly a provider parking/404 page | add the signature to the OUTDIR copy of the script, note it in `CHANGES.md`, verdict `CHECK` |

---

## Phase 3 — Verify with the two-source rule

**Gate B**: only if the program allows active probing of the candidate hosts. Under passive-only policy, report Phase 2 verdicts with the caveat "nuclei corroboration not run (program policy)".

```bash
nuclei -l recon_takeover/dangling.txt -t http/technologies/takeover/ \
       -severity low,medium,high,critical -silent -no-color -o recon_takeover/nuclei_takeover.txt
```

The image bakes `nuclei-templates` and points `NUCLEI_TEMPLATES_DIR` at it, so `-t http/technologies/takeover/` works without a runtime clone. If the path resolves empty, record it as unavailable and continue — do not fetch templates at runtime.

**Two-source rule** (a `VULNERABLE` verdict requires every row to agree):

| Source | Evidence file | Counts toward |
|---|---|---|
| 1. Service signature | `fingerprints.json` | required |
| 2. Resolution evidence (CNAME target pattern + no address) | `cnames.tsv` | required |
| 3. nuclei takeover template hit | `nuclei_takeover.txt` | corroboration only |

Merge into `verified.tsv`: `sub · service · verdict · signature_excerpt · cname_target · nuclei (yes/no) · citation_ids`. Then the **false-positive pass**: for each row, re-read the body excerpt against reference.md's false-positive patterns (soft-404s, claimed-but-parked pages, CDN default pages that look takeoverable but belong to someone else's distribution). Any doubt → verdict drops to `CHECK`, never up.

---

## Phase 4 — Report and safe PoC

The **safe PoC** is the evidence bundle itself; the claim path is *described*, never executed:

1. `dig` output showing the record and its dangling target (verbatim)
2. HTTP response excerpt carrying the provider signature (verbatim, ≤ 20 lines)
3. One-sentence claim path from the knowledge pack (e.g. "an unclaimed GitHub Pages site: creating a repo with this CNAME in the attacker's account serves content here — per `HT-DOMAIN-SUBDOMAIN-TAKEOVER`")
4. Impact precedent where applicable (`knowledge_lookup h1 H1-335330`: subdomain takeover chained to authentication bypass)
5. Remediation: remove the dangling record, or re-claim/re-provision the target

Citations are mandatory per finding: `knowledge_lookup hacktricks HT-DOMAIN-SUBDOMAIN-TAKEOVER` (method + per-service table), `knowledge_lookup wstg WSTG-CONF-08` (test definition), and one `h1` precedent per impact claim. Report header states: scope used, subs source, wildcard baseline result, whether Phase 3 ran, tools unavailable (`dnsx`/`subzy` absent — dig/python used instead).

---

## General notes

- **Impact language**: takeoverability ≠ impact. Tie each finding to a concrete abuse (cookie scoping on the parent domain, OAuth callback reuse, email spoofing via MX) and cite the precedent that proves it.
- **Cloud/shared-provider nuance**: S3/CloudFront/Fastly signatures often mean the *distribution* is gone while the *service* is fine — the claim path differs per provider; the knowledge pack page carries the full table, this skill ships only the high-frequency subset.
- **Zone-edge cases**: NS-record takeover and apex CNAME flattening into dangling targets are rarer but higher impact; both go to the operator before any deeper probe.
- **Noise budget**: one dangling-check pass + one probe pass. Re-runs only after a concrete change (new subs, provider status change), not to "double-check".

---

## Additional resources

- Fingerprint table (high-frequency services), claim-path notes, false-positive patterns: **[reference.md](reference.md)**
- Full per-service takeover table + claim methods: `knowledge_lookup hacktricks HT-DOMAIN-SUBDOMAIN-TAKEOVER`
- Test definition: `knowledge_lookup wstg WSTG-CONF-08` · Precedent: `knowledge_lookup h1 H1-335330`
- Breadth subdomain enumeration: the **bbot-recon** skill (Mode P passive sweep, `baddns` modules under Mode A)
