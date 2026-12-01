---
name: bounty-intel
description: Use the knowledge_lookup tool for real-world precedent before and during weakness testing — pick the right technique, find bypasses, check KEV.
---

# Bounty Intel (knowledge pack precedents)

You have a `knowledge_lookup` tool backed by an embedded, versioned knowledge
pack. It is **read-only, offline, and free**: the pack ships in the binary, so
never skip a lookup because you assume network is unavailable.

## Sources and when to consult them

| source | contents | consult when |
|---|---|---|
| `pat` | PayloadsAllTheThings playbooks, one entry per weakness class (`PAT-<TECHNIQUE>`) | Planning or executing an attack on a known weakness class: the playbook lists payload families, filter-evading variants and edge cases |
| `h1` | disclosed HackerOne report precedents (`H1-<report number>`), top entries by community upvotes | Starting an intent on a program-facing weakness: see how the same class was found and reported on real programs; also when deciding what is worth reporting |
| `kev` | CISA Known Exploited Vulnerabilities + EPSS scores (`CVE-...`), keyed to vendor product and CWE | A fingerprint or CVE id comes up: check if it is exploited in the wild before spending budget; EPSS says how likely exploitation is |
| `hacktricks` | HackTricks pentesting-web technique pages (`HT-<KEBAB-NAME>`), verbatim page head per technique | Deep-diving one technique: the page holds methodology, payload families and bypass notes; cite the `HT-` id you used |
| `hexbrain` | HexBrain precedents, locally converted (`HB-<report id>` disclosed reports, `HB-CVE-<name>` exploitation bands) | When the local HexBrain pack exists: real disclosed-report precedents by weakness class and program; `HB-CVE-*` tells you which CVEs are exploited in the wild or have a ready check |
| `attack` / `wstg` / `cwe` | MITRE ATT&CK techniques, OWASP WSTG tests, CWE weaknesses | Naming and citing: pick the stable id for what you are testing or found |

## Required moments

1. **Before dispatching intents on a known program or weakness class**: look up
   the class (`pat` playbook + `h1` precedents) and let the precedents shape the
   intent — the planner should carry the technique id into the intent text, the
   worker should re-look it up before probing.
2. **The moment a worker hits a protection** (WAF filter, rate limit, input
   sanitizer, auth gate that blocks the obvious payload): do **not** brute-force
   variants. Query `pat` for the weakness class first — bypass precedents
   (header/encoding/context tricks) are cheaper than payload lists.
3. **Before chasing a CVE lead**: query `kev` by CVE id. Known-exploited =
   strong prioritization signal; absent from KEV + low EPSS = deprioritize
   unless the target exposes the exact vulnerable path.

## Citing in facts and findings

- Every fact or finding that relied on a pack entry cites the entry id in its
  detail text, e.g. `precedent: H1-867513 (Shopify subdomain takeover, 2600
  upvotes)`, `bypass per PAT-SQL-INJECTION`, `methodology per
  HT-CLICKJACKING` or `KEV/EPSS precedent: HB-CVE-2021-44228 (exploited)`.
- Precedent **informs** your claim; it never substitutes for your own
  evidence. The proof standard for `report_finding` is unchanged: you must
  trigger and reproduce on the target.
- `kev`/`h1` entries describe *other* systems. Never cite them as evidence
  that *this* target is vulnerable — that is exactly what the adversarial gate
  rejects ("version/fingerprint matching a CVE" is not a confirmed finding).
