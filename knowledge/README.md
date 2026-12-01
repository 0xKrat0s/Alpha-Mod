# Knowledge pack

Small, versioned security taxonomy pack embedded in the ARTEX binary. It gives
the planner and the workers stable identifiers to plan against and to cite in
findings and facts:

- **attack**: MITRE ATT&CK Enterprise techniques (706 entries).
- **wstg**: OWASP Web Security Testing Guide tests (133 entries).
- **cwe**: MITRE Common Weakness Enumeration weaknesses (956 entries).
- **pat**: PayloadsAllTheThings technique playbooks, one entry per weakness
  class (capped at 120 entries).
- **h1**: disclosed HackerOne report precedents from the community dataset —
  title, weakness type, program and bounty for real findings, top entries by
  upvotes (capped at 400).
- **kev**: CISA Known Exploited Vulnerabilities catalog entries with FIRST
  EPSS exploitability scores, newest first (capped at 400).

Each entry carries an id, a name, a category (tactics, WSTG category or CWE
abstraction), a short description capped by the build script, a `truncated` flag
when the description was cut, and the canonical URL.

## Sources and licenses

The data files are generated from the official sources and keep their own
licenses. They are not covered by the repository's AGPL-3.0 license.

| source | license | source |
|---|---|---|
| attack | MITRE ATT&CK Terms of Use | https://github.com/mitre-attack/attack-stix-data |
| wstg | CC-BY-SA-4.0 | https://github.com/OWASP/wstg |
| cwe | MITRE CWE Terms of Use | https://cwe.mitre.org/data/csv/1000.csv |
| pat | MIT | https://github.com/swisskyrepo/PayloadsAllTheThings |
| h1 | public disclosed-report metadata; report text © the original reporters and HackerOne | https://github.com/InsiderPhD/hackerone-reports |
| kev | U.S. Government work, public domain (KEV); FIRST EPSS open data, attribution required | https://www.cisa.gov/known-exploited-vulnerabilities-catalog |

See [NOTICE](NOTICE) and [licenses/](licenses/) for the attribution and the
license texts. The WSTG descriptions are shortened; IDs, names and references
are unchanged.

## Files

- `data/attack.json`, `data/wstg.json`, `data/cwe.json`: the taxonomy entries.
- `data/pat.json`, `data/h1.json`, `data/kev.json`: the bounty-intel precedent
  entries (PayloadsAllTheThings, HackerOne disclosed reports, KEV + EPSS).
- `data/sources.json`: source URL, license, retrieval date, source SHA-256 and
  entry count for each file.
- `licenses/`: the license texts.
- `../scripts/knowledge/build.py`: the taxonomy generator.
- `../scripts/knowledge/ingest_intel.py`: the bounty-intel generator.

## Rebuilding

```sh
python3 scripts/knowledge/build.py         # attack, wstg, cwe
python3 scripts/knowledge/ingest_intel.py  # pat, h1, kev
```

Each script downloads its sources, rewrites its JSON files and `sources.json`.
The bounty-intel ingest is resumable (raw responses are cached under
`scripts/knowledge/cache/`, gitignored), bounded (per-source entry and
description caps), and offline-friendly (`--offline` rebuilds from the cache;
`--refresh` forces a refetch; KEV/EPSS caches age out after a day so a daily
run keeps the catalog current). The generated data is committed
so the binary needs no network at runtime. Review the diff before committing:
the result is a new pack version.

## How it is used

The read-only `knowledge_lookup` tool is available to the planner and the
workers. It accepts a `source`, a `query` (an id such as `T1190`,
`WSTG-ATHN-01`, `CWE-79`, `PAT-SQL-INJECTION`, `H1-867513` or
`CVE-2021-44228`, or keywords) and an optional `limit` (default 5, max
20), and returns the matching entries. It reads the embedded pack, never the
network. See `../skills/bounty-intel/SKILL.md` for the workflow: consult
precedents before dispatching an intent on a known weakness class, and when a
protection blocks a payload.

## What it is not

- Not a training corpus, not a fine-tuning dataset, not a RAG dump.
- No exploit code, no scraped lab writeups, no vendor-specific material.
- Descriptions are capped for tool output; open the entry URL for the full text.

Note (fork deviation from upstream ARTEX): upstream keeps dynamic feeds such
as CISA KEV out of the committed pack. This fork deliberately commits a
capped KEV+EPSS slice because the bug-bounty workflow needs offline
exploited-in-the-wild lookups; re-run `ingest_intel.py` to refresh it.

## Operator-local deep pack (private)

`scripts/knowledge/deep_intel.py` builds `knowledge/data/deep_intel.json`, an
extended private companion to the committed pack, from three sources:

- the local HexBrain db: ALL disclosed reports with full write-up bodies
  (HB-<id>), the bypass-library passages (HB-P<sid>) and its
  PayloadsAllTheThings payload passages (HB-T<tid>);
- PortSwigger research articles (PS-<slug>), condensed to technique facts
  and payload lines rather than verbatim prose;
- bugbounty.wiki lesson pages (BBW-<class>-<aspect>), condensed to the
  numbered technique statements.

The file is PRIVATE/OPERATOR-LOCAL (gitignored, like hexbrain.json) and is
embedded at deploy time only: the deploy script patches knowledge.go to add
data/deep_intel.json to the go:embed list and deep_intel to sourceFiles.
The committed loader/test must stay at the committed source count. The run is
incremental (watermark = max report id + meta.data_at) and cached
(scripts/knowledge/cache/deep_intel/), and it updates the deep_intel entry in
data/sources.json at run time - that manifest change is deploy-time state too
and is not committed.
