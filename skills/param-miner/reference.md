# param-miner — reference

arjun usage, wordlist strategy, header parameter tables, cache decision tables, false positives. The knowledge pack pages (`HT-CACHE-DECEPTION`, `WSTG-CONF-14`, `PAT-HIDDEN-PARAMETERS`, `PAT-WEB-CACHE-DECEPTION`) carry the full methodology; this file carries what the phases need inline.

## A. arjun flag reference (v2.2.7, verified against `--help`)

| Flag | Meaning | This skill's usage |
|---|---|---|
| `-u <url>` | target URL | one run per endpoint per method |
| `-m <method>` | `GET` / `POST` / `JSON` / `XML` | GET then POST; JSON for `transport: json` endpoints |
| `-w <file>` | custom wordlist | see § B |
| `-t <threads>` | concurrency | `-t 5` with stated rate limits; `-t 25` hard ceiling |
| `-d <delay>` | delay between requests | use instead of `-t 1` for pacing |
| `--stable` | prefers stability over speed | mandatory on rate-limited programs |
| `--rate-limit <n>` | requests/second cap | set from program policy when a number is stated |
| `-T <timeout>` | per-request timeout | raise on slow endpoints rather than re-running |
| `-c <chunks>` | parameter chunks per request | keep default; lower on fragile endpoints |
| `-o <json>` / `-oT <text>` | output file | `-o recon_params/arjun_<name>.json` |
| `-q` | quiet | use in batch runs; keep output files as the record |
| `--headers <file>` | extra headers | session cookies from the task-provided test account |
| `--passive <1>` | passive sources (URL archives) only | run first on API endpoints before active fuzzing |
| `--include <list>` | include these candidates in every chunk | seed with api-recon's static candidates |
| `--disable-redirects` | do not follow redirects | use on redirect-happy endpoints to keep diffs clean |
| `--casing <case>` | parameter casing strategy | `skip` when the target is case-sensitive at the edge |

There is no `--version` flag; the build verify step uses `-h`.

## B. Wordlist strategy

| Layer | Content | When |
|---|---|---|
| Passive (`--passive 1`) | public URL-archive parameter names for the target | always first — zero target traffic |
| Built-in default | arjun's shipped generic list | every endpoint, both methods |
| Domain vocabulary | names harvested from api-recon `param_candidates.json`, js-secrets `endpoints.txt`, product docs | second pass when the default misses |
| param-miner-style names | tracking/debug params (`utm_*`, `debug`, `trace`, `xdebug`, `__proto__`-family excluded — no prototype-pollution payloads here) | targeted pass on cacheable endpoints |
| Old/deprecated params | legacy API names from changelogs or older API versions | when the target exposes multiple API versions |

Rules: one wordlist per run recorded in the report; never concatenate all layers into one mega-run (chunk behavior degrades and rate budgets blow); a miss after two layers is a finding-quality note, not a reason to invent lists mid-run.

## C. Header parameter table (manual, Phase 3)

Caches commonly omit these from the cache key while the origin reflects them:

| Header | Probe (two values) | What reflection means |
|---|---|---|
| `X-Forwarded-Host` | `tNN-a.example.com` / `tNN-b.example.com` | host echoed into links/canonicals → unkeyed input for poisoning |
| `X-Forwarded-Proto` | `http` / `https` | scheme-flip reflected → mixed-content / redirect primitives |
| `X-Original-URL` / `X-Rewrite-URL` | two benign paths | access-control routing keyed off header → access-control bypass note |
| `X-Forwarded-For` / `X-Real-IP` | two IPs (test-range only) | IP echoed into rate-limit or audit views |
| `X-Host`, `X-HTTP-Host-Override`, `Forwarded` | two hosts | secondary host-header aliases — try when `X-Forwarded-Host` is keyed |
| `Fastly-Client-IP`, `True-Client-IP` | two IPs | CDN-specific unkeyed IP reflection |

Method: request 1 with value A (unique marker), request 2 with value B, compare which value the response embeds; then the cache question (was request 2's response cached under the same key?). Two different markers reflected under one cache key = unkeyed input, the poisoning prerequisite. What a poison would *do* stays report text (`H1-488147`, `H1-492841` as precedent).

## D. Web cache deception suffix table (Phase 3b, authenticated session)

Try in order on a private path; a hit needs both signals from SKILL.md (cacheable header shape AND private data in the response):

| Suffix / pattern | Notes |
|---|---|
| `<private-path>/tNN.js` | classic extension spoof |
| `<private-path>/tNN.css` | second most common |
| `<private-path>%0A.js` / `;.js` | separator variants for strict parsers |
| `<private-path>?cache=tNN.js` | extension via query (rare) |
| `<private-path>/.well-known/tNN.js` | well-known carve-outs some CDNs cache aggressively |

Cache-buster cleanup row after every probe: `<path>?cb=<unique-token>` with a note in `cache_behavior.tsv`.

## E. Cache verdict decision table (header-only, `cache_probe.py --parse`)

| Header evidence | Verdict |
|---|---|
| `X-Cache: hit` / `miss`, or `CF-Cache-Status: HIT`, or `Age` > 0 | cached response observed |
| `Cache-Control: no-store` / `private` on a private path | not cacheable — deception family closed for that path |
| `Vary: *` | cache disabled effectively |
| Two same-key requests, different reflected markers, both `hit` | unkeyed input confirmed |
| `Age` increments across requests but body changes per marker | request coalescing/crossfeed — `CHECK`, see false positives |

## F. False-positive patterns

| Pattern | Looks like | Ruling |
|---|---|---|
| Request coalescing / keep-alive crossfeed | marker from request A appearing in request B's body on a fast edge | pace ≥ 1 s between probes and re-run the pair; only a stable reflection counts |
| Per-user cache shards | deception suffix "hits" but body is the test account's own — always | that is not deception without a second identity reading it; verdict stays `CHECK`, retrieval test is the operator's call |
| Compression/range artifacts | diffs only in `Content-Encoding` / `Transfer-Encoding` headers | noise → `rejected.txt` |
| Date/cookie jitter | diffs only in `Date`, `Set-Cookie`, timing | noise → `rejected.txt` |
| CDN normalizing unknown params | arjun candidate "validated" because the 404 page differs | only diffs on 2xx responses to the baseline path validate |

## G. Troubleshooting

| Symptom | First fix |
|---|---|
| arjun returns nothing on an endpoint that clearly takes params | try `-m POST` / `-m JSON`; check `--disable-redirects`; shrink chunks `-c 5` |
| arjun timeouts mid-run | raise `-T`; drop `-t` to 1 with `-d 2` instead of re-running hot |
| Every candidate "validates" | baselines are polluted — recapture Phase 0 pairs before trusting diffs |
| Cache headers absent entirely | the edge may strip them; fall back to the two-marker timing/behavior test and mark verdicts `CHECK` |

## H. Citations

- Methodology: `knowledge_lookup hacktricks HT-CACHE-DECEPTION` (poisoning + deception)
- Test definition: `knowledge_lookup wstg WSTG-CONF-14` (web cache poisoning)
- Technique summaries: `PAT-HIDDEN-PARAMETERS`, `PAT-WEB-CACHE-DECEPTION`, `PAT-HTTP-PARAMETER-POLLUTION`
- Precedents: `H1-488147` (stored XSS via cache poisoning), `H1-492841` (cache poisoning → user information), `H1-591302` (CORS-header cache poisoning DoS), `H1-622122` (cache poisoning DoS, PayPal)
