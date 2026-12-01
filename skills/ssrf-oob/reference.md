# ssrf-oob — reference

Payload construction, metadata endpoints, internal fingerprints, false positives, and the interactsh-client flag reference. The knowledge pack page (`knowledge_lookup hacktricks HT-SSRF-SERVER-SIDE-REQUEST-FORGERY`) carries the full methodology; this file carries what the phases need inline.

## A. Payload construction rules

| Rule | Why |
|---|---|
| One unique subdomain per test (`tNN-<slug>.<correlation-domain>`) | a callback names its exact test; correlation never collapses |
| Always use `https://` in the payload URL unless the handler validates scheme differently | avoids leaking test intent via cleartext; some handlers only fetch https |
| Keep the test slug DNS-label-safe (`[a-z0-9-]`, ≤ 63 chars) | subdomain labels that break DNS do not resolve and read as no-callback |
| Store the mapping (`tests.tsv`) before sending | the correlator runs against the mapping, not memory |
| For redirect-following probes, point the payload at a public redirect chain you describe in the report | an open redirector on the target is itself a finding; note it, do not silently chain |

Label placement matters: `t01-basic.<D>` puts the test id inside the logged unique-id. Interactsh logs DNS queries for the full queried name, so `t01` appears in `full-id`/`unique-id` — that is what the correlator greps for.

## B. Metadata endpoints (probed THROUGH the target only)

| Cloud | Endpoint | Notes |
|---|---|---|
| AWS (EC2/ECS) | `http://169.254.169.254/latest/meta-data/` | IMDSv2 requires a PUT token first (`/latest/api/token` with `X-aws-ec2-metadata-token-ttl-seconds`); plain GET failing ≠ no SSRF — record IMDS behavior, do not escalate to PUT chains |
| GCP | `http://metadata.google.internal/computeMetadata/v1/` | requires header `Metadata-Flavor: Google` — a header-based proof is report text, the payload itself stays GET-shaped |
| Azure | `http://169.254.169.254/metadata/instance?api-version=2021-02-01` | requires header `Metadata: true` |
| DigitalOcean | `http://169.254.169.254/metadata/v1/` | plain GET |
| Alibaba | `http://100.100.100.200/latest/meta-data/` | separate link-local address, often missed |

Evidence discipline: one redacted line per endpoint that answers (key names present, values removed). Never paste metadata contents — keys, tokens, and user-data are credentials.

## C. Internal fingerprints (GET-shaped, one payload each)

Common internal services that answer to a bare GET through an SSRF (port · probe path · what the response proves):

| Service | Default port | Probe path | Fingerprint in response |
|---|---|---|---|
| Jenkins | 8080 | `/` | `X-Jenkins` header / login page title |
| Kibana | 5601 | `/api/status` | JSON `name`, `uuid` fields |
| Elasticsearch | 9200 | `/` | JSON `cluster_name`, `tagline` |
| Prometheus | 9090 | `/-/healthy` | `Prometheus Server is Healthy` |
| Grafana | 3000 | `/api/health` | JSON `database: ok` |
| Consul | 8500 | `/v1/agent/self` | JSON agent config |
| Redis | 6379 | (not GET-shaped) | skip — RESP protocol is out of this skill's boundary; report reachability only if the handler echoes connect errors |
| Internal apps | 80/443/8080 | `/` | HTML title, `Server` header |

Stop at fingerprint + reachability. Anything a found service *could* do (Jenkins script console, Redis write, ES dump) is report text with a precedent citation, never a live demo.

## D. False-positive patterns

| Pattern | What it looks like | Ruling |
|---|---|---|
| Wildcard OAST DNS | DNS callbacks for payloads never sent | every name under the correlation domain resolves; attribute only via exact test subdomain; rotate domain on collisions |
| Resolver caching | repeated single callback after the payload was sent once | expected; do not re-send to "get more callbacks" |
| Healthcheck/incidental resolution | DNS for correlation domain but no test-id subdomain | `CHECK` row; the domain string may have leaked into a status page or the operator's own tooling |
| Delayed worker fetch | callback minutes later | valid confirmation; note latency |
| HTTP callback without test subdomain | some handlers strip/normalize the URL | `CHECK`; re-run with the test id in the path as well (`https://tNN.<D>/tNN`) |

## E. interactsh-client flag reference (v1.4.1, verified against `-h`)

| Flag | Meaning | This skill's usage |
|---|---|---|
| `-sf <file>` | store/read session file | mandatory — keeps one correlation domain across restarts |
| `-ps -psf <file>` | write generated payload URLs to file | mandatory — Phase 4 enumerates tests from it |
| `-o <file> -json` | interaction log as JSON lines | mandatory — correlator input |
| `-n <int>` | number of payloads to generate | default 1; generate per test batch as needed |
| `-pi <sec>` | poll interval (default 5 s) | keep default; judge no-callback after ≥ 2 intervals |
| `-m` / `-f` | match / filter interactions by pattern | optional display filtering; the raw log stays unfiltered for the correlator |
| `-dns-only` / `-http-only` / `-smtp-only` | CLI display filters | display only; full log remains on disk |
| `-s <servers>` | interactsh server list (default `oast.pro,oast.live,oast.site,oast.online,oast.fun,oast.me`) | override only when the operator runs a private server |
| `-t <token>` | auth token for a protected server | only with an operator-provided token |
| `-duc` | disable update check | include in every invocation |
| `-version` | print version | build-time verify step uses this |

## F. Citations

- Methodology + defenses: `knowledge_lookup hacktricks HT-SSRF-SERVER-SIDE-REQUEST-FORGERY`
- Technique summary: `knowledge_lookup pat PAT-SERVER-SIDE-REQUEST-FORGERY`
- Precedents: `H1-508459` (webhook SSRF → AWS keys), `H1-885975` (Lyft expense-report import SSRF), `H1-923132` (SSRF → AWS private keys), `H1-398799` (unauthenticated blind SSRF in OAuth flow)
