# js-secrets — reference manual

Pattern table, confidence classes, redaction format, sourcemap/CSP notes. Inline quick-reference only; technique depth lives in the knowledge pack.

## Secret pattern table

Confidence: `high` = provider-prefixed pattern, a hit is a real credential format; `medium` = structured but context-dependent; `low` = generic assignment, usually noise.

| Pattern name | Regex (scanner uses this) | Confidence |
|---|---|---|
| aws-access-key | `AKIA[0-9A-Z]{16}` | high |
| aws-s3-url | `https://[a-z0-9-]+\.s3[.-][a-z0-9-]*amazonaws\.com` | low |
| google-api-key | `AIza[0-9A-Za-z_\-]{35}` | high |
| google-oauth-id | `[0-9]+-[0-9a-z_]{32}\.apps\.googleusercontent\.com` | medium |
| github-token | `gh[pousr]_[A-Za-z0-9]{36,255}` | high |
| slack-token | `xox[abprs]-[0-9A-Za-z-]{10,}` | high |
| stripe-secret | `[sr]k_live_[0-9a-zA-Z]{24,}` | high |
| sendgrid-key | `SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}` | high |
| twilio-sid | `AC[a-f0-9]{32}` | medium |
| mailgun-key | `key-[0-9a-zA-Z]{32}` | high |
| jwt | `eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}` | medium |
| private-key-block | `-----BEGIN [A-Z ]*PRIVATE KEY-----` | high |
| firebase-config | `firebaseio|firebaseConfig|databaseURL` | low (see SKILL.md Phase 2 ruling) |
| heroku-api-key | `[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}` | low (UUID-shaped; verify context) |
| generic-secret-assign | `(api[_-]?key|apisecret|auth[_-]?token|secret[_-]?key|client[_-]?secret)["']?\s*[:=]\s*["'][^"']{8,}["']` | low |

Extend the table for the target's stack (regional SaaS, self-hosted panels) in the OUTDIR copy of the script; note extensions in `CHANGES.md`.

## Endpoint patterns (unlinked API surface)

| Pattern | Captures |
|---|---|
| quoted absolute paths | `["']/(api|v[0-9]|rest|graphql|service|ajax)/[A-Za-z0-9_\-/\.]{2,}["']` |
| fetch/axios/XHR calls | `(fetch|axios(\.\w+)?|\$\.(get|post)|XMLHttpRequest)[^;]{0,120}["'][^"']+["']` |
| full URLs to same-registrable-domain | `https?://[A-Za-z0-9.\-]+(/[A-Za-z0-9_\-/\.]{2,})?` |

Keep endpoint output deduplicated and path-only; testing endpoints is the api-recon / api-security skills' job.

## Redaction format

`redact(value)` → first 6 chars + `…` + sha256 first 8 hex chars, e.g. `AKIAIO…/a1b2c3d4`. All outputs (`js_findings.json`, `secrets_redacted.txt`, console) use this form. The unredacted value exists only transiently in the scanner's memory. If a manual review genuinely needs more characters, read the bundle locally — never widen the redaction in shared outputs.

## Sourcemap notes

- Inline: `//# sourceMappingURL=<url or relative path>` at the bundle tail; sibling fallback: `<bundle>.map`.
- Exposed maps are a finding even without secrets: original paths (`sources`), unminified code (`sourcesContent`), env names, dead code with comments.
- Probe result classes: `inline-url` / `sibling-found` / `sibling-404` / `no-map`. Only `inline-url` and `sibling-found` are findings.
- Webpack stack specifics: `sourceMappingURL=data:application/json;base64,…` inline data URIs carry the map in-bundle; the script decodes them.

## CSP report-note patterns (record, don't exploit)

| Observation | Report note |
|---|---|
| header missing entirely | XSS findings elsewhere get full impact; cite `HT-XSS-CROSS-SITE-SCRIPTING` + `HT-CONTENT-SECURITY-POLICY-CSP-BYPASS` |
| `unsafe-inline` / `unsafe-eval` in script-src | note the bypass families from the knowledge-pack page |
| allowlist contains `http:` or wildcard subdomains (`*.example.com`) | note; relevant if any in-scope host is takeoverable (cross-ref the subdomain-takeover skill) |

## dig…no — curl recipes (headers)

```bash
curl -sI https://app.example.com | tr -d '\r' | grep -iE 'content-security|x-frame|x-content-type|referrer'
```

Keep header analysis to one origin per line of report; the security-headers deep dive belongs to a different skill.
