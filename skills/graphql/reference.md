# GraphQL probe — reference tables

Authoritative technique page: `knowledge_lookup hacktricks HT-GRAPHQL` · test definition: `knowledge_lookup wstg WSTG-APIT-99`. These tables are the high-frequency subset the probe script implements; extend the OUTDIR copy per target and note it in `CHANGES.md`.

## Engine fingerprint signatures

Applied to three tiny probes per endpoint (valid `query{__typename}`, syntax error `query{{{`, unknown field `query{__nonexistent_field_xyz_}`). graphw00f is **not** in the platform image — this inline table is its replacement for the high-frequency engines.

| Engine | Signature (regex, any probe response) | Note |
|---|---|---|
| hasura | `not found in type: '(query_root\|mutation_root\|subscription_root)'` | permission errors name roles (`role`, `admin`) — free authz recon |
| graphql-java | `Validation error of type` | verbose; distinguishes undefined vs not-authorized |
| aws-appsync | `(NotAuthorizedException\|Validation error of type .* field .* is not defined on .*Query)` | managed; auth usually outside GraphQL layer |
| apollo-server | `"extensions"\s*:\s*\{\s*"code"` | machine-readable error codes |
| gqlgen | `must be defined\|cannot use` | Go gqlparser wording |
| graphql-js-family | `Cannot query field` | express-graphql, apollo, yoga — most node deployments |

Extending: when the observed wording matches nothing, add a row with the target's exact string; keep the probe trio unchanged so verdicts stay comparable.

## Introspection decision tree

1. `POST application/json {"query":"{__schema{types{name}}"}` →
   - `200` + `"__schema"` data, no `errors` → **OPEN**
   - block-wording error (see table below) or 4xx → **BLOCKED** → try workarounds
   - anything else → **UNKNOWN** (read raw evidence manually; never guess)
2. Workarounds, in order (a `200` + `"__schema"`/`"__type"`/`"data"` response = the block is bypassable — a finding):

| id | Technique | Why it can work |
|---|---|---|
| `get-method` | `GET ?query={__schema{types{name}}}` | blockers patch the POST handler only |
| `__type-single` | `{__type(name:"Query"){fields{name}}}` | block matches the literal `__schema`, not `__type` |
| `unicode-escape` | `{\u005f\u005fschema{types{name}}}` | graphql-js decodes `\u` escapes before validation |
| `form-encoded` | POST form `query={__schema…}` | blockers inspect the JSON body only |
| `field-suggestion` | `{__schemmm}` → look for `Did you mean` | suggestions leak schema shape even with `__schema` off (impact note, not a bypass) |

Block-wording patterns the script treats as BLOCKED: `introspection is disabled|not allowed|denied|turned off`, `GraphQL introspection is not allowed`, `query root introspection disabled`, `not supported: __schema`.

## Batching acceptance probes (polite caps)

| Probe | Payload | Accepted = |
|---|---|---|
| array batching | `[{"query":"query{__typename}"},{"query":"query{__typename}"}]` | `200`, body is a JSON array with `"data"` entries |
| alias batching | `{a0:__typename … a9:__typename}` (10 aliases, once) | `200`, `"a0"`…`"a9"` all in `data` |

Abuse context (report, don't execute here): an accepted batch/alias channel turns per-request rate limits (`WSTG-APIT-06`) into per-*connection* limits and amplifies object-level authz probing (`WSTG-APIT-02`) — one request can carry 50 `user(id:1..50)` alias lookups. The cross-role proof is the authz-matrix skill's job.

## Subscription transports

Raw upgrade handshake only — never hold the socket open.

| Header | Modern spec |
|---|---|
| `Sec-WebSocket-Protocol: graphql-transport-ws` | graphql-ws library v5+ (current) |
| `Sec-WebSocket-Protocol: graphql-ws` | subscriptions-transport-ws (legacy) |

`101` = subscription surface exists. Check whether the upgrade requires auth (cookie/token in the handshake); an unauthenticated upgrade is itself a finding to describe.

## Injection-surface notes (Phase 5, benign probes only)

- GraphQL variables are typed: an injection lands when a string/number filter is concatenated server-side instead of parameterized. Single benign probe: a `true`-condition (`"1" OR "1"="1"` shaped) vs the honest value, diff the two responses. Evidence = both responses, ≤ 20 lines each.
- GET-transport endpoints accept `?query=` — the argument is a classic injection point; probe the same way.
- Automation (`sqlmap --graphql`-style) only behind SKILL Gate B; the image ships sqlmap but GraphQL injection automation is noisy and mutation-risky.
- Error-oracle: engines that answer `"field undefined"` vs `"not authorized"` differently let an attacker map fields without introspection — report the oracle even when introspection is CLOSED.

## Error-oracle wording examples (illustrative, for CHANGES.md extension)

```json
{"errors":[{"message":"Cannot query field 'users' on type 'Query'."}]}                          ← field exists nowhere in reach
{"errors":[{"message":"Validation error of type FieldUndefined: Field 'adminUsers' …"}]}        ← graphql-java verbose oracle
{"errors":[{"message":"field 'adminUsers' not found in type: 'query_root'"}]}                   ← hasura wording
```
