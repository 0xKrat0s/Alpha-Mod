# Authz matrix — classification rubric and replay recipes

Authoritative pages: `knowledge_lookup hacktricks HT-IDOR` (method + REST/GraphQL variants), `WSTG-APIT-02` (BOLA), `WSTG-APIT-03` (excessive data exposure), `WSTG-APIT-04` (BFLA), `WSTG-ATHZ-02/03/04`. This file is the high-frequency subset the differ implements; extend the OUTDIR copy per target.

## Verdict classification

| Verdict | Evidence the differ requires | Typical fix |
|---|---|---|
| `BOLA_IDOR` | non-owner session, 2xx, owner's data returned (≥ 2 common fields or sensitive overlap) | server-side object-ownership check on every read/write; never trust the client-supplied id alone |
| `PRIVILEGE_ESCALATION` | lower-privilege session, 2xx on an admin-tier path (`/admin`, `/internal`, role/permission endpoints) or admin case | function-level authorization on the endpoint, deny-by-default; deny on role, not on UI hiding |
| `EXCESSIVE_DATA_EXPOSURE` | non-owner 2xx, partial owner fields, no sensitive overlap in this capture | response field filtering per role; the leak is the response shaping, not the access |
| `CONSISTENT` | 401/403, or 2xx body with no owner data (empty/own-only) | positive control — keep |
| `UNVERIFIED` | 404-on-both, empty bodies, missing owner baseline | resolve with the recipes below; never report an UNVERIFIED cell as a finding |

Masked-value captures (`"email":"[masked]"`-style) still classify `EXCESSIVE_DATA_EXPOSURE` when the field *shape* leaks to a non-owner — a value-hiding proxy is not an authz fix.

## UNVERIFIED resolution recipes

| Situation | Probe | Read |
|---|---|---|
| 404 for the non-owner (owner got 200) | request a guaranteed-nonexistent id (`order-000000`) under the same non-owner session | identical status+body shape → the endpoint hides uniformly (CONSISTENT, attach both 404s); different shape/status → id existence is being validated → escalate to `BOLA_IDOR` candidate and re-capture |
| 2xx with empty body for non-owner | compare against the owner's own empty state (no-data account) | same empty shape → consistent; non-owner sees owner-shaped empty while owner sees data → re-capture, may be field-level denial |
| no owner baseline (forgot the capture) | re-issue as owner once | the differ marks the whole case UNVERIFIED without it; never diff against a remembered response |

## Replay templates (one per case, per role)

```bash
# owner baseline (Phase 2) — through the recording proxy
curl -s -b recon_authz/editor-jar.txt "https://app.example.com/api/orders/9001" \
  | tee recon_authz/raw/order-9001-editor.json
# then: traffic_search (host app.example.com) + traffic_get -> baseline traffic_id

# cross-role proof (Phase 3) — same case, viewer session
curl -s -b recon_authz/viewer-jar.txt "https://app.example.com/api/orders/9001" \
  -o recon_authz/raw/order-9001-viewer.json -w "%{http_code}\n"
# then: traffic_search/traffic_get -> proof traffic_id
```

Session artifacts: one cookie jar (or saved bearer token file) per role, named after the role; never reuse a jar across roles; delete expired jars rather than re-login loops that can lock the account.

## Write-check recipe (rare, gated)

When a *write* authz check must be proven (e.g. `PATCH /api/users/9001`): only same-value updates (`{"displayName":"<current value>"}`), only on task-account-owned objects, only if the program allows write testing — Gate A. Anything else destructive (delete, role grant, password/email change, transfer) is reported as a *suspected* surface with the read-side evidence, never executed.

## evidence.md format (differ output)

- One `##` section per finding: case, role, verdict, classification refs
- proof + baseline request lines (method, url, status, role session)
- withheld / value-masked / sensitive-returned field lists (names only in this file's summary lines)
- `report_finding`-ready `traffic_refs` JSON lines with the roles `baseline` (owner capture) and `proof` (cross-role capture)
- Counts header: findings / unverified / consistent

## Platform binding rules (verified on the current build)

- `traffic_search` requires the host; it returns an index (id/method/url/status/resp_len) — always confirm with `traffic_get` before binding a ref.
- `traffic_get` shows a `REWRITTEN` line when proxy rewrite rules touched the exchange; `traffic_search` searches only original values.
- `report_finding` validates every ref (id exists, complete bodies); one bad ref rolls back the whole report. `bind_finding_traffic` appends bindings after the fact; `get_finding_traffic` reads the ordered evidence list back.
- WebSocket/SSE captures: handshake only in `traffic_get`; frames live in `traffic_messages`.
