# Post-exploitation P2 — session chains / credential-reuse testing

Status: **P2 implemented** (built on the P0 ledger and the P1 safe-use layer:
`access_sessions`, `access_session_usage`, the scope-expansion gate, the
`record_access` / `apply_access` / `list_access` tools and the operator's
revoke switch — see `docs/postex-p0.md` and `docs/postex-p1.md`). Phases P3–P5
of the blueprint (tunnels, webshells, C2, lateral movement automation, staging)
remain **future work**.

## What P2 adds

P1 could *use* a recorded handle inside its guardrails. P2 makes credential
**reuse** a first-class, operator-visible flow: when applying a handle
discovers new access (the applied session's token also works on another asset,
or the application returns a fresh cookie set), the worker records the
discovery as a **derived session** linked to its parent, the operator sees the
resulting **credential-reuse tree**, and a **dry-run probe** lets the worker —
and through it the operator — test whether a handle opens another asset
*before* anything is recorded.

### (a) Chain recording: `derived_from` — no migration

The chain link lives in the `access_sessions.metadata` JSONB:
`{"derived_from": <parent session id>}`. **No schema migration was needed** —
the JSONB column P0 shipped carries the link, so the fragile
migration-want-list update (the exact pattern that broke CI on 0016) was
avoided entirely; the shipped migration set stays 1..18.

- `record_access` gained an optional `derived_from` input; the tool merges it
  into the metadata JSONB and echoes it in the result.
- The db layer validates the link at record time (`RecordAccessSession`):
  `derived_from` must be a **positive integer naming an existing,
  non-revoked session of the same task** — a dangling, cross-task, malformed
  or revoked-parent link is refused, so a chain can only ever point backwards
  at a real handle the task already holds.
- `AccessSession` mirrors the link into a `DerivedFrom` field on read; a
  broken metadata blob never takes the listing down (scan stays tolerant) —
  the **use path** re-reads the raw metadata and fails closed on anything
  unreadable.

Every chain link is persisted on the child row and surfaced in both listings;
the usage audit remains strictly a use-time log — nothing writes audit rows at
record time, so chain links are tracked in metadata, uses in
`access_session_usage`.

### (b) Chain visualization

- `GET /api/tasks/{id}/access-sessions` (operator ledger): each row now
  carries `derived_from` (parent id, 0 = root) and `children` (direct child
  ids), so the UI can render the credential-reuse tree straight from the
  listing.
- `list_access` (worker listing): the same two fields per row (still capped at
  50, still no references, no metadata).

### (c) `test_access` — the credential-reuse dry-run

`test_access(session_id, asset_id, note?)` asks: *would this recorded handle
work against that asset?* It validates the handle through the **same
`UseAccessSession` guard set** with **one deliberate difference**: the
asset-match guard is relaxed, because testing reuse against an asset *other
than* the one the handle was recorded for is exactly the point. Everything
else holds absolutely: task-scoped, not revoked (whole chain), not expired,
task active, target asset registered in the task, declared-scope gate
(fail closed), audit-write-or-refuse.

- It reports `works` / `does-not-work` with the reason, and writes **one audit
  row per probe** into `access_session_usage` — outcome `applied` (all
  guardrails pass) or `refused` (a guardrail refused), reason prefixed
  `test_access (dry-run)` so probe rows are distinguishable from real uses in
  the audit trail. The 0018 CHECK (`applied|refused`) is unchanged.
- It **never creates a session** and never attaches anything: on `works`, the
  worker's documented next step is to record the discovery itself —
  `record_access(kind, asset_id=<new asset>, derived_from=<this session>)` —
  and using the derived session still requires `apply_access`.
- An audit-write failure refuses the probe: no unaudited check.

Why the relaxation is safe: the probe authorizes nothing. The scope gate
already refused out-of-scope targets, the target asset must be a registered
asset of the task, and the only thing the probe skips — "the handle was
recorded for exactly this asset" — is the fact under test. If the probe
succeeds, the *result* is a new session row (recorded with `derived_from`),
and *using* it goes through the full P1 guard set again.

### (d) Guardrails: chains inherit everything

A derived session is a normal row: every P1 guard applies to it on every use,
unchanged. Two chain-specific rules:

- **Parent revocation propagates at use time.** Revoking a parent does NOT
  rewrite descendants (their audit trails stay intact); instead the use-time
  chain check walks the `derived_from` ancestry and refuses the use when any
  ancestor is revoked. Concretely: `UseAccessSession` and `TestAccessSession`
  both refuse with *"ancestor access session N (label) is revoked: the whole
  derived chain is revoked"*. The walk is **bounded** (`maxChainDepth = 8`)
  and **cycle-safe** (a visited-set refuses a `derived_from` loop), and it
  **fails closed** on any unreadable link (missing ancestor row, unparsable
  `derived_from` metadata anywhere in the ancestry). Revocation propagates
  down only — revoking a child never blocks its parent.
- **Ancestor expiry stays per-session.** A parent's `metadata.expires_at`
  governs the parent, not its descendants: a derived handle is a new value
  (a refreshed token, a new cookie set) with its own lifetime, and it must
  carry its own `expires_at` convention. Malformed expiry or `derived_from`
  metadata anywhere in the chain still fails closed.
- **The scope gate is absolute across chains.** A derived session bound to an
  asset can only serve or be probed against targets inside the task's declared
  scope — same P0 coverage check, on every use, at any chain depth. Recording
  itself is not scope-gated (that is `insert_assets`' gate plus the
  scope-expansion intent flow); *use* is.
- **Every chain link is audited.** The link is persisted (metadata +
  `DerivedFrom`, visible in both listings), and every use, refused use and
  dry-run probe of every chain member lands in `access_session_usage` with who,
  when, against which asset, and why.

### Operator endpoints (unchanged surface, richer rows)

- `GET /api/tasks/{id}/access-sessions` — ledger + chain links (`derived_from`,
  `children`).
- `GET /api/tasks/{id}/access-sessions/{sid}/usage` — audit trail; probe rows
  are identifiable by the `test_access (dry-run)` reason prefix.
- `POST /api/tasks/{id}/access-sessions/{sid}/revoke` — revokes the handle;
  every session derived from it (whole subtree, any depth) fails closed at its
  next use or probe.

## Out of scope (future phases)

No tunnels, no webshells, no C2, no lateral-movement automation: a chain says
*which handles came from where*; nothing walks a chain to act. P3–P5.

## Tests

```
export ARTEX_PG_DSN='postgres://artex:***@127.0.0.1:5447/artextest?sslmode=disable'
go test -p 1 ./...
```

Covered: derived session recorded with the link round-tripping and every
malformed/dangling/cross-task/revoked-parent link refused at record time
(`db/access_session_chain_test.go`, `agent/tools_access_chain_test.go`);
revoke-parent-blocks-descendant-at-use incl. multi-level chains, audit-trail
preservation, revoked-child-doesn't-block-parent, cycle fail-closed, and the
same guard in `test_access`; the dry-run writes one prefixed audit row per
probe and never records a session; the scope gate holds across chains for both
`apply_access` and `test_access`; chain links in both listings and in the
operator DTO (`server/access_sessions_test.go`); migration want-list unchanged
at 1..18 (`db/migrate_test.go`).
