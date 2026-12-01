# Post-exploitation P1 — safe session USE

Status: **P1 implemented** (built on the P0 foundation: `access_sessions`,
`scope_expansion_intents`, the recording-only `record_access` tool and the
scope-expansion gate — see `docs/postex-p0.md`). Phases P2–P5 of the blueprint
(tunnels, webshells, C2, lateral movement, staging) remain **future work**.

## What P1 adds

P0 could only *record* access handles. P1 makes them *usable*, safely: a worker
can attach a recorded handle (cookie/token/credential/shell reference) to an
outgoing request against an asset of its task, and every use is validated at
use time, fails closed, and is audited.

### The `apply_access` tool (worker)

`apply_access(session_id, asset_id, note?)` asks to use one recorded handle
against one asset. The tool's input names no network destination — the request
that actually dials is declared (and gated) by whichever tool performs it. The db layer (`db.UseAccessSession`) validates **at
use time**:

1. the session exists in **this task** (task-scoped lookup — no cross-task
   reads),
2. it is **not revoked** (`revoked_at` set → refuse),
3. it is **not expired** — metadata convention `{"expires_at": "<RFC3339>"}`;
   present-but-unparsable expiry **fails closed**, absent expiry skips the
   check,
4. the **task is active** — terminal (`done`/`failed`/`timeout`) or paused →
   refuse,
5. the **asset matches**: the target asset must be registered in the task and
   be the asset the handle was recorded for (a handle recorded without an
   asset may serve any in-scope asset of the task),
6. **scope gate**: the target asset must sit inside the task's declared scope
   — the same P0 coverage check the scope-expansion gate uses
   (`CandidateAutoScope` + `IsScopeExpansion`), failing closed when the
   declared scope is unreadable. A handle recorded under scope X can never
   serve an asset outside X, even one the operator later approved into the
   task by a *different* scope line.

Any refusal comes back as a tool error naming the guardrail ("refused: access
session 7 (admin cookie) is revoked" etc.). On success the tool returns the
handle's **reference** (`secret_ref`) — never a secret value; the worker
fetches the handle from where the reference points (fact/file/vault) and
attaches it itself. The request still goes through the platform gates (target
gate, declared scope); `apply_access` authorizes the *handle use*, not the
network action.

### Usage audit (migration `0018_session_usage.sql`)

Every apply attempt against an existing handle writes one
`access_session_usage` row: `outcome='applied'` after all guardrails pass,
`outcome='refused'` with the reason when one refused. Rows carry who used it
(`used_by`), against which asset and target, and when. If the audit insert
itself fails, an otherwise-valid use **fails closed** — no unaudited use.
Schema carries refs only, same discipline as `access_sessions`.

### Worker discovery: `list_access`

`list_access` lists the task's handles (id, kind, label, asset, revoked —
capped at 50, newest first). No `secret_ref`, no metadata: the listing stays
tiny and carries nothing a worker could use directly; applying goes through
`apply_access`.

### Operator revoke endpoint

- `GET  /api/tasks/{id}/access-sessions` — the task's handle ledger,
- `GET  /api/tasks/{id}/access-sessions/{sid}/usage` — one handle's audit trail,
- `POST /api/tasks/{id}/access-sessions/{sid}/revoke` — mark revoked; the very
  next `apply_access` fails closed.

## Out of scope (future phases)

`apply_access` performs no network action itself: no tunnels, no webshells, no
C2, no lateral movement (P2–P5).

## Tests

```
export ARTEX_PG_DSN='postgres://artex:***@127.0.0.1:5445/artextest?sslmode=disable'
go test -p 1 ./...
```

Covered: migration want-list 1..18 (`db/migrate_test.go`); db-level round trip
with audit-per-use and every refusal path — revoked, expired, broken expiry,
asset mismatch, scope mismatch, foreign asset, terminal task, paused task
(`db/access_session_use_test.go`); tool-level apply round trip,
refused-on-revoked, refused-on-asset-mismatch, refused-on-scope-mismatch and
the leak-free `list_access` listing (`agent/tools_access_use_test.go`).
