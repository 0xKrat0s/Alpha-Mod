# Post-exploitation P0 — scope-expansion gate + access-session foundation

Status: **P0 implemented** (this document describes what is built on `opt/postex-p0`).
Phases P1–P5 of the post-exploitation blueprint (tunnels, webshells, C2, lateral
movement, staging) are explicitly **future work** and are NOT built here.

## Why

Before P0, a worker that discovered an interesting host outside its task's
declared scope could simply `insert_assets` it and start pivoting: the asset was
registered, an `auto` scope row appeared, and only the network target gate stood
between the worker and the new host. Scope was "coverage scope, not enforced" in
the worst sense — nothing recorded that the task wanted OUT, and nothing gave
the operator a decision point.

## Scope-expansion gate (hard, in Go)

The gate lives in the tool handlers and the db layer — it is code, not a prompt
suggestion:

1. **`insert_assets`** (`agent/tools_insert.go`): for every item, the precise
   scope entry the item would add is computed (`db.CandidateAutoScope`) and
   checked against the declared scope (`db.IsScopeExpansion`). An item outside
   the declared scope is **not registered** (no asset row, no auto scope row, no
   intent anchor) and the tool returns an error entry for that index telling the
   model the pivot is refused. An unreadable declared scope **fails closed**
   (treated as an expansion).
2. **`add_task_scope`** (`agent/tools_insert.go`): the agent-sourced widening
   path goes through `db.ProposeAgentScope`. An entry covered by the declared
   scope is written as before; an entry that widens it is NOT written — it
   becomes a request. This closes the trivial bypass of widening your own scope
   to make an out-of-scope asset in-scope.
3. The operator's manual scope add (`POST /api/...` with `source='manual'`) is
   deliberately **not** gated: the operator is the authority.

### Recording the discovery

`db.CreateScopeExpansionIntent` writes a row into `scope_expansion_intents`
(kind, value, reason, who discovered it) and opens an approval request in the
**existing** `intercept_pending` queue under the tool name `scope_expansion`.
Re-discovering the same value while an intent is still pending dedupes into the
open request — concurrent workers share one approval instead of spamming the
queue.

### Operator approval via the existing intercept machinery

The request appears on the interception approvals page next to ask/target
requests and is settled by the **existing** decide endpoints (single and batch).
`server.settleScopeExpansion` applies the human decision:

- **approved** → the task scope is rewritten: `db.parseAgentScope` re-validates
  the stored kind/value, `task_scope` gets the row (`source='manual'`,
  `expanded=true`, reason naming the intent and the approver) and the intent row
  records `status='approved'`, `scope_id`, `decided_at`, `decided_by`,
  `decision_note`. A stale entry that no longer parses (e.g. its company was
  deleted) is denied with a note instead of left dangling.
- **denied** → the intent is closed with `status='denied'`; no scope change.

Everything rides one row per intent: full audit trail (who discovered, why, who
decided, when, which scope row the approval created).

### Planner awareness

The planner's `graph_overview` data carries `pending_scope_expansions` (items,
total, and an instruction to prioritize getting an operator decision before
dispatching intents that depend on the blocked values). Workers learn about a
refusal at the moment it happens, from the tool result.

## Access-session foundation (recording only)

Migration `0016_sessions.sql` adds:

- `access_sessions` — typed rows (`credential` | `cookie` | `token` | `shell` |
  `session` | `other`) linking a **discovered** access handle to its task and,
  when known, its asset (`asset_id`, FK `ON DELETE SET NULL`) and the
  discovering intent (`intent_id`, no FK — exploration nodes). Rows keep a
  **reference** (`secret_ref`: fact/finding id, file path, vault key), never the
  secret value itself. `metadata` jsonb carries free-form details.
- `scope_expansion_intents` — the gate's queue (schema above).

db CRUD (`db/access_sessions.go`): `RecordAccessSession`, `ListAccessSessions`,
`GetAccessSession` (task-scoped), `RevokeAccessSession` (first call wins).

Workers get the `record_access` tool (`agent/tools_access.go`): RECORD ONLY —
it stores the reference and enables nothing. Nothing in P0 reads a session row
in order to use a handle; using access stays subject to the declared scope, the
target gate and the expansion approval flow.

## Out of scope (future phases)

No tunnels, no webshells, no C2, no lateral movement, no use of recorded
handles. P1–P5 are separate work.

## Tests

```
export ARTEX_PG_DSN='postgres://artex:testpass@127.0.0.1:5445/artextest?sslmode=disable'
go test -p 1 ./...
```

Covered: migration want-list 1..16 (`db/migrate_test.go`); out-of-scope
discovery triggers an intent, not an auto-pivot (`agent/auto_scope_hygiene_test.go`,
`agent/scope_expansion_gate_test.go`); approval rewrites the scope with the
audit trail and denial closes without scope (`db/scope_expansion_test.go`);
sessions CRUD round-trip incl. revoke and validation (`db/scope_expansion_test.go`,
`agent/scope_expansion_gate_test.go`); planner overview carries the pending
intents.
