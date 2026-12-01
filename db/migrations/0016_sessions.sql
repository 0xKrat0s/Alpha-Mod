-- P0 post-exploitation foundation: discovered access handles and scope-expansion
-- intents.
--
-- access_sessions stores access handles a worker DISCOVERED (credential refs,
-- cookies, tokens, shell handles) as typed rows linked to the task and, when
-- known, the asset. Rows keep a reference (secret_ref: a fact/finding id, a file
-- path, a vault key), never the secret value itself. Recording is bookkeeping:
-- nothing in this phase uses a handle.
--
-- scope_expansion_intents is the queue behind the scope-expansion gate. When a
-- worker discovers an asset outside the task's declared scope, the gate refuses
-- the pivot (no asset row, no scope row) and records an intent here instead.
-- intercept_id links the intent to its approval request in intercept_pending
-- (tool_name 'scope_expansion'), so the operator decides it through the existing
-- interception approvals machinery. On approval the task_scope row is written
-- with source='manual' / expanded=true and scope_id points at it; the intent row
-- keeps the audit trail (who discovered, who decided, when, the note).

CREATE TABLE IF NOT EXISTS access_sessions (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    asset_id   BIGINT REFERENCES assets(id) ON DELETE SET NULL,
    intent_id  BIGINT,
    kind       TEXT NOT NULL CHECK (kind IN ('credential','cookie','token','shell','session','other')),
    label      TEXT NOT NULL,
    secret_ref TEXT NOT NULL DEFAULT '',
    metadata   JSONB NOT NULL DEFAULT '{}'::jsonb,
    source     TEXT NOT NULL DEFAULT 'agent' CHECK (source IN ('agent','manual')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ
);
DROP TRIGGER IF EXISTS trg_access_sessions_upd ON access_sessions;
CREATE TRIGGER trg_access_sessions_upd BEFORE UPDATE ON access_sessions
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();
CREATE INDEX IF NOT EXISTS idx_access_sessions_task ON access_sessions(task_id, created_at DESC);

CREATE TABLE IF NOT EXISTS scope_expansion_intents (
    id            BIGSERIAL PRIMARY KEY,
    task_id       BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    kind          TEXT NOT NULL CHECK (kind IN ('company','root_domain','subdomain','ip','cidr','icp','keyword')),
    value         TEXT NOT NULL DEFAULT '',
    reason        TEXT NOT NULL DEFAULT '',
    discovered_by TEXT NOT NULL DEFAULT '',
    intercept_id  BIGINT REFERENCES intercept_pending(id) ON DELETE SET NULL,
    status        TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','denied')),
    scope_id      BIGINT,
    requested_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    decided_at    TIMESTAMPTZ,
    decided_by    TEXT NOT NULL DEFAULT '',
    decision_note TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_scope_expansion_pending
    ON scope_expansion_intents(task_id, requested_at DESC) WHERE status = 'pending';
