-- P1 post-exploitation: usage audit for access sessions.
--
-- One row per apply attempt against a recorded access_sessions handle, written
-- by UseAccessSession at use time: outcome='applied' when every guardrail
-- passed (not revoked, not expired, task active, target asset matches the
-- recorded one, asset within the declared scope) and outcome='refused' with
-- the reason when a guardrail refused the use (fail-closed). The audit keeps
-- the same reference-only discipline as access_sessions itself: who used the
-- handle, against which asset, when, and why a use was refused — never the
-- handle value.

CREATE TABLE IF NOT EXISTS access_session_usage (
    id         BIGSERIAL PRIMARY KEY,
    session_id BIGINT NOT NULL REFERENCES access_sessions(id) ON DELETE CASCADE,
    task_id    BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    asset_id   BIGINT REFERENCES assets(id) ON DELETE SET NULL,
    used_by    TEXT NOT NULL DEFAULT '',
    target     TEXT NOT NULL DEFAULT '',
    outcome    TEXT NOT NULL DEFAULT 'applied' CHECK (outcome IN ('applied','refused')),
    reason     TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_access_session_usage_session
    ON access_session_usage(session_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_access_session_usage_task
    ON access_session_usage(task_id, created_at DESC);
