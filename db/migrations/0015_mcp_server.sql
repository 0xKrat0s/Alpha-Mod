-- MCP server: scoped access tokens for external agents hitting POST /mcp, the
-- tasks each token created (quota accounting), and the tools/call audit log.
-- Global configuration: none of these tables is part of a task archive.
--
-- Tokens are stored hashed (sha256 of the plaintext, token_hash UNIQUE); the
-- plaintext is shown exactly once at creation and never persisted. token_prefix
-- keeps the first characters visible so an operator can match a token in the
-- list without ever seeing the secret.
CREATE TABLE IF NOT EXISTS api_tokens (
    id               BIGSERIAL PRIMARY KEY,
    name             TEXT NOT NULL,
    token_hash       TEXT NOT NULL UNIQUE,
    token_prefix     TEXT NOT NULL,
    scopes           JSONB NOT NULL DEFAULT '[]'::jsonb,
    company_ids      JSONB NOT NULL DEFAULT '[]'::jsonb,
    max_active_tasks INTEGER NOT NULL DEFAULT 0,
    max_tasks_per_hour INTEGER NOT NULL DEFAULT 0,
    expires_at       TIMESTAMPTZ,
    last_used_at     TIMESTAMPTZ,
    revoked_at       TIMESTAMPTZ,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- One row per task an access token created; drives both the per-hour spawn cap
-- and the active-task cap of the token.
CREATE TABLE IF NOT EXISTS api_token_tasks (
    token_id   BIGINT NOT NULL REFERENCES api_tokens(id) ON DELETE CASCADE,
    task_id    BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (token_id, task_id)
);
CREATE INDEX IF NOT EXISTS idx_api_token_tasks_token ON api_token_tasks(token_id, created_at DESC);

-- Audit trail of every tools/call through the MCP endpoint, refusals included.
-- Args are truncated to 2000 characters and results to 500 on the writer side;
-- rows beyond mcpAuditKeep are trimmed on insert.
CREATE TABLE IF NOT EXISTS mcp_audit_log (
    id          BIGSERIAL PRIMARY KEY,
    token_id    BIGINT NOT NULL,
    token_name  TEXT NOT NULL DEFAULT '',
    tool        TEXT NOT NULL,
    args        TEXT NOT NULL DEFAULT '',
    ok          BOOLEAN NOT NULL DEFAULT FALSE,
    result      TEXT NOT NULL DEFAULT '',
    remote_addr TEXT NOT NULL DEFAULT '',
    duration_ms BIGINT NOT NULL DEFAULT 0,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_mcp_audit_log_token ON mcp_audit_log(token_id, id DESC);
