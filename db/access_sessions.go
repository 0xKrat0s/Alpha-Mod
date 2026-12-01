package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// AccessSession is one row of access_sessions: a discovered access handle
// (credential, cookie, token, shell handle) recorded by a worker, linked to its
// task and, when known, its asset. SecretRef is a REFERENCE to where the handle
// lives (a fact/finding id, a file path, a vault key) — never the secret value
// itself. Recording is bookkeeping; nothing reads a row in order to use the
// handle, and no exploitation logic hangs off this table.
//
// Since P2 a row can also be DERIVED from another: metadata carries
// {"derived_from": <parent id>} and the struct mirrors it in DerivedFrom (P2
// session chains / credential-reuse testing — no schema change, the JSONB
// carries the link). DerivedFrom is 0 for a root session.
type AccessSession struct {
	ID          int64           `json:"id"`
	TaskID      int64           `json:"task_id"`
	AssetID     *int64          `json:"asset_id,omitempty"`
	IntentID    *int64          `json:"intent_id,omitempty"` // the discovering worker's intent node, when known
	Kind        string          `json:"kind"`                // credential|cookie|token|shell|session|other
	Label       string          `json:"label"`
	SecretRef   string          `json:"secret_ref,omitempty"`
	Metadata    json.RawMessage `json:"metadata,omitempty"`
	DerivedFrom int64           `json:"derived_from,omitempty"` // parent session id of a chain link (0 = root)
	Source      string          `json:"source"`                 // agent|manual
	CreatedAt   time.Time       `json:"created_at"`
	UpdatedAt   time.Time       `json:"updated_at"`
	RevokedAt   *time.Time      `json:"revoked_at,omitempty"`
}

// accessSessionKinds is the closed set of handle kinds (CHECK in the schema;
// mirrored here so a bad kind is refused with a readable error).
var accessSessionKinds = map[string]bool{
	"credential": true, "cookie": true, "token": true,
	"shell": true, "session": true, "other": true,
}

const accessSessionCols = `id, task_id, asset_id, intent_id, kind, label, secret_ref, metadata, source, created_at, updated_at, revoked_at`

func scanAccessSession(row interface{ Scan(...any) error }) (AccessSession, error) {
	var r AccessSession
	var meta []byte
	err := row.Scan(&r.ID, &r.TaskID, &r.AssetID, &r.IntentID, &r.Kind, &r.Label,
		&r.SecretRef, &meta, &r.Source, &r.CreatedAt, &r.UpdatedAt, &r.RevokedAt)
	if err != nil {
		return r, err
	}
	if len(meta) > 0 {
		r.Metadata = json.RawMessage(meta)
		// Best-effort mirror of the chain link; scan stays tolerant (a broken
		// metadata blob must not take down the listing). The use path re-reads
		// the raw metadata and fails closed on anything unreadable.
		if df, derr := sessionDerivedFrom(r.Metadata); derr == nil {
			r.DerivedFrom = df
		}
	}
	return r, nil
}

// RecordAccessSession stores one discovered access handle. taskID, kind and a
// non-empty label are required; metadata, when given, must be valid JSON.
//
// A metadata {"derived_from": <id>} declares a chain link (P2): the parent must
// be an existing, non-revoked session OF THE SAME TASK and derived_from must be
// an integer — anything else is refused, so a chain can only ever point
// backwards at a real handle the task already holds.
func (s *AssetStore) RecordAccessSession(r AccessSession) (AccessSession, error) {
	if r.TaskID <= 0 {
		return r, fmt.Errorf("task_id is required")
	}
	r.Kind = strings.TrimSpace(r.Kind)
	if !accessSessionKinds[r.Kind] {
		return r, fmt.Errorf("unsupported access kind: %s (credential/cookie/token/shell/session/other)", r.Kind)
	}
	r.Label = strings.TrimSpace(r.Label)
	if r.Label == "" {
		return r, fmt.Errorf("label must not be empty")
	}
	r.SecretRef = strings.TrimSpace(r.SecretRef)
	if r.Source == "" {
		r.Source = "agent"
	}
	if r.Source != "agent" && r.Source != "manual" {
		return r, fmt.Errorf("unsupported source: %s (agent/manual)", r.Source)
	}
	if r.AssetID != nil && *r.AssetID <= 0 {
		r.AssetID = nil
	}
	if r.IntentID != nil && *r.IntentID <= 0 {
		r.IntentID = nil
	}
	if len(r.Metadata) > 0 && !json.Valid(r.Metadata) {
		return r, fmt.Errorf("metadata is not valid JSON")
	}
	if err := s.validateDerivedFrom(r.TaskID, r.Metadata); err != nil {
		return r, err
	}
	var meta any
	if len(r.Metadata) > 0 {
		meta = []byte(r.Metadata)
	}
	row, err := scanAccessSession(s.queryRow(`
INSERT INTO access_sessions(task_id, asset_id, intent_id, kind, label, secret_ref, metadata, source)
VALUES ($1,$2,$3,$4,$5,$6,COALESCE($7,'{}'::jsonb),$8)
RETURNING `+accessSessionCols,
		r.TaskID, r.AssetID, r.IntentID, r.Kind, r.Label, r.SecretRef, meta, r.Source))
	if err != nil {
		return r, err
	}
	return row, nil
}

// validateDerivedFrom checks the metadata chain link of a row about to be
// recorded: derived_from (when present) must be a positive integer naming an
// existing, non-revoked access session of the same task. Refuses instead of
// guessing — a dangling or malformed link would silently break the chain
// guards at use time.
func (s *AssetStore) validateDerivedFrom(taskID int64, meta json.RawMessage) error {
	if len(meta) == 0 {
		return nil
	}
	df, err := sessionDerivedFrom(meta)
	if err != nil {
		return fmt.Errorf("metadata derived_from: %v", err)
	}
	if df == 0 {
		return nil
	}
	parent, err := s.GetAccessSession(taskID, df)
	if err != nil {
		return err
	}
	if parent == nil {
		return fmt.Errorf("derived_from %d: no such access session in task %d (a chain link must name a session of the same task)", df, taskID)
	}
	if parent.RevokedAt != nil {
		return fmt.Errorf("derived_from %d (%s) is revoked: cannot derive a new session from a revoked handle", df, parent.Label)
	}
	return nil
}

// ListAccessSessions returns the task's recorded handles, newest first.
func (s *AssetStore) ListAccessSessions(taskID int64) ([]AccessSession, error) {
	rows, err := s.query(`SELECT `+accessSessionCols+` FROM access_sessions WHERE task_id=$1 ORDER BY id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AccessSession
	for rows.Next() {
		r, err := scanAccessSession(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetAccessSession returns one handle by id, scoped to the task (nil if absent).
func (s *AssetStore) GetAccessSession(taskID, id int64) (*AccessSession, error) {
	r, err := scanAccessSession(s.queryRow(
		`SELECT `+accessSessionCols+` FROM access_sessions WHERE task_id=$1 AND id=$2`, taskID, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// RevokeAccessSession marks a handle revoked (revoked_at=NOW()) when it was not
// already. Reports whether this call revoked it. Descendants are NOT rewritten:
// the chain check at use time (UseAccessSession / TestAccessSession) refuses
// every session whose ancestry contains a revoked row.
func (s *AssetStore) RevokeAccessSession(taskID, id int64) (bool, error) {
	res, err := s.exec(`UPDATE access_sessions SET revoked_at=NOW() WHERE task_id=$1 AND id=$2 AND revoked_at IS NULL`, taskID, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}
