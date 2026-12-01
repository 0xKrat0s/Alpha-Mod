package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// SessionUseRequest describes ONE attempted use of a recorded access handle:
// the worker asks to attach session SessionID to an outgoing request against
// asset AssetID of the same task. Target is a free-form description of where
// the request will go (URL, host:port) for the audit trail; UsedBy names the
// worker.
type SessionUseRequest struct {
	TaskID    int64
	SessionID int64
	AssetID   int64
	UsedBy    string
	Target    string
}

// SessionUsage is one audit row of access_session_usage: outcome='applied'
// when every use-time guardrail passed, outcome='refused' with the reason when
// one of them refused the use. Refs only — never the handle value.
//
// P2 dry-runs (TestAccessSession, the credential-reuse check) write the same
// two outcomes; their rows are distinguishable by the `test_access (dry-run)`
// prefix on the reason. The schema CHECK (applied|refused) is unchanged — no
// migration for chains: derived_from lives in the access_sessions metadata
// JSONB and the audit schema stays as P1 shipped it.
type SessionUsage struct {
	ID        int64     `json:"id"`
	SessionID int64     `json:"session_id"`
	TaskID    int64     `json:"task_id"`
	AssetID   *int64    `json:"asset_id,omitempty"`
	UsedBy    string    `json:"used_by,omitempty"`
	Target    string    `json:"target,omitempty"`
	Outcome   string    `json:"outcome"` // applied|refused
	Reason    string    `json:"reason,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

const sessionUsageCols = `id, session_id, task_id, asset_id, used_by, target, outcome, reason, created_at`

func scanSessionUsage(row interface{ Scan(...any) error }) (SessionUsage, error) {
	var r SessionUsage
	err := row.Scan(&r.ID, &r.SessionID, &r.TaskID, &r.AssetID, &r.UsedBy, &r.Target, &r.Outcome, &r.Reason, &r.CreatedAt)
	return r, err
}

// maxChainDepth bounds the ancestor walk of a session chain: a use may not
// pay for an unbounded (or cyclic) derived_from graph.
const maxChainDepth = 8

// UseAccessSession attaches a RECORDED access handle to an outgoing request
// against one asset of the same task, validating at use time:
//
//  1. the session exists in THIS task (task-scoped lookup),
//  2. it is not revoked,
//  3. it is not expired (metadata {"expires_at": "<RFC3339>"}; present but
//     unparsable fails closed),
//  4. no ANCESTOR of the session chain (metadata derived_from, P2) is revoked
//     and every chain link is readable — revoking a parent revokes the whole
//     chain at use time (bounded depth, cycle-safe, fail closed on an
//     unreadable link),
//  5. the task is still active (not terminal, not paused),
//  6. the target asset is registered in the task and matches the asset the
//     handle was recorded for (a handle recorded without an asset may serve
//     any in-scope asset of the task),
//  7. the target asset is within the task's declared scope — the same P0
//     coverage check the scope-expansion gate uses (CandidateAutoScope +
//     IsScopeExpansion), failing closed when the declared scope is unreadable.
//
// Any mismatch/revocation refuses the use with a readable error. Every
// attempt against an existing row is audited: 'refused' rows carry the reason,
// and an 'applied' row is written only after all guardrails pass — if the
// audit insert itself fails, the use fails closed too.
func (s *AssetStore) UseAccessSession(req SessionUseRequest) (*AccessSession, error) {
	sess, refusal, err := s.checkSessionUse(req, false)
	if err != nil {
		return nil, err
	}
	if refusal != "" {
		refusal = s.auditRefusal(req, refusal, "")
		return nil, fmt.Errorf("refused: %s", refusal)
	}
	if err := s.recordSessionUsage(req, "applied", ""); err != nil {
		return nil, fmt.Errorf("refused: usage audit row could not be written: %w", err)
	}
	return sess, nil
}

// TestAccessSession is the P2 credential-reuse DRY-RUN: it asks whether a
// recorded handle WOULD be usable against one asset of the same task — without
// attaching anything and without recording a new session. It runs the same
// guard set as UseAccessSession with ONE deliberate difference: the asset-match
// guard is relaxed, because testing reuse of a handle against an asset OTHER
// than the one it was recorded for is exactly the point (a worker probes
// whether S1's secret_ref also opens asset B before recording the discovery as
// a derived session S2). Everything else holds, including the scope gate, the
// chain revocation check and the task-state guard — an out-of-scope asset
// cannot be probed any more than it could be applied to.
//
// The attempt is audited like a use: outcome='applied' (reason prefixed
// `test_access (dry-run)`) when every guardrail passes — "works";
// outcome='refused' with the reason — "does not work". An audit-write failure
// refuses the dry-run: no unaudited probe. No session row is ever created.
func (s *AssetStore) TestAccessSession(req SessionUseRequest) (*AccessSession, error) {
	sess, refusal, err := s.checkSessionUse(req, true)
	if err != nil {
		return nil, err
	}
	if refusal != "" {
		refusal = s.auditRefusal(req, refusal, "test_access (dry-run) refused: ")
		return nil, fmt.Errorf("does not work: %s", refusal)
	}
	reason := "test_access (dry-run): all guardrails pass — no handle attached, no session recorded"
	if err := s.recordSessionUsage(req, "applied", reason); err != nil {
		return nil, fmt.Errorf("does not work: usage audit row could not be written (fail closed): %w", err)
	}
	return sess, nil
}

// checkSessionUse evaluates the full guard set for one use/dry-run attempt.
// relaxAssetMatch (test_access) skips the "asset the handle was recorded for"
// guard only — every other guard holds. Returns the session (when the row
// exists), a refusal reason ("" = pass), or an error that is NOT a refusal
// (missing row / invalid input / store failure — nothing to audit).
func (s *AssetStore) checkSessionUse(req SessionUseRequest, relaxAssetMatch bool) (*AccessSession, string, error) {
	if req.TaskID <= 0 {
		return nil, "", fmt.Errorf("task_id is required")
	}
	if req.SessionID <= 0 {
		return nil, "", fmt.Errorf("session_id is required")
	}
	if req.AssetID <= 0 {
		return nil, "", fmt.Errorf("asset_id is required: a use is always against one asset")
	}
	sess, err := s.GetAccessSession(req.TaskID, req.SessionID)
	if err != nil {
		return nil, "", err
	}
	if sess == nil {
		return nil, "", fmt.Errorf("refused: no access session %d recorded in task %d", req.SessionID, req.TaskID)
	}
	// The row exists from here on, so every refusal lands in the audit log too.
	refuse := func(format string, args ...any) (*AccessSession, string, error) {
		return nil, fmt.Sprintf(format, args...), nil
	}
	if sess.RevokedAt != nil {
		return refuse("access session %d (%s) is revoked", sess.ID, sess.Label)
	}
	exp, perr := sessionExpiry(sess.Metadata)
	if perr != nil {
		return refuse("access session %d (%s) has an unreadable metadata expiry: %v", sess.ID, sess.Label, perr)
	}
	if !exp.IsZero() && time.Now().After(exp) {
		return refuse("access session %d (%s) expired at %s", sess.ID, sess.Label, exp.Format(time.RFC3339))
	}
	if _, derr := sessionDerivedFrom(sess.Metadata); derr != nil {
		return refuse("access session %d (%s) has an unreadable metadata derived_from (fail closed): %v", sess.ID, sess.Label, derr)
	}
	if reason := s.chainAncestorRefusal(req.TaskID, sess); reason != "" {
		return refuse("%s", reason)
	}
	status, paused, err := s.taskRunState(req.TaskID)
	if err != nil {
		return refuse("task state unreadable (fail closed): %v", err)
	}
	if IsTerminal(status) {
		return refuse("task %d is %s: no further handle use", req.TaskID, status)
	}
	if paused {
		return refuse("task %d is paused: no further handle use", req.TaskID)
	}
	asset, err := s.useTargetAsset(req.TaskID, req.AssetID)
	if err != nil {
		return refuse("target asset: %v", err)
	}
	if !relaxAssetMatch && sess.AssetID != nil && *sess.AssetID != req.AssetID {
		return refuse("asset mismatch: session %d was recorded for asset %d, the use targets asset %d",
			sess.ID, *sess.AssetID, req.AssetID)
	}
	// Scope gate: reuse the P0 coverage check so a handle recorded under scope
	// X can never serve (or be probed against) an asset outside X. An asset
	// without scopable identity has nothing to check, same as at insert time.
	if cand, ok := s.CandidateAutoScope(req.TaskID, asset.typ, asset.domain, asset.url, asset.ip); ok {
		expanded, err := s.IsScopeExpansion(req.TaskID, cand)
		if err != nil {
			return refuse("declared scope unreadable (fail closed): %v", err)
		}
		if expanded {
			return refuse("scope mismatch: asset %d (%s) is outside the task's declared scope", req.AssetID, asset.domain)
		}
	}
	return sess, "", nil
}

// chainAncestorRefusal walks the derived_from ancestry of sess (bounded depth,
// cycle-safe) and returns a refusal reason when any ancestor is revoked or a
// chain link is unreadable — fail closed — and "" when the chain is clean.
// Revocation propagates DOWN the chain at use time; the chain itself is never
// rewritten, so the audit trail of every member stays untouched.
func (s *AssetStore) chainAncestorRefusal(taskID int64, sess *AccessSession) string {
	parent := sess.DerivedFrom
	seen := map[int64]bool{sess.ID: true}
	for depth := 1; parent > 0; depth++ {
		if seen[parent] {
			return fmt.Sprintf("access session %d (%s) sits on a derived_from cycle at session %d (fail closed)",
				sess.ID, sess.Label, parent)
		}
		seen[parent] = true
		if depth > maxChainDepth {
			return fmt.Sprintf("access session %d (%s) has a chain deeper than %d links (fail closed)",
				sess.ID, sess.Label, maxChainDepth)
		}
		p, err := s.GetAccessSession(taskID, parent)
		if err != nil {
			return fmt.Sprintf("chain unreadable at ancestor %d (fail closed): %v", parent, err)
		}
		if p == nil {
			return fmt.Sprintf("parent access session %d no longer exists (fail closed)", parent)
		}
		if p.RevokedAt != nil {
			return fmt.Sprintf("ancestor access session %d (%s) is revoked: the whole derived chain is revoked", p.ID, p.Label)
		}
		next, derr := sessionDerivedFrom(p.Metadata)
		if derr != nil {
			return fmt.Sprintf("ancestor access session %d has an unreadable metadata derived_from (fail closed): %v", p.ID, derr)
		}
		parent = next
	}
	return ""
}

// ListSessionUsage returns the audit trail of one handle, newest first.
func (s *AssetStore) ListSessionUsage(taskID, sessionID int64) ([]SessionUsage, error) {
	rows, err := s.query(`SELECT `+sessionUsageCols+` FROM access_session_usage WHERE task_id=$1 AND session_id=$2 ORDER BY id DESC`, taskID, sessionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SessionUsage
	for rows.Next() {
		r, err := scanSessionUsage(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// sessionExpiry reads the metadata expiry convention: {"expires_at":
// "<RFC3339>"}. Absent (or null/empty) → zero time, no error. Present but
// unparsable → an error, so the caller fails closed instead of guessing.
func sessionExpiry(meta json.RawMessage) (time.Time, error) {
	if len(meta) == 0 {
		return time.Time{}, nil
	}
	var m map[string]any
	if err := json.Unmarshal(meta, &m); err != nil {
		return time.Time{}, err
	}
	raw, ok := m["expires_at"]
	if !ok || raw == nil {
		return time.Time{}, nil
	}
	str, ok := raw.(string)
	if !ok || strings.TrimSpace(str) == "" {
		return time.Time{}, fmt.Errorf("expires_at is not a string")
	}
	exp, err := time.Parse(time.RFC3339, strings.TrimSpace(str))
	if err != nil {
		return time.Time{}, fmt.Errorf("expires_at %q is not RFC3339", str)
	}
	return exp, nil
}

// sessionDerivedFrom reads the P2 chain-link convention: metadata
// {"derived_from": <parent id>}. Absent (or 0) → 0, no error. Present but not
// a positive integer (string, float, negative) → an error, so the caller fails
// closed instead of guessing where a handle came from.
func sessionDerivedFrom(meta json.RawMessage) (int64, error) {
	if len(meta) == 0 {
		return 0, nil
	}
	var m map[string]any
	if err := json.Unmarshal(meta, &m); err != nil {
		return 0, err
	}
	raw, ok := m["derived_from"]
	if !ok || raw == nil {
		return 0, nil
	}
	num, ok := raw.(float64)
	if !ok || num != float64(int64(num)) || int64(num) <= 0 {
		return 0, fmt.Errorf("derived_from is not a positive integer")
	}
	return int64(num), nil
}

// taskRunState reads the task's lifecycle status and paused flag.
func (s *AssetStore) taskRunState(taskID int64) (status string, paused bool, err error) {
	err = s.queryRow(`SELECT status, COALESCE(paused,false) FROM tasks WHERE id=$1`, taskID).Scan(&status, &paused)
	if err == sql.ErrNoRows {
		err = fmt.Errorf("task %d does not exist", taskID)
	}
	return status, paused, err
}

// useTargetAsset reads the scope-relevant fields of the target asset and
// verifies the asset is registered in the task.
type useTargetAssetFields struct {
	typ, domain, url, ip string
}

func (s *AssetStore) useTargetAsset(taskID, assetID int64) (useTargetAssetFields, error) {
	var a useTargetAssetFields
	err := s.queryRow(
		`SELECT type, COALESCE(domain,''), COALESCE(url,''), COALESCE(ip,'') FROM assets WHERE id=$1 AND $2 = ANY(task_ids)`,
		assetID, taskID).Scan(&a.typ, &a.domain, &a.url, &a.ip)
	if err == sql.ErrNoRows {
		return a, fmt.Errorf("asset %d is not registered in task %d", assetID, taskID)
	}
	return a, err
}

// recordSessionUsage writes the audit row for one attempt.
func (s *AssetStore) recordSessionUsage(req SessionUseRequest, outcome, reason string) error {
	_, err := s.exec(
		`INSERT INTO access_session_usage(session_id, task_id, asset_id, used_by, target, outcome, reason)
		 VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		req.SessionID, req.TaskID, req.AssetID, req.UsedBy, req.Target, outcome, reason)
	return err
}

// auditRefusal records a refused attempt and returns the reason (annotated if
// the audit row itself failed — the refusal is never silent).
func (s *AssetStore) auditRefusal(req SessionUseRequest, reason, prefix string) string {
	full := prefix + reason
	if aerr := s.recordSessionUsage(req, "refused", full); aerr != nil {
		full += fmt.Sprintf(" (usage audit row failed: %v)", aerr)
	}
	return full
}
