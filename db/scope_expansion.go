package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// ScopeExpansionToolName is the intercept_pending tool_name under which
// scope-expansion approval requests ride the operator's ordinary approval
// queue: the request shows up on the interception approvals page next to the
// ask/target requests, and the decide endpoint settles it. The server watches
// for decisions on this tool name and applies the scope rewrite.
const ScopeExpansionToolName = "scope_expansion"

// ScopeExpansionIntent is one row of scope_expansion_intents: an asset an agent
// discovered OUTSIDE its task's declared scope. The gate refuses the pivot and
// records the discovery here instead; only an operator approval rewrites the
// task scope. The row is the audit trail: who discovered it, why, who decided,
// when, and which task_scope row the approval created.
type ScopeExpansionIntent struct {
	ID           int64      `json:"id"`
	TaskID       int64      `json:"task_id"`
	Kind         string     `json:"kind"` // company|root_domain|subdomain|ip|cidr|icp|keyword
	Value        string     `json:"value"`
	Reason       string     `json:"reason,omitempty"`
	DiscoveredBy string     `json:"discovered_by,omitempty"` // e.g. "intent 42"; empty when unknown
	InterceptID  *int64     `json:"intercept_id,omitempty"`  // the approval request in intercept_pending
	Status       string     `json:"status"`                  // pending|approved|denied
	ScopeID      *int64     `json:"scope_id,omitempty"`      // the task_scope row an approval created
	RequestedAt  time.Time  `json:"requested_at"`
	DecidedAt    *time.Time `json:"decided_at,omitempty"`
	DecidedBy    string     `json:"decided_by,omitempty"`
	DecisionNote string     `json:"decision_note,omitempty"`
}

const scopeExpansionCols = `id, task_id, kind, value, reason, discovered_by, intercept_id, status, scope_id, requested_at, decided_at, decided_by, decision_note`

func scanScopeExpansion(row interface{ Scan(...any) error }) (ScopeExpansionIntent, error) {
	var r ScopeExpansionIntent
	err := row.Scan(&r.ID, &r.TaskID, &r.Kind, &r.Value, &r.Reason, &r.DiscoveredBy,
		&r.InterceptID, &r.Status, &r.ScopeID, &r.RequestedAt, &r.DecidedAt, &r.DecidedBy, &r.DecisionNote)
	return r, err
}

// CreateScopeExpansionIntent records an out-of-scope discovery and opens its
// approval request in intercept_pending. One open request per (task, kind,
// value): a re-discovery while an intent is still pending returns the existing
// row with created=false, so concurrent workers share one approval instead of
// spamming the queue. kind/value must already be validated (the callers pass a
// parsed TaskScope through expansionIntentValue).
func (s *AssetStore) CreateScopeExpansionIntent(taskID int64, kind, value, reason, discoveredBy string) (ScopeExpansionIntent, bool, error) {
	if taskID <= 0 {
		return ScopeExpansionIntent{}, false, fmt.Errorf("task_id is required")
	}
	kind, value = strings.TrimSpace(kind), strings.TrimSpace(value)
	if kind == "" || value == "" {
		return ScopeExpansionIntent{}, false, fmt.Errorf("kind and value are required")
	}
	existing, err := scanScopeExpansion(s.queryRow(
		`SELECT `+scopeExpansionCols+` FROM scope_expansion_intents WHERE task_id=$1 AND kind=$2 AND value=$3 AND status='pending' ORDER BY id DESC LIMIT 1`,
		taskID, kind, value))
	if err == nil {
		return existing, false, nil
	}
	if err != sql.ErrNoRows {
		return ScopeExpansionIntent{}, false, err
	}
	input, _ := json.Marshal(map[string]any{
		"expansion": "requested", "kind": kind, "value": value,
		"reason": reason, "discovered_by": discoveredBy,
	})
	why := fmt.Sprintf("scope expansion requested: %s %s — discovered outside the declared scope; approval required before any use", kind, value)
	interceptID, err := s.db.CreateInterceptPending(0, 0, fmt.Sprintf("%d", taskID), discoveredBy, ScopeExpansionToolName, input, why)
	if err != nil {
		return ScopeExpansionIntent{}, false, err
	}
	created, err := scanScopeExpansion(s.queryRow(`
INSERT INTO scope_expansion_intents(task_id, kind, value, reason, discovered_by, intercept_id)
VALUES ($1,$2,$3,COALESCE($4,''),COALESCE($5,''),$6)
RETURNING `+scopeExpansionCols,
		taskID, kind, value, reason, discoveredBy, interceptID))
	if err != nil {
		return ScopeExpansionIntent{}, false, err
	}
	return created, true, nil
}

// ListPendingScopeExpansions returns the task's undecided intents, oldest
// first — the planner's overview carries this list so the planner prioritizes
// getting an operator decision.
func (s *AssetStore) ListPendingScopeExpansions(taskID int64) ([]ScopeExpansionIntent, error) {
	rows, err := s.query(
		`SELECT `+scopeExpansionCols+` FROM scope_expansion_intents WHERE task_id=$1 AND status='pending' ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ScopeExpansionIntent
	for rows.Next() {
		r, err := scanScopeExpansion(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetScopeExpansionIntent returns one intent by id (nil if absent).
func (s *AssetStore) GetScopeExpansionIntent(taskID, id int64) (*ScopeExpansionIntent, error) {
	r, err := scanScopeExpansion(s.queryRow(
		`SELECT `+scopeExpansionCols+` FROM scope_expansion_intents WHERE task_id=$1 AND id=$2`, taskID, id))
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// SettleScopeExpansionByIntercept applies the operator's decision on the
// approval request of intercept_pending id interceptID. Approval rewrites the
// task scope (source='manual', expanded=true, reason pointing at the intent)
// and closes the intent; denial only closes it. A stale entry that no longer
// parses (e.g. its company was deleted) is denied with a note instead of
// left dangling. Idempotent: no pending intent for the request → no-op.
func (s *AssetStore) SettleScopeExpansionByIntercept(interceptID int64, allowed bool, decidedBy string) error {
	if interceptID <= 0 {
		return fmt.Errorf("intercept_id is required")
	}
	decidedBy = strings.TrimSpace(decidedBy)
	if decidedBy == "" {
		decidedBy = "operator"
	}
	intent, err := scanScopeExpansion(s.queryRow(
		`SELECT `+scopeExpansionCols+` FROM scope_expansion_intents WHERE intercept_id=$1 AND status='pending' LIMIT 1`, interceptID))
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		return err
	}
	if !allowed {
		_, err := s.exec(`UPDATE scope_expansion_intents
			SET status='denied', decided_at=NOW(), decided_by=$2, decision_note=$3 WHERE id=$1`,
			intent.ID, decidedBy, "denied via approval request #"+fmt.Sprint(interceptID))
		return err
	}
	ts, parseErr := s.parseAgentScope(intent.Kind, intent.Value)
	if parseErr != nil {
		_, err := s.exec(`UPDATE scope_expansion_intents
			SET status='denied', decided_at=NOW(), decided_by=$2, decision_note=$3 WHERE id=$1`,
			intent.ID, decidedBy, "approved but no longer applicable ("+parseErr.Error()+")")
		return err
	}
	ts.TaskID = intent.TaskID
	ts.Source = "manual" // the operator took the decision
	ts.Expanded = true
	ts.Reason = fmt.Sprintf("scope-expansion intent #%d approved by %s: %s", intent.ID, decidedBy, intent.Reason)
	if err := s.upsertTaskScope(ts); err != nil {
		return err
	}
	scopeID, err := s.scopeRowID(ts)
	if err != nil {
		return err
	}
	_, err = s.exec(`UPDATE scope_expansion_intents
		SET status='approved', scope_id=$2, decided_at=NOW(), decided_by=$3, decision_note=$4 WHERE id=$1`,
		intent.ID, scopeID, decidedBy, "approved via approval request #"+fmt.Sprint(interceptID))
	return err
}

// scopeRowID looks up the id of the scope row uq_task_scope_v2 would hold for
// ts — the row upsertTaskScope just wrote or found already existing.
func (s *AssetStore) scopeRowID(ts TaskScope) (int64, error) {
	var companyID int64
	if ts.CompanyID != nil {
		companyID = *ts.CompanyID
	}
	var id int64
	err := s.queryRow(`SELECT id FROM task_scope
		WHERE task_id=$1 AND kind=$2 AND COALESCE(domain,'')=$3 AND COALESCE(net::text,'')=$4
		  AND COALESCE(company_id,0)=$5 AND COALESCE(value,'')=$6`,
		ts.TaskID, ts.Kind, ts.Domain, ts.Net, companyID, ts.Value).Scan(&id)
	return id, err
}
