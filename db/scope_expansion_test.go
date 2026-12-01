package db

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

// openScopeTestDB opens the test database and creates one task with a declared
// subdomain scope. Cleanup deletes the task (cascades scope rows, expansion
// intents and access sessions) and the approval requests the gate wrote.
func openScopeTestDB(t *testing.T) (*DB, *AssetStore, int64, string) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("scope-expansion gate", "test task", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := d.DeleteTask(task.ID); err != nil {
			t.Errorf("delete task: %v", err)
		}
		_, _ = d.Exec(`DELETE FROM intercept_pending WHERE tool_name=$1 AND task_id=$2`, ScopeExpansionToolName, task.ID)
	})
	assets := d.Assets()
	declaredRoot := "scope-gate.invalid"
	if _, err := assets.AddAgentScope(task.ID, "root_domain", declaredRoot, "goal target", "agent"); err != nil {
		t.Fatal(err)
	}
	return d, assets, task.ID, declaredRoot
}

func TestScopeExpansionGateRefusesAndApproves(t *testing.T) {
	_, assets, taskID, declaredRoot := openScopeTestDB(t)

	// In-scope (under the declared root): written directly, no intent.
	ts, _, pending, err := assets.ProposeAgentScope(taskID, "subdomain", "v1."+declaredRoot, "found v1", "intent 1")
	if err != nil {
		t.Fatal(err)
	}
	if pending {
		t.Fatalf("in-scope entry %s must not be gated: %+v", ts.Domain, ts)
	}
	scope, err := assets.ListTaskScope(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(scope) != 2 { // declared root + the in-scope entry
		t.Fatalf("scope rows = %+v, want declared root + in-scope entry", scope)
	}

	// Out-of-scope: gated, no scope row, pending intent with an approval request.
	_, intent, pending, err := assets.ProposeAgentScope(taskID, "subdomain", "outside.other.invalid", "found outside", "intent 2")
	if err != nil {
		t.Fatal(err)
	}
	if !pending {
		t.Fatal("out-of-scope entry must be gated")
	}
	if intent.Status != "pending" || intent.InterceptID == nil {
		t.Fatalf("intent = %+v, want pending with an intercept id", intent)
	}
	scope, err = assets.ListTaskScope(taskID)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range scope {
		if row.Domain == "outside.other.invalid" {
			t.Fatalf("gated entry must not be in scope: %+v", scope)
		}
	}
	pend, err := assets.ListPendingScopeExpansions(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(pend) != 1 || pend[0].ID != intent.ID {
		t.Fatalf("pending expansions = %+v, want intent %d", pend, intent.ID)
	}
	p, err := assets.db.GetInterceptPending(*intent.InterceptID)
	if err != nil || p == nil {
		t.Fatalf("approval request missing: %v %v", p, err)
	}
	if p.ToolName != ScopeExpansionToolName || p.Status != "pending" {
		t.Fatalf("approval request = %+v", p)
	}

	// Re-discovery while pending dedupes into the open request.
	_, again, pending, err := assets.ProposeAgentScope(taskID, "subdomain", "outside.other.invalid", "found again", "intent 3")
	if err != nil {
		t.Fatal(err)
	}
	if !pending || again.ID != intent.ID {
		t.Fatalf("re-discovery created a new intent %d, want dedupe to %d (%+v)", again.ID, intent.ID, again)
	}
	var n int
	if err := assets.db.QueryRow(`SELECT count(*) FROM intercept_pending WHERE tool_name=$1 AND task_id=$2 AND status='pending'`,
		ScopeExpansionToolName, fmt.Sprintf("%d", taskID)).Scan(&n); err != nil || n != 1 {
		t.Fatalf("approval requests = %d err=%v, want 1", n, err)
	}

	// Approval rewrites the scope with the audit trail.
	if err := assets.SettleScopeExpansionByIntercept(*intent.InterceptID, true, "alice"); err != nil {
		t.Fatal(err)
	}
	scope, err = assets.ListTaskScope(taskID)
	if err != nil {
		t.Fatal(err)
	}
	var approved *TaskScope
	for i := range scope {
		if scope[i].Domain == "outside.other.invalid" {
			approved = &scope[i]
		}
	}
	if approved == nil {
		t.Fatalf("approval must add the scope row: %+v", scope)
	}
	if approved.Source != "manual" || !approved.Expanded {
		t.Fatalf("approved row = %+v, want source=manual expanded=true", approved)
	}
	if strings.Contains(approved.Reason, "scope-expansion intent #") && strings.Contains(approved.Reason, "alice") {
		// the audit trail is on the row
	} else {
		t.Fatalf("approved row reason = %q, want the audit trail", approved.Reason)
	}
	got, err := assets.GetScopeExpansionIntent(taskID, intent.ID)
	if err != nil || got == nil {
		t.Fatalf("intent after approval: %v %v", got, err)
	}
	if got.Status != "approved" || got.ScopeID == nil || got.DecidedBy != "alice" {
		t.Fatalf("intent after approval = %+v", got)
	}

	// Settling again is a no-op (idempotent), and no duplicate scope row appears.
	if err := assets.SettleScopeExpansionByIntercept(*intent.InterceptID, true, "alice"); err != nil {
		t.Fatal(err)
	}
	scope, _ = assets.ListTaskScope(taskID)
	if n := countDomain(scope, "outside.other.invalid"); n != 1 {
		t.Fatalf("approval rewrote %d rows, want 1", n)
	}
}

func TestScopeExpansionDenialClosesWithoutScope(t *testing.T) {
	_, assets, taskID, _ := openScopeTestDB(t)
	_, intent, pending, err := assets.ProposeAgentScope(taskID, "ip", "203.0.113.9", "stray IP", "intent 9")
	if err != nil {
		t.Fatal(err)
	}
	if !pending {
		t.Fatal("out-of-scope entry must be gated")
	}
	if err := assets.SettleScopeExpansionByIntercept(*intent.InterceptID, false, "bob"); err != nil {
		t.Fatal(err)
	}
	got, err := assets.GetScopeExpansionIntent(taskID, intent.ID)
	if err != nil || got == nil {
		t.Fatalf("intent after denial: %v %v", got, err)
	}
	if got.Status != "denied" || got.ScopeID != nil || got.DecidedBy != "bob" {
		t.Fatalf("intent after denial = %+v", got)
	}
	if pend, err := assets.ListPendingScopeExpansions(taskID); err != nil || len(pend) != 0 {
		t.Fatalf("pending after denial = %+v err=%v, want none", pend, err)
	}
}

func TestAccessSessionsCRUDRoundTrip(t *testing.T) {
	_, assets, taskID, _ := openScopeTestDB(t)

	assetID, err := assets.UpsertSubdomain(UpsertSubdomainReq{Domain: "sess.scope-gate.invalid", TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	meta := []byte(`{"username":"svc_backup","realm":"WORKGROUP"}`)
	row, err := assets.RecordAccessSession(AccessSession{
		TaskID: taskID, AssetID: &assetID, Kind: "credential",
		Label: "svc_backup hash", SecretRef: "fact 42", Metadata: meta, Source: "agent",
	})
	if err != nil {
		t.Fatal(err)
	}
	if row.ID <= 0 {
		t.Fatalf("recorded row = %+v", row)
	}
	shell, err := assets.RecordAccessSession(AccessSession{TaskID: taskID, Kind: "shell", Label: "reverse shell handle"})
	if err != nil {
		t.Fatal(err)
	}
	list, err := assets.ListAccessSessions(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 {
		t.Fatalf("list = %+v, want 2 rows", list)
	}
	got, err := assets.GetAccessSession(taskID, row.ID)
	if err != nil || got == nil {
		t.Fatalf("get: %v %v", got, err)
	}
	if got.Kind != "credential" || got.SecretRef != "fact 42" || got.AssetID == nil || *got.AssetID != assetID {
		t.Fatalf("round-trip row = %+v", got)
	}
	var gotMeta, wantMeta map[string]any
	if err := json.Unmarshal(got.Metadata, &gotMeta); err != nil {
		t.Fatalf("metadata round-trip is not JSON: %v (%s)", err, got.Metadata)
	}
	if err := json.Unmarshal(meta, &wantMeta); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(gotMeta, wantMeta) {
		t.Fatalf("metadata round-trip = %s, want %s (jsonb-normalized)", got.Metadata, meta)
	}
	// Task scoping: another task cannot read the row.
	if other, err := assets.GetAccessSession(taskID+1, row.ID); err != nil || other != nil {
		t.Fatalf("cross-task read = %v %v, want nil", other, err)
	}
	// Revoke: first call revokes, second is a no-op.
	ok, err := assets.RevokeAccessSession(taskID, shell.ID)
	if err != nil || !ok {
		t.Fatalf("revoke = %v %v, want true", ok, err)
	}
	if ok, err := assets.RevokeAccessSession(taskID, shell.ID); err != nil || ok {
		t.Fatalf("second revoke = %v %v, want false", ok, err)
	}
	got, _ = assets.GetAccessSession(taskID, shell.ID)
	if got.RevokedAt == nil {
		t.Fatalf("revoked row = %+v, want revoked_at set", got)
	}
	// Validation.
	if _, err := assets.RecordAccessSession(AccessSession{TaskID: taskID, Kind: "nope", Label: "x"}); err == nil {
		t.Fatal("bad kind must be refused")
	}
	if _, err := assets.RecordAccessSession(AccessSession{TaskID: taskID, Kind: "token", Label: "  "}); err == nil {
		t.Fatal("empty label must be refused")
	}
	if _, err := assets.RecordAccessSession(AccessSession{TaskID: 0, Kind: "token", Label: "x"}); err == nil {
		t.Fatal("missing task must be refused")
	}
	if _, err := assets.RecordAccessSession(AccessSession{TaskID: taskID, Kind: "token", Label: "x", Metadata: []byte("{bad")}); err == nil {
		t.Fatal("invalid metadata JSON must be refused")
	}
}

func countDomain(scope []TaskScope, domain string) int {
	n := 0
	for _, r := range scope {
		if r.Domain == domain {
			n++
		}
	}
	return n
}
