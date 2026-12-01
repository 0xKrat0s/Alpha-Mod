package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// gateTask mirrors the hygiene-test setup: one task with a declared root domain,
// toolset wired with the asset store.
func gateTask(t *testing.T) (*db.DB, *db.AssetStore, int64, *ToolSet, string, string) {
	t.Helper()
	d := testDB(t)
	stamp := time.Now().UnixNano()
	root := fmt.Sprintf("gate-%d.invalid", stamp)
	outsideRoot := fmt.Sprintf("gate-out-%d.invalid", stamp)
	task, err := d.CreateTask("scope gate test", "test "+root, nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.DeleteTask(task.ID)
		_, _ = d.Exec(`DELETE FROM intercept_pending WHERE tool_name=$1 AND task_id=$2`, db.ScopeExpansionToolName, task.ID)
		_, _ = d.Exec(`DELETE FROM assets WHERE root_domain IN ($1,$2,$3)`, root, outsideRoot, "planted."+outsideRoot)
	})
	assets := d.Assets()
	if _, err := assets.AddAgentScope(task.ID, "root_domain", root, "goal target", "agent"); err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)
	ts := NewToolSet(store, "planner")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(assets, d.Companies())
	return d, assets, task.ID, ts, root, outsideRoot
}

func callToolJSON(t *testing.T, res interface{ Flatten() string }) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("unmarshal tool result: %v\nraw: %s", err, res.Flatten())
	}
	return out
}

// TestAddTaskScopeExpansionGated: an agent-sourced scope entry covered by the
// declared scope is added directly; an entry that widens the scope is NOT added
// — it becomes a pending scope-expansion intent riding the operator's approval
// queue. A re-request while pending dedupes into the open intent.
func TestAddTaskScopeExpansionGated(t *testing.T) {
	_, assets, taskID, ts, root, outsideRoot := gateTask(t)
	tool := ts.addTaskScope()

	// In-scope: added directly.
	res, err := tool.Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"kind":"subdomain","value":"v1.%s","reason":"in scope"}`, root)), nil)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	if added, _ := out["added"].([]any); len(added) != 1 {
		t.Fatalf("in-scope entry not added: %s", res.Flatten())
	}
	if _, gated := out["pending_scope_expansions"]; gated {
		t.Fatalf("in-scope entry must not be gated: %s", res.Flatten())
	}

	// Out-of-scope: gated.
	res, err = tool.Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"kind":"root_domain","value":%q,"reason":"deliberate widening"}`, outsideRoot)), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	if added, _ := out["added"].([]any); len(added) != 0 {
		t.Fatalf("gated entry must not be added: %s", res.Flatten())
	}
	pending, _ := out["pending_scope_expansions"].([]any)
	if len(pending) != 1 {
		t.Fatalf("want one pending expansion in %s", res.Flatten())
	}
	scope, err := assets.ListTaskScope(taskID)
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range scope {
		if row.Domain == outsideRoot {
			t.Fatalf("gated entry must not be in scope: %+v", scope)
		}
	}
	pend, err := assets.ListPendingScopeExpansions(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(pend) != 1 || pend[0].Kind != "root_domain" || pend[0].Value != outsideRoot {
		t.Fatalf("pending expansions = %+v, want one root_domain intent for %s", pend, outsideRoot)
	}

	// Re-request while pending: dedupes into the open intent.
	res, err = tool.Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"kind":"root_domain","value":%q,"reason":"again"}`, outsideRoot)), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal([]byte(res.Flatten()), &out)
	pending, _ = out["pending_scope_expansions"].([]any)
	if len(pending) != 1 {
		t.Fatalf("re-request must dedupe, got %s", res.Flatten())
	}
	p2, _ := pending[0].(map[string]any)
	gotID, _ := p2["intent_id"].(float64)
	if int64(gotID) != pend[0].ID {
		t.Fatalf("re-request intent = %v, want %d", p2["intent_id"], pend[0].ID)
	}
}

// TestRecordAccessRoundTrip: the worker tool records a typed handle linked to
// the task and asset, with a reference instead of a secret.
func TestRecordAccessRoundTrip(t *testing.T) {
	d, assets, taskID, _, root, _ := gateTask(t)
	assetID, err := d.Assets().UpsertSubdomain(db.UpsertSubdomainReq{Domain: "svc." + root, TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	worker := NewToolSet(nil, "worker")
	worker.SetTaskID(taskID)
	worker.SetAssetStore(assets, d.Companies())
	tool := worker.recordAccess()

	res, err := tool.Call(context.Background(), json.RawMessage(fmt.Sprintf(
		`{"kind":"cookie","label":"dev-admin cookie","secret_ref":"fact 7","asset_id":%d,"metadata":{"session":"authenticated"}}`, assetID)), nil)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatal(err)
	}
	if out["recorded"] != true {
		t.Fatalf("record_access result: %s", res.Flatten())
	}
	id, _ := out["id"].(float64)
	rows, err := assets.ListAccessSessions(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].ID != int64(id) {
		t.Fatalf("access sessions = %+v, want the recorded row %v", rows, id)
	}
	row := rows[0]
	if row.Kind != "cookie" || row.Label != "dev-admin cookie" || row.SecretRef != "fact 7" {
		t.Fatalf("recorded row = %+v", row)
	}
	if row.AssetID == nil || *row.AssetID != assetID {
		t.Fatalf("recorded row asset link = %+v, want %d", row.AssetID, assetID)
	}
	var meta map[string]any
	if err := json.Unmarshal(row.Metadata, &meta); err != nil || meta["session"] != "authenticated" {
		t.Fatalf("metadata round-trip = %s err=%v", row.Metadata, err)
	}
	// Validation: a bad kind is refused.
	res, err = tool.Call(context.Background(), json.RawMessage(`{"kind":"rootkit","label":"x"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Flatten(), "unsupported access kind") {
		t.Fatalf("bad kind must be refused: %s", res.Flatten())
	}
}

// TestOverviewCarriesPendingScopeExpansions: the planner's overview lists the
// task's pending expansions with the prioritize-decision instruction.
func TestOverviewCarriesPendingScopeExpansions(t *testing.T) {
	_, _, _, ts, _, outsideRoot := gateTask(t)
	// No pending intents yet: no key.
	if _, ok := ts.graphOverviewData()["pending_scope_expansions"]; ok {
		t.Fatal("overview must not carry the key without pending intents")
	}
	if _, _, pending, err := ts.as.ProposeAgentScope(ts.taskID, "subdomain", "x."+outsideRoot, "found", "intent 1"); err != nil || !pending {
		t.Fatalf("gate proposal: pending=%v err=%v", pending, err)
	}
	ov := ts.graphOverviewData()
	block, ok := ov["pending_scope_expansions"].(map[string]any)
	if !ok {
		t.Fatalf("overview missing pending_scope_expansions: %v", ov["pending_scope_expansions"])
	}
	items, _ := block["items"].([]map[string]any)
	if len(items) != 1 || items[0]["value"] != "x."+outsideRoot {
		t.Fatalf("overview items = %#v", block["items"])
	}
	instr, _ := block["instruction"].(string)
	if !strings.Contains(instr, "operator") || !strings.Contains(instr, "approv") {
		t.Fatalf("instruction = %q, want the prioritize-decision text", instr)
	}
}
