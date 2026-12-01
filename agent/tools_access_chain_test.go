package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// chainToolFixture builds on the gate fixture: two in-scope assets, an
// out-of-scope asset, a root cookie recorded for the first, and a ToolSet
// wired to the task.
func chainToolFixture(t *testing.T) (*db.DB, *db.AssetStore, int64, int64, int64, int64, *ToolSet, int64, string) {
	t.Helper()
	d, assets, taskID, ts, root, outsideRoot := gateTask(t)
	assetA, err := assets.UpsertSubdomain(db.UpsertSubdomainReq{Domain: "chain-a." + root, TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	assetB, err := assets.UpsertSubdomain(db.UpsertSubdomainReq{Domain: "chain-b." + root, TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	outAsset, err := assets.UpsertSubdomain(db.UpsertSubdomainReq{Domain: "tool-chain-out." + outsideRoot, TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	s1, err := assets.RecordAccessSession(db.AccessSession{
		TaskID: taskID, AssetID: &assetA, Kind: "cookie",
		Label: "root cookie", SecretRef: "file:run/root.txt",
	})
	if err != nil {
		t.Fatal(err)
	}
	return d, assets, taskID, assetA, assetB, outAsset, ts, s1.ID, root
}

func recordRaw(t *testing.T, ts *ToolSet, args map[string]any) string {
	t.Helper()
	tool := ts.recordAccess()
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	res, err := tool.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	return res.Flatten()
}

func recordCall(t *testing.T, ts *ToolSet, args map[string]any) map[string]any {
	t.Helper()
	flat := recordRaw(t, ts, args)
	var out map[string]any
	if err := json.Unmarshal([]byte(flat), &out); err != nil {
		t.Fatalf("record result is not JSON (refused?): %s", flat)
	}
	return out
}

func testAccessCall(t *testing.T, ts *ToolSet, sessionID, assetID int64) map[string]any {
	t.Helper()
	tool := ts.testAccess()
	raw, err := json.Marshal(map[string]any{"session_id": sessionID, "asset_id": assetID, "note": "reuse probe"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := tool.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	return callToolJSON(t, res)
}

// TestRecordDerivedAccessChain: record_access links a derived session into the
// chain (derived_from merged into metadata, echoed in the result), refuses a
// dangling parent, and refuses deriving from a revoked parent.
func TestRecordDerivedAccessChain(t *testing.T) {
	_, assets, taskID, assetB, _, _, ts, s1ID, _ := chainToolFixture(t)

	out := recordCall(t, ts, map[string]any{
		"kind": "cookie", "label": "pivot cookie", "secret_ref": "file:run/pivot.txt",
		"asset_id": assetB, "derived_from": s1ID,
	})
	if rec, _ := out["recorded"].(bool); !rec {
		t.Fatalf("record refused: %v", out)
	}
	if df, _ := out["derived_from"].(float64); int64(df) != s1ID {
		t.Fatalf("derived_from echo = %v, want %d", out["derived_from"], s1ID)
	}
	childID := int64(out["id"].(float64))
	row, err := assets.GetAccessSession(taskID, childID)
	if err != nil || row == nil || row.DerivedFrom != s1ID {
		t.Fatalf("derived row = %+v %v, want DerivedFrom %d", row, err, s1ID)
	}

	// Dangling parent refused through the tool.
	if flat := recordRaw(t, ts, map[string]any{"kind": "token", "label": "bad", "derived_from": 999999}); !strings.Contains(flat, "no such access session") {
		t.Fatalf("dangling parent via tool = %s, want refusal", flat)
	}

	// Revoked parent refused through the tool.
	if ok, err := assets.RevokeAccessSession(taskID, s1ID); err != nil || !ok {
		t.Fatalf("revoke = %v %v", ok, err)
	}
	if flat := recordRaw(t, ts, map[string]any{"kind": "token", "label": "child of revoked", "derived_from": s1ID}); !strings.Contains(flat, "cannot derive") {
		t.Fatalf("revoked parent via tool = %s, want refusal", flat)
	}
}

// TestTestAccessToolDryRun: the tool reports works/does-not-work, audits each
// probe, and never records a session.
func TestTestAccessToolDryRun(t *testing.T) {
	_, assets, taskID, assetA, assetB, outAsset, ts, s1ID, _ := chainToolFixture(t)

	before, err := assets.ListAccessSessions(taskID)
	if err != nil {
		t.Fatal(err)
	}

	// Works across assets (the reuse premise) — audit row written, no session
	// created.
	out := testAccessCall(t, ts, s1ID, assetB)
	if works, _ := out["works"].(bool); !works {
		t.Fatalf("reuse probe refused: %v", out)
	}
	after, err := assets.ListAccessSessions(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) {
		t.Fatalf("sessions before/after probe = %d/%d, want unchanged", len(before), len(after))
	}
	rows, err := assets.ListSessionUsage(taskID, s1ID)
	if err != nil || len(rows) != 1 || rows[0].Outcome != "applied" || !strings.HasPrefix(rows[0].Reason, "test_access (dry-run)") {
		t.Fatalf("probe audit = %+v %v, want one prefixed applied row", rows, err)
	}

	// The relaxation belongs to test_access only: apply_access still refuses
	// the cross-asset use the probe allowed.
	flat := applyRaw(t, ts, s1ID, assetB)
	if !strings.Contains(flat, "asset mismatch") {
		t.Fatalf("apply across assets = %s, want asset-mismatch refusal", flat)
	}
	_ = assetA

	// Scope gate holds in the probe: out-of-scope asset cannot be tested.
	out = testAccessCall(t, ts, s1ID, outAsset)
	if works, _ := out["works"].(bool); works || !strings.Contains(fmt.Sprint(out["reason"]), "declared scope") {
		t.Fatalf("out-of-scope probe = %v, want works=false + scope reason", out)
	}

	// Chain inheritance through the tools: derived child refuses after the
	// parent is revoked.
	out = recordCall(t, ts, map[string]any{
		"kind": "cookie", "label": "child", "asset_id": assetB, "derived_from": s1ID,
	})
	if rec, _ := out["recorded"].(bool); !rec {
		t.Fatalf("record refused: %v", out)
	}
	childID := int64(out["id"].(float64))
	if ok, err := assets.RevokeAccessSession(taskID, s1ID); err != nil || !ok {
		t.Fatalf("revoke parent = %v %v", ok, err)
	}
	out = testAccessCall(t, ts, childID, assetB)
	if works, _ := out["works"].(bool); works || !strings.Contains(fmt.Sprint(out["reason"]), "revoked") {
		t.Fatalf("probe of child after parent revoke = %v, want works=false + revoked reason", out)
	}
}

// TestListAccessChainLinks: the worker listing carries the chain links.
func TestListAccessChainLinks(t *testing.T) {
	_, _, _, assetB, _, _, ts, s1ID, _ := chainToolFixture(t)

	out := recordCall(t, ts, map[string]any{
		"kind": "cookie", "label": "child", "asset_id": assetB, "derived_from": s1ID,
	})
	if rec, _ := out["recorded"].(bool); !rec {
		t.Fatalf("record refused: %v", out)
	}
	childID := int64(out["id"].(float64))

	tool := ts.listAccess()
	res, err := tool.Call(context.Background(), json.RawMessage("{}"), nil)
	if err != nil {
		t.Fatal(err)
	}
	var listing struct {
		Sessions []struct {
			ID          int64   `json:"id"`
			DerivedFrom int64   `json:"derived_from"`
			Children    []int64 `json:"children"`
		} `json:"sessions"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &listing); err != nil {
		t.Fatal(err)
	}
	byID := map[int64]struct {
		DerivedFrom int64
		Children    []int64
	}{}
	for _, s := range listing.Sessions {
		byID[s.ID] = struct {
			DerivedFrom int64
			Children    []int64
		}{s.DerivedFrom, s.Children}
	}
	child, ok := byID[childID]
	if !ok || child.DerivedFrom != s1ID {
		t.Fatalf("listing child entry = %+v, want derived_from %d", child, s1ID)
	}
	parent := byID[s1ID]
	if len(parent.Children) != 1 || parent.Children[0] != childID {
		t.Fatalf("listing parent children = %+v, want [%d]", parent.Children, childID)
	}
}
