package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// applyFixture builds on the gate fixture: one in-scope subdomain asset, one
// recorded cookie handle bound to it.
func applyFixture(t *testing.T) (*db.DB, *db.AssetStore, int64, int64, *ToolSet, int64, string, string) {
	t.Helper()
	d, assets, taskID, ts, root, outsideRoot := gateTask(t)
	assetID, err := assets.UpsertSubdomain(db.UpsertSubdomainReq{Domain: "apply." + root, TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	sess, err := assets.RecordAccessSession(db.AccessSession{
		TaskID: taskID, AssetID: &assetID, Kind: "cookie",
		Label: "admin cookie", SecretRef: "file:run/cookie.txt",
	})
	if err != nil {
		t.Fatal(err)
	}
	return d, assets, taskID, assetID, ts, sess.ID, root, outsideRoot
}

func applyRaw(t *testing.T, ts *ToolSet, sessionID, assetID int64) string {
	t.Helper()
	tool := ts.applyAccess()
	raw, err := json.Marshal(map[string]any{
		"session_id": sessionID, "asset_id": assetID,
		"target": "https://apply.invalid/admin", "note": "test use",
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err := tool.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	return res.Flatten()
}

func applyCall(t *testing.T, ts *ToolSet, sessionID, assetID int64) map[string]any {
	t.Helper()
	flat := applyRaw(t, ts, sessionID, assetID)
	var out map[string]any
	if err := json.Unmarshal([]byte(flat), &out); err != nil {
		t.Fatalf("unmarshal tool result: %v\nraw: %s", err, flat)
	}
	return out
}

// TestApplyAccessHappyPath: record → apply round trip through the tools, with
// one audit row per use.
func TestApplyAccessHappyPath(t *testing.T) {
	_, assets, taskID, assetID, ts, sessID, _, _ := applyFixture(t)

	out := applyCall(t, ts, sessID, assetID)
	if applied, _ := out["applied"].(bool); !applied {
		t.Fatalf("apply refused: %v", out)
	}
	if ref, _ := out["secret_ref"].(string); ref != "file:run/cookie.txt" {
		t.Fatalf("secret_ref = %v, want the recorded reference", out["secret_ref"])
	}
	rows, err := assets.ListSessionUsage(taskID, sessID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Outcome != "applied" {
		t.Fatalf("audit rows = %+v, want one applied row", rows)
	}

	// Second use → second row (audit per use).
	out = applyCall(t, ts, sessID, assetID)
	if applied, _ := out["applied"].(bool); !applied {
		t.Fatalf("second apply refused: %v", out)
	}
	if rows, err = assets.ListSessionUsage(taskID, sessID); err != nil || len(rows) != 2 {
		t.Fatalf("audit rows after two uses = %+v err=%v, want 2", rows, err)
	}
}

// TestApplyAccessRefusedOnRevoked: revoking a handle invalidates further use,
// at tool level and with a refused audit row.
func TestApplyAccessRefusedOnRevoked(t *testing.T) {
	_, assets, taskID, assetID, ts, sessID, _, _ := applyFixture(t)

	if ok, err := assets.RevokeAccessSession(taskID, sessID); err != nil || !ok {
		t.Fatalf("revoke = %v %v", ok, err)
	}
	flat := applyRaw(t, ts, sessID, assetID)
	if !strings.Contains(flat, "refused") || !strings.Contains(flat, "revoked") {
		t.Fatalf("revoked use not refused: %s", flat)
	}
	rows, err := assets.ListSessionUsage(taskID, sessID)
	if err != nil || len(rows) != 1 || rows[0].Outcome != "refused" {
		t.Fatalf("audit rows = %+v err=%v, want one refused row", rows, err)
	}
}

// TestApplyAccessRefusedOnAssetMismatch: a handle recorded for asset A cannot
// serve asset B, even when B is in scope.
func TestApplyAccessRefusedOnAssetMismatch(t *testing.T) {
	_, assets, taskID, assetID, ts, sessID, root, _ := applyFixture(t)

	otherID, err := assets.UpsertSubdomain(db.UpsertSubdomainReq{Domain: "apply2." + root, TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	_ = assetID
	flat := applyRaw(t, ts, sessID, otherID)
	if !strings.Contains(flat, "refused") || !strings.Contains(flat, "asset mismatch") {
		t.Fatalf("mismatched use not refused: %s", flat)
	}
	rows, err := assets.ListSessionUsage(taskID, sessID)
	if err != nil || len(rows) != 1 || rows[0].Outcome != "refused" {
		t.Fatalf("audit rows = %+v err=%v, want one refused row", rows, err)
	}
}

// TestApplyAccessRefusedOnScopeMismatch: a handle cannot serve an asset
// outside the declared scope — the P0 gate logic at use time.
func TestApplyAccessRefusedOnScopeMismatch(t *testing.T) {
	_, assets, taskID, assetID, ts, sessID, _, outsideRoot := applyFixture(t)

	out := applyCall(t, ts, sessID, assetID) // in-scope use passes
	if applied, _ := out["applied"].(bool); !applied {
		t.Fatalf("in-scope apply refused: %v", out)
	}
	// An unbound handle (recorded without an asset) applied against an asset
	// outside the declared scope: the scope gate refuses it.
	free, err := assets.RecordAccessSession(db.AccessSession{TaskID: taskID, Kind: "token", Label: "unbound token"})
	if err != nil {
		t.Fatal(err)
	}
	outAsset, err := assets.UpsertSubdomain(db.UpsertSubdomainReq{Domain: "out." + outsideRoot, TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	flat := applyRaw(t, ts, free.ID, outAsset)
	if !strings.Contains(flat, "refused") || !strings.Contains(flat, "scope mismatch") {
		t.Fatalf("out-of-scope use not refused: %s", flat)
	}
	_ = assetID
	rows, err := assets.ListSessionUsage(taskID, free.ID)
	if err != nil || len(rows) != 1 || rows[0].Outcome != "refused" {
		t.Fatalf("audit rows = %+v err=%v, want one refused row", rows, err)
	}
}

// TestListAccessTool: the discovery listing is tiny (no secret_ref, no
// metadata) and shows revocation.
func TestListAccessTool(t *testing.T) {
	_, assets, taskID, _, ts, sessID, _, _ := applyFixture(t)
	if ok, err := assets.RevokeAccessSession(taskID, sessID); err != nil || !ok {
		t.Fatalf("revoke = %v %v", ok, err)
	}
	res, err := ts.listAccess().Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	out := callToolJSON(t, res)
	raw, err := json.Marshal(out["sessions"])
	if err != nil {
		t.Fatal(err)
	}
	listing := string(raw)
	if strings.Contains(listing, "secret_ref") || strings.Contains(listing, "metadata") || strings.Contains(listing, "cookie.txt") {
		t.Fatalf("listing leaks handle details: %s", listing)
	}
	var sessions []map[string]any
	if err := json.Unmarshal(raw, &sessions); err != nil || len(sessions) != 1 {
		t.Fatalf("sessions = %s err=%v, want exactly one summary", listing, err)
	}
	if revoked, _ := sessions[0]["revoked"].(bool); !revoked {
		t.Fatalf("revoked session not shown as revoked: %v", sessions[0])
	}
}
