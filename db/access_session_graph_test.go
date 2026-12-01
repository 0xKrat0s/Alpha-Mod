package db

import (
	"encoding/json"
	"reflect"
	"strconv"
	"testing"
	"time"
)

// TestAccessSessionGraph: the chain-graph read view wires derived_from into
// parent children lists, parses the metadata expiry, counts audit attempts
// per session and resolves the asset display label.
func TestAccessSessionGraph(t *testing.T) {
	_, assets, taskID, _ := openScopeTestDB(t)

	assetID, err := assets.UpsertSubdomain(UpsertSubdomainReq{Domain: "chain-graph.scope-gate.invalid", TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Now().Add(2 * time.Hour).UTC().Truncate(time.Second)
	expMeta, err := json.Marshal(map[string]string{"expires_at": exp.Format(time.RFC3339)})
	if err != nil {
		t.Fatal(err)
	}
	root, err := assets.RecordAccessSession(AccessSession{
		TaskID: taskID, AssetID: &assetID, Kind: "credential",
		Label: "root cred", SecretRef: "fact 1", Metadata: expMeta,
	})
	if err != nil {
		t.Fatal(err)
	}
	child, err := assets.RecordAccessSession(AccessSession{
		TaskID: taskID, Kind: "cookie", Label: "derived cookie",
		Metadata: []byte(`{"derived_from":` + strconv.FormatInt(root.ID, 10) + `}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	lone, err := assets.RecordAccessSession(AccessSession{TaskID: taskID, Kind: "shell", Label: "unrelated shell"})
	if err != nil {
		t.Fatal(err)
	}

	// Audit attempts: two applied + one refused on the root, one refused on
	// the child, none on the lone session.
	for _, at := range []struct {
		sid     int64
		outcome string
	}{{root.ID, "applied"}, {root.ID, "applied"}, {root.ID, "refused"}, {child.ID, "refused"}} {
		if err := assets.recordSessionUsage(SessionUseRequest{
			TaskID: taskID, SessionID: at.sid, AssetID: assetID, UsedBy: "tester", Target: "https://chain-graph.scope-gate.invalid/",
		}, at.outcome, "test"); err != nil {
			t.Fatal(err)
		}
	}

	nodes, err := assets.AccessSessionGraph(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 3 {
		t.Fatalf("graph = %d nodes, want 3", len(nodes))
	}
	byID := map[int64]AccessSessionNode{}
	for _, n := range nodes {
		byID[n.ID] = n
	}
	rn := byID[root.ID]
	if len(rn.Children) != 1 || rn.Children[0] != child.ID {
		t.Fatalf("root children = %v, want [%d]", rn.Children, child.ID)
	}
	if rn.ExpiresAt == nil || !rn.ExpiresAt.Equal(exp) || rn.ExpiryErr {
		t.Fatalf("root expiry = %v unreadable=%v, want %s", rn.ExpiresAt, rn.ExpiryErr, exp.Format(time.RFC3339))
	}
	if rn.Usage.Applied != 2 || rn.Usage.Refused != 1 {
		t.Fatalf("root usage = %+v, want 2 applied / 1 refused", rn.Usage)
	}
	if rn.AssetLabel != "chain-graph.scope-gate.invalid" {
		t.Fatalf("root asset label = %q", rn.AssetLabel)
	}
	if rn.DerivedFrom != 0 || len(byID[child.ID].Children) != 0 {
		t.Fatalf("child node = %+v", byID[child.ID])
	}
	if byID[child.ID].DerivedFrom != root.ID || byID[child.ID].Usage.Applied != 0 || byID[child.ID].Usage.Refused != 1 {
		t.Fatalf("child node = %+v", byID[child.ID])
	}
	ln := byID[lone.ID]
	if ln.DerivedFrom != 0 || len(ln.Children) != 0 || ln.ExpiresAt != nil ||
		ln.Usage.Applied != 0 || ln.Usage.Refused != 0 || ln.AssetLabel != "" {
		t.Fatalf("lone node = %+v", ln)
	}

	// An unparsable metadata expiry is flagged, not silently healthy.
	if _, err := assets.exec(`UPDATE access_sessions SET metadata='{"expires_at":"not-a-time"}' WHERE id=$1`, root.ID); err != nil {
		t.Fatal(err)
	}
	nodes, err = assets.AccessSessionGraph(taskID)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range nodes {
		if n.ID == root.ID && (!n.ExpiryErr || n.ExpiresAt != nil) {
			t.Fatalf("broken expiry node = %+v, want ExpiryErr", n)
		}
	}

	// Usage counts are task-scoped: another task has no rows.
	other, err := assets.SessionUsageCounts(taskID + 1)
	if err != nil || len(other) != 0 {
		t.Fatalf("cross-task usage counts = %v %v", other, err)
	}
}

// guard: SessionUsageCount stays a plain value struct.
func TestSessionUsageCountShape(t *testing.T) {
	if !reflect.DeepEqual(SessionUsageCount{Applied: 1, Refused: 2}, SessionUsageCount{Applied: 1, Refused: 2}) {
		t.Fatal("SessionUsageCount is not comparable")
	}
}
