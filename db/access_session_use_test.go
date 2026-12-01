package db

import (
	"strings"
	"testing"
	"time"
)

// useFixture records one cookie handle bound to an in-scope subdomain asset.
func useFixture(t *testing.T) (*DB, *AssetStore, int64, int64, int64, AccessSession) {
	t.Helper()
	d, assets, taskID, root := openScopeTestDB(t)
	inAsset, err := assets.UpsertSubdomain(UpsertSubdomainReq{Domain: "use." + root, TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	otherAsset, err := assets.UpsertSubdomain(UpsertSubdomainReq{Domain: "use2." + root, TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	sess, err := assets.RecordAccessSession(AccessSession{
		TaskID: taskID, AssetID: &inAsset, Kind: "cookie",
		Label: "admin cookie", SecretRef: "file:run/cookie.txt",
	})
	if err != nil {
		t.Fatal(err)
	}
	return d, assets, taskID, inAsset, otherAsset, sess
}

func usageOutcome(t *testing.T, assets *AssetStore, taskID, sessionID int64) []SessionUsage {
	t.Helper()
	rows, err := assets.ListSessionUsage(taskID, sessionID)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// TestUseAccessSessionHappyPath: the round trip record → apply → audit. Every
// applied use writes exactly one audit row.
func TestUseAccessSessionHappyPath(t *testing.T) {
	_, assets, taskID, inAsset, _, sess := useFixture(t)

	got, err := assets.UseAccessSession(SessionUseRequest{
		TaskID: taskID, SessionID: sess.ID, AssetID: inAsset,
		UsedBy: "worker-a", Target: "https://use.scope-gate.invalid/admin",
	})
	if err != nil {
		t.Fatalf("happy path use refused: %v", err)
	}
	if got.ID != sess.ID || got.SecretRef != "file:run/cookie.txt" {
		t.Fatalf("use returned %+v, want the recorded row (with its secret_ref)", got)
	}
	rows := usageOutcome(t, assets, taskID, sess.ID)
	if len(rows) != 1 || rows[0].Outcome != "applied" || rows[0].AssetID == nil || *rows[0].AssetID != inAsset {
		t.Fatalf("audit rows after one use = %+v, want one applied row for asset %d", rows, inAsset)
	}
	if rows[0].UsedBy != "worker-a" || rows[0].Target != "https://use.scope-gate.invalid/admin" {
		t.Fatalf("audit row = %+v, want used_by/target recorded", rows[0])
	}

	// A second use writes a second row: audit per use, not per session.
	if _, err := assets.UseAccessSession(SessionUseRequest{TaskID: taskID, SessionID: sess.ID, AssetID: inAsset, UsedBy: "worker-b"}); err != nil {
		t.Fatalf("second use refused: %v", err)
	}
	rows = usageOutcome(t, assets, taskID, sess.ID)
	if len(rows) != 2 {
		t.Fatalf("audit rows after two uses = %d, want 2", len(rows))
	}
}

// TestUseAccessSessionRefusals: every guardrail refuses with a readable
// reason, fails closed, and still leaves a 'refused' audit row.
func TestUseAccessSessionRefusals(t *testing.T) {
	d, assets, taskID, inAsset, otherAsset, sess := useFixture(t)

	assertRefused := func(name string, req SessionUseRequest, wantSub string) {
		t.Helper()
		_, err := assets.UseAccessSession(req)
		if err == nil {
			t.Fatalf("%s: use was allowed, want refusal", name)
		}
		if !strings.Contains(err.Error(), "refused") || !strings.Contains(err.Error(), wantSub) {
			t.Fatalf("%s: error = %v, want refused + %q", name, err, wantSub)
		}
		rows := usageOutcome(t, assets, taskID, req.SessionID)
		if len(rows) == 0 || rows[0].Outcome != "refused" || !strings.Contains(rows[0].Reason, wantSub) {
			t.Fatalf("%s: audit rows = %+v, want newest refused row with reason %q", name, rows, wantSub)
		}
	}

	// Unknown session: refused, no audit row possible (row does not exist).
	if _, err := assets.UseAccessSession(SessionUseRequest{TaskID: taskID, SessionID: 999999, AssetID: inAsset}); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("unknown session: err = %v, want refusal", err)
	}

	// Revoked fails closed.
	if ok, err := assets.RevokeAccessSession(taskID, sess.ID); err != nil || !ok {
		t.Fatalf("revoke = %v %v", ok, err)
	}
	assertRefused("revoked", SessionUseRequest{TaskID: taskID, SessionID: sess.ID, AssetID: inAsset}, "revoked")

	// Expired (metadata expiry convention) fails closed; a present-but-broken
	// expiry fails closed too.
	expired, err := assets.RecordAccessSession(AccessSession{
		TaskID: taskID, AssetID: &inAsset, Kind: "token", Label: "stale token",
		Metadata: []byte(`{"expires_at":"2020-01-01T00:00:00Z"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	assertRefused("expired", SessionUseRequest{TaskID: taskID, SessionID: expired.ID, AssetID: inAsset}, "expired")

	broken, err := assets.RecordAccessSession(AccessSession{
		TaskID: taskID, AssetID: &inAsset, Kind: "token", Label: "broken expiry",
		Metadata: []byte(`{"expires_at":"not-a-time"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	assertRefused("broken expiry", SessionUseRequest{TaskID: taskID, SessionID: broken.ID, AssetID: inAsset}, "unreadable metadata expiry")

	// A live (future) expiry passes: control for the two refusals above.
	live, err := assets.RecordAccessSession(AccessSession{
		TaskID: taskID, AssetID: &inAsset, Kind: "token", Label: "live token",
		Metadata: []byte(`{"expires_at":"2999-01-01T00:00:00Z"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := assets.UseAccessSession(SessionUseRequest{TaskID: taskID, SessionID: live.ID, AssetID: inAsset}); err != nil {
		t.Fatalf("future expiry must not refuse: %v", err)
	}

	// Asset mismatch: the handle belongs to one asset only.
	mis, err := assets.RecordAccessSession(AccessSession{TaskID: taskID, AssetID: &inAsset, Kind: "credential", Label: "bound cred"})
	if err != nil {
		t.Fatal(err)
	}
	assertRefused("asset mismatch", SessionUseRequest{TaskID: taskID, SessionID: mis.ID, AssetID: otherAsset}, "asset mismatch")

	// Scope mismatch: a handle cannot serve an asset outside the declared scope.
	outAsset, err := assets.UpsertSubdomain(UpsertSubdomainReq{Domain: "outside.other.invalid", TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	free, err := assets.RecordAccessSession(AccessSession{TaskID: taskID, Kind: "token", Label: "unbound token"})
	if err != nil {
		t.Fatal(err)
	}
	assertRefused("scope mismatch", SessionUseRequest{TaskID: taskID, SessionID: free.ID, AssetID: outAsset}, "outside the task's declared scope")

	// Asset not registered in this task: refused. No audit row can exist for it
	// (asset_id is an FK and the asset does not exist), so assert the error only.
	if _, err := assets.UseAccessSession(SessionUseRequest{TaskID: taskID, SessionID: free.ID, AssetID: 999999}); err == nil || !strings.Contains(err.Error(), "not registered in task") {
		t.Fatalf("foreign asset: err = %v, want refusal", err)
	}

	// Terminal task: no further use.
	done, err := assets.RecordAccessSession(AccessSession{TaskID: taskID, AssetID: &inAsset, Kind: "cookie", Label: "post-done"})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetStatus(taskID, "done"); err != nil {
		t.Fatal(err)
	}
	assertRefused("terminal task", SessionUseRequest{TaskID: taskID, SessionID: done.ID, AssetID: inAsset}, "no further handle use")

	// Paused task: no further use either.
	if err := d.SetStatus(taskID, "running"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE tasks SET paused=true WHERE id=$1`, taskID); err != nil {
		t.Fatal(err)
	}
	assertRefused("paused task", SessionUseRequest{TaskID: taskID, SessionID: done.ID, AssetID: inAsset}, "paused")

	// Input validation.
	if _, err := assets.UseAccessSession(SessionUseRequest{TaskID: taskID, SessionID: 0, AssetID: inAsset}); err == nil {
		t.Fatal("missing session_id must be refused")
	}
	if _, err := assets.UseAccessSession(SessionUseRequest{TaskID: taskID, SessionID: done.ID, AssetID: 0}); err == nil {
		t.Fatal("missing asset_id must be refused")
	}

	// Sanity: expiry metadata convention round-trips through the helper.
	if exp, err := sessionExpiry([]byte(`{"expires_at":"2020-01-01T00:00:00Z"}`)); err != nil || exp.IsZero() {
		t.Fatalf("sessionExpiry = %v %v, want the parsed time", exp, err)
	}
	if exp, err := sessionExpiry(nil); err != nil || !exp.IsZero() {
		t.Fatalf("sessionExpiry(nil) = %v %v, want zero time", exp, err)
	}
	if _, err := sessionExpiry([]byte(`{"expires_at":7}`)); err == nil {
		t.Fatal("non-string expires_at must error (fail closed)")
	}
	_ = time.Now
}
