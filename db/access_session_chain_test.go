package db

import (
	"fmt"
	"strings"
	"testing"
)

// chainFixture builds the P2 session-chain fixture on the scope-test task: two
// in-scope subdomain assets (A: the asset the root handle was recorded for,
// B: the pivot target), one out-of-scope asset, and one root cookie handle S1
// recorded for A.
func chainFixture(t *testing.T) (*DB, *AssetStore, int64, int64, int64, int64, AccessSession) {
	t.Helper()
	d, assets, taskID, root := openScopeTestDB(t)
	assetA, err := assets.UpsertSubdomain(UpsertSubdomainReq{Domain: "chain." + root, TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	assetB, err := assets.UpsertSubdomain(UpsertSubdomainReq{Domain: "pivot." + root, TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	outAsset, err := assets.UpsertSubdomain(UpsertSubdomainReq{Domain: "chain-outside.other.invalid", TaskID: taskID})
	if err != nil {
		t.Fatal(err)
	}
	s1, err := assets.RecordAccessSession(AccessSession{
		TaskID: taskID, AssetID: &assetA, Kind: "cookie",
		Label: "root cookie", SecretRef: "file:run/root.txt",
	})
	if err != nil {
		t.Fatal(err)
	}
	return d, assets, taskID, assetA, assetB, outAsset, s1
}

// deriveFrom records a child of parentID bound to assetID (assetID may be 0).
func deriveFrom(t *testing.T, assets *AssetStore, taskID, parentID, assetID int64, label string) AccessSession {
	t.Helper()
	meta := fmt.Sprintf(`{"derived_from":%d,"how":"reused cookie set"}`, parentID)
	var asset *int64
	if assetID > 0 {
		asset = &assetID
	}
	child, err := assets.RecordAccessSession(AccessSession{
		TaskID: taskID, AssetID: asset, Kind: "cookie", Label: label,
		SecretRef: "file:run/" + label + ".txt", Metadata: []byte(meta),
	})
	if err != nil {
		t.Fatalf("record derived session %q: %v", label, err)
	}
	return child
}

// TestDerivedFromChainRecorded: a derived session records with the chain link
// in its metadata, the link mirrors into DerivedFrom on read, and every
// malformed or dangling link is refused at record time.
func TestDerivedFromChainRecorded(t *testing.T) {
	_, assets, taskID, _, assetB, _, s1 := chainFixture(t)

	s2 := deriveFrom(t, assets, taskID, s1.ID, assetB, "pivot cookie")
	got, err := assets.GetAccessSession(taskID, s2.ID)
	if err != nil || got == nil {
		t.Fatalf("read back derived session: %v %v", got, err)
	}
	if got.DerivedFrom != s1.ID {
		t.Fatalf("derived session %d DerivedFrom = %d, want %d", got.ID, got.DerivedFrom, s1.ID)
	}
	if df, err := sessionDerivedFrom(got.Metadata); err != nil || df != s1.ID {
		t.Fatalf("metadata derived_from = %d %v, want %d", df, err, s1.ID)
	}
	// The parent is untouched: root session, no link.
	root, err := assets.GetAccessSession(taskID, s1.ID)
	if err != nil || root == nil || root.DerivedFrom != 0 {
		t.Fatalf("root session DerivedFrom = %+v %v, want 0", root, err)
	}

	// Dangling parent: refused.
	if _, err := assets.RecordAccessSession(AccessSession{
		TaskID: taskID, Kind: "token", Label: "bad parent",
		Metadata: []byte(`{"derived_from":999999}`),
	}); err == nil || !strings.Contains(err.Error(), "no such access session") {
		t.Fatalf("dangling derived_from: err = %v, want refusal", err)
	}
	// Non-integer link: refused (fail closed).
	if _, err := assets.RecordAccessSession(AccessSession{
		TaskID: taskID, Kind: "token", Label: "string parent",
		Metadata: []byte(`{"derived_from":"seven"}`),
	}); err == nil || !strings.Contains(err.Error(), "not a positive integer") {
		t.Fatalf("non-integer derived_from: err = %v, want refusal", err)
	}
}

// TestDerivedFromCrossTaskRefused: a chain link can only name a session of the
// SAME task — the parent lookup is task-scoped.
func TestDerivedFromCrossTaskRefused(t *testing.T) {
	d, assets, _, _, _, _, s1 := chainFixture(t)
	other, err := d.CreateTask("chain other task", "other", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(other.ID) })
	if _, err := assets.RecordAccessSession(AccessSession{
		TaskID: other.ID, Kind: "cookie", Label: "cross-task child",
		Metadata: fmt.Appendf(nil, `{"derived_from":%d}`, s1.ID),
	}); err == nil || !strings.Contains(err.Error(), "no such access session") {
		t.Fatalf("cross-task derived_from: err = %v, want refusal", err)
	}
}

// TestRevokeParentBlocksDescendantAtUse: revoking a parent revokes the whole
// derived chain AT USE TIME (bounded walk, no rows rewritten — the audit trail
// of every member stays intact), a revoked child does not block its parent,
// and a cyclic chain fails closed.
func TestRevokeParentBlocksDescendantAtUse(t *testing.T) {
	d, assets, taskID, assetA, assetB, _, s1 := chainFixture(t)

	s2 := deriveFrom(t, assets, taskID, s1.ID, assetB, "level-2")
	s3 := deriveFrom(t, assets, taskID, s2.ID, assetA, "level-3")

	// Control: the whole chain applies before revocation (each session
	// against the asset it was recorded for — s2 for B, s3 for A).
	for _, tc := range []struct {
		sess AccessSession
		to   int64
	}{{s2, assetB}, {s3, assetA}} {
		if _, err := assets.UseAccessSession(SessionUseRequest{TaskID: taskID, SessionID: tc.sess.ID, AssetID: tc.to, UsedBy: "w"}); err != nil {
			t.Fatalf("use of session %d refused before revocation: %v", tc.sess.ID, err)
		}
	}

	// Revoke the ROOT: both descendants refuse at use time.
	if ok, err := assets.RevokeAccessSession(taskID, s1.ID); err != nil || !ok {
		t.Fatalf("revoke root = %v %v", ok, err)
	}
	for _, tc := range []struct {
		sess AccessSession
		to   int64
	}{{s2, assetB}, {s3, assetA}} {
		_, err := assets.UseAccessSession(SessionUseRequest{TaskID: taskID, SessionID: tc.sess.ID, AssetID: tc.to, UsedBy: "w"})
		if err == nil || !strings.Contains(err.Error(), "ancestor access session") || !strings.Contains(err.Error(), "revoked") {
			t.Fatalf("use of descendant %d after root revoke: err = %v, want ancestor-revoked refusal", tc.sess.ID, err)
		}
	}
	// Refusals are audited with the chain reason.
	rows, err := assets.ListSessionUsage(taskID, s3.ID)
	if err != nil || len(rows) == 0 || rows[0].Outcome != "refused" || !strings.Contains(rows[0].Reason, "ancestor access session") {
		t.Fatalf("descendant audit rows = %+v %v, want newest refused row naming the revoked ancestor", rows, err)
	}
	// The descendants' own rows were never rewritten: the earlier applied uses
	// are still in the audit trail.
	if len(rows) < 2 {
		t.Fatalf("audit trail of descendant = %d rows, want the earlier applied use preserved", len(rows))
	}

	// A revoked CHILD does not block its parent (revocation propagates down,
	// never up).
	s4 := deriveFrom(t, assets, taskID, s2.ID, assetA, "level-4")
	if ok, err := assets.RevokeAccessSession(taskID, s4.ID); err != nil || !ok {
		t.Fatalf("revoke child = %v %v", ok, err)
	}
	if _, err := assets.UseAccessSession(SessionUseRequest{TaskID: taskID, SessionID: s2.ID, AssetID: assetB, UsedBy: "w"}); err == nil {
		t.Fatalf("use of revoked session s2 itself was allowed")
	}

	// test_access inherits the chain guard: probing a descendant of a revoked
	// parent is refused too.
	if _, err := assets.TestAccessSession(SessionUseRequest{TaskID: taskID, SessionID: s3.ID, AssetID: assetB, UsedBy: "w"}); err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("dry-run of descendant after root revoke: err = %v, want refusal", err)
	}

	// Cycle: a raw metadata rewrite creates a loop; the use fails closed.
	// s1 is revoked by this point, so hang the cycle chain off s2 (still
	// unrevoked itself — only its ancestry is).
	c1 := deriveFrom(t, assets, taskID, s2.ID, assetA, "cycle-1")
	c2 := deriveFrom(t, assets, taskID, c1.ID, assetA, "cycle-2")
	if _, err := d.Exec(`UPDATE access_sessions SET metadata=('{"derived_from":' || $1::text || '}')::jsonb WHERE id=$2`, fmt.Sprintf("%d", c2.ID), c1.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := assets.UseAccessSession(SessionUseRequest{TaskID: taskID, SessionID: c2.ID, AssetID: assetA, UsedBy: "w"}); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("cyclic chain use: err = %v, want cycle refusal", err)
	}
}

// TestTestAccessDryRunAuditOnly: the reuse probe reports works/does-not-work,
// writes exactly one audit row per probe (reason prefixed test_access), and
// never records a session.
func TestTestAccessDryRunAuditOnly(t *testing.T) {
	_, assets, taskID, assetA, assetB, _, s1 := chainFixture(t)

	before, err := assets.ListAccessSessions(taskID)
	if err != nil {
		t.Fatal(err)
	}

	// Works: reuse against a DIFFERENT asset than the one recorded (the
	// asset-match guard is the one deliberate relaxation of the probe).
	sess, err := assets.TestAccessSession(SessionUseRequest{
		TaskID: taskID, SessionID: s1.ID, AssetID: assetB, UsedBy: "prober", Target: "https://pivot.admin",
	})
	if err != nil {
		t.Fatalf("reuse probe refused: %v", err)
	}
	if sess.ID != s1.ID {
		t.Fatalf("probe returned session %+v, want the probed row", sess)
	}
	rows, err := assets.ListSessionUsage(taskID, s1.ID)
	if err != nil || len(rows) != 1 || rows[0].Outcome != "applied" ||
		!strings.HasPrefix(rows[0].Reason, "test_access (dry-run)") {
		t.Fatalf("probe audit rows = %+v %v, want one applied row prefixed test_access (dry-run)", rows, err)
	}
	if rows[0].UsedBy != "prober" || rows[0].Target != "https://pivot.admin" {
		t.Fatalf("probe audit row = %+v, want used_by/target recorded", rows[0])
	}

	// No session was created by the probe.
	after, err := assets.ListAccessSessions(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before) {
		t.Fatalf("sessions before/after probe = %d/%d, want unchanged (a dry-run never records)", len(before), len(after))
	}

	// Does-not-work: a revoked handle probes refused, with an audit row.
	if ok, err := assets.RevokeAccessSession(taskID, s1.ID); err != nil || !ok {
		t.Fatalf("revoke = %v %v", ok, err)
	}
	if _, err := assets.TestAccessSession(SessionUseRequest{TaskID: taskID, SessionID: s1.ID, AssetID: assetB, UsedBy: "prober"}); err == nil || !strings.Contains(err.Error(), "does not work") {
		t.Fatalf("probe of revoked handle: err = %v, want does-not-work", err)
	}
	rows, err = assets.ListSessionUsage(taskID, s1.ID)
	if err != nil || len(rows) != 2 || rows[0].Outcome != "refused" ||
		!strings.HasPrefix(rows[0].Reason, "test_access (dry-run) refused") {
		t.Fatalf("probe audit rows after refusal = %+v %v, want newest refused test_access row", rows, err)
	}

	// Control: a fresh handle probes fine on its own recorded asset — the
	// refusal above was the revocation, not the probe path itself.
	row, err := assets.RecordAccessSession(AccessSession{TaskID: taskID, AssetID: &assetA, Kind: "token", Label: "fresh token"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := assets.TestAccessSession(SessionUseRequest{TaskID: taskID, SessionID: row.ID, AssetID: assetA, UsedBy: "prober"}); err != nil {
		t.Fatalf("probe of fresh handle refused: %v", err)
	}
}

// TestScopeGateHoldsAcrossChains: the declared-scope gate is absolute — no
// chain position (root or derived) may serve or even PROBE an out-of-scope
// asset.
func TestScopeGateHoldsAcrossChains(t *testing.T) {
	_, assets, taskID, assetA, assetB, outAsset, s1 := chainFixture(t)

	// A derived session bound to the OUT-OF-SCOPE asset (recording is not
	// scope-gated — that is insert_assets' job) can neither be applied to nor
	// probed against that asset.
	bound := deriveFrom(t, assets, taskID, s1.ID, outAsset, "out-of-scope child")
	for name, fn := range map[string]func() error{
		"apply": func() error {
			_, err := assets.UseAccessSession(SessionUseRequest{TaskID: taskID, SessionID: bound.ID, AssetID: outAsset, UsedBy: "w"})
			return err
		},
		"probe": func() error {
			_, err := assets.TestAccessSession(SessionUseRequest{TaskID: taskID, SessionID: bound.ID, AssetID: outAsset, UsedBy: "w"})
			return err
		},
	} {
		if err := fn(); err == nil || !strings.Contains(err.Error(), "outside the task's declared scope") {
			t.Fatalf("%s of derived session on out-of-scope asset: err = %v, want scope refusal", name, err)
		}
	}

	// The same derived session stays usable on its in-scope assets — the
	// chain itself did not taint it. Probed on B (recorded asset) and A
	// (the reuse relaxation).
	if _, err := assets.TestAccessSession(SessionUseRequest{TaskID: taskID, SessionID: bound.ID, AssetID: assetB, UsedBy: "w"}); err != nil {
		t.Fatalf("derived session on in-scope asset refused: %v", err)
	}
	if _, err := assets.TestAccessSession(SessionUseRequest{TaskID: taskID, SessionID: bound.ID, AssetID: assetA, UsedBy: "w"}); err != nil {
		t.Fatalf("probe of derived session on in-scope asset refused: %v", err)
	}
}
