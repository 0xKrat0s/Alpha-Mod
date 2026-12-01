package server

import (
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// TestAccessSessionGraphDTO: the chain-graph wire shape carries the chain
// view fields (derived_from, children, expiry, usage counts, asset label)
// alongside the listing fields, and revoked/revoked_at stay in sync.
func TestAccessSessionGraphDTO(t *testing.T) {
	exp := time.Date(2026, 12, 24, 18, 0, 0, 0, time.UTC)
	rev := exp.Add(2 * time.Hour)
	asset := int64(77)
	node := db.AccessSessionNode{
		AccessSession: db.AccessSession{
			ID: 12, TaskID: 3, AssetID: &asset, Kind: "cookie",
			Label: "admin cookie", DerivedFrom: 7, Source: "agent",
			CreatedAt: exp.Add(-time.Hour), UpdatedAt: rev, RevokedAt: &rev,
		},
		ExpiresAt:  &exp,
		Children:   []int64{15, 16},
		AssetLabel: "portal.example.com",
		Usage:      db.SessionUsageCount{Applied: 4, Refused: 1},
	}
	dto := accessSessionNodeDTO(node)
	if dto.ID != 12 || dto.TaskID != 3 || dto.Kind != "cookie" || dto.Label != "admin cookie" {
		t.Fatalf("dto identity = %+v", dto)
	}
	if dto.AssetID == nil || *dto.AssetID != 77 || dto.AssetLabel != "portal.example.com" {
		t.Fatalf("dto asset = %v %q", dto.AssetID, dto.AssetLabel)
	}
	if dto.DerivedFrom != 7 {
		t.Fatalf("dto derived_from = %d, want 7", dto.DerivedFrom)
	}
	if len(dto.Children) != 2 || dto.Children[0] != 15 || dto.Children[1] != 16 {
		t.Fatalf("dto children = %v", dto.Children)
	}
	if !dto.Revoked || dto.RevokedAt == nil || !dto.RevokedAt.Equal(rev) {
		t.Fatalf("dto revoked = %v %v", dto.Revoked, dto.RevokedAt)
	}
	if dto.ExpiresAt == nil || !dto.ExpiresAt.Equal(exp) || dto.ExpiryErr {
		t.Fatalf("dto expiry = %v unreadable=%v", dto.ExpiresAt, dto.ExpiryErr)
	}
	if dto.Usage.Applied != 4 || dto.Usage.Refused != 1 {
		t.Fatalf("dto usage = %+v", dto.Usage)
	}

	// A root session with no expiry, no children and no usage renders as the
	// zero shape (children must be an empty list, never null).
	root := accessSessionNodeDTO(db.AccessSessionNode{
		AccessSession: db.AccessSession{ID: 1, TaskID: 3, Kind: "shell", Label: "root"},
		Children:      []int64{},
	})
	if root.DerivedFrom != 0 || len(root.Children) != 0 || root.Revoked ||
		root.ExpiresAt != nil || root.ExpiryErr || root.Usage.Applied != 0 || root.Usage.Refused != 0 {
		t.Fatalf("root dto = %+v", root)
	}
	// An unreadable metadata expiry is surfaced, not silently dropped.
	broken := accessSessionNodeDTO(db.AccessSessionNode{
		AccessSession: db.AccessSession{ID: 2, TaskID: 3, Kind: "token", Label: "bad meta"},
		Children:      []int64{}, ExpiryErr: true,
	})
	if !broken.ExpiryErr || broken.ExpiresAt != nil {
		t.Fatalf("broken expiry dto = %+v", broken)
	}
}
