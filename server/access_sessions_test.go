package server

import (
	"reflect"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestAccessSessionChainChildren: the operator listing groups derived sessions
// under their parents (P2 credential-reuse trees) and the DTO carries the
// derived_from link.
func TestAccessSessionChainChildren(t *testing.T) {
	list := []db.AccessSession{
		{ID: 1, Kind: "cookie", Label: "root"},
		{ID: 2, Kind: "cookie", Label: "child", DerivedFrom: 1},
		{ID: 3, Kind: "token", Label: "grandchild", DerivedFrom: 2},
		{ID: 4, Kind: "token", Label: "second child of root", DerivedFrom: 1},
		{ID: 5, Kind: "shell", Label: "unrelated"},
	}
	got := accessSessionChildren(list)
	want := map[int64][]int64{
		1: {2, 4},
		2: {3},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("accessSessionChildren = %+v, want %+v", got, want)
	}

	dto := accessSessionDTO(list[2])
	if df, _ := dto["derived_from"].(int64); df != 2 {
		t.Fatalf("DTO derived_from = %v, want 2", dto["derived_from"])
	}
	// Roots and orphans have no children entry.
	if _, ok := got[5]; ok {
		t.Fatalf("session 5 has no children, got an entry: %+v", got[5])
	}
}
