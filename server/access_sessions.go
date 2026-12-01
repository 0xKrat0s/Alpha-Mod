package server

import (
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
)

// Access-session HTTP handlers (post-exploitation P1; P2 adds the chain
// links). The agent-side write path is the record_access / apply_access /
// test_access tools; these routes serve the UI: the task's handle ledger with
// its credential-reuse trees (derived_from parent + children ids per row),
// the per-handle usage audit, and the operator's revoke switch — revoking
// here immediately invalidates further use of the handle AND of every session
// derived from it (the chain check at use time refuses descendants).

func (s *Server) accessSessionTaskID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return 0, false
	}
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 500, "task id is not numeric")
		return 0, false
	}
	return id, true
}

func accessSessionRowID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	sid, err := strconv.ParseInt(r.PathValue("sid"), 10, 64)
	if err != nil || sid <= 0 {
		writeErr(w, 400, "invalid access session id")
		return 0, false
	}
	return sid, true
}

func accessSessionDTO(row db.AccessSession) map[string]any {
	return map[string]any{
		"id": row.ID, "task_id": row.TaskID, "asset_id": row.AssetID,
		"kind": row.Kind, "label": row.Label, "secret_ref": row.SecretRef,
		"derived_from": row.DerivedFrom,
		"source":       row.Source, "created_at": row.CreatedAt, "updated_at": row.UpdatedAt,
		"revoked": row.RevokedAt != nil, "revoked_at": row.RevokedAt,
	}
}

// accessSessionChildren maps parent session id → direct child ids for a
// listing (P2 credential-reuse trees; the chain link lives in the child's
// metadata {"derived_from": <parent id>}, mirrored in AccessSession.DerivedFrom).
func accessSessionChildren(list []db.AccessSession) map[int64][]int64 {
	children := map[int64][]int64{}
	for _, row := range list {
		if row.DerivedFrom > 0 {
			children[row.DerivedFrom] = append(children[row.DerivedFrom], row.ID)
		}
	}
	return children
}

func (s *Server) listAccessSessions(w http.ResponseWriter, r *http.Request) {
	id, ok := s.accessSessionTaskID(w, r)
	if !ok {
		return
	}
	list, err := s.assetStore().ListAccessSessions(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	children := accessSessionChildren(list)
	out := make([]map[string]any, 0, len(list))
	for _, row := range list {
		dto := accessSessionDTO(row)
		kids := children[row.ID]
		if kids == nil {
			kids = []int64{}
		}
		dto["children"] = kids
		out = append(out, dto)
	}
	writeJSON(w, 200, out)
}

// revokeAccessSession marks a handle revoked; the very next use fails closed —
// and so does the use of every session derived from it (P2: the chain check at
// use time refuses any session whose ancestry contains a revoked row).
func (s *Server) revokeAccessSession(w http.ResponseWriter, r *http.Request) {
	id, ok := s.accessSessionTaskID(w, r)
	if !ok {
		return
	}
	sid, ok := accessSessionRowID(w, r)
	if !ok {
		return
	}
	store := s.assetStore()
	row, err := store.GetAccessSession(id, sid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if row == nil {
		writeErr(w, 404, "access session not found")
		return
	}
	revoked, err := store.RevokeAccessSession(id, sid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"id": sid, "revoked": revoked})
}

func (s *Server) accessSessionUsage(w http.ResponseWriter, r *http.Request) {
	id, ok := s.accessSessionTaskID(w, r)
	if !ok {
		return
	}
	sid, ok := accessSessionRowID(w, r)
	if !ok {
		return
	}
	row, err := s.assetStore().GetAccessSession(id, sid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if row == nil {
		writeErr(w, 404, "access session not found")
		return
	}
	list, err := s.assetStore().ListSessionUsage(id, sid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, list)
}
