package server

import (
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
)

// Access-session HTTP handlers (post-exploitation P1). The agent-side write
// path is the record_access / apply_access tools; these routes serve the UI:
// the task's handle ledger, the per-handle usage audit, and the operator's
// revoke switch — revoking here immediately invalidates further use (the
// next apply_access fails closed).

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
		"source": row.Source, "created_at": row.CreatedAt, "updated_at": row.UpdatedAt,
		"revoked": row.RevokedAt != nil, "revoked_at": row.RevokedAt,
	}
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
	out := make([]map[string]any, 0, len(list))
	for _, row := range list {
		out = append(out, accessSessionDTO(row))
	}
	writeJSON(w, 200, out)
}

// revokeAccessSession marks a handle revoked; the very next use fails closed.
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
