package server

import (
	"net/http"
	"time"

	"github.com/Autumn-27/artex/db"
)

// accessSessionGraphDTO is one node of the chain graph the UI renders: the
// listing DTO fields plus the derived view fields (parsed expiry, direct
// children, usage attempt counts, asset display label).
type accessSessionGraphDTO struct {
	ID          int64                 `json:"id"`
	TaskID      int64                 `json:"task_id"`
	AssetID     *int64                `json:"asset_id,omitempty"`
	AssetLabel  string                `json:"asset_label,omitempty"`
	Kind        string                `json:"kind"`
	Label       string                `json:"label"`
	DerivedFrom int64                 `json:"derived_from"`
	Children    []int64               `json:"children"`
	Source      string                `json:"source"`
	CreatedAt   time.Time             `json:"created_at"`
	UpdatedAt   time.Time             `json:"updated_at"`
	Revoked     bool                  `json:"revoked"`
	RevokedAt   *time.Time            `json:"revoked_at,omitempty"`
	ExpiresAt   *time.Time            `json:"expires_at,omitempty"`
	ExpiryErr   bool                  `json:"expiry_unreadable"`
	Usage       accessSessionUsageDTO `json:"usage"`
}

type accessSessionUsageDTO struct {
	Applied int64 `json:"applied"`
	Refused int64 `json:"refused"`
}

// accessSessionGraph serves GET /api/tasks/{id}/access-sessions/graph: the
// full session-chain view for the task UI. Read-only — the only mutation the
// panel offers is the existing revoke endpoint.
func (s *Server) accessSessionGraph(w http.ResponseWriter, r *http.Request) {
	id, ok := s.accessSessionTaskID(w, r)
	if !ok {
		return
	}
	nodes, err := s.assetStore().AccessSessionGraph(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]accessSessionGraphDTO, 0, len(nodes))
	for _, node := range nodes {
		out = append(out, accessSessionNodeDTO(node))
	}
	writeJSON(w, 200, map[string]any{"sessions": out})
}

// accessSessionNodeDTO flattens one db graph node into the wire shape.
func accessSessionNodeDTO(node db.AccessSessionNode) accessSessionGraphDTO {
	return accessSessionGraphDTO{
		ID: node.ID, TaskID: node.TaskID, AssetID: node.AssetID,
		AssetLabel: node.AssetLabel,
		Kind:       node.Kind, Label: node.Label,
		DerivedFrom: node.DerivedFrom, Children: node.Children,
		Source: node.Source, CreatedAt: node.CreatedAt, UpdatedAt: node.UpdatedAt,
		Revoked: node.RevokedAt != nil, RevokedAt: node.RevokedAt,
		ExpiresAt: node.ExpiresAt, ExpiryErr: node.ExpiryErr,
		Usage: accessSessionUsageDTO{Applied: node.Usage.Applied, Refused: node.Usage.Refused},
	}
}
