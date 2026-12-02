package db

import (
	"time"
)

// Access-session chain graph (read side). The chain links live in each row's
// metadata {"derived_from": <parent id>} and are already mirrored into
// AccessSession.DerivedFrom on scan; this file adds the read-shaped view the
// operator UI renders: one node per session with its expiry (parsed with the
// same fail-closed convention the use path applies), its direct children and
// its usage counts (applied/refused attempts from the audit table). Purely
// read-only — nothing here mutates a session, a usage row or an asset.

// AccessSessionNode is one graph node: a session row plus the derived fields
// the chain view needs. Children are direct child ids (parent → child edge =
// derived_from link); Usage counts audit attempts, not successful pivots.
type AccessSessionNode struct {
	AccessSession
	ExpiresAt  *time.Time        `json:"expires_at,omitempty"` // metadata.expires_at (RFC3339), nil = no expiry
	ExpiryErr  bool              `json:"-"`                    // metadata expiry present but unparsable (fail closed at use time)
	Children   []int64           `json:"children"`
	Usage      SessionUsageCount `json:"usage"`
	AssetLabel string            `json:"asset_label,omitempty"` // domain/url/ip of the linked asset, "" when unlinked or unknown
}

// SessionUsageCount aggregates one session's access_session_usage audit rows
// by outcome.
type SessionUsageCount struct {
	Applied int64 `json:"applied"`
	Refused int64 `json:"refused"`
}

// SessionUsageCounts returns applied/refused attempt counts per session id of
// a task (sessions with no attempts are simply absent from the map).
func (s *AssetStore) SessionUsageCounts(taskID int64) (map[int64]SessionUsageCount, error) {
	rows, err := s.query(
		`SELECT session_id, outcome, COUNT(*) FROM access_session_usage WHERE task_id=$1 GROUP BY session_id, outcome`,
		taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	counts := map[int64]SessionUsageCount{}
	for rows.Next() {
		var sid int64
		var outcome string
		var n int64
		if err := rows.Scan(&sid, &outcome, &n); err != nil {
			return nil, err
		}
		c := counts[sid]
		switch outcome {
		case "applied":
			c.Applied = n
		case "refused":
			c.Refused = n
		}
		counts[sid] = c
	}
	return counts, rows.Err()
}

// accessSessionAssetLabels resolves display labels for the given asset ids:
// the first non-empty of domain, url, ip. Unknown ids are absent from the map.
func (s *AssetStore) accessSessionAssetLabels(ids []int64) (map[int64]string, error) {
	labels := map[int64]string{}
	if len(ids) == 0 {
		return labels, nil
	}
	rows, err := s.query(
		`SELECT id, COALESCE(NULLIF(domain,''), NULLIF(url,''), NULLIF(ip,'')) FROM assets WHERE id = ANY($1::bigint[])`,
		ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var label string
		if err := rows.Scan(&id, &label); err != nil {
			return nil, err
		}
		labels[id] = label
	}
	return labels, rows.Err()
}

// AccessSessionGraph returns the task's session chain graph: every session as
// a node (with parsed expiry, direct children and usage counts) plus the asset
// label per node. Read-only; no chain walking happens here — the UI renders
// the tree from derived_from/children and the use path enforces the chain
// guards, so an unparsable metadata link still lists (ExpiryErr flags an
// unreadable expires_at) but never silently looks healthy.
func (s *AssetStore) AccessSessionGraph(taskID int64) ([]AccessSessionNode, error) {
	list, err := s.ListAccessSessions(taskID)
	if err != nil {
		return nil, err
	}
	assetIDs := make([]int64, 0, len(list))
	for _, row := range list {
		if row.AssetID != nil {
			assetIDs = append(assetIDs, *row.AssetID)
		}
	}
	labels, err := s.accessSessionAssetLabels(assetIDs)
	if err != nil {
		return nil, err
	}
	usage, err := s.SessionUsageCounts(taskID)
	if err != nil {
		return nil, err
	}
	out := make([]AccessSessionNode, 0, len(list))
	for _, row := range list {
		node := AccessSessionNode{AccessSession: row, Children: []int64{}, AssetLabel: labels[row.ID]}
		if row.AssetID != nil {
			node.AssetLabel = labels[*row.AssetID]
		}
		if exp, perr := sessionExpiry(row.Metadata); perr != nil {
			node.ExpiryErr = true
		} else if !exp.IsZero() {
			e := exp
			node.ExpiresAt = &e
		}
		if c, ok := usage[row.ID]; ok {
			node.Usage = c
		}
		out = append(out, node)
	}
	// Direct children: parent → child edges from the mirrored derived_from.
	byID := make(map[int64]int, len(out))
	for i, node := range out {
		byID[node.ID] = i
	}
	for _, node := range out {
		if node.DerivedFrom > 0 {
			if i, ok := byID[node.DerivedFrom]; ok {
				out[i].Children = append(out[i].Children, node.ID)
			}
		}
	}
	return out, nil
}
