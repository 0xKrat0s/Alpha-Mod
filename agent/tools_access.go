package agent

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// recordAccess lets a worker RECORD a discovered access handle: a credential, a
// session cookie, an API token, an interactive shell handle or anything similar
// it found, as a typed row linked to this task and, when known, its asset.
//
// Since P2 it also records SESSION CHAINS: pass derived_from (the session id of
// the handle this discovery came from — e.g. you applied S1's cookie and it
// also worked on another asset) to link the new row as a child of S1. The db
// layer validates the link (parent must be an existing, non-revoked session of
// the same task) and the chain inherits every use-time guardrail, including
// parent revocation.
//
// Recording is bookkeeping only. The tool stores a REFERENCE (secret_ref: where
// the handle lives — a fact/finding id, a file path in the run directory, a
// vault key), never the secret value itself, and it enables nothing: using the
// handle against a target stays subject to the declared scope, the target gate
// and the scope-expansion approval flow.
func (t *ToolSet) recordAccess() actool.CoreTool {
	return writeTool(
		"record_access",
		"Record a DISCOVERED access handle so the task keeps it: a credential, a session cookie, an API token, an interactive shell/session handle, or a similar access artifact you found while working. RECORD ONLY: pass secret_ref as a reference to where the handle lives (a fact/finding id, a file path in your run directory, a vault key) — never the secret value itself. Recording does not authorize using the handle: touching the asset it belongs to stays subject to the declared scope and the platform gates. If the handle is DERIVED from one you (or another worker) already recorded — e.g. an applied session's token also worked elsewhere — pass derived_from to link it into the session chain.",
		obj(map[string]any{
			"kind": map[string]any{
				"type":        "string",
				"enum":        []string{"credential", "cookie", "token", "shell", "session", "other"},
				"description": "what kind of handle this is (required)",
			},
			"label": str("short label, e.g. 'dev-admin cookie for host x' (required)"),
			"secret_ref": str("reference to where the handle lives: fact/finding id, file path, vault key. " +
				"NEVER the secret value itself (optional but strongly recommended)"),
			"asset_id": intp("asset id the handle belongs to (optional; from insert_assets/list_assets)"),
			"derived_from": intp("session id this handle was derived from (optional; P2 session chains). " +
				"Set it when the handle was discovered BY using another recorded session — e.g. the applied session's cookie also worked on a different asset, or applying it returned a fresh cookie set. Must name a recorded, non-revoked session of this task"),
			"metadata": map[string]any{
				"type":        "object",
				"description": "free-form details: username, realm, issuer, expiry, how it was obtained — no raw secrets (optional)",
			},
		}, "kind", "label"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("record_access is not enabled: AssetStore is not initialized"), nil
			}
			if t.taskID <= 0 {
				return actool.Errorf("record_access requires a task context (no current task)"), nil
			}
			var a struct {
				Kind        string         `json:"kind"`
				Label       string         `json:"label"`
				SecretRef   string         `json:"secret_ref"`
				AssetID     *int64         `json:"asset_id"`
				DerivedFrom *int64         `json:"derived_from"`
				Metadata    map[string]any `json:"metadata"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			var meta json.RawMessage
			if len(a.Metadata) > 0 {
				b, err := json.Marshal(a.Metadata)
				if err != nil {
					return actool.Errorf("invalid metadata: " + err.Error()), nil
				}
				meta = b
			}
			if a.DerivedFrom != nil && *a.DerivedFrom > 0 {
				// Merge the chain link into the metadata JSONB (P2 convention:
				// no schema column, the JSONB carries the link).
				var m map[string]any
				if len(meta) > 0 {
					if err := json.Unmarshal(meta, &m); err != nil {
						return actool.Errorf("invalid metadata: " + err.Error()), nil
					}
				}
				if m == nil {
					m = map[string]any{}
				}
				if _, exists := m["derived_from"]; !exists {
					m["derived_from"] = *a.DerivedFrom
				}
				b, err := json.Marshal(m)
				if err != nil {
					return actool.Errorf("invalid metadata: " + err.Error()), nil
				}
				meta = b
			}
			var intentID *int64
			if ri := RunInfoFrom(ctx); ri.IntentID > 0 {
				id := ri.IntentID
				intentID = &id
			}
			row, err := t.as.RecordAccessSession(db.AccessSession{
				TaskID:    t.taskID,
				AssetID:   a.AssetID,
				IntentID:  intentID,
				Kind:      strings.TrimSpace(a.Kind),
				Label:     strings.TrimSpace(a.Label),
				SecretRef: strings.TrimSpace(a.SecretRef),
				Metadata:  meta,
				Source:    "agent",
			})
			if err != nil {
				return actool.Errorf("Error: " + err.Error()), nil
			}
			note := "recorded only — using the handle stays subject to scope and platform gates"
			if row.DerivedFrom > 0 {
				note += "; linked as a derived session of " + strconv.FormatInt(row.DerivedFrom, 10) + " (chain guardrails apply: revoking the parent revokes this session at use time)"
			}
			res, ferr := jsonResult(map[string]any{
				"id": row.ID, "kind": row.Kind, "label": row.Label, "recorded": true,
				"derived_from": row.DerivedFrom,
				"note":         note,
			})
			return res, ferr
		},
	)
}
