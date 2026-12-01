package agent

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// applyAccess lets a worker USE a recorded access handle: it asks to attach a
// session from record_access/list_access to an outgoing request against ONE
// asset of this task. The db layer validates at use time — not revoked, not
// expired, task active, the asset matches the one the handle was recorded for
// and sits inside the declared scope (the same coverage check the
// scope-expansion gate uses) — and every attempt is audited. Any refusal comes
// back as a tool error; nothing is attached on a refusal.
//
// The tool hands back the handle's REFERENCE (secret_ref), never a secret
// value: the worker fetches the handle from where the reference points and
// attaches it itself. Using the handle does not lift the platform gates — the
// request still goes through the target gate and the declared scope.
func (t *ToolSet) applyAccess() actool.CoreTool {
	return writeTool(
		"apply_access",
		"Use a RECORDED access session (cookie/token/credential/shell handle you or another worker recorded with record_access) on an outgoing request against ONE asset of this task. Pass the session id and the asset id the request targets; the platform validates at use time — not revoked, not expired, task active, the asset matches the one the handle was recorded for and is inside the declared scope — refuses with the reason otherwise, and audits every attempt. On success you get the handle's secret_ref (a reference, never the secret itself): fetch the handle from there and attach it to your request.",
		obj(map[string]any{
			"session_id": intp("id of the recorded access session (required; from record_access/list_access)"),
			"asset_id":   intp("id of the asset this request targets (required; must be the asset the session was recorded for, or any in-scope asset if the session was recorded without one)"),
			"target":     str("where the request will go, e.g. the URL or host:port (optional, goes into the audit trail)"),
			"note":       str("why you are using this handle (optional, goes into the audit trail)"),
		}, "session_id", "asset_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("apply_access is not enabled: AssetStore is not initialized"), nil
			}
			if t.taskID <= 0 {
				return actool.Errorf("apply_access requires a task context (no current task)"), nil
			}
			var a struct {
				SessionID *int64 `json:"session_id"`
				AssetID   *int64 `json:"asset_id"`
				Target    string `json:"target"`
				Note      string `json:"note"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if a.SessionID == nil || *a.SessionID <= 0 {
				return actool.Errorf("Error: session_id is required"), nil
			}
			if a.AssetID == nil || *a.AssetID <= 0 {
				return actool.Errorf("Error: asset_id is required: a use is always against one asset"), nil
			}
			sess, err := t.as.UseAccessSession(db.SessionUseRequest{
				TaskID:    t.taskID,
				SessionID: *a.SessionID,
				AssetID:   *a.AssetID,
				UsedBy:    t.worker,
				Target:    a.Target,
			})
			if err != nil {
				return actool.Errorf("Error: " + err.Error()), nil
			}
			note := "use authorized and audited; fetch the handle from secret_ref and attach it to your request — the request itself stays subject to the platform gates and the declared scope"
			if a.Note != "" {
				note = a.Note + " — " + note
			}
			return jsonResult(map[string]any{
				"applied":    true,
				"session_id": sess.ID,
				"kind":       sess.Kind,
				"label":      sess.Label,
				"secret_ref": sess.SecretRef,
				"asset_id":   *a.AssetID,
				"note":       note,
			})
		},
	)
}

// listAccess lets a worker discover which access handles are recorded for this
// task (and which are still usable) without pulling their references or
// metadata: the listing stays tiny, and applying one goes through apply_access.
func (t *ToolSet) listAccess() actool.CoreTool {
	return writeTool(
		"list_access",
		fmt.Sprintf("List the access sessions recorded for this task (max %d, newest first): id, kind, label, which asset each belongs to, and whether it is revoked. No references, no metadata — the listing is for picking a session_id to use with apply_access.", maxListAccessSessions),
		obj(map[string]any{}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("list_access is not enabled: AssetStore is not initialized"), nil
			}
			if t.taskID <= 0 {
				return actool.Errorf("list_access requires a task context (no current task)"), nil
			}
			rows, err := t.as.ListAccessSessions(t.taskID)
			if err != nil {
				return actool.Errorf("Error: " + err.Error()), nil
			}
			n := len(rows)
			if n > maxListAccessSessions {
				rows = rows[:maxListAccessSessions]
			}
			type sum struct {
				ID      int64  `json:"id"`
				Kind    string `json:"kind"`
				Label   string `json:"label"`
				AssetID *int64 `json:"asset_id,omitempty"`
				Revoked bool   `json:"revoked"`
			}
			out := make([]sum, 0, len(rows))
			for _, r := range rows {
				out = append(out, sum{ID: r.ID, Kind: r.Kind, Label: r.Label, AssetID: r.AssetID, Revoked: r.RevokedAt != nil})
			}
			return jsonResult(map[string]any{
				"sessions": out,
				"total":    n,
				"note":     "apply one with apply_access (session_id + asset_id); revoked rows fail closed",
			})
		},
	)
}

// maxListAccessSessions bounds the worker-facing listing so a task with a
// large ledger cannot flood a worker's context.
const maxListAccessSessions = 50
