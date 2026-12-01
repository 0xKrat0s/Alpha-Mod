package server

import (
	"log"

	"github.com/Autumn-27/artex/db"
)

// settleScopeExpansion applies the human decision on a scope-expansion approval
// request. Those requests ride the ordinary intercept_pending queue under the
// tool name db.ScopeExpansionToolName; a decision on anything else is ignored.
// Approval rewrites the task scope (source='manual', expanded=true, the intent
// row keeps who decided and when) and closes the intent; denial only closes it.
// Idempotent: no pending intent for the request → no-op.
func (s *Server) settleScopeExpansion(d *db.DB, pendingID int64, allowed bool, approver string) {
	p, err := d.GetInterceptPending(pendingID)
	if err != nil {
		log.Printf("[scope_expansion] intercept %d: read pending: %v", pendingID, err)
		return
	}
	if p == nil || p.ToolName != db.ScopeExpansionToolName {
		return
	}
	if err := d.Assets().SettleScopeExpansionByIntercept(pendingID, allowed, approver); err != nil {
		log.Printf("[scope_expansion] intercept %d: %v", pendingID, err)
	}
}
