package db

import (
	"database/sql"
	"errors"
	"net"
	"net/netip"
	"strings"
)

func isDisallowedInitialGoalHost(host string) bool {
	h := DomainKey(host)
	return h == "" ||
		h == "localhost" ||
		strings.HasSuffix(h, ".localhost") ||
		h == "localdomain" ||
		strings.HasSuffix(h, ".localdomain")
}

// nat64InitialScopePrefix is the well-known NAT64 prefix; an address under it
// embeds an IPv4 address in its last 32 bits that must be re-checked.
var nat64InitialScopePrefix = netip.MustParsePrefix("64:ff9b::/96")

// isNeverAllowedInitialScopeIP refuses exact-IP scope seeds to addresses that
// must never be granted from a task goal: unspecified, loopback, link-local
// (including the cloud metadata service), multicast, and NAT64 forms of the
// same. It is the fork-side equivalent of the upstream seed gate's
// sandbox.IsNeverAllowedIP check (the sandbox package does not exist here).
func isNeverAllowedInitialScopeIP(addr netip.Addr) bool {
	if !addr.IsValid() || addr.IsUnspecified() {
		return true
	}
	a := addr.Unmap()
	if a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsMulticast() || a.IsInterfaceLocalMulticast() {
		return true
	}
	if a.Is6() && nat64InitialScopePrefix.Contains(a) {
		b := a.As16()
		v4 := netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})
		return isNeverAllowedInitialScopeIP(v4)
	}
	return false
}

// initialScopeQuerier abstracts the query surface used while seeding: either
// the open transaction or the database handle.
type initialScopeQuerier interface {
	QueryRow(query string, args ...any) *sql.Row
	Query(query string, args ...any) (*sql.Rows, error)
}

// initialScopeQ returns the querier for the store, preferring the transaction.
func (s *AssetStore) initialScopeQ() (initialScopeQuerier, error) {
	if s.tx != nil {
		return s.tx, nil
	}
	if s.db != nil {
		return s.db.DB, nil
	}
	return nil, errors.New("no database connection")
}

// loadInitialScopeBlockRules returns all enabled global asset_intercept_rules
// and task-level block rules for taskID using q (either a transaction or *DB).
func loadInitialScopeBlockRules(q initialScopeQuerier, taskID int64) ([]AssetInterceptRule, error) {
	if q == nil {
		return nil, errors.New("no database connection")
	}
	var out []AssetInterceptRule
	rows, err := q.Query(`SELECT id, enabled, kind, pattern, COALESCE(note,'') FROM asset_intercept_rules WHERE enabled = TRUE ORDER BY id`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var r AssetInterceptRule
		if err := rows.Scan(&r.ID, &r.Enabled, &r.Kind, &r.Pattern, &r.Note); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if taskID > 0 {
		trows, err := q.Query(`SELECT id, enabled, kind, pattern, COALESCE(note,'') FROM task_intercept_rules WHERE task_id=$1 AND action='block' AND enabled = TRUE ORDER BY id`, taskID)
		if err != nil {
			return nil, err
		}
		for trows.Next() {
			var r AssetInterceptRule
			if err := trows.Scan(&r.ID, &r.Enabled, &r.Kind, &r.Pattern, &r.Note); err != nil {
				trows.Close()
				return nil, err
			}
			out = append(out, r)
		}
		if err := trows.Err(); err != nil {
			trows.Close()
			return nil, err
		}
		if err := trows.Close(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// lockTaskRowForInitialScopeWrite serialises concurrent seed attempts on one
// task by taking a row lock on the task itself.
func lockTaskRowForInitialScopeWrite(tx *sql.Tx, taskID int64) error {
	if _, err := tx.Exec(`SELECT 1 FROM tasks WHERE id=$1 FOR UPDATE`, taskID); err != nil {
		return err
	}
	return nil
}

// SeedInitialGoalOperatorScope records a single exact-host operator scope row
// inferred from the primary target of an operator-submitted task Goal.
//
// Guardrails enforced atomically before any write:
//   - Only exact-host kinds are accepted: "ip" (strictly /32 or /128, never a
//     CIDR range) or "subdomain" (exact hostname, never widened to root_domain).
//   - No-op if the task already has any manual scope row (including linked
//     companies).
//   - Hard-deny addresses (loopback, link-local/IMDS, unspecified, multicast,
//     NAT64 forms), loopback hostname aliases, and all enabled global and
//     task-level asset block rules (including URL rules against targetURL) are
//     checked before inserting.
//
// Callers must invoke this only from authenticated operator task creation,
// never from LLM-triggered paths such as spawn_task.
//
// Fork adaptation of upstream ab066dec: the fork's AssetStore has no
// scopeQuerier/turbo/approved_by_operator machinery, so the write goes through
// upsertTaskScopeResult and the block-rule loader is local to this file.
func (s *AssetStore) SeedInitialGoalOperatorScope(taskID int64, kind, value, targetURL, reason string) (bool, error) {
	if s == nil || taskID <= 0 {
		return false, nil
	}
	raw := strings.TrimSpace(value)
	if raw == "" {
		return false, nil
	}

	var (
		domain    string
		netStr    string
		insertVal string
		domains   []string
		ips       []string
	)
	switch kind {
	case "ip":
		if strings.Contains(raw, "/") {
			return false, nil
		}
		host := strings.Trim(stripHostPort(raw), "[]")
		netStr = ipToHostCIDR(host)
		if netStr == "" {
			return false, nil
		}
		pfx, err := netip.ParsePrefix(netStr)
		if err != nil {
			return false, nil
		}
		insertVal = pfx.Addr().Unmap().String()
		ips = []string{insertVal}
	case "subdomain":
		if strings.ContainsAny(raw, "* \t\r\n/\\@%") {
			return false, nil
		}
		domain = DomainKey(stripHostPort(raw))
		if isDisallowedInitialGoalHost(domain) || strings.ContainsAny(domain, ":%") || net.ParseIP(domain) != nil {
			return false, nil
		}
		insertVal = domain
		domains = []string{domain}
	default:
		return false, nil
	}

	run := func(scoped *AssetStore) (bool, error) {
		q, err := scoped.initialScopeQ()
		if err != nil {
			return false, err
		}
		var hasManual bool
		if err := q.QueryRow(`SELECT EXISTS(
			SELECT 1 FROM task_scope
			WHERE task_id=$1 AND (source='manual' OR kind='company') AND NOT COALESCE(expanded,false)
		)`, taskID).Scan(&hasManual); err != nil {
			return false, err
		}
		if hasManual {
			return false, nil
		}
		blockRules, err := loadInitialScopeBlockRules(q, taskID)
		if err != nil {
			return false, err
		}
		if kind == "ip" {
			if pfx, perr := netip.ParsePrefix(netStr); perr == nil && isNeverAllowedInitialScopeIP(pfx.Addr()) {
				return false, nil
			}
		}
		if _, _, hit := MatchAssetInterceptRules(blockRules, domains, ips, nil); hit {
			return false, nil
		}
		if u := strings.TrimSpace(targetURL); u != "" {
			if _, _, hit := MatchAssetInterceptRules(blockRules, domains, ips, []string{u}); hit {
				return false, nil
			}
		}
		ts := TaskScope{
			TaskID: taskID,
			Kind:   kind,
			Domain: domain,
			Net:    netStr,
			Value:  insertVal,
			Source: "manual",
			Reason: reason,
		}
		if _, err := scoped.upsertTaskScopeResult(ts); err != nil {
			return false, err
		}
		return true, nil
	}

	if s.tx != nil {
		if err := lockTaskRowForInitialScopeWrite(s.tx, taskID); err != nil {
			return false, err
		}
		return run(s)
	}
	if s.db == nil {
		return false, nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockTaskRowForInitialScopeWrite(tx, taskID); err != nil {
		return false, err
	}
	seeded, err := run(&AssetStore{db: s.db, company: s.company, tx: tx})
	if err != nil || !seeded {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}
