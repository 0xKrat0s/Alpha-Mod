package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Source allowlist: restricts who can connect to /mcp. It takes effect before
// token validation and is the second condition besides the token — a request
// from a source outside the allowlist is refused even with a valid token.
//
// The source address is resolved with the server-wide clientIP helper: the TCP
// peer, or the X-Forwarded-For client when the peer is a trusted proxy. Trust
// is configured once for the whole server via ARTEX_TRUSTED_PROXIES (see
// login_limit.go); /mcp does not keep its own proxy list.

// maxMCPAccessEntries bounds the list so one request cannot scan an unbounded set.
const maxMCPAccessEntries = 200

// mcpAccessConfig is stored as JSON under db.SettingMCPServerAccess.
type mcpAccessConfig struct {
	// AllowedIPs: IPs or CIDRs allowed to call /mcp. Empty = any source.
	AllowedIPs []string `json:"allowed_ips"`
}

// mcpAccess is the parsed form used per request.
type mcpAccess struct {
	allowed []netip.Prefix
}

// parseMCPAccessList validates IP/CIDR entries and returns them canonicalised
// (deduplicated, input order kept) together with their parsed prefixes.
func parseMCPAccessList(entries []string) ([]string, []netip.Prefix, error) {
	out := make([]string, 0, len(entries))
	prefixes := make([]netip.Prefix, 0, len(entries))
	seen := map[netip.Prefix]bool{}
	for _, raw := range entries {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		var prefix netip.Prefix
		if strings.Contains(entry, "/") {
			parsed, err := netip.ParsePrefix(entry)
			if err != nil {
				return nil, nil, fmt.Errorf("%q is not a valid IP or CIDR", entry)
			}
			prefix = netip.PrefixFrom(parsed.Addr().Unmap(), parsed.Bits()).Masked()
			if parsed.Addr().Is4In6() {
				// ::ffff:a.b.c.d/N carries the IPv4 length offset by 96 bits.
				if parsed.Bits() < 96 {
					return nil, nil, fmt.Errorf("%q is not a valid IP or CIDR", entry)
				}
				prefix = netip.PrefixFrom(parsed.Addr().Unmap(), parsed.Bits()-96).Masked()
			}
		} else {
			addr, err := netip.ParseAddr(entry)
			if err != nil {
				return nil, nil, fmt.Errorf("%q is not a valid IP or CIDR", entry)
			}
			addr = addr.Unmap().WithZone("")
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		if !prefix.IsValid() {
			return nil, nil, fmt.Errorf("%q is not a valid IP or CIDR", entry)
		}
		if seen[prefix] {
			continue
		}
		seen[prefix] = true
		prefixes = append(prefixes, prefix)
		if prefix.IsSingleIP() {
			out = append(out, prefix.Addr().String())
		} else {
			out = append(out, prefix.String())
		}
	}
	if len(out) > maxMCPAccessEntries {
		return nil, nil, fmt.Errorf("at most %d entries", maxMCPAccessEntries)
	}
	return out, prefixes, nil
}

// normalizeMCPAccessConfig validates a configuration and returns its canonical form.
func normalizeMCPAccessConfig(cfg mcpAccessConfig) (mcpAccessConfig, mcpAccess, error) {
	allowed, allowedPrefixes, err := parseMCPAccessList(cfg.AllowedIPs)
	if err != nil {
		return cfg, mcpAccess{}, fmt.Errorf("source allowlist: %w", err)
	}
	return mcpAccessConfig{AllowedIPs: allowed},
		mcpAccess{allowed: allowedPrefixes}, nil
}

// loadMCPAccess reads the stored configuration. An unreadable or corrupt
// configuration is an error: callers must refuse the request rather than fall
// back to "no restriction".
func loadMCPAccess(store interface {
	GetSetting(string) (string, bool, error)
}) (mcpAccessConfig, mcpAccess, error) {
	raw, ok, err := store.GetSetting(db.SettingMCPServerAccess)
	if err != nil {
		return mcpAccessConfig{}, mcpAccess{}, err
	}
	var cfg mcpAccessConfig
	if ok && strings.TrimSpace(raw) != "" {
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			return mcpAccessConfig{}, mcpAccess{}, fmt.Errorf("invalid MCP access configuration")
		}
	}
	return normalizeMCPAccessConfig(cfg)
}

func mcpPrefixesContain(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, prefix := range prefixes {
		if prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func parseMCPAddr(raw string) (netip.Addr, bool) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap().WithZone(""), true
}

// mcpClientAddr resolves the address the request came from, the same way the
// login limiter resolves it (clientIP): the TCP peer unless it is a trusted
// proxy of ARTEX_TRUSTED_PROXIES, in which case X-Forwarded-For is walked from
// the right and the first untrusted hop is the client.
func (s *Server) mcpClientAddr(r *http.Request) (netip.Addr, bool) {
	return parseMCPAddr(clientIP(r, s.trustedProxies))
}

// permits reports whether the source may call /mcp.
func (a mcpAccess) permits(addr netip.Addr, known bool) bool {
	if len(a.allowed) == 0 {
		return true
	}
	return known && mcpPrefixesContain(a.allowed, addr)
}
