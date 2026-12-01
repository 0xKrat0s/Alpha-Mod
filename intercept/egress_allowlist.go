package intercept

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
)

// The task egress allowlist (adapted from upstream PR #418's operator-provided
// list and the dial-time refusal of upstream's sandbox egress policy):
// ARTEX_EGRESS_ALLOWLIST, a comma- or space-separated list of hosts, IPs and
// CIDRs. When it has at least one entry, every agent-owned connection (WebFetch,
// the custom http tools, the enrich probe, and the SOCKS5 / transparent proxy
// and UDP relay paths in traffic/) is refused at dial time unless the
// destination is one of the entries. A host entry matches the canonical name
// (IDNA ASCII, lower-case) and its subdomains; an IP or CIDR entry matches the
// literal destination or any address the name resolves to (canonical
// 4-in-6-unmapped comparison, as in the host-key canonicalization upstream
// applies to its egress rules). A list that fails to parse is fail-closed:
// every agent egress is refused until the variable is fixed. With no list
// configured every dial passes through to the gates it already had.
//
// The proxy paths additionally refuse loopback, link-local, private and cloud
// metadata destinations outright (defaultDeniedPrefixes below, copied from
// upstream's sandbox policy); an explicit CIDR entry in the allowlist exempts
// one range, the way upstream's proxy honors ARTEX_SCOPE_CIDRS.

// egressAllowlistEnv names the environment variable carrying the entries.
const egressAllowlistEnv = "ARTEX_EGRESS_ALLOWLIST"

// defaultDeniedPrefixes are the ranges the proxy paths refuse regardless of
// the target gate: unspecified, loopback, RFC 1918, carrier-grade NAT, the
// cloud metadata endpoints (AWS/GCP/Azure/Alibaba, IPv4 and the AWS IPv6 IMDS),
// link-local, multicast and reserved. Upstream sandbox/policy.go denies these
// by default unless the range is explicitly in scope.
var defaultDeniedPrefixes = mustParsePrefixes([]string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"100.100.100.200/32", // Alibaba Cloud metadata
	"127.0.0.0/8",
	"168.63.129.16/32", // Azure wireserver / metadata
	"169.254.0.0/16",   // AWS/GCP/Azure link-local & 169.254.169.254 metadata
	"172.16.0.0/12",
	"192.168.0.0/16",
	"224.0.0.0/4",
	"240.0.0.0/4",
	"::/128",
	"::1/128",
	"fc00::/7",
	"fe80::/10",
	"fd00:ec2::254/128", // AWS IPv6 IMDS
	"ff00::/8",
})

func mustParsePrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// egressAllowlist is a parsed ARTEX_EGRESS_ALLOWLIST. denyAll is the fail-closed
// state a list that failed to parse lands in: no entry, refuse everything.
type egressAllowlist struct {
	hosts    []string       // canonical ASCII, lower-case; exact or subdomain match
	prefixes []netip.Prefix // masked, 4-in-6 unmapped
	denyAll  bool
}

func (a *egressAllowlist) off() bool {
	return !a.denyAll && len(a.hosts) == 0 && len(a.prefixes) == 0
}

func (a *egressAllowlist) coversHost(host string) bool {
	for _, h := range a.hosts {
		if host == h || strings.HasSuffix(host, "."+h) {
			return true
		}
	}
	return false
}

func (a *egressAllowlist) coversIP(ip netip.Addr) bool {
	for _, p := range a.prefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

var (
	egressAllowState atomic.Pointer[egressAllowlist]
	egressAllowOnce  sync.Once
)

// currentEgressAllowlist returns the installed list, reading the environment
// on first use.
func currentEgressAllowlist() *egressAllowlist {
	if a := egressAllowState.Load(); a != nil {
		return a
	}
	egressAllowOnce.Do(func() {
		egressAllowState.Store(parseEgressAllowlistEnv())
	})
	return egressAllowState.Load()
}

func parseEgressAllowlistEnv() *egressAllowlist {
	a, err := ParseEgressAllowlist(strings.FieldsFunc(os.Getenv(egressAllowlistEnv), entrySep))
	if err != nil {
		slog.Error("[egress] "+egressAllowlistEnv+" has a bad entry; refusing every agent egress until it is fixed (fail closed)", "err", err)
		return &egressAllowlist{denyAll: true}
	}
	return a
}

func entrySep(r rune) bool {
	switch r {
	case ',', ';', ' ', '\t', '\n', '\r':
		return true
	}
	return false
}

// ParseEgressAllowlist parses allowlist entries. A host is stored canonically,
// an IP becomes its exact prefix, a CIDR is masked; 4-in-6 mapped forms are
// unmapped so "::ffff:10.0.0.0/104" and "10.0.0.0/8" are the same entry.
func ParseEgressAllowlist(entries []string) (*egressAllowlist, error) {
	a := &egressAllowlist{}
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if e == "" || e == "*" {
			continue
		}
		if strings.Contains(e, "/") {
			p, err := netip.ParsePrefix(e)
			if err != nil {
				return nil, fmt.Errorf("entry %q: %w", e, err)
			}
			bits := p.Bits()
			if p.Addr().Is4In6() {
				bits -= 96
			}
			a.prefixes = append(a.prefixes, netip.PrefixFrom(p.Addr().Unmap(), bits).Masked())
			continue
		}
		if strings.ContainsFunc(e, func(r rune) bool { return r <= 0x20 || r == ':' || r == '?' || r == '!' || r == '@' }) {
			return nil, fmt.Errorf("entry %q is not a host, IP or CIDR", e)
		}
		kind, h, ok := normalizeHost(e, false)
		if !ok {
			return nil, fmt.Errorf("entry %q is not a host, IP or CIDR", e)
		}
		switch kind {
		case TargetIP:
			addr, err := netip.ParseAddr(h)
			if err != nil {
				return nil, fmt.Errorf("entry %q: %w", e, err)
			}
			a.prefixes = append(a.prefixes, netip.PrefixFrom(addr, addr.BitLen()))
		case TargetDomain:
			a.hosts = append(a.hosts, h)
		default:
			return nil, fmt.Errorf("entry %q is not a host, IP or CIDR", e)
		}
	}
	return a, nil
}

// SetEgressAllowlist installs entries (hosts, IPs or CIDRs); an empty list
// turns the allowlist off. The server reads ARTEX_EGRESS_ALLOWLIST on first
// use, tests install an explicit list with this.
func SetEgressAllowlist(entries []string) error {
	a, err := ParseEgressAllowlist(entries)
	if err != nil {
		return err
	}
	egressAllowOnce.Do(func() {}) // the environment list no longer wins
	egressAllowState.Store(a)
	return nil
}

// ResetEgressAllowlist turns the allowlist off (tests).
func ResetEgressAllowlist() {
	egressAllowOnce.Do(func() {})
	egressAllowState.Store(&egressAllowlist{})
}

// CheckEgressAllowlist refuses addr when an allowlist is configured and the
// destination is not in it. A name that does not resolve is passed through:
// the dial fails on the DNS error as before, and an unresolvable name is not
// turned into a different refusal. The returned error is a *dialError, so the
// tool result and mapDialErrorToSOCKS5Reply treat it as a platform refusal.
func CheckEgressAllowlist(ctx context.Context, network, addr string) error {
	a := currentEgressAllowlist()
	if a.off() {
		return nil
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	kind, h, ok := normalizeHost(host, true)
	if !ok {
		return nil
	}
	if kind == TargetIP {
		if ip, perr := netip.ParseAddr(h); perr == nil && a.coversIP(ip) {
			return nil
		}
	} else {
		if a.coversHost(h) {
			return nil
		}
		ips, rerr := net.DefaultResolver.LookupIPAddr(ctx, h)
		if rerr != nil {
			return nil
		}
		for _, ip := range ips {
			na, ok := netip.AddrFromSlice(ip.IP)
			if !ok {
				continue
			}
			if a.coversIP(na.Unmap()) {
				return nil
			}
		}
	}
	if a.denyAll {
		return &dialError{code: TargetEgressDenied, target: addr,
			reason: egressAllowlistEnv + " failed to parse, so every agent egress is refused (fail closed); fix the variable and restart"}
	}
	return &dialError{code: TargetEgressDenied, target: addr,
		reason: "the destination is not in the egress allowlist (" + egressAllowlistEnv + "); add the host or a CIDR covering it to allow it"}
}

// CheckEgressPrivateTarget refuses a proxy-path destination whose address is
// loopback, link-local (including the 169.254.169.254 metadata service),
// private (RFC 1918, unique local) or otherwise in defaultDeniedPrefixes.
// An explicit CIDR entry in the egress allowlist overrides the refusal for
// that range. A name that does not resolve is passed through: the dial fails
// on the DNS error as before.
func CheckEgressPrivateTarget(ctx context.Context, network, addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	kind, h, ok := normalizeHost(host, true)
	if !ok {
		return nil
	}
	var ips []netip.Addr
	if kind == TargetIP {
		if ip, perr := netip.ParseAddr(h); perr == nil {
			ips = append(ips, ip)
		}
	} else {
		resolved, rerr := net.DefaultResolver.LookupIPAddr(ctx, h)
		if rerr != nil {
			return nil
		}
		for _, ip := range resolved {
			if na, ok := netip.AddrFromSlice(ip.IP); ok {
				ips = append(ips, na)
			}
		}
	}
	a := currentEgressAllowlist()
	for _, ip := range ips {
		if !ip.IsValid() {
			continue
		}
		ip = ip.Unmap().WithZone("")
		denied := false
		for _, p := range defaultDeniedPrefixes {
			if p.Contains(ip) {
				denied = true
				break
			}
		}
		if denied && a != nil && a.coversIP(ip) {
			denied = false // an explicit allowlist CIDR exempts the range
		}
		if denied {
			return &dialError{code: TargetEgressDenied, target: addr,
				reason: fmt.Sprintf("%s is a loopback, link-local, private or metadata address; the proxy paths refuse it unless its range is listed in %s", ip, egressAllowlistEnv)}
		}
	}
	return nil
}
