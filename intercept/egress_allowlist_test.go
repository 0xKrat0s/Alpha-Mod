package intercept

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

func setTestAllowlist(t *testing.T, entries ...string) {
	t.Helper()
	if err := SetEgressAllowlist(entries); err != nil {
		t.Fatalf("SetEgressAllowlist(%v): %v", entries, err)
	}
	t.Cleanup(ResetEgressAllowlist)
}

func TestParseEgressAllowlist(t *testing.T) {
	a, err := ParseEgressAllowlist([]string{"Example.com.", "10.0.0.0/8", "192.0.2.5", "::ffff:172.16.0.0/108", "*", ""})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(a.hosts) != 1 || a.hosts[0] != "example.com" {
		t.Fatalf("hosts = %v, want [example.com]", a.hosts)
	}
	if len(a.prefixes) != 3 {
		t.Fatalf("prefixes = %v, want 3 (10/8, 192.0.2.5/32, 172.16/12 unmapped)", a.prefixes)
	}
	if ip, _ := netip.ParseAddr("172.16.5.5"); !a.coversIP(ip) {
		t.Fatalf("::ffff:172.16.0.0/108 (unmapped to 172.16/12) does not cover 172.16.5.5")
	}
	if _, err := ParseEgressAllowlist([]string{"10.0.0.0/99"}); err == nil {
		t.Fatalf("bad prefix bits accepted")
	}
	if _, err := ParseEgressAllowlist([]string{"not a host!!"}); err == nil {
		t.Fatalf("garbage entry accepted")
	}
	a, err = ParseEgressAllowlist(nil)
	if err != nil || !a.off() {
		t.Fatalf("empty list = %+v off=%v, want empty and on", a, a.off())
	}
}

func TestParseEgressAllowlistEnvFailClosed(t *testing.T) {
	t.Setenv(egressAllowlistEnv, "10.0.0.0/99")
	if a := parseEgressAllowlistEnv(); !a.denyAll {
		t.Fatalf("bad env list parsed as %+v, want the fail-closed denyAll state", a)
	}
	t.Setenv(egressAllowlistEnv, "")
	if a := parseEgressAllowlistEnv(); !a.off() {
		t.Fatalf("empty env list parsed as %+v, want off", a)
	}
	t.Setenv(egressAllowlistEnv, "Example.com, 10.0.0.0/8")
	a := parseEgressAllowlistEnv()
	if a.off() || !a.coversHost("example.com") {
		t.Fatalf("env list parsed as %+v, want example.com covered", a)
	}
}

func TestCheckEgressAllowlistOffByDefault(t *testing.T) {
	ResetEgressAllowlist()
	for _, addr := range []string{"203.0.113.5:80", "127.0.0.1:5432", "example.com:443"} {
		if err := CheckEgressAllowlist(context.Background(), "tcp", addr); err != nil {
			t.Fatalf("allowlist off: %s refused: %v", addr, err)
		}
	}
}

func TestCheckEgressAllowlistRefusesUnlistedDestinations(t *testing.T) {
	setTestAllowlist(t, "example.com", "10.0.0.0/8")
	ok := []string{"example.com:443", "sub.example.com:80", "EXAMPLE.com:443", "10.1.2.3:8080", "10.0.0.1:1"}
	// Literals only, so the refusal decisions never depend on live DNS.
	blocked := []string{"203.0.113.5:80", "192.168.1.1:80", "127.0.0.1:5432"}
	for _, addr := range ok {
		if err := CheckEgressAllowlist(context.Background(), "tcp", addr); err != nil {
			t.Fatalf("%s refused, want allowed: %v", addr, err)
		}
	}
	for _, addr := range blocked {
		err := CheckEgressAllowlist(context.Background(), "tcp", addr)
		if err == nil {
			t.Fatalf("%s allowed, want refusal", addr)
		}
		if code, isBlocked := IsTargetBlocked(err); !isBlocked || code != TargetEgressDenied {
			t.Fatalf("%s refusal code = %q blocked=%v, want %q", addr, code, isBlocked, TargetEgressDenied)
		}
	}
}

func TestCheckEgressAllowlistUnresolvableNamePassesThrough(t *testing.T) {
	setTestAllowlist(t, "example.com")
	// A name that does not resolve must not become an allowlist refusal: the
	// dial reports the DNS failure as before.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := CheckEgressAllowlist(ctx, "tcp", "artex-egress-test.invalid:80"); err != nil {
		t.Fatalf("unresolvable name refused by the allowlist: %v", err)
	}
}

func TestPinnedDialerEgressAllowlistRefusal(t *testing.T) {
	setTestAllowlist(t, "example.com", "127.0.0.0/8")
	dial := PinnedDialer("WebFetch", false)
	// Refused before any dial: the error is a platform dialError, not a
	// connection error.
	_, err := dial(context.Background(), "tcp", "203.0.113.5:80")
	if err == nil {
		t.Fatalf("unlisted literal dialed, want refusal")
	}
	if code, blocked := IsTargetBlocked(err); !blocked || code != TargetEgressDenied {
		t.Fatalf("refusal code = %q blocked=%v, want %q", code, blocked, TargetEgressDenied)
	}
	// An allowlisted destination passes the check and reaches the dial: the
	// loopback port 1 is closed, so the error is a connection error, and
	// specifically not a platform refusal.
	_, err = dial(context.Background(), "tcp", "127.0.0.1:1")
	if err == nil {
		t.Fatalf("loopback:1 unexpectedly connected")
	}
	if _, blocked := IsTargetBlocked(err); blocked {
		t.Fatalf("allowlisted destination refused at the allowlist: %v", err)
	}
}

func TestCheckEgressPrivateTargetRefusesLoopbackPrivateAndMetadata(t *testing.T) {
	ResetEgressAllowlist()
	ctx := context.Background()
	for _, addr := range []string{
		"127.0.0.1:5432", "127.8.8.8:80", "[::1]:80",
		"169.254.169.254:80", "10.1.2.3:80", "172.16.0.1:80", "172.31.255.255:443",
		"192.168.0.1:80", "100.64.0.1:80", "0.0.0.0:80", "[fd00::1]:80",
		"[fe80::1]:443", "224.0.0.1:80",
	} {
		err := CheckEgressPrivateTarget(ctx, "tcp", addr)
		if err == nil {
			t.Fatalf("%s allowed, want private-range refusal", addr)
		}
		if code, blocked := IsTargetBlocked(err); !blocked || code != TargetEgressDenied {
			t.Fatalf("%s refusal code = %q, want %q", addr, code, TargetEgressDenied)
		}
	}
	// Public addresses pass; an unresolvable name passes (the dial fails on
	// DNS as before).
	for _, addr := range []string{"203.0.113.5:80", "8.8.8.8:53", "[2606:4700::1111]:443"} {
		if err := CheckEgressPrivateTarget(ctx, "tcp", addr); err != nil {
			t.Fatalf("%s refused, want allowed: %v", addr, err)
		}
	}
}

func TestCheckEgressPrivateTargetAllowlistCIDRExempts(t *testing.T) {
	setTestAllowlist(t, "127.0.0.0/8")
	if err := CheckEgressPrivateTarget(context.Background(), "tcp", "127.0.0.1:5432"); err != nil {
		t.Fatalf("explicitly allowlisted loopback range refused: %v", err)
	}
	// A host entry does not exempt an address: only CIDRs do, matching
	// upstream's "explicitly listed in scope CIDRs".
	setTestAllowlist(t, "metadata.internal")
	if err := CheckEgressPrivateTarget(context.Background(), "tcp", "169.254.169.254:80"); err == nil {
		t.Fatalf("metadata address exempted by a host entry, want refusal")
	}
}
