package traffic

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Regression tests for the raw request-target preservation on the replay path
// (RuoJi6/ARTEX #180, adapted from the Repeater's /api/repeater/send): a
// request-target the operator wrote must reach the target byte for byte —
// net/url must not re-encode <, >, " or \\ nor rewrite ../ or already-encoded
// sequences such as %2e%2e, because SSRF-testing workflows probe exactly those.

func TestParseReplayURLKeepsRawTarget(t *testing.T) {
	for _, tc := range []struct {
		name        string
		rawURL      string
		needsOpaque bool
		rawPath     string
		rawQuery    string
		forceQuery  bool
	}{
		{"plain path and query", "http://example.net/p/q?a=1&r=2", false, "/p/q", "a=1&r=2", false},
		{"angle brackets are raw", "https://example.net/a<b>?q=[\"x\"]", true, "/a<b>", `q=["x"]`, false},
		{"dot-dot segments stay", "https://example.net/x/../y?next=%2e%2e%2fz", false, "/x/../y", "next=%2e%2e%2fz", false},
		{"encoded dot-dot stays encoded", "https://example.net/p%2eq?u=a%2eb", false, "/p%2eq", "u=a%2eb", false},
		{"trailing question mark", "http://example.net/p?", false, "/p", "", true},
		{"empty path defaults to slash", "http://example.net", false, "/", "", false},
		{"bare host with query", "http://example.net?c=1", false, "/", "c=1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tgt, err := parseReplayURL(tc.rawURL)
			if err != nil {
				t.Fatalf("parseReplayURL(%q): %v", tc.rawURL, err)
			}
			if tgt.needsOpaque != tc.needsOpaque {
				t.Fatalf("needsOpaque=%v, want %v", tgt.needsOpaque, tc.needsOpaque)
			}
			if tgt.rawPath != tc.rawPath || tgt.rawQuery != tc.rawQuery {
				t.Fatalf("raw target %q?%q, want %q?%q", tgt.rawPath, tgt.rawQuery, tc.rawPath, tc.rawQuery)
			}
			if tgt.forceQuery != tc.forceQuery {
				t.Fatalf("forceQuery=%v, want %v", tgt.forceQuery, tc.forceQuery)
			}
			if tgt.origin.Host == "" || tgt.origin.Hostname() == "" {
				t.Fatalf("origin lost its host: %v", tgt.origin)
			}
		})
	}
}

// The parsed URL (needsOpaque=false) must carry the raw path unchanged; the
// opaque URL (needsOpaque=true) must carry it in Opaque, out of net/url's
// re-encoding reach.
func TestParseReplayURLRequestURL(t *testing.T) {
	t.Run("normal target uses the parsed URL", func(t *testing.T) {
		tgt, err := parseReplayURL("http://example.net/x/../y?next=%2e%2e")
		if err != nil {
			t.Fatal(err)
		}
		u := tgt.requestURL()
		if u.Opaque != "" {
			t.Fatalf("opaque %q on a normal target", u.Opaque)
		}
		if u.EscapedPath() != "/x/../y" {
			t.Fatalf("escaped path %q, want the raw form", u.EscapedPath())
		}
	})
	t.Run("raw target goes opaque", func(t *testing.T) {
		tgt, err := parseReplayURL("http://example.net/a<b>?q=[\"x\"]")
		if err != nil {
			t.Fatal(err)
		}
		u := tgt.requestURL()
		if u.Opaque != "/a<b>" {
			t.Fatalf("opaque %q, want the raw path", u.Opaque)
		}
		if u.RawQuery != `q=["x"]` {
			t.Fatalf("raw query %q", u.RawQuery)
		}
		if u.Host != "example.net" || u.Scheme != "http" {
			t.Fatalf("origin lost: %v", u)
		}
	})
}

func TestParseReplayURLRefusals(t *testing.T) {
	for _, tc := range []struct {
		name   string
		rawURL string
		want   string
	}{
		{"control character", "http://example.net/a\nb", "control character"},
		{"no scheme", "//example.net/p", "absolute http or https"},
		{"non-http scheme", "ftp://example.net/file", "absolute http or https"},
		{"no host", "http:///path", "no host"},
		{"empty", "", "absolute http or https"},
		{"backslash in authority", "http://example.net\\@evil.com/", "no host"},
		{"userinfo", "http://user:pass@example.net/", "user info"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseReplayURL(tc.rawURL); err == nil {
				t.Fatalf("parseReplayURL(%q) accepted", tc.rawURL)
			} else if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q, want it to contain %q", err, tc.want)
			}
		})
	}
}

// End to end: a raw target must reach the target application with its query
// string byte for byte, over both the proxied plain-HTTP opaque form and the
// CONNECT tunnel.
func TestReplayPreservesRawRequestTargetOnWire(t *testing.T) {
	tr, _, _ := startProxy(t)
	plain := httptest.NewServer(http.HandlerFunc(echoHandler))
	t.Cleanup(plain.Close)
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(echoHandler))
	t.Cleanup(tlsSrv.Close)

	const rawQuery = `q=["x"]&next=%2e%2e%2fadmin`
	for _, tc := range []struct{ name, base string }{
		{"http through the proxy", plain.URL},
		{"https through the tunnel", localhostURL(tlsSrv.URL)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target := tc.base + `/a<b>` + "?" + rawQuery
			res, err := tr.Replay(t.Context(), ReplayRequest{
				Method: "GET",
				URL:    target,
			})
			if err != nil {
				t.Fatalf("replay %s: %v", target, err)
			}
			if res.Status != 200 {
				t.Fatalf("status %d, want 200:\n%s", res.Status, res.Raw)
			}
			got := replayBody(t, res)
			if got.Path != "/a<b>" {
				t.Fatalf("target saw path %q, want the raw /a<b>", got.Path)
			}
			if got.Query != rawQuery {
				t.Fatalf("target saw query %q, want the raw %q", got.Query, rawQuery)
			}
		})
	}
}

// A URL net/url can express unchanged keeps the normal (non-opaque) path.
func TestReplayKeepsEncodedDotDotTarget(t *testing.T) {
	tr, _, _ := startProxy(t)
	plain := httptest.NewServer(http.HandlerFunc(echoHandler))
	t.Cleanup(plain.Close)

	target := plain.URL + "/p%2eq?u=a%2eb"
	res, err := tr.Replay(t.Context(), ReplayRequest{Method: "GET", URL: target})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != 200 {
		t.Fatalf("status %d:\n%s", res.Status, res.Raw)
	}
	got := replayBody(t, res)
	if got.Path != "/p.q" {
		t.Fatalf("path %q, want the decoded /p.q", got.Path)
	}
	if got.Query != "u=a%2eb" {
		t.Fatalf("query %q, want the raw u=a%%2eb", got.Query)
	}
}
