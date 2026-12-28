package server

import (
	"net/url"
	"strings"
	"testing"
)

// A path the gate accepts as canonical must be one that path rules can be
// matched against safely.
func FuzzCanonicalPath(f *testing.F) {
	for _, s := range []string{"/", "/feed/", "/feed/../admin", "/a//b", "/%2e%2e/", "/a%20b?x=1", "/a/./b", "/a#b", "/a%25", "/%", "/feed/%252e%252e/admin", "/%23", "/a%3fb", "/a/..", "/\u00e9"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, uri string) {
		p, ok := canonicalPath(uri)
		if !ok {
			return
		}
		if !strings.HasPrefix(p, "/") || strings.Contains(p, "//") || strings.ContainsAny(p, "\\\x00\r\n\t#?%") {
			t.Fatalf("%q accepted as %q", uri, p)
		}
		for _, seg := range strings.Split(p, "/") {
			if seg == "." || seg == ".." {
				t.Fatalf("%q accepted with segment %q", uri, seg)
			}
		}
	})
}

// The return target after a gate check must stay on the same host.
func FuzzSafeReturn(f *testing.F) {
	for _, s := range []string{"/", "/a?b=c", "//evil.example", "/\\evil.example", "https://evil.example", "/.sweetcaptcha/gate", "/%2f/evil", "/\t/evil"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, target string) {
		got := safeReturn(target)
		if !strings.HasPrefix(got, "/") || strings.HasPrefix(got, "//") || strings.ContainsAny(got, "\\\r\n\t") {
			t.Fatalf("%q returned %q", target, got)
		}
		u, err := url.Parse(got)
		if err != nil || u.Host != "" || u.Scheme != "" {
			t.Fatalf("%q returned %q, which leaves the host", target, got)
		}
		// Browsers ignore tabs and newlines and treat \ as /, so check the
		// target as a browser would resolve it against the gated site.
		base, _ := url.Parse("https://site.example/x")
		cleaned := strings.NewReplacer("\t", "", "\n", "", "\r", "", "\\", "/").Replace(got)
		if r, err := base.Parse(cleaned); err == nil && r.Host != "site.example" {
			t.Fatalf("%q returned %q, which a browser resolves to %s", target, got, r.Host)
		}
	})
}
