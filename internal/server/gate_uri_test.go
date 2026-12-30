package server

import (
	"net/http"
	"testing"

	"github.com/Serraniel/SweetCaptcha/internal/config"
	"github.com/Serraniel/SweetCaptcha/internal/stats"
	"github.com/Serraniel/SweetCaptcha/internal/store"
)

// A proxy that forwards no target at all (neither X-Forwarded-Uri nor
// X-Original-URI) must not make every request look like the canonical "/":
// deny paths would then never match, and an allowed network would pass on
// them too.
func TestGateMissingURIIsUnknown(t *testing.T) {
	cfg, err := config.Parse([]byte("secret:\n  master_key: " + testKey + "\nserver:\n  trusted_proxies: [10.0.0.0/8]\nsites:\n" + gateSites +
		"    allow:\n      networks: [198.51.100.0/24]\n    deny:\n      paths: [/admin/]\n"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg, store.NewMemory())
	if err != nil {
		t.Fatal(err)
	}
	// proxied sends X-Forwarded-For 198.51.100.7, inside the allowed network.
	withURI := proxied(http.MethodGet, "/gate/auth", "/docs")
	withURI.Header.Set("Accept", "text/html")
	if w := serve(s, withURI); w.Code != http.StatusOK {
		t.Fatalf("allowed network on /docs: %d", w.Code)
	}
	denied := proxied(http.MethodGet, "/gate/auth", "/admin/x")
	denied.Header.Set("Accept", "text/html")
	if w := serve(s, denied); w.Code == http.StatusOK {
		t.Fatalf("allowed network on a deny path: %d", w.Code)
	}
	missing := proxied(http.MethodGet, "/gate/auth", "")
	missing.Header.Del("X-Forwarded-Uri")
	missing.Header.Set("Accept", "text/html")
	if w := serve(s, missing); w.Code == http.StatusOK {
		t.Errorf("no target forwarded: %d %q, want the check", w.Code, w.Header().Get(headerGate))
	}
}

// allow.networks must match the client, never the proxy itself. A proxy that
// sends no X-Forwarded-For leaves only its own address; if a broad network
// rule covers the proxy, every visitor would otherwise skip the check.
func TestGateNetworkRuleIgnoresTheProxy(t *testing.T) {
	cfg, err := config.Parse([]byte("secret:\n  master_key: " + testKey + "\nserver:\n  trusted_proxies: [10.0.0.0/8]\nsites:\n" + gateSites +
		"    allow:\n      networks: [10.0.0.0/8, 198.51.100.0/24]\n"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg, store.NewMemory())
	if err != nil {
		t.Fatal(err)
	}
	client := proxied(http.MethodGet, "/gate/auth", "/docs")
	client.Header.Set("Accept", "text/html")
	if w := serve(s, client); w.Code != http.StatusOK {
		t.Fatalf("client in an allowed network: %d", w.Code)
	}
	noXFF := proxied(http.MethodGet, "/gate/auth", "/docs")
	noXFF.Header.Del("X-Forwarded-For")
	noXFF.Header.Set("Accept", "text/html")
	if w := serve(s, noXFF); w.Code == http.StatusOK {
		t.Errorf("no X-Forwarded-For, proxy in an allowed network: %d %q, want the check", w.Code, w.Header().Get(headerGate))
	}
	chain := proxied(http.MethodGet, "/gate/auth", "/docs")
	chain.Header.Set("X-Forwarded-For", "10.0.0.9")
	chain.Header.Set("Accept", "text/html")
	if w := serve(s, chain); w.Code == http.StatusOK {
		t.Errorf("only trusted hops: %d %q, want the check", w.Code, w.Header().Get(headerGate))
	}
}

// A trusted proxy that leaves out the target, the client address or the
// scheme is misconfigured. The gate counts it, so the admin page shows it.
func TestGateCountsIncompleteProxyHeaders(t *testing.T) {
	s, _ := newGate(t)
	for _, drop := range []string{"", "X-Forwarded-Uri", "X-Forwarded-For", "X-Forwarded-Proto"} {
		r := proxied(http.MethodGet, "/gate/auth", "/docs")
		if drop != "" {
			r.Header.Del(drop)
		}
		r.Header.Set("Accept", "text/html")
		serve(s, r)
	}
	// X-Original-URI alone is a complete target.
	r := proxied(http.MethodGet, "/gate/auth", "")
	r.Header.Del("X-Forwarded-Uri")
	r.Header.Set("X-Original-URI", "/docs")
	serve(s, r)
	sum, err := s.stats.Summarise(t.Context(), "gated", stats.Base, 1, 0.02)
	if err != nil {
		t.Fatal(err)
	}
	if got := sum.Counters[stats.GateProxyIncomplete]; got != 3 {
		t.Errorf("gate_proxy_incomplete = %d, want 3: %v", got, sum.Counters)
	}
}
