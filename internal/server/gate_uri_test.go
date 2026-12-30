package server

import (
	"net/http"
	"testing"

	"github.com/Serraniel/SweetCaptcha/internal/config"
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
