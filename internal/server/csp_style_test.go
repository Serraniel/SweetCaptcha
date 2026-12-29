package server

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/Serraniel/SweetCaptcha/internal/config"
	"github.com/Serraniel/SweetCaptcha/internal/store"
)

// Each page that inlines a style allows exactly that style by its hash, so the
// page keeps its look without 'unsafe-inline'.
func TestInlineStylesMatchTheirCSPHash(t *testing.T) {
	cfg, err := config.Parse([]byte("secret:\n  master_key: " + testKey + "\nadmin:\n  token: admintokenadmintoken\nserver:\n  demo: true\n  trusted_proxies: [10.0.0.0/8]\nsites:\n" + gateSites))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg, store.NewMemory())
	if err != nil {
		t.Fatal(err)
	}
	style := regexp.MustCompile(`(?s)<style>(.*?)</style>`)
	pages := map[string]*http.Request{
		"help":  httptest.NewRequest(http.MethodGet, "/v1/help?k=sitekey_gated&l=en", nil),
		"admin": httptest.NewRequest(http.MethodGet, "/admin/", nil),
		"demo":  httptest.NewRequest(http.MethodGet, "/demo/", nil),
		"gate":  proxied(http.MethodGet, "/.sweetcaptcha/gate?r=/docs", "/.sweetcaptcha/gate?r=/docs"),
	}
	for name, r := range pages {
		w := serve(s, r)
		csp := w.Header().Get("Content-Security-Policy")
		if got := w.Header().Get("Cross-Origin-Opener-Policy"); got != "same-origin" {
			t.Errorf("%s: Cross-Origin-Opener-Policy %q", name, got)
		}
		if !strings.Contains(w.Header().Get("Permissions-Policy"), "camera=()") {
			t.Errorf("%s: Permissions-Policy %q", name, w.Header().Get("Permissions-Policy"))
		}
		if !strings.Contains(csp, "require-trusted-types-for 'script'") {
			t.Errorf("%s: CSP does not enforce Trusted Types: %s", name, csp)
		}
		if strings.Contains(csp, "unsafe-inline") {
			t.Errorf("%s: CSP allows unsafe-inline: %s", name, csp)
		}
		m := style.FindAllStringSubmatch(w.Body.String(), -1)
		if w.Code != http.StatusOK || len(m) != 1 {
			t.Fatalf("%s: status %d, %d style elements", name, w.Code, len(m))
		}
		if want := "style-src " + styleHash(m[0][1]); !strings.Contains(csp, want) {
			t.Errorf("%s: CSP %q lacks %q", name, csp, want)
		}
	}
}

// The widget frame enforces Trusted Types and allows only its own policy.
func TestFrameEnforcesTrustedTypes(t *testing.T) {
	s, _ := newGate(t)
	for key, csp := range s.frameCSP {
		if !strings.Contains(csp, "require-trusted-types-for 'script'; trusted-types sweetcaptcha;") {
			t.Errorf("%s: %s", key, csp)
		}
	}
}
