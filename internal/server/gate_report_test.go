package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Serraniel/SweetCaptcha/internal/config"
	"github.com/Serraniel/SweetCaptcha/internal/stats"
	"github.com/Serraniel/SweetCaptcha/internal/store"
)

// A report_only gate lets every request through, names what it would have
// done in the decision header, and counts it.
func TestGateReportOnly(t *testing.T) {
	cfg, err := config.Parse([]byte("secret:\n  master_key: " + testKey + "\nserver:\n  trusted_proxies: [10.0.0.0/8]\nsites:\n" + gateSites + "    report_only: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg, store.NewMemory())
	if err != nil {
		t.Fatal(err)
	}
	for _, accept := range []string{"text/html", "application/json"} {
		r := proxied(http.MethodGet, "/gate/auth", "/docs")
		r.Header.Set("Accept", accept)
		w := serve(s, r)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: status %d", accept, w.Code)
		}
		if h := w.Header().Get(headerGate); !strings.HasPrefix(h, "allow; reason=report-only; would=challenge") {
			t.Errorf("%s: header %q", accept, h)
		}
	}
	sum, err := s.stats.Summarise(t.Context(), "gated", stats.Base, 1, 0.02)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Counters[stats.GateWouldChallenge] != 2 || sum.Counters[stats.GateChallenge] != 0 {
		t.Errorf("counters: %v", sum.Counters)
	}
}

// The admin page names a site's report-only gates, so one left on is noticed.
func TestAdminNamesReportOnlyGates(t *testing.T) {
	cfg, err := config.Parse([]byte("secret:\n  master_key: " + testKey + "\nadmin:\n  token: admintokenadmintoken\nsites:\n" + gateSites + "    report_only: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg, store.NewMemory())
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "/admin/api/stats", nil)
	r.Header.Set("Authorization", "Bearer admintokenadmintoken")
	w := serve(s, r)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"report_only":["blog"]`) {
		t.Errorf("%d %s", w.Code, w.Body.String())
	}
}
