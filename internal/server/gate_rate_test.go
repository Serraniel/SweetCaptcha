package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Serraniel/SweetCaptcha/internal/config"
	"github.com/Serraniel/SweetCaptcha/internal/stats"
	"github.com/Serraniel/SweetCaptcha/internal/store"
)

func TestGatePassPerMinute(t *testing.T) {
	sites := strings.Replace(gateSites, "    captcha_url: https://captcha.example.com\n", "    captcha_url: https://captcha.example.com\n    pass_per_minute: 3\n", 1)
	cfg, err := config.Parse([]byte("secret:\n  master_key: " + testKey + "\nserver:\n  trusted_proxies: [10.0.0.0/8]\nsites:\n" + sites))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg, store.NewMemory())
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	ask := func(c *http.Cookie) *httptest.ResponseRecorder {
		r := proxied(http.MethodGet, "/gate/auth", "/post/1")
		r.Header.Set("Accept", "text/html")
		r.AddCookie(c)
		return serve(s, r)
	}
	first := passCookie(t, s, ts)
	for i := 1; i <= 3; i++ {
		if w := ask(first); w.Code != http.StatusOK {
			t.Fatalf("request %d within the cap: %d", i, w.Code)
		}
	}
	// The fourth request is sent back to the check, and says why.
	w := ask(first)
	if w.Code != http.StatusFound || w.Header().Get(headerGate) != "challenge; reason=pass-rate" {
		t.Fatalf("over the cap: %d %q", w.Code, w.Header().Get(headerGate))
	}
	// The check page says why it is shown again, whatever the proxy sends.
	page := func(c *http.Cookie) string {
		r := proxied(http.MethodGet, gatePrefix+"/gate?r=/post/1&hl=en", "")
		r.AddCookie(c)
		return serve(s, r).Body.String()
	}
	if !strings.Contains(page(first), `role="status"`) {
		t.Error("check page does not explain the repeated check")
	}
	// A new pass has its own count, so a person who solves again goes on.
	second := passCookie(t, s, ts)
	if second.Value == first.Value {
		t.Fatal("passes must differ")
	}
	if w := ask(second); w.Code != http.StatusOK {
		t.Fatalf("new pass refused: %d", w.Code)
	}
	if strings.Contains(page(second), `role="status"`) {
		t.Error("explanation shown for a pass within its cap")
	}
	site := cfg.Gates[0].SiteRef
	sum, err := s.stats.Summarise(context.Background(), site.Name, stats.Base, 1, 0.02)
	if err != nil || sum.Counters[stats.GatePassLimited] != 1 {
		t.Errorf("gate_pass_limited: %v %v", err, sum.Counters)
	}
	bad := strings.Replace(sites, "pass_per_minute: 3", "pass_per_minute: -1", 1)
	if _, err := config.Parse([]byte("secret:\n  master_key: " + testKey + "\nsites:\n" + bad)); err == nil {
		t.Error("negative pass_per_minute accepted")
	}
}
