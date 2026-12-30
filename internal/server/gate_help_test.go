package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/Serraniel/SweetCaptcha/internal/config"
	"github.com/Serraniel/SweetCaptcha/internal/store"
)

// The check page links to the verification help, which works without
// JavaScript, and to the site's support_url when it has one, both in the
// visitor's language.
func TestGatePageLinksToHelpAndSupport(t *testing.T) {
	page := func(sites string) string {
		t.Helper()
		cfg, err := config.Parse([]byte("secret:\n  master_key: " + testKey + "\nserver:\n  trusted_proxies: [10.0.0.0/8]\nsites:\n" + sites))
		if err != nil {
			t.Fatal(err)
		}
		s, err := New(cfg, store.NewMemory())
		if err != nil {
			t.Fatal(err)
		}
		r := proxied(http.MethodGet, "/.sweetcaptcha/gate?r=/docs", "/.sweetcaptcha/gate?r=/docs")
		r.Header.Set("Accept-Language", "de")
		w := serve(s, r)
		if w.Code != http.StatusOK {
			t.Fatalf("gate page: %d", w.Code)
		}
		return w.Body.String()
	}
	body := page(gateSites)
	if !strings.Contains(body, `href="https://captcha.example.com/v1/help?k=sitekey_gated&amp;l=de"`) || !strings.Contains(body, "Hilfe zur Überprüfung") {
		t.Errorf("no help link in German:\n%s", body)
	}
	if strings.Contains(body, "Seite kontaktieren") {
		t.Errorf("support link without support_url:\n%s", body)
	}
	withSupport := strings.Replace(gateSites, "    mode: strict\n", "    mode: strict\n    support_url: https://blog.example.com/contact\n", 1)
	if body := page(withSupport); !strings.Contains(body, `href="https://blog.example.com/contact"`) {
		t.Errorf("no support link:\n%s", body)
	}
}
