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

// After /pass, the check page sends a browser that kept its pass on to the
// page it asked for, and tells one that dropped it to allow cookies, without
// checking again automatically, which would only loop.
func TestGatePassedConfirmsTheCookie(t *testing.T) {
	s, ts := newGate(t)
	c := passCookie(t, s, ts)
	next := gatePrefix + "/gate?passed=1&r=%2Fpost%2F1%3Fx%3D2"
	r := proxied(http.MethodGet, next, next)
	r.AddCookie(c)
	if w := serve(s, r); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/post/1?x=2" {
		t.Fatalf("with the pass: %d %q", w.Code, w.Header().Get("Location"))
	}
	r = proxied(http.MethodGet, next+"&hl=de", next)
	w := serve(s, r)
	body := w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(body, "Erlaube Cookies") || strings.Contains(body, "data-callback") || !strings.Contains(body, `name="r" value="/post/1?x=2"`) {
		t.Errorf("without the pass: %d\n%s", w.Code, body)
	}
	// An ordinary visit to the check page still submits on its own.
	r = proxied(http.MethodGet, gatePrefix+"/gate?r=/docs", gatePrefix+"/gate?r=/docs")
	if body := serve(s, r).Body.String(); !strings.Contains(body, `data-callback="scGatePass"`) {
		t.Errorf("ordinary check page lost its callback:\n%s", body)
	}
}
