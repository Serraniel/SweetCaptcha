package main

import (
	"strings"
	"testing"

	"github.com/Serraniel/SweetCaptcha/internal/config"
)

const checkBase = "secret:\n  master_key: %MK%\n%SERVER%%ADMIN%sites:\n  - name: s\n    sitekey: site_key_one\n    secret: s-secret-value-long-enough\n    hostnames: [example.com]\n%POLICY%%GATES%"

func checkConfig(t *testing.T, repl map[string]string) []string {
	t.Helper()
	doc := strings.ReplaceAll(checkBase, "%MK%", strings.Repeat("ab", 32))
	for _, k := range []string{"%SERVER%", "%ADMIN%", "%POLICY%", "%GATES%"} {
		doc = strings.ReplaceAll(doc, k, repl[k])
	}
	cfg, err := config.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	return configWarnings(cfg)
}

func TestConfigWarnings(t *testing.T) {
	gate := "gates:\n  - name: g\n    site: s\n    hosts: [example.com]\n    captcha_url: https://captcha.example.com\n"
	if w := checkConfig(t, map[string]string{
		"%SERVER%": "server:\n  trusted_proxies: [10.0.0.0/8]\n",
		"%ADMIN%":  "admin:\n  token: " + strings.Repeat("x", 32) + "\n",
		"%GATES%":  gate,
	}); len(w) != 0 {
		t.Fatalf("clean configuration warned: %v", w)
	}
	w := checkConfig(t, map[string]string{
		"%SERVER%": "server:\n  demo: true\n  trusted_proxies: [0.0.0.0/0]\n",
		"%ADMIN%":  "admin:\n  token: short\n",
		"%POLICY%": "    policy: {shadow: true}\n",
		"%GATES%":  strings.Replace(gate, "    captcha_url", "    pass_per_minute: 10\n    bind_network: false\n    report_only: true\n    captcha_url", 1),
	})
	for _, want := range []string{"server.demo", "admin.token has 5", "includes 0.0.0.0/0", "shadow mode", "bind_network is off", "pass_per_minute 10", "report_only"} {
		found := false
		for _, got := range w {
			found = found || strings.Contains(got, want)
		}
		if !found {
			t.Errorf("no warning for %q in %v", want, w)
		}
	}
	for nets, warns := range map[string]bool{"[192.0.2.0/24]": false, "[10.1.0.0/16]": true, "[0.0.0.0/0]": true} {
		w = checkConfig(t, map[string]string{
			"%SERVER%": "server:\n  trusted_proxies: [10.0.0.0/8]\n",
			"%ADMIN%":  "admin:\n  token: " + strings.Repeat("x", 32) + "\n",
			"%GATES%":  gate + "    allow:\n      networks: " + nets + "\n",
		})
		if got := len(w) == 1 && strings.Contains(w[0], "overlaps trusted_proxies"); got != warns || (!warns && len(w) != 0) {
			t.Errorf("networks %s: %v", nets, w)
		}
	}
	w = checkConfig(t, map[string]string{"%POLICY%": "    wait_fallback: false\n"})
	if len(w) != 1 || !strings.Contains(w[0], "no way through") {
		t.Errorf("wait_fallback off: %v", w)
	}
	if w = checkConfig(t, map[string]string{"%POLICY%": "    wait_fallback: false\n    support_url: https://example.com/help\n"}); len(w) != 0 {
		t.Errorf("wait_fallback off with support_url: %v", w)
	}
	broad := config.Site{Name: "s", Hostnames: []string{"*.com", "*", "shop*.example.com", "*.example.com", "*.localhost", "example.com"}}
	if got := hostnameWarnings(broad); len(got) != 3 || !strings.Contains(got[0], "every site under .com") || !strings.Contains(got[1], "never matches") || !strings.Contains(got[2], "never matches") {
		t.Errorf("hostnames: %v", got)
	}
	for _, mode := range []string{"pass", "fail"} {
		w = checkConfig(t, map[string]string{"%POLICY%": "    test_mode: " + mode + "\n"})
		if len(w) != 1 || !strings.Contains(w[0], "test_mode: "+mode) {
			t.Errorf("test_mode %s: %v", mode, w)
		}
	}
	for url, warns := range map[string]bool{"http://captcha.example.com": true, "http://localhost:8080": false, "http://captcha.test": false} {
		w = checkConfig(t, map[string]string{
			"%SERVER%": "server:\n  trusted_proxies: [10.0.0.0/8]\n",
			"%ADMIN%":  "admin:\n  token: " + strings.Repeat("x", 32) + "\n",
			"%GATES%":  strings.Replace(gate, "https://captcha.example.com", url, 1),
		})
		if got := len(w) == 1 && strings.Contains(w[0], "plain http"); got != warns || (!warns && len(w) != 0) {
			t.Errorf("captcha_url %s: %v", url, w)
		}
	}
	w = checkConfig(t, map[string]string{"%POLICY%": "    policy: {score_only: true}\n"})
	if len(w) != 1 || !strings.Contains(w[0], "score_only") {
		t.Errorf("score_only: %v", w)
	}
}
