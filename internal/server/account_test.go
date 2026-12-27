package server

import (
	"net/url"
	"testing"
)

func TestAccountCounts(t *testing.T) {
	_, ts := newTest(t, strictSite)
	verify := func(account string) map[string]any {
		return verifyForm(t, ts.URL+"/v1/siteverify", url.Values{"secret": {"secret_strict_secret"}, "response": {strictToken(t, ts, "login")}, "account": {account}})
	}
	for want := 1.0; want <= 3; want++ {
		m := verify("hash-of-alice")
		counts, ok := m["account"].(map[string]any)
		if !ok || counts["10m"] != want || counts["1h"] != want {
			t.Fatalf("attempt %v: %v", want, m)
		}
	}
	if m := verify("hash-of-bob"); m["account"].(map[string]any)["10m"] != 1.0 {
		t.Errorf("accounts share a counter: %v", m)
	}
	if m := verifyForm(t, ts.URL+"/v1/siteverify", url.Values{"secret": {"secret_strict_secret"}, "response": {strictToken(t, ts, "login")}}); m["account"] != nil {
		t.Errorf("counts without an account key: %v", m)
	}
	// The other API flavours carry it under their extension key.
	m := verifyForm(t, ts.URL+"/recaptcha/api/siteverify", url.Values{"secret": {"secret_strict_secret"}, "response": {strictToken(t, ts, "login")}, "account": {"hash-of-alice"}})
	if ext, _ := m["sweetcaptcha"].(map[string]any); ext == nil || ext["account"].(map[string]any)["10m"] != 4.0 {
		t.Errorf("recaptcha flavour: %v", m)
	}
}
