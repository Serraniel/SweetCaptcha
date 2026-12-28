package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"

	"github.com/Serraniel/SweetCaptcha/internal/stats"
)

// A secret in the siteverify URL still works, for older reCAPTCHA
// integrations, but is counted so the operator can move it to the body.
func TestSecretInURLIsCounted(t *testing.T) {
	srv, ts := newTest(t, strictSite)
	get := func(q url.Values) map[string]any {
		t.Helper()
		resp, err := http.Get(ts.URL + "/recaptcha/api/siteverify?" + q.Encode())
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	if m := get(url.Values{"secret": {strictPass}, "response": {strictToken(t, ts, "")}}); m["success"] != true {
		t.Fatalf("secret in URL refused: %v", m)
	}
	get(url.Values{"secret": {strictPass}, "response": {strictToken(t, ts, "")}})
	// In the body it is not counted, and an invalid secret in the URL is not
	// counted against any site.
	verifyForm(t, ts.URL+"/v1/siteverify", url.Values{"secret": {strictPass}, "response": {strictToken(t, ts, "")}})
	get(url.Values{"secret": {"not-a-configured-secret"}, "response": {"x"}})
	site := &srv.cfg.Sites[0]
	sum, err := srv.stats.Summarise(context.Background(), site.Name, stats.Base, 1, 0.02)
	if err != nil || sum.Counters[stats.SecretInURL] != 2 {
		t.Errorf("verify_secret_in_url: %v %v", err, sum.Counters[stats.SecretInURL])
	}
	// The warning is logged once per site and hour.
	if _, found, _ := srv.store.Get(context.Background(), "warn:url-secret:"+site.SiteKey); !found {
		t.Error("warning not recorded")
	}
}
