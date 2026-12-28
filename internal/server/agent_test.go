package server

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Serraniel/SweetCaptcha/internal/config"
	"github.com/Serraniel/SweetCaptcha/internal/httpsig"
	"github.com/Serraniel/SweetCaptcha/internal/store"
)

func signRequest(r *http.Request, priv ed25519.PrivateKey, keyID, authority, agent, nonce string, now time.Time) {
	inner := `("@authority" "signature-agent");created=` + strconv.FormatInt(now.Unix()-5, 10) +
		";expires=" + strconv.FormatInt(now.Unix()+60, 10) + `;keyid="` + keyID + `";alg="ed25519";tag="web-bot-auth"`
	if nonce != "" {
		inner += `;nonce="` + nonce + `"`
	}
	base := `"@authority": ` + authority + "\n" + `"signature-agent": ` + agent + "\n" + `"@signature-params": ` + inner
	r.Header.Set("Signature-Agent", agent)
	r.Header.Set("Signature-Input", "sig1="+inner)
	r.Header.Set("Signature", "sig1=:"+base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte(base)))+":")
}

func TestGateSignedAgents(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	x := base64.RawURLEncoding.EncodeToString(pub)
	key, _ := httpsig.ParseJWK(httpsig.JWK{Kty: "OKP", Crv: "Ed25519", X: x})
	sites := strings.Replace(gatePolicySites, "      token_header: X-Gate-Token\n",
		"      token_header: X-Gate-Token\n      signed_agents:\n        - name: helper\n          agent: https://agent.example\n          keys: [{kty: OKP, crv: Ed25519, x: "+x+"}]\n", 1)
	cfg, err := config.Parse([]byte("secret:\n  master_key: " + testKey + "\nserver:\n  trusted_proxies: [10.0.0.0/8]\nsites:\n" + sites))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg, store.NewMemory())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	req := func(uri, authority, agent, nonce string) *http.Request {
		r := proxied(http.MethodGet, "/gate/auth", uri)
		r.Header.Set("Accept", "text/html")
		signRequest(r, priv, key.ID, authority, agent, nonce, now)
		return r
	}
	if w := serve(s, req("/post", "blog.example.com", `"https://agent.example"`, "")); w.Code != http.StatusOK || w.Header().Get(headerGate) != "allow; reason=agent=helper" {
		t.Fatalf("signed: %d %q", w.Code, w.Header().Get(headerGate))
	}
	for name, r := range map[string]*http.Request{
		"other authority": req("/post", "evil.example", `"https://agent.example"`, ""),
		"other agent":     req("/post", "blog.example.com", `"https://other.example"`, ""),
		"denied path":     req("/feed/private/x", "blog.example.com", `"https://agent.example"`, ""),
	} {
		if w := serve(s, r); w.Code == http.StatusOK {
			t.Errorf("%s: allowed", name)
		}
	}
	if w := serve(s, req("/post", "blog.example.com", `"https://agent.example"`, "n-1")); w.Code != http.StatusOK {
		t.Fatalf("nonce first use: %d", w.Code)
	}
	if w := serve(s, req("/post", "blog.example.com", `"https://agent.example"`, "n-1")); w.Code == http.StatusOK {
		t.Error("nonce replay allowed")
	}
}

func TestWidgetSignedAgent(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	x := base64.RawURLEncoding.EncodeToString(pub)
	key, _ := httpsig.ParseJWK(httpsig.JWK{Kty: "OKP", Crv: "Ed25519", X: x})
	srv, ts := newTest(t, strictSite+"    signed_agents:\n      - name: helper\n        per_minute: 2\n        keys: [{kty: OKP, crv: Ed25519, x: "+x+"}]\n")
	authority := strings.TrimPrefix(ts.URL, "http://")
	challenge := func(sign bool, authority string) map[string]any {
		r, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/challenge", strings.NewReader(`{"sitekey":"sitekey_strict","hostname":"example.com","action":"login"}`))
		r.Header.Set("Content-Type", "application/json")
		if sign {
			signRequest(r, priv, key.ID, authority, `"https://agent.example"`, "", time.Now())
		}
		res, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var m map[string]any
		if err := json.NewDecoder(res.Body).Decode(&m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	if m := challenge(false, ""); m["status"] == "pass" {
		t.Fatalf("unsigned client skipped the challenge: %v", m)
	}
	if m := challenge(true, "evil.example"); m["status"] == "pass" {
		t.Fatalf("signature for another authority accepted: %v", m)
	}
	m := challenge(true, authority)
	if m["status"] != "pass" {
		t.Fatalf("signed agent: %v", m)
	}
	v := verifyForm(t, ts.URL+"/v1/siteverify", url.Values{"secret": {"secret_strict_secret"}, "response": {m["token"].(string)}})
	if v["success"] != true || v["via"] != "agent" || v["agent"] != "helper" || v["score"] != 0.0 || v["action"] != "login" {
		t.Fatalf("siteverify: %v", v)
	}
	if m := challenge(true, authority); m["status"] != "pass" {
		t.Fatalf("second request within the limit: %v", m)
	}
	// per_minute: 2 is used up: the agent gets an ordinary challenge.
	if m := challenge(true, authority); m["status"] == "pass" || m["c"] == nil {
		t.Fatalf("over the limit: %v", m)
	}
	site := &srv.cfg.Sites[0]
	sum, err := srv.stats.Summarise(context.Background(), site.Name, agentCounterNames(srv.cfg, site), 1, 0.02)
	if err != nil || sum.Counters["agent:helper"] != 2 || sum.Counters["agent_limited:helper"] != 1 {
		t.Errorf("per-agent counters: %v %v", err, sum.Counters)
	}
}

func TestSignedAgentRateLimit(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	x := base64.RawURLEncoding.EncodeToString(pub)
	key, _ := httpsig.ParseJWK(httpsig.JWK{Kty: "OKP", Crv: "Ed25519", X: x})
	agent := "        - name: helper\n          per_minute: 2\n          keys: [{kty: OKP, crv: Ed25519, x: " + x + "}]\n"
	sites := strings.Replace(gatePolicySites, "      token_header: X-Gate-Token\n", "      token_header: X-Gate-Token\n      signed_agents:\n"+agent, 1)
	cfg, err := config.Parse([]byte("secret:\n  master_key: " + testKey + "\nserver:\n  trusted_proxies: [10.0.0.0/8]\nsites:\n" + sites))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg, store.NewMemory())
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 3; i++ {
		r := proxied(http.MethodGet, "/gate/auth", "/post")
		signRequest(r, priv, key.ID, "blog.example.com", `"https://agent.example"`, "", time.Now())
		w := serve(s, r)
		if i <= 2 && w.Code != http.StatusOK {
			t.Fatalf("request %d within the limit: %d %q", i, w.Code, w.Header().Get(headerGate))
		}
		if i == 3 && (w.Code != http.StatusForbidden || w.Header().Get(headerGate) != "deny; reason=agent-limit=helper") {
			t.Fatalf("request over the limit: %d %q", w.Code, w.Header().Get(headerGate))
		}
	}
	// The admin page counts per agent, under the gate's site.
	site := s.cfg.Gates[0].SiteRef
	sum, err := s.stats.Summarise(context.Background(), site.Name, agentCounterNames(s.cfg, site), 1, 0.02)
	if err != nil {
		t.Fatal(err)
	}
	if sum.Counters["agent:helper"] != 2 || sum.Counters["agent_limited:helper"] != 1 {
		t.Errorf("per-agent counters: %v", sum.Counters)
	}
	if _, err := config.Parse([]byte("secret:\n  master_key: " + testKey + "\nsites:\n" + strings.Replace(sites, "per_minute: 2", "per_minute: -1", 1))); err == nil {
		t.Error("negative per_minute accepted")
	}
}

func TestSignedAgentReplayWindow(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	x := base64.RawURLEncoding.EncodeToString(pub)
	key, _ := httpsig.ParseJWK(httpsig.JWK{Kty: "OKP", Crv: "Ed25519", X: x})
	gate := func(opts string) *Server {
		agent := "        - name: helper\n" + opts + "          keys: [{kty: OKP, crv: Ed25519, x: " + x + "}]\n"
		sites := strings.Replace(gatePolicySites, "      token_header: X-Gate-Token\n", "      token_header: X-Gate-Token\n      signed_agents:\n"+agent, 1)
		cfg, err := config.Parse([]byte("secret:\n  master_key: " + testKey + "\nserver:\n  trusted_proxies: [10.0.0.0/8]\nsites:\n" + sites))
		if err != nil {
			t.Fatal(err)
		}
		s, err := New(cfg, store.NewMemory())
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	let := func(s *Server, nonce string) bool {
		r := proxied(http.MethodGet, "/gate/auth", "/post")
		signRequest(r, priv, key.ID, "blog.example.com", `"https://agent.example"`, nonce, time.Now())
		return serve(s, r).Code == http.StatusOK
	}
	// The test signatures are valid for 65 seconds.
	if s := gate("          max_age: 30s\n"); let(s, "") {
		t.Error("window longer than max_age accepted")
	}
	if s := gate("          max_age: 2m\n"); !let(s, "") {
		t.Error("window within max_age refused")
	}
	s := gate("          require_nonce: true\n")
	if let(s, "") {
		t.Error("signature without a nonce accepted")
	}
	if !let(s, "n-1") || let(s, "n-1") {
		t.Error("a nonce must work exactly once")
	}
	for _, bad := range []string{"-1s", "25h"} {
		agent := "        - name: helper\n          max_age: " + bad + "\n          keys: [{kty: OKP, crv: Ed25519, x: " + x + "}]\n"
		sites := strings.Replace(gatePolicySites, "      token_header: X-Gate-Token\n", "      token_header: X-Gate-Token\n      signed_agents:\n"+agent, 1)
		if _, err := config.Parse([]byte("secret:\n  master_key: " + testKey + "\nsites:\n" + sites)); err == nil {
			t.Errorf("max_age %s accepted", bad)
		}
	}
}
