package server

import (
	"crypto/ed25519"
	"encoding/base64"
	"net/http"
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
