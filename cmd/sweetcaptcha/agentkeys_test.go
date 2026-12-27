package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Serraniel/SweetCaptcha/internal/config"
	"github.com/Serraniel/SweetCaptcha/internal/httpsig"
)

type dirKey struct {
	priv ed25519.PrivateKey
	jwk  httpsig.JWK
	id   string
}

func newDirKey(t *testing.T) dirKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	j := httpsig.JWK{Kty: "OKP", Crv: "Ed25519", X: base64.RawURLEncoding.EncodeToString(pub)}
	k, _ := httpsig.ParseJWK(j)
	return dirKey{priv, j, k.ID}
}

// directory serves keys and signs the response with signers.
func directory(t *testing.T, keys []dirKey, signers []dirKey, extra string) *httptest.Server {
	t.Helper()
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/moved" {
			http.Redirect(w, r, "https://elsewhere.example/", http.StatusFound)
			return
		}
		if r.URL.Path != directoryPath {
			http.NotFound(w, r)
			return
		}
		var ins, sigs []string
		now := time.Now().Unix()
		for i, s := range signers {
			label := "binding" + strconv.Itoa(i)
			inner := `("@authority";req);created=` + strconv.FormatInt(now-5, 10) + `;expires=` + strconv.FormatInt(now+300, 10) +
				`;keyid="` + s.id + `";alg="ed25519";tag="http-message-signatures-directory"`
			base := `"@authority";req: ` + r.Host + "\n" + `"@signature-params": ` + inner
			ins = append(ins, label+"="+inner)
			sigs = append(sigs, label+"=:"+base64.StdEncoding.EncodeToString(ed25519.Sign(s.priv, []byte(base)))+":")
		}
		w.Header().Set("Content-Type", "application/http-message-signatures-directory+json")
		w.Header().Set("Signature-Input", strings.Join(ins, ", "))
		w.Header().Set("Signature", strings.Join(sigs, ", "))
		list := []any{}
		for _, k := range keys {
			list = append(list, k.jwk)
		}
		body, _ := json.Marshal(map[string]any{"keys": list})
		if extra != "" {
			body = []byte(strings.Replace(string(body), `"keys":[`, `"keys":[`+extra+`,`, 1))
		}
		_, _ = w.Write(body)
	}))
}

func client(ts *httptest.Server) *http.Client {
	c := ts.Client()
	c.CheckRedirect = func(req *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

func TestAgentKeysPrintsProvenKeys(t *testing.T) {
	a, b, unsigned := newDirKey(t), newDirKey(t), newDirKey(t)
	ts := directory(t, []dirKey{a, b, unsigned}, []dirKey{a, b}, `{"kty":"RSA","n":"x","e":"AQAB"}`)
	defer ts.Close()
	out, err := fetchAgentKeys(context.Background(), client(ts), ts.URL, "helper", false, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "2 of 3 Ed25519 keys signed") || !strings.Contains(out, "1 other keys ignored") {
		t.Errorf("summary missing:\n%s", out)
	}
	if !strings.Contains(out, a.jwk.X) || !strings.Contains(out, b.jwk.X) || strings.Contains(out, unsigned.jwk.X) {
		t.Errorf("wrong keys printed:\n%s", out)
	}
	// The printed entry is valid configuration for a site.
	u, _ := url.Parse(ts.URL)
	entry := strings.ReplaceAll(out, "\n", "\n      ")
	doc := "secret:\n  master_key: " + strings.Repeat("ab", 32) + "\nsites:\n  - name: s\n    sitekey: site_key_one\n    secret: s-secret-value-long-enough\n    hostnames: [example.com]\n    signed_agents:\n      " + entry + "\n"
	cfg, err := config.Parse([]byte(doc))
	if err != nil {
		t.Fatalf("printed entry does not parse: %v\n%s", err, doc)
	}
	got := cfg.Sites[0].SignedAgents
	if len(got) != 1 || got[0].Name != "helper" || got[0].Agent != "https://"+u.Host || len(got[0].Keys) != 2 {
		t.Errorf("parsed %+v", got)
	}

	out, err = fetchAgentKeys(context.Background(), client(ts), ts.URL+directoryPath, "", true, time.Now())
	if err != nil || !strings.Contains(out, unsigned.jwk.X+`"}  # keyid `+unsigned.id+", NOT signed") || !strings.Contains(out, "- name: 127-0-0-1") {
		t.Errorf("allow-unsigned: %v\n%s", err, out)
	}
}

func TestAgentKeysRefuses(t *testing.T) {
	a := newDirKey(t)
	unsignedDir := directory(t, []dirKey{a}, nil, "")
	defer unsignedDir.Close()
	other := newDirKey(t)
	wrongSigner := directory(t, []dirKey{a}, []dirKey{other}, "")
	defer wrongSigner.Close()
	empty := directory(t, nil, nil, "")
	defer empty.Close()
	cases := map[string]struct {
		c      *http.Client
		target string
		want   string
	}{
		"no signature":      {client(unsignedDir), unsignedDir.URL, "no key signed"},
		"foreign signer":    {client(wrongSigner), wrongSigner.URL, "no key signed"},
		"no keys":           {client(empty), empty.URL, "no Ed25519 keys"},
		"plain http":        {http.DefaultClient, "http://agent.example", "https"},
		"not a url":         {http.DefaultClient, "agent.example", "not a URL"},
		"redirect":          {client(empty), empty.URL + "/moved", "302"},
		"missing directory": {client(empty), empty.URL + "/nothing", "404"},
	}
	for name, tc := range cases {
		_, err := fetchAgentKeys(context.Background(), tc.c, tc.target, "", false, time.Now())
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
	}
}
