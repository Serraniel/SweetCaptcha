package httpsig

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strconv"
	"testing"
	"time"
)

// RFC 7638 / RFC 8037 appendix A.3 test vector.
func TestThumbprint(t *testing.T) {
	k, err := ParseJWK(JWK{Kty: "OKP", Crv: "Ed25519", X: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"})
	if err != nil {
		t.Fatal(err)
	}
	if k.ID != "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k" {
		t.Fatalf("thumbprint %s", k.ID)
	}
}

type signer struct {
	priv ed25519.PrivateKey
	key  Key
}

func newSigner(t *testing.T) signer {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ParseJWK(JWK{Kty: "OKP", Crv: "Ed25519", X: base64.RawURLEncoding.EncodeToString(pub)})
	if err != nil {
		t.Fatal(err)
	}
	return signer{priv, k}
}

func (s signer) sign(authority, agent string, created, expires int64, extra string) Request {
	comps := `("@authority" "signature-agent")`
	if agent == "" {
		comps = `("@authority")`
	}
	inner := comps + ";created=" + strconv.FormatInt(created, 10) + ";expires=" + strconv.FormatInt(expires, 10) +
		`;keyid="` + s.key.ID + `";alg="ed25519";tag="web-bot-auth"` + extra
	base := `"@authority": ` + authority + "\n"
	if agent != "" {
		base += `"signature-agent": ` + agent + "\n"
	}
	base += `"@signature-params": ` + inner
	sig := ed25519.Sign(s.priv, []byte(base))
	return Request{Authority: authority, SignatureAgent: agent, SignatureInput: "sig1=" + inner,
		Signature: "sig1=:" + base64.StdEncoding.EncodeToString(sig) + ":"}
}

func TestVerify(t *testing.T) {
	s := newSigner(t)
	keys := map[string]Key{s.key.ID: s.key}
	now := time.Unix(1_800_000_000, 0)
	c, x := now.Unix()-10, now.Unix()+300
	agent := `"https://agent.example"`

	if res, err := Verify(s.sign("blog.example.com", agent, c, x, `;nonce="n1"`), keys, now); err != nil || res.Nonce != "n1" {
		t.Fatalf("valid: %v %+v", err, res)
	}
	if _, err := Verify(s.sign("blog.example.com", "", c, x, ""), keys, now); err != nil {
		t.Fatalf("without agent: %v", err)
	}
	cases := map[string]struct {
		r    Request
		want error
	}{
		"other authority": {func() Request {
			r := s.sign("blog.example.com", agent, c, x, "")
			r.Authority = "evil.example"
			return r
		}(), ErrInvalid},
		"other agent": {func() Request {
			r := s.sign("blog.example.com", agent, c, x, "")
			r.SignatureAgent = `"https://evil"`
			return r
		}(), ErrInvalid},
		"agent unsigned": {func() Request { r := s.sign("blog.example.com", "", c, x, ""); r.SignatureAgent = agent; return r }(), ErrInvalid},
		"expired":        {s.sign("blog.example.com", agent, c-1000, c-1, ""), ErrExpired},
		"future":         {s.sign("blog.example.com", agent, x, x+10, ""), ErrExpired},
		"too long":       {s.sign("blog.example.com", agent, c, c+int64(MaxValidity/time.Second)+60, ""), ErrExpired},
		"unknown key":    {newSigner(t).sign("blog.example.com", agent, c, x, ""), ErrUnknownKey},
		"no tag":         {Request{Authority: "a", SignatureInput: `sig1=("@authority");created=1;expires=2;keyid="k"`, Signature: "sig1=:AA==:"}, ErrNoSignature},
		"garbage":        {Request{Authority: "a", SignatureInput: "nonsense", Signature: "x"}, ErrInvalid},
	}
	for name, tc := range cases {
		if _, err := Verify(tc.r, keys, now); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
	// A tampered signature byte fails.
	r := s.sign("blog.example.com", agent, c, x, "")
	raw, _ := base64.StdEncoding.DecodeString(r.Signature[6 : len(r.Signature)-1])
	raw[0] ^= 1
	r.Signature = "sig1=:" + base64.StdEncoding.EncodeToString(raw) + ":"
	if _, err := Verify(r, keys, now); !errors.Is(err, ErrInvalid) {
		t.Errorf("tampered: %v", err)
	}
}
