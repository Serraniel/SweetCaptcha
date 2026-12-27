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

// signDirectory signs a key directory response as its publisher would.
func (s signer) signDirectory(label, authority, components, tag string, created, expires int64) (input, sig string) {
	inner := components + ";created=" + strconv.FormatInt(created, 10) + ";expires=" + strconv.FormatInt(expires, 10) +
		`;keyid="` + s.key.ID + `";alg="ed25519";tag="` + tag + `"`
	base := `"@authority";req: ` + authority + "\n" + `"@signature-params": ` + inner
	return label + "=" + inner, label + "=:" + base64.StdEncoding.EncodeToString(ed25519.Sign(s.priv, []byte(base))) + ":"
}

func TestVerifyDirectory(t *testing.T) {
	a, b, outsider := newSigner(t), newSigner(t), newSigner(t)
	keys := map[string]Key{a.key.ID: a.key, b.key.ID: b.key}
	now := time.Unix(1_800_000_000, 0)
	c, x := now.Unix()-10, now.Unix()+300
	ia, sa := a.signDirectory("binding0", "agent.example", `("@authority";req)`, DirectoryTag, c, x)
	ib, sb := b.signDirectory("binding1", "agent.example", `("@authority";req)`, DirectoryTag, c, x)
	got := VerifyDirectory("agent.example", ia+", "+ib, sa+", "+sb, keys, now)
	if !got[a.key.ID] || !got[b.key.ID] || len(got) != 2 {
		t.Fatalf("both keys signed: %v", got)
	}
	cases := map[string]func() (string, string, string){
		"other authority": func() (string, string, string) { return "evil.example", ia, sa },
		"web-bot-auth tag": func() (string, string, string) {
			i, s := a.signDirectory("binding0", "agent.example", `("@authority";req)`, Tag, c, x)
			return "agent.example", i, s
		},
		"request authority, not ;req": func() (string, string, string) {
			i, s := a.signDirectory("binding0", "agent.example", `("@authority")`, DirectoryTag, c, x)
			return "agent.example", i, s
		},
		"expired": func() (string, string, string) {
			i, s := a.signDirectory("binding0", "agent.example", `("@authority";req)`, DirectoryTag, c-1000, c-1)
			return "agent.example", i, s
		},
		"key not in the directory": func() (string, string, string) {
			i, s := outsider.signDirectory("binding0", "agent.example", `("@authority";req)`, DirectoryTag, c, x)
			return "agent.example", i, s
		},
		"signature from another key": func() (string, string, string) { return "agent.example", ia, "binding0=" + sb[len("binding1="):] },
	}
	for name, f := range cases {
		auth, in, sig := f()
		if got := VerifyDirectory(auth, in, sig, keys, now); len(got) != 0 {
			t.Errorf("%s: proved %v", name, got)
		}
	}
	// Request signatures never accept a response-only component.
	r := Request{Authority: "agent.example", SignatureInput: ia, Signature: sa}
	r.SignatureInput = r.SignatureInput[:len(r.SignatureInput)-len(DirectoryTag)-1] + Tag + `"`
	if _, err := Verify(r, keys, now); err == nil {
		t.Error("request verification accepted \"@authority\";req")
	}
}
