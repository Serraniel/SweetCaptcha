package httpsig

import (
	"testing"
	"time"
)

// Signature headers come straight from clients. Verification must never panic,
// and must never succeed without a key that signed.
func FuzzVerify(f *testing.F) {
	f.Add("blog.example.com", `"https://agent.example"`, `sig1=("@authority" "signature-agent");created=1;expires=2;keyid="k";tag="web-bot-auth"`, "sig1=:AA==:")
	f.Add("a", "", `sig1=("@authority";req);created=1;expires=2;keyid="k";tag="http-message-signatures-directory"`, "sig1=:AA==:")
	f.Add("a", "", `x=(`, `x=:`)
	f.Add("a", "", `sig1=("\"");tag="web-bot-auth", sig2=()`, "sig1=::, sig2=:AAAA:")
	now := time.Unix(1_800_000_000, 0)
	f.Fuzz(func(t *testing.T, authority, agent, input, signature string) {
		r := Request{Authority: authority, SignatureAgent: agent, SignatureInput: input, Signature: signature}
		if _, err := Verify(r, nil, now); err == nil {
			t.Fatal("verified with no keys")
		}
		if got := VerifyDirectory(authority, input, signature, nil, now); len(got) != 0 {
			t.Fatal("directory proven with no keys")
		}
		// With a key whose ID the input may name, a random signature still fails.
		s := newSigner(t)
		keys := map[string]Key{s.key.ID: s.key, "k": s.key}
		if res, err := Verify(r, keys, now); err == nil {
			t.Fatalf("random input verified: %+v", res)
		}
		_ = VerifyDirectory(authority, input, signature, keys, now)
	})
}
