package server

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/Serraniel/SweetCaptcha/internal/config"
	"github.com/Serraniel/SweetCaptcha/internal/store"
)

func proxyServer(t testing.TB) *Server {
	t.Helper()
	cfg, err := config.Parse([]byte("secret:\n  master_key: " + testKey + "\nserver:\n  trusted_proxies: [10.0.0.0/8]\nsites:\n" + strictSite))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg, store.NewMemory())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Some proxies, HAProxy's option forwardfor among them, add their own
// X-Forwarded-For line instead of extending the client's. The client's line
// then comes first and must not be believed.
func TestClientAddrHeaderLines(t *testing.T) {
	s := proxyServer(t)
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.0.0.1:4000"
	r.Header.Add("X-Forwarded-For", "203.0.113.66")
	r.Header.Add("X-Forwarded-For", "198.51.100.7")
	if got := s.clientAddr(r); got != netip.MustParseAddr("198.51.100.7") {
		t.Fatalf("client chose its own address: %v", got)
	}
}

func FuzzClientAddr(f *testing.F) {
	f.Add("10.0.0.1:4000", "203.0.113.66", "198.51.100.7")
	f.Add("198.51.100.9:1", "10.0.0.2", "")
	f.Add("10.0.0.1:1", "garbage, 10.0.0.3", "::ffff:198.51.100.7")
	f.Add("[::1]:1", "", "")
	s := proxyServer(f)
	f.Fuzz(func(t *testing.T, remote, line1, line2 string) {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = remote
		if line1 != "" {
			r.Header.Add("X-Forwarded-For", line1)
		}
		if line2 != "" {
			r.Header.Add("X-Forwarded-For", line2)
		}
		got := s.clientAddr(r)
		peer := peerAddr(r)
		if !peer.IsValid() || !s.trusted(peer) {
			if got != peer {
				t.Fatalf("untrusted peer %v reported as %v", peer, got)
			}
			return
		}
		// Repeated lines mean the same as one joined line.
		joined := httptest.NewRequest("GET", "/", nil)
		joined.RemoteAddr = remote
		switch {
		case line1 != "" && line2 != "":
			joined.Header.Set("X-Forwarded-For", line1+","+line2)
		case line1 != "" || line2 != "":
			joined.Header.Set("X-Forwarded-For", line1+line2)
		}
		if j := s.clientAddr(joined); j != got {
			t.Fatalf("lines %q, %q gave %v, joined %v", line1, line2, got, j)
		}
		// Whatever the client sent, the address the proxy appended last wins.
		appended := httptest.NewRequest("GET", "/", nil)
		appended.RemoteAddr = remote
		if line1 != "" {
			appended.Header.Add("X-Forwarded-For", line1)
		}
		appended.Header.Add("X-Forwarded-For", "198.51.100.200")
		if a := s.clientAddr(appended); a != netip.MustParseAddr("198.51.100.200") {
			t.Fatalf("client line %q overrode the proxy: %v", line1, a)
		}
	})
}

// Forwarded headers that disagree are not believed.
func TestGateAmbiguousForwardedHeaders(t *testing.T) {
	s, ts := newGate(t)
	c := passCookie(t, s, ts)
	cases := map[string]struct {
		mutate func(r *http.Request)
		code   int
		gate   string
	}{
		"host list":       {func(r *http.Request) { r.Header.Set("X-Forwarded-Host", "other.example, blog.example.com") }, http.StatusForbidden, "deny; reason=no-gate"},
		"host lines":      {func(r *http.Request) { r.Header.Add("X-Forwarded-Host", "other.example") }, http.StatusForbidden, "deny; reason=no-gate"},
		"same host twice": {func(r *http.Request) { r.Header.Add("X-Forwarded-Host", "Blog.Example.com") }, http.StatusOK, "allow; reason=pass"},
		"uri lines":       {func(r *http.Request) { r.Header.Add("X-Forwarded-Uri", "/feed/rss.xml") }, http.StatusOK, "allow; reason=pass"},
		"method lines":    {func(r *http.Request) { r.Header.Add("X-Forwarded-Method", "POST") }, http.StatusOK, "allow; reason=pass"},
	}
	for name, tc := range cases {
		r := proxied(http.MethodGet, "/gate/auth", "/post/1")
		r.AddCookie(c)
		tc.mutate(r)
		w := serve(s, r)
		if w.Code != tc.code || w.Header().Get(headerGate) != tc.gate {
			t.Errorf("%s: %d %q", name, w.Code, w.Header().Get(headerGate))
		}
	}
	// Without a pass, conflicting methods are not redirected to the check page.
	r := proxied(http.MethodGet, "/gate/auth", "/post/1")
	r.Header.Set("Accept", "text/html")
	r.Header.Add("X-Forwarded-Method", "POST")
	if w := serve(s, r); w.Code != http.StatusUnauthorized {
		t.Errorf("conflicting methods: %d", w.Code)
	}
	// An ambiguous target gets no path rule: here /feed/ is allowed, /admin not.
	p := newPolicyGate(t)
	r = proxied(http.MethodGet, "/gate/auth", "/admin")
	r.Header.Add("X-Forwarded-Uri", "/feed/rss.xml")
	if w := serve(p, r); w.Code == http.StatusOK {
		t.Errorf("ambiguous target allowed by a path rule: %q", w.Header().Get(headerGate))
	}
	r = proxied(http.MethodGet, "/gate/auth", "/feed/rss.xml")
	r.Header.Add("X-Forwarded-Uri", "/feed/rss.xml")
	if w := serve(p, r); w.Code != http.StatusOK {
		t.Errorf("repeated identical target refused: %d", w.Code)
	}
	// Any https entry asks for the Secure cookie.
	r = proxied(http.MethodGet, "/", "")
	r.Header.Set("X-Forwarded-Proto", "http, https")
	if !s.gateSecure(r) {
		t.Error("https entry ignored")
	}
}
