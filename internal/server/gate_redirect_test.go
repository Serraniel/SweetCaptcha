package server

import (
	"net/http"
	"testing"

	"github.com/Serraniel/SweetCaptcha/internal/config"
	"github.com/Serraniel/SweetCaptcha/internal/store"
)

// With ?redirect=absolute the challenge redirect names the protected host,
// for proxies such as Traefik that resolve a relative Location against the
// auth server's address. The host is the gate's own matched hostname, and a
// port is kept only when it is a number, so a forwarded host cannot point
// the redirect anywhere else.
func TestGateAbsoluteRedirect(t *testing.T) {
	cfg, err := config.Parse([]byte("secret:\n  master_key: " + testKey + "\nserver:\n  trusted_proxies: [10.0.0.0/8]\nsites:\n" + gateSites))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg, store.NewMemory())
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ target, host, proto, want string }{
		{"/gate/auth", "blog.example.com", "https", "/.sweetcaptcha/gate?r=%2Fdocs%3Fa%3D1"},
		{"/gate/auth?redirect=absolute", "blog.example.com", "https", "https://blog.example.com/.sweetcaptcha/gate?r=%2Fdocs%3Fa%3D1"},
		{"/gate/auth?redirect=absolute", "Blog.Example.com:8443", "https", "https://blog.example.com:8443/.sweetcaptcha/gate?r=%2Fdocs%3Fa%3D1"},
		{"/gate/auth?redirect=absolute", "blog.example.com", "http", "http://blog.example.com/.sweetcaptcha/gate?r=%2Fdocs%3Fa%3D1"},
		{"/gate/auth?redirect=absolute", "blog.example.com:x@evil.example", "https", "https://blog.example.com/.sweetcaptcha/gate?r=%2Fdocs%3Fa%3D1"},
		{"/gate/auth?redirect=absolute", "blog.example.com:99999", "https", "https://blog.example.com/.sweetcaptcha/gate?r=%2Fdocs%3Fa%3D1"},
	} {
		r := proxied(http.MethodGet, c.target, "/docs?a=1")
		r.Header.Set("X-Forwarded-Host", c.host)
		r.Header.Set("X-Forwarded-Proto", c.proto)
		r.Header.Set("Accept", "text/html")
		w := serve(s, r)
		if w.Code != http.StatusFound || w.Header().Get("Location") != c.want {
			t.Errorf("%s %s: %d %q, want %q", c.target, c.host, w.Code, w.Header().Get("Location"), c.want)
		}
	}
}
