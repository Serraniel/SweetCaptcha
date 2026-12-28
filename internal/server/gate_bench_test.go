package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// Forward auth runs before every request to a gated site.
func BenchmarkGateAuth(b *testing.B) {
	s, ts := newGate(b)
	c := passCookie(b, s, ts)
	h := s.Handler()
	cases := map[string]func() *http.Request{
		"with pass": func() *http.Request {
			r := proxied(http.MethodGet, "/gate/auth", "/post/1")
			r.AddCookie(c)
			return r
		},
		"no pass": func() *http.Request {
			r := proxied(http.MethodGet, "/gate/auth", "/post/1")
			r.Header.Set("Accept", "text/html")
			return r
		},
	}
	for name, mk := range cases {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				w := httptest.NewRecorder()
				h.ServeHTTP(w, mk())
			}
		})
	}
}
