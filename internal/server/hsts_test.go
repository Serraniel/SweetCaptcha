package server

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

// HSTS goes only on connections the service terminates itself.
func TestHSTSOnlyOnNativeTLS(t *testing.T) {
	s, _ := newGate(t)
	plain := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	if got := serve(s, plain).Header().Get("Strict-Transport-Security"); got != "" {
		t.Errorf("plain http: %q", got)
	}
	secure := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	secure.TLS = &tls.ConnectionState{}
	if got := serve(s, secure).Header().Get("Strict-Transport-Security"); got != "max-age=31536000" {
		t.Errorf("tls: %q", got)
	}
}
