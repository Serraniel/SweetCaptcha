package server

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"testing"

	"github.com/Serraniel/SweetCaptcha/internal/config"
)

type fakeResolver struct {
	ptr     map[string][]string
	forward map[string][]netip.Addr
	calls   int
}

func (f *fakeResolver) LookupAddr(_ context.Context, addr string) ([]string, error) {
	f.calls++
	if n, ok := f.ptr[addr]; ok {
		return n, nil
	}
	return nil, errors.New("no PTR")
}

func (f *fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if a, ok := f.forward[host]; ok {
		return a, nil
	}
	return nil, errors.New("no A")
}

func TestCrawlerNamesMatchConfig(t *testing.T) {
	if !slices.Equal(CrawlerNames(), config.KnownCrawlers) {
		t.Fatalf("server %v, config %v", CrawlerNames(), config.KnownCrawlers)
	}
}

func TestGateVerifiedCrawlers(t *testing.T) {
	s := newPolicyGate(t)
	s.cfg.Gates[0].Allow.VerifiedCrawlers = []string{"google"}
	f := &fakeResolver{
		ptr: map[string][]string{
			"66.249.66.1":  {"crawl-66-249-66-1.googlebot.com."},
			"203.0.113.5":  {"crawl.googlebot.com.evil.example."},
			"198.51.100.9": {"fake.googlebot.com."},
			"157.55.39.1":  {"msnbot-157-55-39-1.search.msn.com."},
			"203.0.113.77": {"77.113.0.203.bc.googleusercontent.com."},
		},
		forward: map[string][]netip.Addr{
			"crawl-66-249-66-1.googlebot.com":       {netip.MustParseAddr("66.249.66.1")},
			"crawl.googlebot.com.evil.example":      {netip.MustParseAddr("203.0.113.5")},
			"fake.googlebot.com":                    {netip.MustParseAddr("66.249.66.2")},
			"msnbot-157-55-39-1.search.msn.com":     {netip.MustParseAddr("157.55.39.1")},
			"77.113.0.203.bc.googleusercontent.com": {netip.MustParseAddr("203.0.113.77")},
		},
	}
	s.resolver = f
	for name, c := range map[string]struct {
		ip, ua string
		allow  bool
	}{
		"real googlebot":      {"66.249.66.1", "Mozilla/5.0 (compatible; Googlebot/2.1)", true},
		"suffix trick":        {"203.0.113.5", "Googlebot/2.1", false},
		"ptr without forward": {"198.51.100.9", "Googlebot/2.1", false},
		"no ptr":              {"100.64.0.9", "Googlebot/2.1", false},
		"browser ua":          {"66.249.66.1", "Mozilla/5.0 Firefox", false},
		"cloud customer ptr":  {"203.0.113.77", "Googlebot/2.1", false},
		"bing not enabled":    {"157.55.39.1", "bingbot/2.0", false},
	} {
		r := proxied(http.MethodGet, "/gate/auth", "/post")
		r.Header.Set("Accept", "text/html")
		r.Header.Set("X-Forwarded-For", c.ip)
		r.Header.Set("User-Agent", c.ua)
		if got := serve(s, r).Code == http.StatusOK; got != c.allow {
			t.Errorf("%s: allowed=%v", name, got)
		}
	}
	before := f.calls
	r := proxied(http.MethodGet, "/gate/auth", "/post")
	r.Header.Set("X-Forwarded-For", "66.249.66.1")
	r.Header.Set("User-Agent", "Googlebot/2.1")
	if serve(s, r).Code != http.StatusOK || f.calls != before {
		t.Errorf("cached verification not used: %d lookups", f.calls-before)
	}
}
