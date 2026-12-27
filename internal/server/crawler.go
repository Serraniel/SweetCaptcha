package server

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Crawler describes a search engine crawler that its operator lets sites verify
// by DNS: the address must resolve to a name in one of its domains, and that
// name must resolve back to the same address.
type Crawler struct {
	Name    string
	Agents  []string // substrings of the User-Agent that claim this crawler
	Domains []string
}

// Crawlers are the built-in crawlers, each with its operator's published
// verification domains. Crawlers that publish only IP lists are not included.
var Crawlers = []Crawler{
	{"google", []string{"Googlebot", "Google-InspectionTool", "GoogleOther", "Storebot-Google", "AdsBot-Google"}, []string{"googlebot.com", "google.com"}},
	{"bing", []string{"bingbot", "BingPreview", "msnbot", "adidxbot"}, []string{"search.msn.com"}},
	{"apple", []string{"Applebot"}, []string{"applebot.apple.com"}},
	{"yandex", []string{"YandexBot", "YandexImages", "YandexMobileBot"}, []string{"yandex.ru", "yandex.net", "yandex.com"}},
	{"baidu", []string{"Baiduspider"}, []string{"crawl.baidu.com", "crawl.baidu.jp"}},
}

// CrawlerNames lists the names operators can configure.
func CrawlerNames() []string {
	out := make([]string, 0, len(Crawlers))
	for _, c := range Crawlers {
		out = append(out, c.Name)
	}
	return out
}

// resolver is the part of net.Resolver used here, so tests can replace it.
type resolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

const (
	crawlerTimeout  = 2 * time.Second
	crawlerHit      = 24 * time.Hour
	crawlerMiss     = time.Hour
	crawlerMaxNames = 4
)

// claimedCrawler returns the allowed crawler the User-Agent claims to be.
func claimedCrawler(ua string, allowed []string) *Crawler {
	for i := range Crawlers {
		c := &Crawlers[i]
		if !slices.Contains(allowed, c.Name) {
			continue
		}
		for _, a := range c.Agents {
			if strings.Contains(ua, a) {
				return c
			}
		}
	}
	return nil
}

// verifyCrawler checks addr by forward-confirmed reverse DNS, with results
// cached under a keyed pseudonym of the address.
func (s *Server) verifyCrawler(ctx context.Context, c *Crawler, addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	m := hmac.New(sha256.New, s.ring.Derive("crawler", ""))
	m.Write([]byte(c.Name + "\x00" + addr.String()))
	key := "crawl:" + hex.EncodeToString(m.Sum(nil)[:16])
	if v, ok, err := s.store.Get(ctx, key); err == nil && ok {
		return v == "1"
	}
	ok := s.lookupCrawler(ctx, c, addr)
	ttl, val := crawlerMiss, "0"
	if ok {
		ttl, val = crawlerHit, "1"
	}
	if err := s.store.Set(ctx, key, val, ttl); err != nil {
		slog.Warn("cache crawler verification", "error", err)
	}
	return ok
}

func (s *Server) lookupCrawler(ctx context.Context, c *Crawler, addr netip.Addr) bool {
	ctx, cancel := context.WithTimeout(ctx, crawlerTimeout)
	defer cancel()
	names, err := s.resolver.LookupAddr(ctx, addr.String())
	if err != nil {
		return false
	}
	if len(names) > crawlerMaxNames {
		names = names[:crawlerMaxNames]
	}
	for _, name := range names {
		name = strings.ToLower(strings.TrimSuffix(name, "."))
		if !inDomains(name, c.Domains) {
			continue
		}
		addrs, err := s.resolver.LookupNetIP(ctx, "ip", name)
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if a.Unmap() == addr {
				return true
			}
		}
	}
	return false
}

func inDomains(name string, domains []string) bool {
	for _, d := range domains {
		if strings.HasSuffix(name, "."+d) {
			return true
		}
	}
	return false
}

var _ resolver = net.DefaultResolver
