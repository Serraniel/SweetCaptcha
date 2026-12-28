package config

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Serraniel/SweetCaptcha/internal/httpsig"
)

// Gate puts whole hosts behind a check. A reverse proxy asks SweetCaptcha before
// each request; visitors without a valid pass see an interstitial page that runs
// the widget of the named site, and get a pass cookie when it succeeds.
type Gate struct {
	Name string `yaml:"name"`
	// Site names the site whose policy, mode and keys the interstitial uses.
	Site string `yaml:"site"`
	// Hosts are the protected hostnames. Each must also be allowed by the site.
	Hosts []string `yaml:"hosts"`
	// CaptchaURL is the public base URL of this SweetCaptcha service, from which
	// the interstitial loads the widget, for example https://captcha.example.org.
	CaptchaURL string `yaml:"captcha_url"`
	// PassTTL is how long a pass cookie is valid. Default 12h.
	PassTTL time.Duration `yaml:"pass_ttl"`
	// PassesValidFrom revokes every pass issued before this time, for example
	// after an incident or a policy change. Visitors are simply checked again.
	PassesValidFrom time.Time `yaml:"passes_valid_from"`
	// PassPerMinute, when set, caps the requests one pass may authorise per
	// minute. Over it, the pass stops working until the minute is over and
	// the visitor is checked again, so bulk scraping on one solved check costs
	// a new solve every PassPerMinute requests. Every request the proxy asks
	// about counts, including images, scripts and styles, so set it well
	// above what one person's browsing needs, or exempt static files with an
	// allow rule.
	PassPerMinute int `yaml:"pass_per_minute"`
	// BindNetwork ties a pass to the client's /24 or /48 network. Default true.
	BindNetwork *bool `yaml:"bind_network"`

	// ReportOnly lets every request through, and records what the gate would
	// have done, for rolling a gate out without locking anyone out.
	ReportOnly bool `yaml:"report_only"`
	// Allow lets requests through without a pass. Deny overrides it.
	Allow GateAllow `yaml:"allow"`
	Deny  GateDeny  `yaml:"deny"`

	SiteRef *Site `yaml:"-"`
}

// GateAllow lists traffic that is meant to pass without a check.
type GateAllow struct {
	// Paths are exact paths, or prefixes when they end in "/" or "*".
	Paths []string `yaml:"paths"`
	// Networks are CIDR ranges or single addresses, matched against the client
	// address as resolved through trusted_proxies.
	Networks []string `yaml:"networks"`
	// Tokens are machine credentials, accepted as "Authorization: Bearer <token>"
	// or in TokenHeader. Only their SHA-256 is configured.
	Tokens []GateToken `yaml:"tokens"`
	// TokenHeader is an extra request header that may carry a token, for clients
	// that already use Authorization for the upstream application.
	TokenHeader string `yaml:"token_header"`
	// VerifiedCrawlers names search engine crawlers that pass when their address
	// is confirmed by reverse and forward DNS, for example [google, bing].
	VerifiedCrawlers []string `yaml:"verified_crawlers"`
	// SignedAgents are automated clients that identify themselves with HTTP
	// Message Signatures, with their public keys pinned here.
	SignedAgents []SignedAgent `yaml:"signed_agents"`

	Prefixes []netip.Prefix `yaml:"-"`
}

// GateToken is one named machine credential.
type GateToken struct {
	Name   string `yaml:"name"`
	SHA256 string `yaml:"sha256"`

	Sum []byte `yaml:"-"`
}

// SignedAgent is one automated client allowed by its signing keys.
type SignedAgent struct {
	Name string `yaml:"name"`
	// Agent, when set, must equal the Signature-Agent the client sends, such as
	// https://agent.example.
	Agent string        `yaml:"agent"`
	Keys  []httpsig.JWK `yaml:"keys"`
	// PerMinute caps the agent's requests per minute; 0 means no cap.
	PerMinute int `yaml:"per_minute"`
	// RequireNonce accepts only signatures with a nonce, each once, so a
	// captured request cannot be replayed at all.
	RequireNonce bool `yaml:"require_nonce"`
	// MaxAge, when set, is the longest validity window accepted, from created
	// to expires, instead of 24 hours. It limits how long a captured
	// signature without a nonce can be replayed.
	MaxAge time.Duration `yaml:"max_age"`

	Parsed map[string]httpsig.Key `yaml:"-"`
}

// GateDeny lists paths that always need a pass, even if an allow rule matches.
type GateDeny struct {
	Paths []string `yaml:"paths"`
}

// PathMatch reports whether path matches one of the patterns.
func PathMatch(patterns []string, path string) bool {
	for _, p := range patterns {
		switch {
		case strings.HasSuffix(p, "*"):
			if strings.HasPrefix(path, strings.TrimSuffix(p, "*")) {
				return true
			}
		case strings.HasSuffix(p, "/"):
			if strings.HasPrefix(path, p) {
				return true
			}
		case p == path:
			return true
		}
	}
	return false
}

// KnownCrawlers are the crawler names the server can verify by DNS. The server
// package keeps the details; the names are repeated here to validate configs.
var KnownCrawlers = []string{"google", "bing", "apple", "yandex", "baidu"}

var headerName = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

func (g *Gate) finishPolicy() error {
	for _, list := range [][]string{g.Allow.Paths, g.Deny.Paths} {
		for _, p := range list {
			if !strings.HasPrefix(p, "/") {
				return fmt.Errorf("gate %q: path %q must start with /", g.Name, p)
			}
		}
	}
	for _, n := range g.Allow.Networks {
		prefix, err := parsePrefix(n)
		if err != nil {
			return fmt.Errorf("gate %q: allow.networks: %w", g.Name, err)
		}
		g.Allow.Prefixes = append(g.Allow.Prefixes, prefix)
	}
	names := map[string]bool{}
	for i := range g.Allow.Tokens {
		t := &g.Allow.Tokens[i]
		if t.Name == "" || names[t.Name] {
			return fmt.Errorf("gate %q: every token needs a unique name", g.Name)
		}
		names[t.Name] = true
		sum, err := hex.DecodeString(t.SHA256)
		if err != nil || len(sum) != 32 {
			return fmt.Errorf("gate %q: token %q: sha256 must be 64 hex characters; create one with: sweetcaptcha token", g.Name, t.Name)
		}
		t.Sum = sum
	}
	for _, c := range g.Allow.VerifiedCrawlers {
		if !slices.Contains(KnownCrawlers, c) {
			return fmt.Errorf("gate %q: unknown crawler %q; known: %s", g.Name, c, strings.Join(KnownCrawlers, ", "))
		}
	}
	if err := parseSignedAgents(g.Allow.SignedAgents); err != nil {
		return fmt.Errorf("gate %q: %w", g.Name, err)
	}
	if h := g.Allow.TokenHeader; h != "" && (!headerName.MatchString(h) || strings.EqualFold(h, "Cookie")) {
		return fmt.Errorf("gate %q: token_header %q is not a usable header name", g.Name, h)
	}
	return nil
}

func parsePrefix(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err == nil {
		return p.Masked(), nil
	}
	addr, addrErr := netip.ParseAddr(s)
	if addrErr != nil {
		return netip.Prefix{}, err
	}
	return netip.PrefixFrom(addr.Unmap(), addr.Unmap().BitLen()), nil
}

var gateName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)

// BindNetworkOn reports whether passes are tied to the client network.
func (g *Gate) BindNetworkOn() bool { return g.BindNetwork == nil || *g.BindNetwork }

// HostCovered reports whether host is protected by this gate. Matching follows
// the same rules as site hostnames.
func (g *Gate) HostCovered(host string) bool {
	return (&Site{Hostnames: g.Hosts}).HostAllowed(stripPort(host))
}

func stripPort(host string) string {
	if i := strings.LastIndexByte(host, ':'); i > 0 && !strings.Contains(host[i:], "]") {
		return host[:i]
	}
	return host
}

func (c *Config) finishGates() error {
	seen := map[string]bool{}
	for i := range c.Gates {
		g := &c.Gates[i]
		if !gateName.MatchString(g.Name) {
			return fmt.Errorf("gate %q: name must be lowercase letters, digits, - or _", g.Name)
		}
		if seen[g.Name] {
			return fmt.Errorf("gate %q: names must be unique", g.Name)
		}
		seen[g.Name] = true
		for j := range c.Sites {
			if c.Sites[j].Name == g.Site {
				g.SiteRef = &c.Sites[j]
			}
		}
		if g.SiteRef == nil {
			return fmt.Errorf("gate %q: unknown site %q", g.Name, g.Site)
		}
		if g.SiteRef.Policy.ScoreOnly {
			return fmt.Errorf("gate %q: site %q is score_only, which never challenges; a gate needs a site that does", g.Name, g.Site)
		}
		if !g.SiteRef.ActionAllowed("gate") {
			return fmt.Errorf("gate %q: site %q restricts actions; add \"gate\" to its actions", g.Name, g.Site)
		}
		if len(g.Hosts) == 0 {
			return fmt.Errorf("gate %q: hosts must list at least one host", g.Name)
		}
		for _, h := range g.Hosts {
			probe := strings.TrimPrefix(h, "*.")
			if strings.HasPrefix(h, "*.") {
				probe = "x." + probe
			}
			if !g.SiteRef.HostAllowed(probe) {
				return fmt.Errorf("gate %q: host %q must also be in the hostnames of site %q", g.Name, h, g.Site)
			}
		}
		u, err := url.Parse(g.CaptchaURL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
			return fmt.Errorf("gate %q: captcha_url must be an http or https origin, such as https://captcha.example.org", g.Name)
		}
		g.CaptchaURL = u.Scheme + "://" + u.Host
		if err := g.finishPolicy(); err != nil {
			return err
		}
		if g.PassTTL == 0 {
			g.PassTTL = 12 * time.Hour
		}
		if g.PassTTL < 5*time.Minute || g.PassTTL > 30*24*time.Hour {
			return fmt.Errorf("gate %q: pass_ttl must be between 5m and 720h", g.Name)
		}
		if g.PassPerMinute < 0 {
			return fmt.Errorf("gate %q: pass_per_minute must not be negative", g.Name)
		}
	}
	hosts := map[string]string{}
	for _, g := range c.Gates {
		for _, h := range g.Hosts {
			h = strings.ToLower(h)
			if other, dup := hosts[h]; dup {
				return fmt.Errorf("gates %q and %q both list host %q", other, g.Name, h)
			}
			hosts[h] = g.Name
		}
	}
	return nil
}

// parseSignedAgents checks names and parses each agent's keys.
func parseSignedAgents(agents []SignedAgent) error {
	names := map[string]bool{}
	for i := range agents {
		a := &agents[i]
		if a.Name == "" || names[a.Name] {
			return fmt.Errorf("every signed agent needs a unique name")
		}
		names[a.Name] = true
		if len(a.Keys) == 0 {
			return fmt.Errorf("signed agent %q needs at least one key", a.Name)
		}
		if a.PerMinute < 0 {
			return fmt.Errorf("signed agent %q: per_minute must not be negative", a.Name)
		}
		if a.MaxAge < 0 || a.MaxAge > httpsig.MaxValidity {
			return fmt.Errorf("signed agent %q: max_age must be between 0 and %v", a.Name, httpsig.MaxValidity)
		}
		a.Parsed = map[string]httpsig.Key{}
		for _, k := range a.Keys {
			parsed, err := httpsig.ParseJWK(k)
			if err != nil {
				return fmt.Errorf("signed agent %q: %w", a.Name, err)
			}
			a.Parsed[parsed.ID] = parsed
		}
	}
	return nil
}
