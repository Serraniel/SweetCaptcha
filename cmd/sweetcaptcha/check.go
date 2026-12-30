package main

import (
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/Serraniel/SweetCaptcha/internal/config"
	"github.com/Serraniel/SweetCaptcha/internal/httpsig"
	"github.com/Serraniel/SweetCaptcha/internal/server"
	"github.com/Serraniel/SweetCaptcha/internal/store"
)

// configWarnings lists settings that are valid but probably not meant, or
// weaker than they look. serve logs them at startup; check prints them.
func configWarnings(cfg *config.Config) []string {
	var w []string
	if cfg.Server.Demo {
		w = append(w, "server.demo is on: the demo pages and their test sites are public")
	}
	if t := cfg.Admin.Token; t != "" && len(t) < 24 {
		w = append(w, fmt.Sprintf("admin.token has %d characters; use at least 24 random ones (sweetcaptcha keygen)", len(t)))
	}
	for _, p := range cfg.Server.Proxies {
		if (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 16) {
			w = append(w, fmt.Sprintf("server.trusted_proxies includes %s: every client in it can set X-Forwarded-For and choose the address that rate limits and bindings see; list only your proxies", p))
		}
	}
	if len(cfg.Gates) > 0 && len(cfg.Server.Proxies) == 0 {
		w = append(w, "gates are configured but server.trusted_proxies is empty: forwarded headers are ignored, so every gate request answers 403")
	}
	for _, s := range cfg.Sites {
		if s.Mode != config.ModeStrict && !s.WaitAllowed() && s.SupportURL == "" {
			w = append(w, fmt.Sprintf("site %q has wait_fallback off and no support_url: people who cannot do visual tasks have no way through", s.Name))
		}
		w = append(w, hostnameWarnings(s)...)
		switch s.TestMode {
		case "pass":
			w = append(w, fmt.Sprintf("site %q has test_mode: pass: every request gets a valid token without any check; never use it in production", s.Name))
		case "fail":
			w = append(w, fmt.Sprintf("site %q has test_mode: fail: every verification fails, so no visitor can send its forms", s.Name))
		}
		if s.Policy.ScoreOnly {
			w = append(w, fmt.Sprintf("site %q is score_only: every request gets a token, so your backend must check score itself", s.Name))
		}
		if s.Policy.Shadow {
			w = append(w, fmt.Sprintf("site %q is in shadow mode: it records but does not enforce its policy", s.Name))
		}
		for _, a := range s.SignedAgents {
			w = append(w, agentWarnings("site "+s.Name, a)...)
		}
	}
	for _, g := range cfg.Gates {
		if u, err := url.Parse(g.CaptchaURL); err == nil && u.Scheme == "http" && !localHost(u.Hostname()) {
			w = append(w, fmt.Sprintf("gate %q loads the widget over plain http (%s): anyone on the path can replace it and let every request through; use https", g.Name, g.CaptchaURL))
		}
		if g.ReportOnly {
			w = append(w, fmt.Sprintf("gate %q is report_only: it lets every request through and only records what it would do", g.Name))
		}
		if !g.BindNetworkOn() {
			w = append(w, fmt.Sprintf("gate %q: bind_network is off, so a copied pass works from any network with the same User-Agent", g.Name))
		}
		if g.PassPerMinute > 0 && g.PassPerMinute < 60 {
			w = append(w, fmt.Sprintf("gate %q: pass_per_minute %d counts images, scripts and styles too, and may check people again while they browse", g.Name, g.PassPerMinute))
		}
		for _, a := range g.Allow.SignedAgents {
			w = append(w, agentWarnings("gate "+g.Name, a)...)
		}
		for _, n := range g.Allow.Prefixes {
			for _, p := range cfg.Server.Proxies {
				if n.Overlaps(p) {
					w = append(w, fmt.Sprintf("gate %q: allow.networks %s overlaps trusted_proxies %s; addresses in both count as proxies, so the network rule never lets them through", g.Name, n, p))
				}
			}
		}
	}
	return w
}

// httpsigShortWindow is a replay window short enough not to warn about.
const httpsigShortWindow = 5 * time.Minute

func agentWindow(a config.SignedAgent) time.Duration {
	if a.MaxAge > 0 {
		return a.MaxAge
	}
	return httpsig.MaxValidity
}

func agentWarnings(where string, a config.SignedAgent) []string {
	if a.RequireNonce || (a.MaxAge > 0 && a.MaxAge <= httpsigShortWindow) {
		return nil
	}
	return []string{fmt.Sprintf("%s: signed agent %q accepts signatures without a nonce for up to %v; set require_nonce or a short max_age if the agent supports it", where, a.Name, agentWindow(a))}
}

// check validates a configuration as serve would, without starting anything.
func check(args []string) error {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	path := fs.String("config", "/etc/sweetcaptcha/config.yaml", "configuration file")
	strict := fs.Bool("strict", false, "fail on warnings too")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*path)
	if err != nil {
		return err
	}
	st := store.NewMemory()
	defer st.Close()
	if _, err := server.New(cfg, st); err != nil {
		return err
	}
	fmt.Printf("%s: %d sites, %d gates\n", *path, len(cfg.Sites), len(cfg.Gates))
	warnings := configWarnings(cfg)
	for _, w := range warnings {
		fmt.Println("warning:", w)
	}
	if *strict && len(warnings) > 0 {
		return errors.New("warnings found")
	}
	return nil
}

func logConfigWarnings(cfg *config.Config) {
	for _, w := range configWarnings(cfg) {
		slog.Warn("configuration", "warning", w)
	}
}

// hostnameWarnings flags hostnames entries that match far more than intended,
// such as *.com, and entries with a * that can never match.
func hostnameWarnings(s config.Site) []string {
	var w []string
	for _, h := range s.Hostnames {
		suffix, wild := strings.CutPrefix(strings.ToLower(h), "*.")
		switch {
		case wild && !strings.Contains(suffix, ".") && suffix != "localhost" && suffix != "test":
			w = append(w, fmt.Sprintf("site %q: hostname %q matches every site under .%s, so any of them can embed the widget", s.Name, h, suffix))
		case strings.Contains(suffix, "*"):
			w = append(w, fmt.Sprintf("site %q: hostname %q never matches; only a leading \"*.\" is a wildcard", s.Name, h))
		}
	}
	return w
}

// localHost reports whether a host only ever names this machine or a test
// domain, where plain http is expected during development.
func localHost(h string) bool {
	switch h {
	case "localhost", "127.0.0.1", "::1":
		return true
	}
	return strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".test")
}
