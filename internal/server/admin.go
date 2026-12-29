package server

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"log/slog"
	"net/http"
	"slices"
	"strconv"

	"github.com/Serraniel/SweetCaptcha/internal/config"
	"github.com/Serraniel/SweetCaptcha/internal/stats"
)

//go:embed admin.html
var adminHTML []byte

// adminCSP allows only the page's own inline script, by its hash, so markup
// that ever got into the page could not run a script next to the admin token.
var adminCSP = func() string {
	start := bytes.Index(adminHTML, []byte("<script>"))
	end := bytes.Index(adminHTML, []byte("</script>"))
	if start < 0 || end < start || bytes.Count(adminHTML, []byte("<script")) != 1 {
		panic("admin.html must contain exactly one inline script")
	}
	sum := sha256.Sum256(adminHTML[start+len("<script>") : end])
	sStart := bytes.Index(adminHTML, []byte("<style>"))
	sEnd := bytes.Index(adminHTML, []byte("</style>"))
	if sStart < 0 || sEnd < sStart || bytes.Count(adminHTML, []byte("<style")) != 1 {
		panic("admin.html must contain exactly one style element")
	}
	return "default-src 'none'; script-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) +
		"'; style-src " + styleHash(string(adminHTML[sStart+len("<style>"):sEnd])) +
		"; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'" + noTrustedTypes
}()

// noTrustedTypes makes a page refuse every DOM sink that takes a string
// (innerHTML, script URLs), for pages whose scripts need none.
const noTrustedTypes = "; require-trusted-types-for 'script'; trusted-types 'none'"

// styleHash is the CSP source that allows exactly one inline style element
// with the given content, in place of 'unsafe-inline'.
func styleHash(css string) string {
	sum := sha256.Sum256([]byte(css))
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}

func (s *Server) handleAdminPage(w http.ResponseWriter, _ *http.Request) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Security-Policy", adminCSP)
	if _, err := w.Write(adminHTML); err != nil {
		slog.Debug("write admin page", "error", err)
	}
}

func (s *Server) handleAdminStats(w http.ResponseWriter, r *http.Request) {
	days, err := strconv.Atoi(r.URL.Query().Get("days"))
	if err != nil || days < 1 || days > 35 {
		days = 7
	}
	target := 0.02
	common := slices.Concat(stats.Base, s.std.counterNames(s.cfg))
	type siteStats struct {
		Name    string `json:"name"`
		SiteKey string `json:"sitekey"`
		Mode    string `json:"mode"`
		Shadow  bool   `json:"shadow"`
		// ReportOnly names the site's gates that let everything through.
		ReportOnly []string      `json:"report_only,omitempty"`
		Summary    stats.Summary `json:"summary"`
	}
	out := make([]siteStats, 0, len(s.cfg.Sites))
	for i := range s.cfg.Sites {
		site := &s.cfg.Sites[i]
		names := slices.Concat(common, agentCounterNames(s.cfg, site), familyCounterNames(site))
		sum, err := s.stats.Summarise(r.Context(), site.Name, names, days, target)
		if err != nil {
			slog.Error("summarise stats", "site", site.Name, "error", err)
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "store-unavailable"})
			return
		}
		var reportOnly []string
		for _, g := range s.cfg.Gates {
			if g.SiteRef == site && g.ReportOnly {
				reportOnly = append(reportOnly, g.Name)
			}
		}
		out = append(out, siteStats{site.Name, site.SiteKey, string(site.Mode), site.Policy.Shadow, reportOnly, sum})
	}
	writeJSON(w, http.StatusOK, map[string]any{"sites": out})
}

// familyCounterNames lists the per-family task counters of a site. Strict
// sites show no tasks.
func familyCounterNames(site *config.Site) []string {
	if site.Mode == config.ModeStrict {
		return nil
	}
	var out []string
	for _, f := range site.Puzzles {
		shown, solved, failed := stats.FamilyCounters(f)
		out = append(out, shown, solved, failed)
	}
	return out
}

// agentCounterNames lists the per-agent counters of a site: its own signed
// agents and those of the gates that use it.
func agentCounterNames(cfg *config.Config, site *config.Site) []string {
	var agents []string
	for _, a := range site.SignedAgents {
		agents = append(agents, a.Name)
	}
	for _, g := range cfg.Gates {
		if g.SiteRef == site {
			for _, a := range g.Allow.SignedAgents {
				agents = append(agents, a.Name)
			}
		}
	}
	slices.Sort(agents)
	var out []string
	for _, a := range slices.Compact(agents) {
		out = append(out, stats.AgentCounter(a), stats.AgentLimitedCounter(a))
	}
	return out
}
