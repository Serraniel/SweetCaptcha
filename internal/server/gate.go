package server

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	pathpkg "path"
	"strings"
	"time"

	"github.com/Serraniel/SweetCaptcha/internal/config"
	"github.com/Serraniel/SweetCaptcha/internal/httpsig"
	"github.com/Serraniel/SweetCaptcha/internal/stats"
)

// The gate protects whole hosts. A reverse proxy asks GET /gate/auth before
// each request. Visitors without a valid pass are sent to an interstitial page
// served under gatePrefix on the protected host itself, so that the pass cookie
// it sets belongs to that host. See docs/OPERATIONS.md for proxy configuration.
const (
	gatePrefix = "/.sweetcaptcha"
	gateAction = "gate"
	// The __Host- prefix makes browsers refuse the cookie unless it is Secure,
	// host-only and scoped to "/". Plain-HTTP deployments get the unprefixed name.
	passCookieSecure = "__Host-sc-pass" //nolint:gosec // A cookie name, not a credential.
	passCookiePlain  = "sc-pass"
	headerGate       = "X-SweetCaptcha-Gate"
)

//go:embed gate.html
var gatePageSource string

var gatePage = template.Must(template.New("gate").Parse(gatePageSource))

// gateJS submits the form once the widget has a token. It is served from the
// protected host, so the page's CSP can stay free of inline script.
const gateJS = `window.scGatePass=function(){var f=document.getElementById("gate");if(f)f.submit()};`

type passClaims struct {
	Gate string `json:"g"`
	Host string `json:"h"`
	Exp  int64  `json:"x"`
	Net  string `json:"n,omitempty"`
	UA   string `json:"u"`
	// Issued is when the pass was issued, for passes_valid_from.
	Issued int64 `json:"i,omitempty"`
}

var gateText = map[string]struct{ title, intro, noscript, cont, failed, language, apply string }{
	"en": {
		title:    "One moment, please",
		intro:    "This site checks that visitors are people before it shows its pages. This usually takes a few seconds and happens once per visit.",
		noscript: "This check needs JavaScript. Please allow it for this site and reload the page.",
		cont:     "Continue",
		failed:   "The check did not succeed. Please try again.",
		language: "Language",
		apply:    "Apply",
	},
	"de": {
		title:    "Einen Moment, bitte",
		intro:    "Diese Seite prüft, ob Besucher Menschen sind, bevor sie ihre Inhalte zeigt. Das dauert meist wenige Sekunden und geschieht einmal pro Besuch.",
		noscript: "Diese Prüfung braucht JavaScript. Bitte erlaube es für diese Seite und lade sie neu.",
		cont:     "Weiter",
		failed:   "Die Prüfung war nicht erfolgreich. Bitte versuche es erneut.",
		language: "Sprache",
		apply:    "Übernehmen",
	},
}

func (s *Server) gateRoutes(mux *http.ServeMux) {
	if len(s.cfg.Gates) == 0 {
		return
	}
	mux.HandleFunc("GET /gate/auth", s.handleGateAuth)
	mux.HandleFunc("HEAD /gate/auth", s.handleGateAuth)
	mux.HandleFunc("GET "+gatePrefix+"/gate", s.handleGatePage)
	mux.HandleFunc("POST "+gatePrefix+"/pass", s.handleGatePass)
	mux.HandleFunc("GET "+gatePrefix+"/gate.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		_, _ = w.Write([]byte(gateJS))
	})
}

// fromProxy reports whether forwarding headers on r may be believed.
func (s *Server) fromProxy(r *http.Request) bool {
	return s.trusted(peerAddr(r))
}

// gateHost returns the protected host the request is about, lower-cased and
// without a port.
func (s *Server) gateHost(r *http.Request) string {
	host := r.Host
	if s.fromProxy(r) {
		if fh := r.Header.Get("X-Forwarded-Host"); fh != "" {
			host = strings.TrimSpace(strings.Split(fh, ",")[0])
		}
	}
	return strings.ToLower(strings.TrimSuffix(stripHostPort(host), "."))
}

func stripHostPort(host string) string {
	if strings.HasPrefix(host, "[") {
		if i := strings.Index(host, "]"); i > 0 {
			return host[1:i]
		}
	}
	if i := strings.LastIndexByte(host, ':'); i > 0 && strings.Count(host, ":") == 1 {
		return host[:i]
	}
	return host
}

// gateURI returns the original request target as reported by the proxy.
// Both common header names are read. If a request carries both and they
// disagree, one of them came from somewhere other than the proxy, so the target
// is treated as unknown and no path rule applies.
func (s *Server) gateURI(r *http.Request) string {
	if !s.fromProxy(r) {
		return "/"
	}
	a, b := r.Header.Get("X-Forwarded-Uri"), r.Header.Get("X-Original-URI")
	switch {
	case a != "" && b != "" && a != b:
		return ""
	case a != "":
		return a
	case b != "":
		return b
	}
	return "/"
}

func (s *Server) gateMethod(r *http.Request) string {
	if s.fromProxy(r) {
		for _, h := range []string{"X-Forwarded-Method", "X-Original-Method"} {
			if v := r.Header.Get(h); v != "" {
				return strings.ToUpper(v)
			}
		}
	}
	return http.MethodGet
}

// gateSecure reports whether the visitor reached the protected host over HTTPS.
func (s *Server) gateSecure(r *http.Request) bool {
	if s.fromProxy(r) {
		if p := r.Header.Get("X-Forwarded-Proto"); p != "" {
			return strings.EqualFold(strings.TrimSpace(strings.Split(p, ",")[0]), "https")
		}
	}
	return r.TLS != nil
}

func (s *Server) gateFor(host string) *config.Gate {
	for i := range s.cfg.Gates {
		if s.cfg.Gates[i].HostCovered(host) {
			return &s.cfg.Gates[i]
		}
	}
	return nil
}

func (s *Server) uaTag(ua string) string {
	m := hmac.New(sha256.New, s.ring.Derive("gate-ua", ""))
	m.Write([]byte(ua))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil)[:9])
}

// validPass checks the visitor's pass cookie without touching the store, so the
// auth endpoint stays cheap on every request.
func (s *Server) validPass(r *http.Request, g *config.Gate, host string) bool {
	for _, name := range []string{passCookieSecure, passCookiePlain} {
		c, err := r.Cookie(name)
		if err != nil || len(c.Value) > maxTokenLen {
			continue
		}
		var p passClaims
		if s.passBox.Open(c.Value, &p) != nil {
			continue
		}
		if p.Gate != g.Name || p.Host != host || s.now().Unix() > p.Exp {
			continue
		}
		if !g.PassesValidFrom.IsZero() && p.Issued < g.PassesValidFrom.Unix() {
			continue
		}
		if p.UA != s.uaTag(r.UserAgent()) {
			continue
		}
		if p.Net != "" && p.Net != s.networkPseudonym(s.clientAddr(r)) {
			continue
		}
		return true
	}
	return false
}

// navigational reports whether the original request was a page load that can be
// redirected to the interstitial. Script requests and form posts get a 401, which
// clients can handle, instead of a redirect to an HTML page.
func (s *Server) navigational(r *http.Request) bool {
	if m := s.gateMethod(r); m != http.MethodGet && m != http.MethodHead {
		return false
	}
	if mode := r.Header.Get("Sec-Fetch-Mode"); mode != "" && mode != "navigate" {
		return false
	}
	accept := r.Header.Get("Accept")
	return accept == "" || strings.Contains(accept, "text/html") || strings.Contains(accept, "*/*")
}

func (s *Server) handleGateAuth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	host := s.gateHost(r)
	g := s.gateFor(host)
	if g == nil {
		// A host the proxy sends here but no gate covers is a misconfiguration.
		// Fail closed, and say why in a header the operator can log.
		w.Header().Set(headerGate, "deny; reason=no-gate")
		http.Error(w, "no gate covers this host", http.StatusForbidden)
		return
	}
	uri := s.gateURI(r)
	path, canonical := canonicalPath(uri)
	if canonical && gatePages[path] {
		w.Header().Set(headerGate, "allow; reason=gate-page")
		w.WriteHeader(http.StatusOK)
		return
	}
	verdict, reason := s.gatePolicy(r, g, path, canonical)
	if verdict {
		s.stats.Add(r.Context(), g.SiteRef.Name, stats.GateAllow)
		w.Header().Set(headerGate, "allow; reason="+reason)
		w.WriteHeader(http.StatusOK)
		return
	}
	// A known agent over its rate limit is refused outright: it identified
	// itself, so a challenge it cannot solve would only waste its requests.
	if strings.HasPrefix(reason, "agent-limit=") {
		s.stats.Add(r.Context(), g.SiteRef.Name, stats.AgentLimited)
		w.Header().Set(headerGate, "deny; reason="+reason)
		w.Header().Set("Retry-After", "60")
		http.Error(w, "rate limit for this agent reached", http.StatusForbidden)
		return
	}
	if s.validPass(r, g, host) {
		w.Header().Set(headerGate, "allow; reason=pass")
		w.WriteHeader(http.StatusOK)
		return
	}
	s.stats.Add(r.Context(), g.SiteRef.Name, stats.GateChallenge)
	w.Header().Set(headerGate, "challenge")
	if r.URL.Query().Get("status") == "401" || !s.navigational(r) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("verification required: load " + gatePrefix + "/gate in a browser\n"))
		return
	}
	w.Header().Set("Location", gatePrefix+"/gate?"+url.Values{"r": {uri}}.Encode())
	w.WriteHeader(http.StatusFound)
}

// gatePolicy applies the gate's allow and deny rules. A deny path only removes
// the path allowance: a request on it still needs a pass or a machine token, so
// that operators can protect login pages without locking out their own tools.
func (s *Server) gatePolicy(r *http.Request, g *config.Gate, path string, canonical bool) (bool, string) {
	// A machine token is an explicit credential, so it passes everywhere.
	if name := s.gateToken(r, g); name != "" {
		return true, "token=" + name
	}
	// A target that is not canonical may be served from another path than the
	// one it appears to name (dot segments, encoded separators, duplicate
	// slashes), so no path rule can be trusted for it, and with deny paths
	// configured it might reach one of them.
	if !canonical {
		if len(g.Deny.Paths) > 0 {
			return false, ""
		}
	} else if config.PathMatch(g.Deny.Paths, path) {
		return false, ""
	}
	if name, limited := s.signedAgent(r, "gate:"+g.Name, g.Allow.SignedAgents); limited {
		return false, "agent-limit=" + name
	} else if name != "" {
		return true, "agent=" + name
	}
	if addr := s.clientAddr(r); addr.IsValid() {
		for _, p := range g.Allow.Prefixes {
			if p.Contains(addr) {
				return true, "network"
			}
		}
	}
	if canonical && config.PathMatch(g.Allow.Paths, path) {
		return true, "path"
	}
	if c := claimedCrawler(r.UserAgent(), g.Allow.VerifiedCrawlers); c != nil && s.verifyCrawler(r.Context(), c, s.clientAddr(r)) {
		return true, "crawler=" + c.Name
	}
	return false, ""
}

// signedAgent returns the name of the configured agent whose key signed the
// request, if any. Deny paths apply before this, so a signed agent is treated as
// a known, cooperative client, not as an operator credential.
//
// limited reports that the agent is over its per_minute limit within scope (a
// gate or a site); name is set then too.
func (s *Server) signedAgent(r *http.Request, scope string, agents []config.SignedAgent) (name string, limited bool) {
	if len(agents) == 0 || r.Header.Get("Signature-Input") == "" {
		return "", false
	}
	req := httpsig.Request{
		Authority: s.requestAuthority(r), SignatureAgent: r.Header.Get("Signature-Agent"),
		SignatureInput: r.Header.Get("Signature-Input"), Signature: r.Header.Get("Signature"),
	}
	for _, a := range agents {
		res, err := httpsig.Verify(req, a.Parsed, s.now())
		if err != nil {
			continue
		}
		if a.Agent != "" && strings.Trim(strings.TrimSpace(req.SignatureAgent), `"`) != a.Agent {
			continue
		}
		if res.Nonce != "" {
			m := hmac.New(sha256.New, s.ring.Derive("agent-nonce", ""))
			m.Write([]byte(res.KeyID + "\x00" + res.Nonce))
			fresh, err := s.store.SetNX(r.Context(), "wba:"+base64.RawURLEncoding.EncodeToString(m.Sum(nil)[:16]), "1", time.Until(res.Expires)+time.Minute)
			if err != nil || !fresh {
				return "", false
			}
		}
		if a.PerMinute > 0 {
			n, err := s.store.Incr(r.Context(), "agr:"+scope+":"+a.Name, 1, time.Minute)
			if err != nil || n > int64(a.PerMinute) {
				return a.Name, true
			}
		}
		return a.Name, false
	}
	return "", false
}

// requestAuthority is the host and port the client addressed, which a signature
// covers as @authority.
func (s *Server) requestAuthority(r *http.Request) string {
	host := r.Host
	if s.fromProxy(r) {
		if fh := r.Header.Get("X-Forwarded-Host"); fh != "" {
			host = strings.TrimSpace(strings.Split(fh, ",")[0])
		}
	}
	return strings.ToLower(host)
}

// gatePages are the interstitial's own endpoints, which must load without a pass.
var gatePages = map[string]bool{gatePrefix + "/gate": true, gatePrefix + "/pass": true, gatePrefix + "/gate.js": true}

// canonicalPath returns the decoded path of a request target and whether the
// target was already in canonical form: no dot segments, no duplicate slashes,
// no encoded slash, backslash or control character, and decoding changes only
// characters that cannot change how a server maps the path.
func canonicalPath(uri string) (string, bool) {
	// A request target never carries a fragment, so one is a sign of tampering.
	if strings.Contains(uri, "#") {
		return "", false
	}
	raw, _, _ := strings.Cut(uri, "?")
	if !strings.HasPrefix(raw, "/") {
		return "", false
	}
	lower := strings.ToLower(raw)
	for _, bad := range []string{"%2f", "%5c", "%2e", "%00", "%3b", ";", "\\"} {
		if strings.Contains(lower, bad) {
			return "", false
		}
	}
	decoded, err := url.PathUnescape(raw)
	if err != nil || strings.ContainsAny(decoded, "\\\x00\r\n\t") {
		return "", false
	}
	clean := pathpkg.Clean(decoded)
	if strings.HasSuffix(decoded, "/") && clean != "/" {
		clean += "/"
	}
	return decoded, clean == decoded
}

// gateToken returns the name of the machine token the request carries, if any.
// Every configured token is compared, in constant time, so timing reveals
// neither which token matched nor how much of one did.
func (s *Server) gateToken(r *http.Request, g *config.Gate) string {
	if len(g.Allow.Tokens) == 0 {
		return ""
	}
	var candidates []string
	if v, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		candidates = append(candidates, strings.TrimSpace(v))
	}
	if g.Allow.TokenHeader != "" {
		if v := strings.TrimSpace(r.Header.Get(g.Allow.TokenHeader)); v != "" {
			candidates = append(candidates, v)
		}
	}
	found := ""
	for _, c := range candidates {
		if c == "" || len(c) > 512 {
			continue
		}
		sum := sha256.Sum256([]byte(c))
		for _, t := range g.Allow.Tokens {
			if subtle.ConstantTimeCompare(sum[:], t.Sum) == 1 {
				found = t.Name
			}
		}
	}
	return found
}

// safeReturn keeps the return target on the protected host: an absolute path,
// never a scheme-relative or backslash URL that browsers would treat as another
// host.
func safeReturn(target string) string {
	if !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") || strings.ContainsAny(target, "\\\r\n\t") {
		return "/"
	}
	if strings.HasPrefix(target, gatePrefix+"/") {
		return "/"
	}
	if u, err := url.Parse(target); err != nil || u.Host != "" || u.Scheme != "" {
		return "/"
	}
	return target
}

func (s *Server) renderGate(w http.ResponseWriter, r *http.Request, g *config.Gate, target string, failed bool, status int) {
	// The widget speaks every supported language; the page's own text falls
	// back to English where it has no translation.
	widgetLang := pickLanguage(r.URL.Query().Get("hl"), r.Header.Get("Accept-Language"), "")
	lang := widgetLang
	t, ok := gateText[lang]
	if !ok {
		lang, t = "en", gateText["en"]
	}
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Robots-Tag", "noindex, nofollow")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self' "+g.CaptchaURL+"; frame-src "+g.CaptchaURL+
		"; connect-src "+g.CaptchaURL+"; img-src 'self' data:; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	w.WriteHeader(status)
	err := gatePage.Execute(w, map[string]any{
		"Lang": lang, "Title": t.title, "Intro": t.intro, "NoScript": t.noscript, "Continue": t.cont,
		"Failed": failed, "FailedText": t.failed, "CSS": demoStyle,
		"Loader": g.CaptchaURL + "/v1/api.js", "SiteKey": g.SiteRef.SiteKey, "Return": target,
		"Action": gatePrefix + "/pass", "Script": gatePrefix + "/gate.js", "HL": widgetLang,
		"Page": gatePrefix + "/gate", "Languages": languageOptions(SupportedLanguages, widgetLang),
		"LanguageLabel": t.language, "Apply": t.apply,
	})
	if err != nil {
		slog.Debug("write gate page", "error", err)
	}
}

func (s *Server) handleGatePage(w http.ResponseWriter, r *http.Request) {
	host := s.gateHost(r)
	g := s.gateFor(host)
	if g == nil {
		http.NotFound(w, r)
		return
	}
	s.renderGate(w, r, g, safeReturn(r.URL.Query().Get("r")), false, http.StatusOK)
}

func (s *Server) handleGatePass(w http.ResponseWriter, r *http.Request) {
	host := s.gateHost(r)
	g := s.gateFor(host)
	if g == nil {
		http.NotFound(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	target := safeReturn(r.PostForm.Get("r"))
	site := g.SiteRef
	addr := s.clientAddr(r)
	remote := ""
	if addr.IsValid() {
		remote = addr.String()
	}
	out := s.verify(r.Context(), verifyParams{Secret: site.Secret, Response: r.PostForm.Get("sc-response"), RemoteIP: remote})
	if out.err != "" || out.token.Action != gateAction || !strings.EqualFold(out.token.Host, host) {
		s.stats.Add(r.Context(), site.Name, stats.VerifyFail)
		s.renderGate(w, r, g, target, true, http.StatusForbidden)
		return
	}
	s.stats.Add(r.Context(), site.Name, stats.Verified)
	s.stats.Add(r.Context(), site.Name, stats.GatePass)
	p := passClaims{Gate: g.Name, Host: host, Exp: s.now().Add(g.PassTTL).Unix(), UA: s.uaTag(r.UserAgent()), Issued: s.now().Unix()}
	if g.BindNetworkOn() {
		p.Net = s.networkPseudonym(addr)
	}
	value, err := s.passBox.Seal(p)
	if err != nil {
		slog.Error("seal pass", "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	secure := s.gateSecure(r)
	name := passCookiePlain
	if secure {
		name = passCookieSecure
	}
	//nolint:gosec // Secure is set whenever the visitor uses HTTPS; plain-HTTP gates cannot use it.
	http.SetCookie(w, &http.Cookie{
		Name: name, Value: value, Path: "/", MaxAge: int(g.PassTTL / time.Second),
		HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode,
	})
	w.Header().Set("Cache-Control", "no-store")
	http.Redirect(w, r, target, http.StatusSeeOther) //nolint:gosec // target passed safeReturn: a same-host path.
}
