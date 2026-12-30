package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/Serraniel/SweetCaptcha/internal/config"
	"github.com/Serraniel/SweetCaptcha/internal/store"
)

const gateSites = `
  - name: gated
    sitekey: sitekey_gated
    secret: secret_gated_secret
    mode: strict
    hostnames: [blog.example.com, captcha.example.com]
    pow: {base: {algo: sha256, bits: 4, count: 2}}
gates:
  - name: blog
    site: gated
    hosts: [blog.example.com]
    captcha_url: https://captcha.example.com
`

func newGate(t testing.TB) (*Server, *httptest.Server) {
	t.Helper()
	cfg, err := config.Parse([]byte("secret:\n  master_key: " + testKey + "\nserver:\n  trusted_proxies: [10.0.0.0/8]\nsites:\n" + gateSites))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg, store.NewMemory())
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s.Handler())
	t.Cleanup(ts.Close)
	return s, ts
}

// proxied builds a request as a reverse proxy forwards it.
func proxied(method, target, uri string) *http.Request {
	r := httptest.NewRequest(method, target, nil)
	r.RemoteAddr = "10.0.0.1:4000"
	r.Header.Set("X-Forwarded-For", "198.51.100.7")
	r.Header.Set("X-Forwarded-Host", "blog.example.com")
	r.Header.Set("X-Forwarded-Proto", "https")
	r.Header.Set("X-Forwarded-Uri", uri)
	r.Header.Set("User-Agent", "Mozilla/5.0 test")
	return r
}

func gateToken(t testing.TB, ts *httptest.Server, host, action string) string {
	t.Helper()
	_, ch := postJSON(t, ts.URL+"/v1/challenge", map[string]string{"sitekey": "sitekey_gated", "hostname": host, "action": action})
	if ch["c"] == nil {
		t.Fatalf("no challenge: %v", ch)
	}
	_, res := postJSON(t, ts.URL+"/v1/submit", map[string]any{"c": ch["c"], "nonces": solvePow(t, ch["pow"].(map[string]any))})
	if res["status"] != "pass" {
		t.Fatalf("not passed: %v", res)
	}
	return res["token"].(string)
}

func serve(s *Server, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

func passCookie(t testing.TB, s *Server, ts *httptest.Server) *http.Cookie {
	t.Helper()
	form := url.Values{"sc-response": {gateToken(t, ts, "blog.example.com", "gate")}, "r": {"/post/1?x=2"}}
	r := httptest.NewRequest(http.MethodPost, gatePrefix+"/pass", strings.NewReader(form.Encode()))
	r.RemoteAddr = "10.0.0.1:4000"
	for _, h := range [][2]string{{"X-Forwarded-For", "198.51.100.7"}, {"X-Forwarded-Host", "blog.example.com"}, {"X-Forwarded-Proto", "https"}, {"User-Agent", "Mozilla/5.0 test"}} {
		r.Header.Set(h[0], h[1])
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := serve(s, r)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != gatePrefix+"/gate?passed=1&r=%2Fpost%2F1%3Fx%3D2" {
		t.Fatalf("pass: %d %q %s", w.Code, w.Header().Get("Location"), w.Body)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != passCookieSecure || !cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteLaxMode {
		t.Fatalf("cookie: %+v", cookies)
	}
	return cookies[0]
}

func TestGateRedirectsThenPasses(t *testing.T) {
	s, ts := newGate(t)
	r := proxied(http.MethodGet, "/gate/auth", "/post/1?x=2")
	r.Header.Set("Accept", "text/html")
	w := serve(s, r)
	if w.Code != http.StatusFound || w.Header().Get("Location") != gatePrefix+"/gate?r=%2Fpost%2F1%3Fx%3D2" {
		t.Fatalf("challenge: %d %q", w.Code, w.Header().Get("Location"))
	}
	c := passCookie(t, s, ts)
	r = proxied(http.MethodGet, "/gate/auth", "/post/2")
	r.AddCookie(c)
	if w := serve(s, r); w.Code != http.StatusOK || !strings.HasPrefix(w.Header().Get(headerGate), "allow") {
		t.Fatalf("with pass: %d %q", w.Code, w.Header().Get(headerGate))
	}
}

func TestGatePassIsBound(t *testing.T) {
	s, ts := newGate(t)
	c := passCookie(t, s, ts)
	cases := map[string]func(*http.Request){
		"other network": func(r *http.Request) { r.Header.Set("X-Forwarded-For", "203.0.113.9") },
		"other agent":   func(r *http.Request) { r.Header.Set("User-Agent", "curl/8") },
		"other host":    func(r *http.Request) { r.Header.Set("X-Forwarded-Host", "captcha.example.com") },
	}
	for name, mutate := range cases {
		r := proxied(http.MethodGet, "/gate/auth", "/")
		r.Header.Set("Accept", "text/html")
		r.AddCookie(c)
		mutate(r)
		if w := serve(s, r); w.Code == http.StatusOK {
			t.Errorf("%s: pass accepted", name)
		}
	}
	s.now = func() time.Time { return time.Now().Add(13 * time.Hour) }
	r := proxied(http.MethodGet, "/gate/auth", "/")
	r.AddCookie(c)
	if w := serve(s, r); w.Code == http.StatusOK {
		t.Error("expired pass accepted")
	}
}

func TestGateRejectsWrongTokens(t *testing.T) {
	s, ts := newGate(t)
	for name, tok := range map[string]string{
		"form action": gateToken(t, ts, "blog.example.com", "login"),
		"other host":  gateToken(t, ts, "captcha.example.com", "gate"),
		"garbage":     "x",
	} {
		form := url.Values{"sc-response": {tok}, "r": {"/"}}
		r := httptest.NewRequest(http.MethodPost, gatePrefix+"/pass", strings.NewReader(form.Encode()))
		r.RemoteAddr = "10.0.0.1:4000"
		r.Header.Set("X-Forwarded-Host", "blog.example.com")
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if w := serve(s, r); w.Code != http.StatusForbidden || len(w.Result().Cookies()) != 0 {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	// A failed check keeps the language the visitor chose on the page.
	form := url.Values{"sc-response": {"x"}, "r": {"/"}, "hl": {"ar"}}
	r := httptest.NewRequest(http.MethodPost, gatePrefix+"/pass", strings.NewReader(form.Encode()))
	r.RemoteAddr = "10.0.0.1:4000"
	r.Header.Set("X-Forwarded-Host", "blog.example.com")
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Accept-Language", "en")
	if body := serve(s, r).Body.String(); !strings.Contains(body, `<html lang="ar" dir="rtl">`) || !strings.Contains(body, `name="hl" value="ar"`) {
		t.Error("failed check page lost the chosen language")
	}
}

func TestGateNonNavigationalGets401(t *testing.T) {
	s, _ := newGate(t)
	for name, mutate := range map[string]func(*http.Request){
		"fetch": func(r *http.Request) { r.Header.Set("Sec-Fetch-Mode", "cors") },
		"post":  func(r *http.Request) { r.Header.Set("X-Forwarded-Method", "POST") },
		"json":  func(r *http.Request) { r.Header.Set("Accept", "application/json") },
		"nginx": func(r *http.Request) { r.URL.RawQuery = "status=401" },
	} {
		r := proxied(http.MethodGet, "/gate/auth", "/api")
		r.Header.Set("Accept", "text/html")
		mutate(r)
		if w := serve(s, r); w.Code != http.StatusUnauthorized {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
}

func TestGateFailsClosedAndAllowsItsOwnPages(t *testing.T) {
	s, _ := newGate(t)
	r := proxied(http.MethodGet, "/gate/auth", "/")
	r.Header.Set("X-Forwarded-Host", "unknown.example.com")
	if w := serve(s, r); w.Code != http.StatusForbidden {
		t.Errorf("unknown host: %d", w.Code)
	}
	r = proxied(http.MethodGet, "/gate/auth", gatePrefix+"/gate?r=/")
	if w := serve(s, r); w.Code != http.StatusOK {
		t.Errorf("gate page: %d", w.Code)
	}
	// Forwarding headers from an untrusted peer are ignored.
	r = proxied(http.MethodGet, "/gate/auth", gatePrefix+"/gate")
	r.RemoteAddr = "192.0.2.1:1"
	r.Host = "blog.example.com"
	if w := serve(s, r); w.Code == http.StatusOK {
		t.Error("forged forwarded URI believed")
	}
}

func TestGatePage(t *testing.T) {
	s, _ := newGate(t)
	r := proxied(http.MethodGet, gatePrefix+"/gate?r=//evil.example/", "")
	r.Header.Set("Accept-Language", "de")
	w := serve(s, r)
	body := w.Body.String()
	if w.Code != http.StatusOK || !strings.Contains(body, `lang="de"`) || !strings.Contains(body, `name="r" value="/"`) {
		t.Fatalf("page: %d %s", w.Code, body)
	}
	if !strings.Contains(body, `src="https://captcha.example.com/v1/api.js"`) || !strings.Contains(body, `data-action="gate"`) {
		t.Errorf("widget missing: %s", body)
	}
	csp := w.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "frame-src https://captcha.example.com") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Errorf("csp: %s", csp)
	}
}

func TestSafeReturn(t *testing.T) {
	for in, want := range map[string]string{
		"/a?b=c": "/a?b=c", "//evil": "/", "/\\evil": "/", "https://evil/": "/", "": "/",
		"/.sweetcaptcha/pass": "/", "/a\r\nSet-Cookie: x": "/",
	} {
		if got := safeReturn(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}

func TestGateConfigValidation(t *testing.T) {
	base := "secret:\n  master_key: " + testKey + "\nsites:\n" + strings.Split(gateSites, "gates:")[0]
	for name, gates := range map[string]string{
		"unknown site":  "gates:\n  - {name: a, site: nope, hosts: [blog.example.com], captcha_url: https://captcha.example.com}\n",
		"host not site": "gates:\n  - {name: a, site: gated, hosts: [other.example.com], captcha_url: https://captcha.example.com}\n",
		"bad url":       "gates:\n  - {name: a, site: gated, hosts: [blog.example.com], captcha_url: captcha.example.com}\n",
		"path in url":   "gates:\n  - {name: a, site: gated, hosts: [blog.example.com], captcha_url: https://captcha.example.com/x}\n",
		"short ttl":     "gates:\n  - {name: a, site: gated, hosts: [blog.example.com], captcha_url: https://captcha.example.com, pass_ttl: 1m}\n",
		"duplicate":     "gates:\n  - {name: a, site: gated, hosts: [blog.example.com], captcha_url: https://c.example}\n  - {name: b, site: gated, hosts: [blog.example.com], captcha_url: https://c.example}\n",
	} {
		if _, err := config.Parse([]byte(base + gates)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

const gatePolicySites = `
  - name: gated
    sitekey: sitekey_gated
    secret: secret_gated_secret
    mode: strict
    hostnames: [blog.example.com, captcha.example.com]
    pow: {base: {algo: sha256, bits: 4, count: 2}}
gates:
  - name: blog
    site: gated
    hosts: [blog.example.com]
    captcha_url: https://captcha.example.com
    allow:
      paths: [/robots.txt, /feed/, /static*]
      networks: [192.0.2.0/24]
      tokens:
        - {name: uptime, sha256: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08}
      token_header: X-Gate-Token
    deny:
      paths: [/feed/private/]
`

func newPolicyGate(t *testing.T) *Server {
	t.Helper()
	cfg, err := config.Parse([]byte("secret:\n  master_key: " + testKey + "\nserver:\n  trusted_proxies: [10.0.0.0/8]\nsites:\n" + gatePolicySites))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg, store.NewMemory())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestGateAllowRules(t *testing.T) {
	s := newPolicyGate(t)
	for name, c := range map[string]struct {
		uri    string
		mutate func(*http.Request)
		allow  bool
	}{
		"exact path":          {"/robots.txt", nil, true},
		"exact path only":     {"/robots.txt/x", nil, false},
		"prefix":              {"/feed/atom.xml?x=1", nil, true},
		"star prefix":         {"/static-v2/app.css", nil, true},
		"deny wins over path": {"/feed/private/x", nil, false},
		"plain page":          {"/post/1", nil, false},
		"network":             {"/post/1", func(r *http.Request) { r.Header.Set("X-Forwarded-For", "192.0.2.44") }, true},
		"bearer token":        {"/post/1", func(r *http.Request) { r.Header.Set("Authorization", "Bearer test") }, true},
		"header token":        {"/feed/private/x", func(r *http.Request) { r.Header.Set("X-Gate-Token", "test") }, true},
		"network on denied":   {"/feed/private/x", func(r *http.Request) { r.Header.Set("X-Forwarded-For", "192.0.2.44") }, false},
		"network, odd path":   {"/feed/../x", func(r *http.Request) { r.Header.Set("X-Forwarded-For", "192.0.2.44") }, false},
		"fragment":            {"/feed/#/../../admin", nil, false},
		"wrong token":         {"/post/1", func(r *http.Request) { r.Header.Set("Authorization", "Bearer nope") }, false},
		"dot segments":        {"/feed/../admin", nil, false},
		"gate traversal":      {gatePrefix + "/../admin", nil, false},
		"gate prefix only":    {gatePrefix + "/other", nil, false},
		"encoded slash":       {"/feed%2f..%2fadmin", nil, false},
		"encoded dot":         {"/feed/%2e%2e/admin", nil, false},
		"double-encoded dot":  {"/feed/%252e%252e/admin", nil, false},
		"encoded hash":        {"/feed/%23/x", nil, false},
		"encoded question":    {"/feed/%3f/x", nil, false},
		"double slash":        {"/feed//x", nil, false},
		"path parameter":      {"/feed/;/../admin", nil, false},
		"backslash":           {"/feed/..\\admin", nil, false},
		"gate page":           {gatePrefix + "/gate?r=/", nil, true},
		"conflicting uri":     {"/robots.txt", func(r *http.Request) { r.Header.Set("X-Original-URI", "/admin") }, false},
	} {
		r := proxied(http.MethodGet, "/gate/auth", c.uri)
		r.Header.Set("Accept", "text/html")
		if c.mutate != nil {
			c.mutate(r)
		}
		w := serve(s, r)
		if got := w.Code == http.StatusOK; got != c.allow {
			t.Errorf("%s: status %d, %q", name, w.Code, w.Header().Get(headerGate))
		}
	}
}

func TestGatePolicyConfigValidation(t *testing.T) {
	base := "secret:\n  master_key: " + testKey + "\nsites:\n" + strings.Split(gateSites, "gates:")[0] +
		"gates:\n  - name: a\n    site: gated\n    hosts: [blog.example.com]\n    captcha_url: https://captcha.example.com\n"
	for name, extra := range map[string]string{
		"relative path": "    allow: {paths: [robots.txt]}\n",
		"bad network":   "    allow: {networks: [nope]}\n",
		"short hash":    "    allow: {tokens: [{name: x, sha256: abcd}]}\n",
		"unnamed token": "    allow: {tokens: [{sha256: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08}]}\n",
		"cookie header": "    allow: {token_header: Cookie}\n",
	} {
		if _, err := config.Parse([]byte(base + extra)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestGateExemptsOnlyItsOwnPages(t *testing.T) {
	s, _ := newGate(t)
	for uri, allow := range map[string]bool{
		gatePrefix + "/gate?r=/": true, gatePrefix + "/gate.js": true, gatePrefix + "/pass": true,
		gatePrefix + "/../admin": false, gatePrefix + "/other": false, gatePrefix + "/%2e%2e/admin": false,
		gatePrefix + "//gate": false, gatePrefix + "/gate/../../admin": false,
	} {
		r := proxied(http.MethodGet, "/gate/auth", uri)
		if got := serve(s, r).Code == http.StatusOK; got != allow {
			t.Errorf("%s: allowed=%v", uri, got)
		}
	}
	r := proxied(http.MethodGet, "/gate/auth", gatePrefix+"/gate")
	r.Header.Set("X-Original-URI", "/admin")
	if serve(s, r).Code == http.StatusOK {
		t.Error("conflicting target headers believed")
	}
}

func TestLanguageMenus(t *testing.T) {
	for _, l := range SupportedLanguages {
		if languageNames[l] == "" {
			t.Errorf("no name for %s", l)
		}
	}
	if len(languageNames) != len(SupportedLanguages) {
		t.Errorf("languageNames has %d entries, SupportedLanguages %d", len(languageNames), len(SupportedLanguages))
	}
	s, _ := newGate(t)
	r := proxied(http.MethodGet, gatePrefix+"/gate?r=/a&hl=ja", "")
	body := serve(s, r).Body.String()
	for _, want := range []string{`<html lang="ja">`, `少々お待ちください`, `data-hl="ja"`, `<option value="ja" lang="ja" selected>日本語</option>`, `name="r" value="/a"`} {
		if !strings.Contains(body, want) {
			t.Errorf("gate page lacks %s", want)
		}
	}
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/v1/help?l=de&k=x", nil))
	if b := w.Body.String(); !strings.Contains(b, `<option value="de" lang="de" selected>Deutsch</option>`) || !strings.Contains(b, `<option value="ja" lang="ja">日本語</option>`) {
		t.Errorf("help menu: %s", b)
	}
	r = proxied(http.MethodGet, gatePrefix+"/gate?r=/a&hl=ar", "")
	if body := serve(s, r).Body.String(); !strings.Contains(body, `<html lang="ar" dir="rtl">`) {
		t.Error("Arabic gate page not right-to-left")
	}
}

func TestGatePassesValidFrom(t *testing.T) {
	s, ts := newGate(t)
	old := passCookie(t, s, ts)
	g := s.gateFor("blog.example.com")
	g.PassesValidFrom = time.Now().Add(time.Minute)
	s.now = func() time.Time { return time.Now().Add(2 * time.Minute) }
	check := func(c *http.Cookie) int {
		r := proxied(http.MethodGet, "/gate/auth", "/")
		r.AddCookie(c)
		return serve(s, r).Code
	}
	if check(old) == http.StatusOK {
		t.Error("pass issued before passes_valid_from accepted")
	}
	if code := check(passCookie(t, s, ts)); code != http.StatusOK {
		t.Errorf("new pass: %d", code)
	}
}

func TestGatePassesValidFromConfig(t *testing.T) {
	doc := "secret:\n  master_key: " + testKey + "\nsites:\n" + strings.Replace(gateSites, "    captcha_url: https://captcha.example.com\n", "    captcha_url: https://captcha.example.com\n    passes_valid_from: 2026-12-28T10:00:00Z\n", 1)
	cfg, err := config.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Gates[0].PassesValidFrom; !got.Equal(time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)) {
		t.Errorf("passes_valid_from = %v", got)
	}
}

// A browser that sends a form without a valid pass gets the check page, which
// says the form was not sent and returns to the form's page. Scripts still get
// the bare 401.
func TestGateFormWithoutPassExplains(t *testing.T) {
	s, _ := newGate(t)
	form := func(referer string) *http.Request {
		r := proxied(http.MethodGet, "/gate/auth", "/comment")
		r.Header.Set("X-Forwarded-Method", "POST")
		r.Header.Set("Sec-Fetch-Mode", "navigate")
		r.Header.Set("Accept", "text/html,application/xhtml+xml")
		r.Header.Set("Accept-Language", "de")
		r.Header.Set("Referer", referer)
		return r
	}
	w := serve(s, form("https://blog.example.com/post/1?x=2"))
	body := w.Body.String()
	if w.Code != http.StatusUnauthorized || !strings.Contains(body, gateText["de"].resend) || !strings.Contains(body, `role="alert"`) {
		t.Fatalf("%d %s", w.Code, body)
	}
	if !strings.Contains(body, `name="r" value="/post/1?x=2"`) {
		t.Errorf("should return to the form's page: %s", body)
	}
	// The proxy's host has no port; the browser's Referer may have one.
	if body := serve(s, form("https://blog.example.com:8443/post/2")).Body.String(); !strings.Contains(body, `name="r" value="/post/2"`) {
		t.Errorf("referer with a port not used: %s", body)
	}
	// A page on another host is not a place to return to.
	if body := serve(s, form("https://evil.example/x")).Body.String(); !strings.Contains(body, `name="r" value="/"`) {
		t.Errorf("foreign referer used: %s", body)
	}
	// The first nginx subrequest, and a script's POST, keep the bare 401.
	r := form("https://blog.example.com/post/1")
	r.URL.RawQuery = "status=401"
	if w := serve(s, r); w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), "<html") {
		t.Errorf("nginx subrequest: %d", w.Code)
	}
	r = form("https://blog.example.com/post/1")
	r.Header.Set("Sec-Fetch-Mode", "cors")
	if w := serve(s, r); w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), "<html") {
		t.Errorf("script POST: %d", w.Code)
	}
}
