# Protecting a whole site

A gate puts every page of a host behind a check, not only one form. Your reverse proxy asks SweetCaptcha about each request. A visitor without a valid pass sees a check page once, runs the normal widget, and gets a pass cookie for later requests.

![The gate's check page while it verifies a visitor](media/gate.png)

## 1. Configure the gate

```yaml
gates:
  - name: blog
    site: blog-site            # the site whose mode, policy and keys the check uses
    hosts: [blog.example.com]  # each must also be in that site's hostnames
    captcha_url: https://captcha.example.com
    pass_ttl: 12h              # 5m to 720h
    bind_network: true         # a pass works only from the /24 or /48 that earned it
    # pass_per_minute: 600     # requests one pass may authorise per minute (see Limits)
    # passes_valid_from: 2026-12-28T10:00:00Z   # revoke every pass issued before this time
    # report_only: true      # let everything through and only count what would be checked
```

The site must allow the action `gate` if it restricts actions, and must not be `score_only`. Strict sites work: the check page then runs proof of work only.

The check page links to the verification help. Set the site's `support_url` too, and it also links there, so someone who can't pass can still reach you.

Set `server.trusted_proxies` to your proxy's address. SweetCaptcha only believes forwarded headers from those addresses.

**Trying it first:** with `report_only: true`, the gate lets every request through and only records what it would have done: `gate_would_challenge` and `gate_would_deny` on the admin page, and `allow; reason=report-only; would=…` in the `X-SweetCaptcha-Gate` header your proxy can log. Use it to check your allow rules before turning the gate on. `sweetcaptcha check` warns while it is set.

## 2. Connect your reverse proxy

The proxy must:

- **Ask `GET /gate/auth` before each request.** Send `X-Forwarded-Host`, `X-Forwarded-Uri`, `X-Forwarded-Method`, `X-Forwarded-Proto` and `X-Forwarded-For`, plus the visitor's `Cookie`, `User-Agent` and `Accept`. Replace these headers rather than extend what the client sent, as the examples do.
- **Route `/.sweetcaptcha/` on the protected host to SweetCaptcha**, so the pass cookie belongs to that host.

`/gate/auth` answers:

- **200** when the request may pass.
- **302 to the check page** for page loads. The location is a relative path, or names the site (`https://blog.example.com/.sweetcaptcha/gate?…`) when `?redirect=absolute` is set, which Traefik needs.
- **401 with the check page** for a form a browser sends without a valid pass, for example after the pass expired. The page says the form was not sent, and after the check it returns to the page the form was on (from `Referer`, same host only). The proxy must pass the browser's `Sec-Fetch-Mode`, `Referer` and `Accept-Language`, which nginx, Caddy and Traefik do by default.
- **401** for scripts and other requests that can't follow a redirect to an HTML page, and for every refusal when `?status=401` is set, which nginx needs.
- **403** for a host no gate covers, so a misconfigured proxy fails closed.

The proxy must send the target (`X-Forwarded-Uri` or `X-Original-URI`), `X-Forwarded-For` and `X-Forwarded-Proto`, as the configurations below do. Without them the gate still decides safely, but path and network rules and the Secure pass can't work, so it counts each such request as `gate_proxy_incomplete` and the admin page warns.

Every answer carries `X-SweetCaptcha-Gate` (`allow; reason=...`, `challenge`, `challenge; reason=pass-rate` or `deny; reason=...`) for your logs. If repeated forwarded headers disagree, the gate doesn't believe them and refuses or challenges the request.

### nginx

CI runs this block as written in front of SweetCaptcha (`npm run proxies` in `lab/`).

```nginx
location = /.sweetcaptcha-auth {
  internal;
  proxy_pass http://sweetcaptcha:8080/gate/auth?status=401;
  proxy_pass_request_body off;
  proxy_set_header Content-Length "";
  proxy_set_header X-Forwarded-Host $http_host;    # with the port; agent signatures cover it
  proxy_set_header X-Forwarded-Uri $request_uri;
  proxy_set_header X-Forwarded-Method $request_method;
  proxy_set_header X-Forwarded-Proto $scheme;
  proxy_set_header X-Forwarded-For $remote_addr;
}
location /.sweetcaptcha/ {
  proxy_pass http://sweetcaptcha:8080;
  proxy_set_header X-Forwarded-Host $http_host;
  proxy_set_header X-Forwarded-Proto $scheme;
  proxy_set_header X-Forwarded-For $remote_addr;
}
location / {
  auth_request /.sweetcaptcha-auth;
  error_page 401 = @sweetcaptcha;
  proxy_pass http://app;
}
# Asks again without ?status=401, so SweetCaptcha builds the redirect with the
# return path correctly encoded.
location @sweetcaptcha {
  rewrite ^ /gate/auth break;
  proxy_method GET;    # a form's POST would get 405; X-Forwarded-Method keeps it
  proxy_pass http://sweetcaptcha:8080;
  proxy_pass_request_body off;
  proxy_set_header Content-Length "";
  proxy_set_header X-Forwarded-Host $http_host;
  proxy_set_header X-Forwarded-Uri $request_uri;
  proxy_set_header X-Forwarded-Method $request_method;
  proxy_set_header X-Forwarded-Proto $scheme;
  proxy_set_header X-Forwarded-For $remote_addr;
}
```

Static files that nginx serves from disk can skip the check. They then cost SweetCaptcha nothing and don't count against `pass_per_minute`, but anyone can fetch them:

```nginx
location /assets/ {
  root /srv/blog/public;    # served by nginx itself; no auth_request here
}
```

Never skip the check for a location that proxies to your application. The application may map the original target to another path, so a request such as `/assets/..%2fadmin` could reach a protected page. For files the application serves, use `allow.paths` (below), which only matches canonical paths.

### Caddy

CI runs this block too, with only the addresses changed.

```caddyfile
blog.example.com {
  handle /.sweetcaptcha/* {
    reverse_proxy sweetcaptcha:8080
  }
  handle {
    forward_auth sweetcaptcha:8080 {
      uri /gate/auth
    }
    reverse_proxy app:80
  }
}
```

### Traefik

A dynamic configuration (file provider). CI runs it too, with only the addresses changed.

```yaml
http:
  routers:
    blog:
      rule: Host(`blog.example.com`)
      middlewares: [sc-gate]
      service: app
    # The longer rule wins, so the check's own pages skip the gate.
    blog-gate:
      rule: Host(`blog.example.com`) && PathPrefix(`/.sweetcaptcha/`)
      service: sweetcaptcha
  middlewares:
    sc-gate:
      forwardAuth:
        # Traefik resolves a relative redirect against this address, so ask
        # for one that names the site.
        address: http://sweetcaptcha:8080/gate/auth?redirect=absolute
  services:
    app:
      loadBalancer:
        servers: [{url: "http://app:80"}]
    sweetcaptcha:
      loadBalancer:
        servers: [{url: "http://sweetcaptcha:8080"}]
```

With Docker labels, the same middleware is `traefik.http.middlewares.sc-gate.forwardauth.address=http://sweetcaptcha:8080/gate/auth?redirect=absolute` on SweetCaptcha, and the protected router adds `traefik.http.routers.blog.middlewares=sc-gate`.

## 3. Let machines through

Feeds, monitors, search engines and agents can't pass a check, so let through what should pass without one:

```yaml
    allow:
      paths: [/robots.txt, /favicon.ico, /feed/, /.well-known/*]  # exact, or prefix with a trailing / or *
      networks: [203.0.113.0/24]       # your monitoring, office or partner networks
      tokens:                          # your own clients: Authorization: Bearer <token>
        - name: uptime-monitor
          sha256: 4c1f...              # from: sweetcaptcha token
      token_header: X-Gate-Token       # optional second header, if Authorization is used upstream
      verified_crawlers: [google, bing] # also apple, yandex, baidu
      signed_agents:                   # clients that sign their requests
        - name: research-agent
          agent: https://agent.example # optional: required Signature-Agent value
          keys: [{kty: OKP, crv: Ed25519, x: "base64url public key"}]
          per_minute: 120              # optional cap; over it the agent gets 403
          require_nonce: true          # optional: each signature works once
          max_age: 5m                  # optional: longest created-to-expires window
    deny:
      paths: [/wp-login.php, /admin/]  # always need a pass or a machine token
```

- **Paths** match only canonical targets. A target with `..` segments, duplicate slashes, encoded slashes or dots, or `;` parameters never matches, because the upstream might map it elsewhere.
- **Networks** still need a pass for `deny.paths`, so an office network still has to pass the check for `/admin/`. They match the client's address, never a trusted proxy's: if the proxy sends no `X-Forwarded-For`, nobody is let through by network. Keep them apart from `trusted_proxies`; `sweetcaptcha check` warns when they overlap.
- **Tokens**: `sweetcaptcha token` prints a new token and its hash. Only the hash goes into the configuration. A machine token passes everywhere, including denied paths.
- **Verified crawlers** pass when their User-Agent claims a listed crawler and DNS confirms the address the way the search engines document it (reverse lookup into the engine's domain, then forward lookup back to the same address). Results are cached for a day, failures for an hour. This needs DNS from the SweetCaptcha container; without it, crawlers are challenged like anyone else.
- **Signed agents**: see [Signed agents](#signed-agents).

The rule that let a request through appears in `X-SweetCaptcha-Gate`, for example `allow; reason=token=uptime-monitor`, and is counted as `gate_allow`.

## 4. Limits and revocation

**The pass cookie** is sealed, `HttpOnly`, `SameSite=Lax`, and on HTTPS `Secure` with the `__Host-` prefix. It is bound to the gate, the host, the browser's User-Agent and, by default, the client network. Checking it costs about 15 µs of CPU per request and doesn't touch the store. After a check, the browser returns through the check page, which confirms it kept the cookie. A browser that blocks cookies for the site is told so, in place of being checked again in a loop.

**Revoking passes:** set `passes_valid_from` to revoke passes issued before that time, or rotate the master key to revoke everything.

**`pass_per_minute`** caps the requests one pass may authorise per minute, so a scraper can't solve once and then fetch in bulk. Past the cap, the pass is refused until the minute is over (`challenge; reason=pass-rate`, counted as `gate_pass_limited`), and the check page tells the visitor why, in their language. A new pass gets a new count. Every request counts, including images, scripts and styles, so set the cap well above one person's browsing, or serve static files from disk as shown above. It is off by default, and when on it costs one store counter per request.

## Signed agents

Signed agents follow the IETF webbotauth drafts. The client signs `@authority` (and `Signature-Agent` when it sends one) with Ed25519 under RFC 9421, tags the signature `web-bot-auth`, and names the key by its JWK thumbprint.

**Getting the keys:** `sweetcaptcha agent-keys https://agent.example` fetches the agent operator's key directory once, over HTTPS without redirects, and prints a `signed_agents` entry with the keys that signed the directory. `--allow-unsigned` also prints the others, marked. The server never fetches directories itself, so run the command again when the operator rotates keys.

**Replay:** signatures are valid for at most 24 hours, and one with a `nonce` is accepted once. A captured signature without a nonce can be replayed against the same host until it expires. If the agent supports it, set `require_nonce: true`. Otherwise set `max_age` to refuse signatures whose window is longer than that. Check how long the agent's signatures last first, or every request will fail.

**Host and port:** signatures cover the host and port the client used, so pass that in `X-Forwarded-Host` (in nginx, `$http_host` rather than `$host` on a non-default port). `deny.paths` still apply to signed agents.

**Counting:** an agent over `per_minute` is refused with 403, `Retry-After: 60` and `deny; reason=agent-limit=<name>`. The admin page counts `agent:<name>` for requests let through and `agent_limited:<name>` for refusals.

The same keys can let agents through the widget on a form; see [Signed agents on a site](OPERATIONS.md#signed-agents-on-a-site).
