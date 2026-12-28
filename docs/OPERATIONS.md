# Operations

## Configuration

Copy `config/sweetcaptcha.example.yaml` (or run `scripts/init-env.sh`). `${VAR}` values come from the environment. Generate keys with:

```sh
docker compose run --rm sweetcaptcha keygen
```

Check a configuration before you deploy or reload it:

```sh
docker compose run --rm sweetcaptcha check --config /etc/sweetcaptcha/config.yaml
```

`check` validates it exactly as `serve` would and lists settings that are valid but risky: the demo turned on, an admin token shorter than 24 characters, `trusted_proxies` broader than /8 (IPv4) or /16 (IPv6), gates without `trusted_proxies`, gates with `bind_network: false`, sites in shadow mode or `score_only`, signed agents that accept signatures without a nonce for long windows, and a `pass_per_minute` below 60. With `--strict`, warnings also fail, for use in CI. `serve` logs the same warnings at startup. In CI, the image can run the check before a deployment:

```sh
docker run --rm -v "$PWD/config.yaml:/etc/sweetcaptcha/config.yaml:ro" \
  -e SWEETCAPTCHA_MASTER_KEY -e SWEETCAPTCHA_ADMIN_TOKEN \
  ghcr.io/serraniel/sweetcaptcha:latest check --strict --config /etc/sweetcaptcha/config.yaml
```

Pass every variable the configuration refers to, or values that parse the same way.

Set `demo: false` in production. Each site needs its own `sitekey`, `secret` and `hostnames`. `*.example.com` matches subdomains but not the apex. Localhost entries are also allowed over plain HTTP.

| Setting | Default | Notes |
|---|---|---|
| `mode` | `standard` | Or `strict`. |
| `token_ttl` | `5m` | 30 s to 30 min. Keep it short, since single-use tokens are what charge per action. |
| `pow.base` | sha256, 14 bits × 48 | About 0.8M hashes. See [proof-of-work balancing](#proof-of-work-balancing). |
| `pow.step_up` | sha256, 16 bits × 48 | About 3.1M hashes. Runs while the checkbox is shown. `scrypt` narrows the GPU advantage; start with low bits, because each attempt is far slower. |
| `pow.wait` | sha256, 18 bits × 48 | About 12.6M hashes. |
| `pow.wait_min_duration` | `8s` | The wait path can't finish sooner, whatever the device. This costs every client the same wall time instead of punishing slow phones. |
| `pow.growth` | `1` | How fast difficulty rises under load: 0.5 slow, 1 medium, 1.5 fast, 0 off. |
| `limits.network_memory` | `true` | Remembers hard failures per /24 or /48 network for 30 minutes, as a small extra risk. Turn it off where many people share one address. |
| `limits.site_baseline_per_minute` | `0` (off) | Your site's normal challenges per minute. Above it, difficulty rises for everyone. |
| `policy.shadow` | `false` | Records decisions without enforcing them. |
| `policy.on_definitive` | `deny` | Or `puzzle`. |
| `policy.bind_client` | `false` | Ties each token to the /24 (IPv4) or /48 (IPv6) network that earned it. Send `remoteip` to siteverify to enforce it. Stops solver farms handing tokens over. Visitors who change network within the token lifetime fail. If the token was earned over one IP family and `remoteip` is the other, the check is skipped and counted as `bind_skipped_family`, because dual-stack visitors switch families often. |
| `policy.score_only` | `false` | Never show a checkbox or task, like reCAPTCHA v3: every request gets a token, and the site must reject low scores itself. Use it only where the backend checks `score`, or a bot gets a valid token. |
| `limits` | 30 and 300 per minute; 5 waits per hour | Above soft, difficulty rises. Above hard, requests get HTTP 429. `wait_per_hour` caps the wait path per address, and shared addresses share the cap. |
| `puzzles` | `line-trace`, `gap-rings`, `kinetic`, `stack-order` | `rotate-match` is also available. Disable a family if its solve rate climbs. |
| `wait_fallback` | `true` | Lets coherent browsers leave a puzzle for a long calculation. Never offered to clients with contradictions or automation markers. If you turn it off, people who can't do visual tasks need another route, such as `support_url`. |
| `support_url` | none | Shown on a deny and beside puzzles. |
| `privacy_url`, `imprint_url` | none | Your privacy notice and imprint, linked in small print in the widget and the task popup. Leave them empty if your page already links them near the form. |
| `test_mode` | none | `pass` or `fail` for integrator tests. Never use it in production. |

## Site rules

Rules adjust scoring for your own traffic without a code change. They run after the built-in engine, in standard mode only. Each match is listed in the reasons as `rule_custom:<name>`, counted on the admin page, and published on `/v1/transparency` with the rest of the configuration. A rule either adjusts the risk by up to ±4 log-odds, with the total for one request also capped at ±4, or forces an outcome: `pass`, `checkbox`, `task` or `deny`. The first matching forced outcome wins.

```yaml
sites:
  - name: shop
    rules:
      - name: block-old-scraper
        match: {user_agent: "(?i)scrapy|python-requests"}
        force: deny
      - name: careful-login
        match: {action: login, address: datacenter}
        adjust: 1.5
      - name: office-monitor
        match: {header: {name: X-Health-Check, present: true}, hostname: shop.example.com}
        force: pass
```

| Condition | Matches |
|---|---|
| `user_agent` | A regular expression against the User-Agent header |
| `header` | A header being present (`present: true`) or absent |
| `address` | `datacenter` or `tor`, from the local IP lists |
| `action` | The exact action name, including the empty name |
| `hostname` | The exact host the widget ran on |

All conditions in a rule must hold. Forcing `pass` overrides every built-in check, including definitive automation markers, so match such rules narrowly. Headers can be forged, so treat a header match as a convenience, not as authentication.

## Counting attempts per account

On login and password-reset forms, send an `account` parameter to siteverify: an opaque key for the account the request is about, at most 256 characters. Use a keyed hash of the normalised user name (for example HMAC-SHA-256 with a secret of your own), not the name itself. The response then includes how many verifications that key had in the current 10-minute and 1-hour windows, this one included:

```json
{"success": true, "account": {"10m": 4, "1h": 9}}
```

The native endpoint returns `account` at the top level; the reCAPTCHA, hCaptcha and Turnstile endpoints put it under `sweetcaptcha`. Counting happens whenever the secret is valid, even when the token is not, and counts are returned only with a successful verification. Use them to slow down or lock an account, since solver farms and real browsers get through the check itself. If the store is unavailable, verification goes on without counts.

## Proof-of-work balancing

Proof of work adds friction and shapes request rates. It does not stop a funded attacker: a native solver runs about 11 times faster than browser JavaScript, and a GPU thousands of times faster, so 1,000 base solves cost an attacker a fraction of a cent. The defaults therefore keep the base level light for people, and put the work on risky or high-volume clients. The [research notes](research/notes/pow_balancing.md) compare peer products and the economics.

The widget solves in 4 workers in parallel. A fixed count avoids reading the device's core count, which strict mode must not do. If a worker fails, usually because a low-memory or 32-bit device can't allocate memory-hard work, the widget retries once with a single worker. The algorithm and difficulty stay the same.

[Benchmarks](BENCHMARKS.md) compare the widget with a native solver. On the lab desktop, the widget with 4 workers is about as fast as a native Go solver on one thread, so a native solver on all cores is several times faster than a visitor's browser.

**Why there is no heavier memory-hard level.** Verifying memory-hard work costs the server almost as much as the browser pays to solve each hash. The current scrypt option (N=1024, about 1 MiB) already costs the server about 34 ms of CPU to verify a valid 16-puzzle submission, against about 6 µs for SHA-256. A 16 MiB level would multiply that and turn verification into a denial-of-service lever. Use scrypt for the checkbox step only if you accept that server cost.

| Level | Desktop (measured) | Median phone (estimate) | Low-end phone (estimate) |
|---|---|---|---|
| Base | 0.27 s median time to token, including page load | about 1 s | up to about 3 s |
| Checkbox step | about 0.8 s | about 3 s | up to about 10 s |
| Wait path | at least `wait_min_duration` (8 s) | at least 8 s, about 10 s | up to about 30 s |

The desktop figure comes from the lab on one 8-core machine. The phone figures are estimates scaled from published measurements of other products and have not been measured. Test on your own slow devices before raising anything.

**Adaptive difficulty.** Work grows on a log scale with load, capped at 16 times the configured level:

```
boost = min(4, growth × [log2(1 + excess / 8) + log2(1 + (site rate − baseline) / (4 × baseline))])
work  = configured work × 2^boost
```

`excess` is how many challenges this address requested above `soft_per_minute` in the current minute. The site term applies only when `site_baseline_per_minute` is set. With the defaults, an address 8 over its allowance does twice the work, and one 120 over does 16 times. Requests above `hard_per_minute` get HTTP 429.

## Roll out in shadow mode

1. Set `policy.shadow: true`. Every visitor gets a token, and the score and reasons are recorded.
2. Watch `/admin/` for at least a week. `would_challenge` shows how many people would have been interrupted, and the `rule_*` counters show why.
3. Test by hand with keyboard-only navigation, a screen reader, a VPN, Tor and your own mobile devices.
4. Set `step_up_above`, the threshold for showing the checkbox, using the suggestion on the admin page, which needs at least 500 sessions, then turn shadow off.

## TLS decides how much evidence you get

The service only sees the TLS handshake on connections it terminates itself. Pick the first option you can.

| Setup | TLS evidence |
|---|---|
| Dedicated hostname, `server.tls` set, or TCP passthrough | Full |
| A terminator that forwards JA4, with `server.ja4_header` set and its address in `trusted_proxies` | Partial: no GREASE data |
| Plain reverse proxy | None, reported as unavailable and not treated as suspicious |
| CDN in front | None: the origin sees the CDN's handshake |

To enable native TLS:

```yaml
server:
  tls:
    listen: ":8443"
    cert_file: /etc/sweetcaptcha/cert.pem
    key_file: /etc/sweetcaptcha/key.pem
```

Publish the port in `compose.yaml` and mount the certificate. Keep HTTP/3 off this hostname.

## Behind a reverse proxy

Set `trusted_proxies` to your proxy's address. Otherwise rate limits see one client, and `X-Forwarded-For` is ignored. Set `SWEETCAPTCHA_BIND` to choose the published address.

## Protecting a whole site

A gate puts every page of a host behind a check, not only one form. Your reverse proxy asks SweetCaptcha before each request. A visitor without a valid pass is sent to an interstitial page, runs the normal widget once, and gets a pass cookie. Later requests are checked against that cookie without touching the store; that check costs about 15 µs of CPU per request (`go test -bench GateAuth ./internal/server`).

```yaml
gates:
  - name: blog
    site: blog-site            # the site whose mode, policy and keys the check uses
    hosts: [blog.example.com]  # each must also be in that site's hostnames
    captcha_url: https://captcha.example.com
    pass_ttl: 12h              # 5m to 720h
    # passes_valid_from: 2026-12-28T10:00:00Z   # revoke every pass issued before this time
    bind_network: true         # a pass works only from the /24 or /48 that earned it
    # pass_per_minute: 600     # optional: requests one pass may authorise per minute
```

The site must allow the action `gate` if it restricts actions, and must not be `score_only`. Strict sites work: the interstitial then runs proof of work only.

What the proxy must do:

- Ask `GET /gate/auth` before each request and send `X-Forwarded-Host`, `X-Forwarded-Uri`, `X-Forwarded-Method`, `X-Forwarded-Proto` and `X-Forwarded-For`, plus the visitor's `Cookie`, `User-Agent` and `Accept` headers. These are believed only from addresses in `trusted_proxies`. Have the proxy replace them rather than extend what the client sent, as the examples below do. Repeated `X-Forwarded-For` lines are read together, and the rightmost address that is not a trusted proxy is the client; host, target or method headers whose values disagree are not believed, and the gate refuses or challenges the request.
- Route `/.sweetcaptcha/` on the protected host to SweetCaptcha, so the pass cookie belongs to that host.

`/gate/auth` answers 200 when the request may pass. Otherwise it answers 302 to the interstitial for page loads, and 401 for scripts, form posts and other requests that cannot follow a redirect to an HTML page. With `?status=401` it always answers 401, which nginx needs. Every answer carries `X-SweetCaptcha-Gate` (`allow; reason=...`, `challenge`, `challenge; reason=pass-rate` or `deny; reason=...`) for your logs. A host that no gate covers gets 403, so a proxy misconfiguration fails closed.

The pass cookie is sealed, `HttpOnly`, `SameSite=Lax`, and on HTTPS `Secure` with the `__Host-` prefix. It is bound to the gate, the host and the browser's User-Agent, and by default to the client network. To revoke all passes, rotate the master key.

A pass is valid for `pass_ttl`, so a scraper that solves the check once can use the pass for many requests. `pass_per_minute` caps how many requests one pass may authorise per minute. Past the cap, the pass is refused until the minute is over (`challenge; reason=pass-rate`, counted as `gate_pass_limited`), and the visitor is checked again. The check page then explains, in the visitor's language, that it is shown again because of many requests in a short time. It reads the pass cookie itself, so this works behind any proxy. A person who solves again gets a new pass with its own count. Every request the proxy asks about counts, including images, scripts and styles, so set the cap well above one person's browsing, or exempt static files, as shown after the nginx example. It is off by default. When on, it adds one store counter per request that carries a pass.

nginx:

```nginx
location = /.sweetcaptcha-auth {
  internal;
  proxy_pass http://sweetcaptcha:8080/gate/auth?status=401;
  proxy_pass_request_body off;
  proxy_set_header Content-Length "";
  proxy_set_header X-Forwarded-Host $host;
  proxy_set_header X-Forwarded-Uri $request_uri;
  proxy_set_header X-Forwarded-Method $request_method;
  proxy_set_header X-Forwarded-Proto $scheme;
  proxy_set_header X-Forwarded-For $remote_addr;
}
location /.sweetcaptcha/ {
  proxy_pass http://sweetcaptcha:8080;
  proxy_set_header X-Forwarded-Host $host;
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
  proxy_pass http://sweetcaptcha:8080;
  proxy_pass_request_body off;
  proxy_set_header Content-Length "";
  proxy_set_header X-Forwarded-Host $host;
  proxy_set_header X-Forwarded-Uri $request_uri;
  proxy_set_header X-Forwarded-Method $request_method;
  proxy_set_header X-Forwarded-Proto $scheme;
  proxy_set_header X-Forwarded-For $remote_addr;
}
```

Static files can skip the check entirely. They then do not count against `pass_per_minute` and cost SweetCaptcha nothing, but anyone can fetch them. Do this only for locations that nginx serves from disk with `root` or `alias`:

```nginx
location /assets/ {
  root /srv/blog/public;    # served by nginx itself; no auth_request here
}
```

Do not skip the check for a location that proxies to the application. nginx forwards the original request target, which the application may map to another path. Then a request such as `/assets/..%2fadmin` would reach a protected page without a check. For files the application serves, use `allow.paths` instead (below): SweetCaptcha matches allow paths only against canonical targets.

Caddy:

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

Traefik (labels on the protected service):

```yaml
- traefik.http.middlewares.sc-gate.forwardauth.address=http://sweetcaptcha:8080/gate/auth
- traefik.http.routers.blog.middlewares=sc-gate
# and a router for Host(`blog.example.com`) && PathPrefix(`/.sweetcaptcha/`) to SweetCaptcha
```

Visitors without JavaScript cannot pass a gate, so let through what is meant to pass without one:

```yaml
    allow:
      paths: [/robots.txt, /favicon.ico, /feed/, /.well-known/*]  # exact, or prefix with a trailing / or *
      networks: [10.0.0.0/8]          # your monitoring, office or partner networks
      tokens:                          # machine credentials: Authorization: Bearer <token>
        - name: uptime-monitor
          sha256: 4c1f...              # from: sweetcaptcha token
      token_header: X-Gate-Token       # optional second header, for clients that use Authorization upstream
      verified_crawlers: [google, bing] # also apple, yandex, baidu
      signed_agents:                   # clients that sign requests (HTTP Message Signatures)
        - name: research-agent
          agent: https://agent.example # optional: required Signature-Agent value
          keys: [{kty: OKP, crv: Ed25519, x: "base64url public key"}]
          per_minute: 120              # optional cap; over it the agent gets 403
          require_nonce: true          # optional: each signature works once
          max_age: 5m                  # optional: longest created-to-expires window
    deny:
      paths: [/wp-login.php, /admin/]  # always need a pass or a machine token
```

Verified crawlers pass when their User-Agent claims a listed crawler and their address is confirmed by DNS the way the search engines document it: the reverse lookup must name a host in the engine's domain, and that host must resolve back to the same address. Results are cached for a day (failures for an hour) under a keyed pseudonym of the address. A crawler User-Agent that fails the check is treated like any other visitor. This needs DNS from the SweetCaptcha container; without it, crawlers are simply challenged.

Signed agents follow the IETF webbotauth drafts: the client signs `@authority` (and `Signature-Agent` when it sends one) with Ed25519 under RFC 9421, tags the signature `web-bot-auth`, and names the key by its JWK thumbprint. Keys are pinned in the configuration; take them from the agent operator's key directory (`/.well-known/http-message-signatures-directory` on the `Signature-Agent` origin). `sweetcaptcha agent-keys https://agent.example` fetches that directory once, over HTTPS and without following redirects, and prints a `signed_agents` entry with the keys that signed the directory's response, which proves the publisher holds them (`--allow-unsigned` also prints the others, marked). The server itself never fetches directories, so when the agent operator rotates keys, run the command again. Signatures may be valid for at most 24 hours, and a signature with a `nonce` is accepted once. Deny paths still apply to signed agents. Signatures cover the host and port the client used, so pass that in `X-Forwarded-Host` (in nginx, `$http_host` rather than `$host` when the site runs on a non-default port).

The same keys work for the widget. A site that lists `signed_agents` lets a client whose requests to SweetCaptcha carry a valid signature from one of those keys skip the challenge. It gets a token at once, and siteverify reports it as `via: agent` with `agent: <name>` and a score of 0, never as a human. The native endpoint returns `agent` at the top level; the reCAPTCHA, hCaptcha and Turnstile endpoints put it under `sweetcaptcha`. Your backend decides what such a token may do, for example allow reading but not posting:

```yaml
sites:
  - name: shop
    # ...
    signed_agents:
      - name: helper
        agent: https://agent.example   # optional: required Signature-Agent value
        keys: [{kty: OKP, crv: Ed25519, x: "..."}]
        per_minute: 30                 # optional cap; over it the agent gets a normal challenge
```

Here `@authority` is the host and port of SweetCaptcha itself, as the client addressed it. `per_minute` caps how often one agent is let through, counted per gate or per site across all its requests. On a gate, an agent over its cap is refused with 403, `Retry-After: 60` and `deny; reason=agent-limit=<name>` in `X-SweetCaptcha-Gate`; in the widget it gets the ordinary challenge. Both are counted as `agent_limited`. The admin page also counts each agent by name: `agent:<name>` for requests let through or tokens issued, and `agent_limited:<name>` for refusals over its cap.

A captured signature without a nonce can be replayed against the same host until it expires, which can be up to 24 hours later. If the agent supports it, set `require_nonce: true`: signatures without a nonce are then refused, and each nonce is accepted once. Otherwise, `max_age` refuses signatures whose validity window, from `created` to `expires`, is longer than the given duration (at most `24h`). Check how long the agent's signatures last before you set it, or every request will fail.

`sweetcaptcha token` prints a new token and its hash. Only the hash goes into the configuration; give the token to the client. A machine token passes everywhere, including denied paths. Deny paths apply to allowed networks too, so an office network still needs a pass for `/admin/`. Path rules apply only to canonical paths: a target with `..` segments, duplicate slashes, encoded slashes or dots, or `;` parameters never matches an allow path, because the upstream might map it to another path. The rule that let a request through is named in `X-SweetCaptcha-Gate`, for example `allow; reason=token=uptime-monitor`, and counted as `gate_allow`.

## Security headers on your pages

If your site uses a Content Security Policy, allow the captcha host in `script-src` and `frame-src`. Standard mode loads a second script from that host.

## People without JavaScript

The widget needs JavaScript, so add a `<noscript>` message with a contact route on forms where that matters.

## Offline operation

The `ipdata` service downloads public lists once a day from iptoasn.com, torproject.org, Amazon and Google. It sends no visitor data. Remove the service to run with no outbound traffic: the datacenter rule then stays silent. The list of hosting networks is hand-maintained in `internal/ipdata`.

## Monitoring

- `/healthz`: process is up.
- `/readyz`: store is reachable.
- `/admin/`: counters per site for up to 35 days. Requires `admin.token`.
- `/v1/transparency?sitekey=…`: what this site's configuration reads and keeps. Public by design.

Logs contain no addresses or signals, and shadow mode logs only rule identifiers.

**Prometheus.** Set `server.metrics_listen` (for example `"127.0.0.1:9090"`) to serve `/metrics` on its own listener. It is off by default and must not be reachable from the internet. It exposes:
- `sweetcaptcha_events_total{site,event}`: the admin page counters, including rule hits
- `sweetcaptcha_siteverify_total{site,flavor,result}`: verification calls by API flavour and result
- `sweetcaptcha_solve_seconds{site,stage}`: a histogram of time from challenge to submission

Labels never include addresses, networks, user agents or tokens. The counts are per process and reset on restart; the admin page keeps the 35-day totals.

Watch for a rising puzzle pass rate or falling solve times in a family, which suggest it has been automated. Re-run the lab when browsers or stealth tools change.

## Failure behaviour

| Failure | Behaviour |
|---|---|
| Store down at verification | Fails closed, returning an error |
| Store down at rate check | Allowed through, with a log entry; proof of work and tokens still apply |
| IP lists missing | Datacenter rule stays silent |
| Service down | The widget reports an error through the error callback, and the form can't get a token |

## Upgrades

Restarts lose nothing of value: state is short-lived and Valkey keeps no persistence. Rotating `master_key` invalidates outstanding tokens and challenges.
