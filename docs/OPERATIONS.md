# Operations

## Before production

1. Set `demo: false`, and give each site its own `sitekey`, `secret` and `hostnames`.
2. Put your proxy's address in `trusted_proxies` ([Behind a reverse proxy](#behind-a-reverse-proxy)), and decide how TLS reaches the service ([TLS](#tls-decides-how-much-evidence-you-get)).
3. Run `sweetcaptcha check` and fix or accept each warning ([Configuration](#configuration)).
4. Start in [shadow mode](#roll-out-in-shadow-mode), and a website gate with `report_only: true` ([GATE.md](GATE.md)), and watch `/admin/` for a week. Then turn both off.
5. Verify every token on your server, and keep your own per-account and per-action limits.

## Configuration

Copy `config/sweetcaptcha.example.yaml` (or run `scripts/init-env.sh`). `${VAR}` values come from the environment. Generate keys with:

```sh
docker compose run --rm sweetcaptcha keygen
```

Check a configuration before you deploy or reload it:

```sh
docker compose run --rm sweetcaptcha check --config /etc/sweetcaptcha/config.yaml
```

`check` validates it exactly as `serve` would, and warns about settings that are valid but risky:

- the demo turned on, or an admin token shorter than 24 characters;
- `trusted_proxies` broader than /8 (IPv4) or /16 (IPv6), or a gate with no `trusted_proxies`;
- a gate with `bind_network: false`, a `pass_per_minute` below 60, `report_only`, or a `captcha_url` on plain `http` (except localhost and `.test`);
- a hostname wildcard over a single label, such as `*.com`, or a `*` that can never match;
- a site in shadow mode, `score_only` or `test_mode`;
- a standard site with `wait_fallback: false` and no `support_url`, which leaves people who can't do visual tasks no way through;
- a signed agent that accepts signatures without a nonce for a long window.

`serve` logs the same warnings at startup. With `--strict`, warnings fail the check, which suits CI:

```sh
docker run --rm -v "$PWD/config.yaml:/etc/sweetcaptcha/config.yaml:ro" \
  -e SWEETCAPTCHA_MASTER_KEY -e SWEETCAPTCHA_ADMIN_TOKEN \
  ghcr.io/serraniel/sweetcaptcha:latest check --strict --config /etc/sweetcaptcha/config.yaml
```

Pass every variable the configuration refers to.

In `hostnames`, `*.example.com` matches subdomains but not the apex. Localhost entries are also allowed over plain HTTP.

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
| `support_url` | none | Shown on a deny, beside puzzles and on a gate's check page. |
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

Publish the port in `compose.yaml` and mount the certificate. Keep HTTP/3 off this hostname. Responses on this port carry `Strict-Transport-Security: max-age=31536000`, without `includeSubDomains`. Behind a proxy, send HSTS from the proxy.

## Behind a reverse proxy

Set `trusted_proxies` to your proxy's address. Otherwise rate limits see one client, and `X-Forwarded-For` is ignored. Set `SWEETCAPTCHA_BIND` to choose the published address.

## Protecting a whole site

See [Protecting a whole site](GATE.md): the gate, reverse proxy examples for nginx, Caddy and Traefik, and rules that let feeds, monitors, crawlers and agents through.

## Signed agents on a site

A site that lists `signed_agents` lets a client whose requests to SweetCaptcha carry a valid signature from one of those keys skip the challenge. It gets a token at once, and siteverify reports it as `via: agent` with `agent: <name>` and a score of 0, never as a human. Your backend decides what such a token may do, for example allow reading but not posting:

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

The native endpoint returns `agent` at the top level; the reCAPTCHA, hCaptcha and Turnstile endpoints put it under `sweetcaptcha`. Here `@authority` is SweetCaptcha's own host and port, as the client addressed it. Key fetching, replay settings and counters work as on a gate: see [Signed agents](GATE.md#signed-agents).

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

Watch for a rising pass rate or falling solve times in a task family, which suggest it has been automated. The admin page counts each family separately: `puzzle:<family>` for tasks shown, `puzzle_ok:<family>` for tasks solved and `puzzle_fail:<family>` for tasks failed. Remove a family from `puzzles` if its pass rate climbs. Re-run the lab when browsers or stealth tools change.

## Failure behaviour

| Failure | Behaviour |
|---|---|
| Store down at verification | Fails closed, returning an error |
| Store down at rate check | Allowed through, with a log entry; proof of work and tokens still apply |
| IP lists missing | Datacenter rule stays silent |
| Service down | The widget reports an error through the error callback, and the form can't get a token |

## Upgrades

Restarts lose nothing of value: state is short-lived and Valkey keeps no persistence. Rotating `master_key` invalidates outstanding tokens and challenges.
