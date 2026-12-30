# Threat model

This document lists the ways SweetCaptcha can be bypassed or abused, what defends against each, and what remains open. It assumes the attacker has read the source code. The code is open, so any defence that relies on secrecy of method is worth nothing.

## What is protected

| Asset | Why it matters |
|---|---|
| The action behind a form (sign-up, login, comment, checkout) | This is what attackers want. SweetCaptcha only adds cost to each attempt. |
| Pass tokens | A valid token is the only thing a site's backend checks. |
| Site secrets and the master key | With these, anyone can mint or verify tokens. |
| Visitors' privacy | The service must not become a tracking tool. |
| Availability | If the service fails, forms fail closed. |

## Attacker tiers

| Tier | Example | Expected outcome |
|---|---|---|
| T1: plain HTTP client | `curl`, Python `requests` | Denied or given a puzzle |
| T2: stock browser automation | Playwright, Puppeteer, Selenium | Denied |
| T3: patched automation | Stealth plugins, a hidden automation flag, JavaScript patches | Mostly a puzzle |
| T4: AI agent | Browser agents acting from screenshots or the DOM | Puzzle when it moves unnaturally, and a right answer given with driver-like input counts as wrong. Passes when it moves like a person. Agents that sign their requests can be let through by name. |
| T5: forged protocol | A client that forges the whole signal document | Passes behind a reverse proxy. Gets the checkbox under native TLS. |
| T6: real browser and real-looking input | Engine-patched browser, residential proxy, humanised input | Passes |
| T7: humans | Solver farms, CAPTCHA-solving services | Passes, at a price per solve |

T5 to T7 are structural limits that apply to every CAPTCHA. The aim is to make each attempt cost something, not to stop every attempt.

## Bypass routes

Each row gives the route, what defends against it today, and what is left.

### Getting a token without being a person

| Route | Current defence | Residual risk |
|---|---|---|
| Solve proof of work natively, without a browser | Missing or invalid signals send the client to a puzzle | Forged signals (next row) |
| Forge the signal document | Header and TLS cross-checks; keyed hashes tied to the challenge; a hidden link in the frame that catches scrapers following every link | **High behind a plain proxy.** Every client value can be forged, and the code shows how. Native TLS exposes non-browser handshakes, but that only adds the checkbox. |
| Patch JavaScript in a real browser | Native-function, Proxy and descriptor checks; Worker and iframe comparison | Engine-level patches (Camoufox and similar) are invisible to these checks. |
| Move and type like a person | Behaviour rules only catch crude automation | **High.** Libraries for human-like input are common. Behaviour evidence has a short shelf life. |
| Click the checkbox with a script | Untrusted clicks and clicks with no approach path lead to a puzzle | Real input events with a curved path pass. |
| Solve the puzzle with AI | Families aimed at AI weaknesses; one answer per puzzle; three attempts; the answer must come with plausible input (trusted events, a pointer that travels to each target, not every click on the exact centre, not machine pace) | A solver built for one family that drives a real browser with humanised input. The kinetic shapes can be recovered by comparing frames. Voice-control tools that jump the pointer may be refused and need the wait path. |
| Guess puzzle answers | One answer per puzzle, three attempts. Per attempt: line trace and stack order 1 in 30, kinetic 1 in 511 or less, gap rings 1 in 4,095 or less | Three guesses at line trace or stack order pass about 10% of the time. That is why tasks go only to questionable clients, and why repeated attempts raise the per-address counters. |
| Take the wait path instead of a puzzle | Only offered to clients without contradictions; at most 5 per hour per address; a minimum of 8 seconds; reported as `via: wait` | Residential proxies multiply the quota. Sites that ignore `via` accept these tokens. |
| Pay human solvers | Optional `bind_client` | Solvers on the bot's own network, or proxied through it |
| Keep a task open longer, for a slow solver | "More time" keeps the same task and its single answer; at most 6 extensions, about 35 minutes in all; each needs the stored task and the session evidence; counted as `puzzle_extended` | A farm gets up to 35 minutes per task instead of 5. A rising `puzzle_extended` count without more passes points to it. |

### Misusing tokens

| Route | Current defence | Residual risk |
|---|---|---|
| Reuse a token | Atomic single-use redemption; fails closed if the store is down | None known |
| Use a token on another site | Sealed site key, checked against the secret | None known |
| Use a token for another host or action | Allow lists rechecked at verification | Only as strict as the site configures them |
| Move a token from the solver to the attacker | Optional `bind_client` | Without `bind_client`, nothing; with it, only a farm using the same network passes. |
| Hammer one account with fresh tokens | Optional per-account counts in siteverify (`account`) | Only if the site sends the key and acts on the counts. |
| Collect tokens in advance | Five-minute expiry | A farm can run just in time. |

### Weak integrations

| Route | Current defence | Residual risk |
|---|---|---|
| The site checks only `success` | `score_only` is off by default, so low scores mean a task | Sites that turn on `score_only` must check `score`. |
| The site never calls siteverify | None possible | Documentation only |
| The secret ends up in the browser | Documentation only | Integrator error |
| The secret ends up in access logs | A valid secret sent in the siteverify URL still works, but is counted as `verify_secret_in_url` and logged once an hour per site, without the secret | Integrations that keep sending it there until the operator moves it to the body and rotates it |

### Attacks on the service

| Route | Current defence | Residual risk |
|---|---|---|
| Flood challenge requests | Per-address rate limit with HTTP 429; work grows on a log scale with load | Distributed floods, which the operator's own edge protection must handle |
| Make puzzle generation expensive | A puzzle costs about 20-50 ms and is only reached after proof of work | A distributed attacker who pays the work can still add server load. |
| Brute-force the admin token | Constant-time comparison; failures throttled per address | None known |
| Inject script into the admin page | Values are rendered as text; the page's CSP allows only its own script and style, by hash, and enforces Trusted Types | None known |
| Inject script or style into the widget, gate or help page | Each page's CSP allows only its own scripts and style and enforces Trusted Types; the widget frame loads scripts and workers only from its own origin | None known |
| Frame or open a SweetCaptcha page to trick or watch visitors | `frame-ancestors` lets the widget frame only into the site's hostnames, and other pages into nothing; `Cross-Origin-Opener-Policy: same-origin` cuts window handles to other sites | None known |
| Downgrade a visitor to plain http | HSTS on TLS the service terminates; `check` warns about a gate whose `captcha_url` is http | Behind a proxy, the proxy must send HSTS |
| Brute-force site secrets at siteverify | Constant-time comparison; secrets are at least 16 characters; invalid secrets throttled per address | None known |
| Forge `X-Forwarded-For` | Believed only from configured trusted proxies; all header lines are read, so a proxy that appends its own line still wins; conflicting host, target or method headers are not believed | Misconfigured `trusted_proxies`; `check` warns when it overlaps a gate's `allow.networks` |
| Read raw signals from storage | Raw signals are never stored | None known |
| Steal keys from the container | Read-only, non-root, distroless image | Host compromise |

### Tuning against the open rules

An attacker can run SweetCaptcha locally and tune their tools until they pass. This cannot be prevented in an open project, and it is the main reason client checks lose value over time. The counter is maintenance: keep the lab current, watch `rule_*` counters and puzzle solve rates per family, and retire what stops working.

## Proposals, ranked by value for cost

| # | Proposal | Value | Cost | Trade-off |
|---|---|---|---|---|
| 1 | **Run native TLS** (operator action) | Turns the strongest forgery route (T5) into a checkbox | Configuration only | The captcha needs its own hostname or TCP passthrough. |
| 2 | **Optional token binding to the client address**: a pseudonym of the solver's address is sealed into the token, and siteverify compares it when `remoteip` is sent | Stops simple token handover from solver farms, and from AI services solving on separate infrastructure | Small | Mobile and IPv6 users who change address within five minutes fail. Opt-in, and compare by /24 for IPv4 and /48 for IPv6. |
| 3 | **Throttle failures** on siteverify and the admin API, per address | Closes secret and token brute forcing | Small | None |
| 4 | **Make stack order harder to guess**: ask for the back and the front shape among six | Guessing per attempt from 1 in 5 to 1 in 30 | Small | Slightly longer task |
| 5 | **Minimum human answer time for tasks**: reject answers faster than people can give them | Catches instant automated solving | Small | Must exempt nobody, so set it conservatively |
| 6 | ~~Randomise collector probes per challenge~~ | Not adopted: results are already keyed to each challenge's nonce, so templates cannot be replayed, and an open-source forger implements every probe once (#124) | | |
| 7 | **Signed agents (Web Bot Auth)** as a separate policy class | Legitimate agents can identify themselves | Medium | Only cooperative agents sign. |
| 8 | **Keep the adversarial lab current** with maintained stealth tools | Shows when a rule stops working | Ongoing | Needs maintenance |

Proposals 2 to 5 are implemented (issues #26, #27, #28 and #29). Proposal 1 is an operator decision, documented in [Operations](OPERATIONS.md). Proposal 7 is implemented for gates and the widget (#133, #143), with per-agent rate limits (#156). Proposal 8 runs weekly in CI, and the lab now also replays LLM-agent input patterns and runs the gate end to end. Proposal 6 was dropped.

## Whole-site gates

| Route | Current defence | Residual risk |
|---|---|---|
| Reuse a pass from another browser or network | The pass is sealed and bound to the gate, host, a keyed User-Agent tag and, by default, the /24 or /48 network | A bot on the same network with the same User-Agent can reuse a pass until it expires; `passes_valid_from` revokes all passes at once. |
| Solve once, then scrape in bulk on the pass | `pass_per_minute` (opt-in) sends a pass back to the check after that many requests in a minute | Off by default; a slow scraper below the cap keeps its pass until it expires. |
| Reach a protected path through an allow rule | Allow paths match only canonical paths; `..`, duplicate or encoded slashes and dots, `;`, `#`, and encoded `%`, `#` and `?` never match; deny paths apply before network and agent allowances | A path rule that is broader than intended, which the operator controls. |
| Pretend to be a search engine | Forward-confirmed reverse DNS against the crawler's own domains | None known for the listed crawlers. |
| Replay a signed agent's request | Signatures expire within 24 hours; signatures with a nonce are accepted once; `require_nonce` refuses signatures without one, and `max_age` shortens the window | Without `require_nonce`, a captured signature without a nonce works until it expires. |
| Use the form-refused page to redirect elsewhere | The page returns only to a path taken from a same-host `Referer`, through the same check as every return path | None known. |
| Get through a gate left in `report_only` | Nothing: report-only lets every request through by design. `sweetcaptcha check` warns, and the admin page marks the gate as not enforcing | An operator who ignores both stays unprotected. |
| Exploit a proxy that leaves out headers | Without a target, no path rule applies and deny paths still hold; without a client address, network rules match nobody, never the proxy itself; the gate counts such requests as `gate_proxy_incomplete` and the admin page warns; the lab runs the nginx, Caddy and Traefik configurations from GATE.md over HTTP and HTTPS in CI | Allow paths, network rules and the Secure pass don't work until the proxy is fixed. |
| Spoof forwarded headers through the proxy | The documented proxies replace or append to what the visitor sends, and the gate takes the rightmost untrusted address; the lab sends spoofed target, host, method and address headers through each in CI | A proxy configured otherwise than GATE.md shows. |
| Bypass the proxy | Only the proxy's own configuration | A site reachable without the proxy is not protected. |

## What an operator should do

1. Run native TLS on a dedicated hostname.
2. Set exact `hostnames` and `actions` per site.
3. Check `score` and `via` on high-value actions, not just `success`.
4. Put per-account and per-action limits behind every protected form.
5. Watch the admin counters for rising puzzle pass rates or shifts in `rule_*` hits.
6. Use shadow mode before enforcing, and test with assistive technology.
