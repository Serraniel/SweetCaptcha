# SweetCaptcha

A self-hosted CAPTCHA that verifies most visitors without a task. It runs as a Docker stack, works as a drop-in for reCAPTCHA, hCaptcha and Turnstile, and can also protect a whole site behind your reverse proxy. Nothing is sent to a third party.

![The widget verifying a visitor without a task, in light and dark themes](docs/media/demo.gif)

> [!WARNING]
> **Beta.** SweetCaptcha hasn't been tested with real visitors yet. Use it where a wrong decision is cheap, start in [shadow mode](docs/OPERATIONS.md#roll-out-in-shadow-mode), and read the [limits](#limits). Still open: tests with people (screen readers, keyboard-only, phones), measured false-positive rates, Tor Browser, Brave, Safari and hardened Firefox ([matrix](lab/README.md#compatibility-matrix)), native review of 19 of 21 translations, and legal review of the privacy guidance.
>
> Test reports, translation fixes and bypasses are welcome as issues. Report vulnerabilities privately, as described in [SECURITY.md](SECURITY.md).

## Quick start

```sh
scripts/init-env.sh          # creates .env with random secrets, and local configs
docker compose up -d --build
```

Open <http://localhost:8787/demo/> to try each mode and provider API. The `demo-challenge` site always asks for a task.

Prebuilt images for amd64 and arm64 are `ghcr.io/serraniel/sweetcaptcha:latest` and, for strict mode without any detection code, `:latest-strict`. Each release also has its version tag. To use them, replace `build:` with `image:` in `compose.yaml` (or use `compose.strict.yaml` for strict).

Before going live, work through [Before production](docs/OPERATIONS.md#before-production).

## Protect a form

Add the script and an element to your form, then verify the token on your server:

```html
<script src="https://captcha.example.com/v1/api.js" async defer></script>
<form method="post">
  <div class="sweetcaptcha" data-sitekey="YOUR_SITEKEY"></div>
  <button>Send</button>
</form>
```

```sh
curl https://captcha.example.com/v1/siteverify \
  -d secret=YOUR_SECRET -d response="$SC_RESPONSE_FIELD"
```

If your site sends a Content Security Policy, allow the SweetCaptcha host in `script-src` and `frame-src`. The widget needs no inline script or style, and no `connect-src`. With Trusted Types, also allow its policy: `trusted-types sweetcaptcha`.

For Node there is a verification helper in [packages/server](packages/server/README.md) that also checks `score` and `via`, not only `success`.

To migrate from another provider, change its base URL to your SweetCaptcha host:

| Provider | Script | Verify | Form field |
|---|---|---|---|
| reCAPTCHA v2 and v3 | `/recaptcha/api.js` | `/recaptcha/api/siteverify` | `g-recaptcha-response` |
| hCaptcha | `/1/api.js` | `/siteverify` | `h-captcha-response` |
| Turnstile | `/turnstile/v0/api.js` | `/turnstile/v0/siteverify` | `cf-turnstile-response` |

[Compatibility](docs/COMPATIBILITY.md) lists what is covered, what isn't, and which applications allow a custom endpoint.

## Protect a whole site

A gate puts every page behind the check. Your reverse proxy (nginx, Caddy or Traefik) asks SweetCaptcha before each request. Visitors pass once and get a pass cookie, and feeds, monitors, search engines and signed agents can be let through by rule. See [Protecting a whole site](docs/GATE.md).

## How a visitor is handled

| Evidence | What happens | Visitor sees |
|---|---|---|
| Nothing suspicious | Token issued | A brief spinner, then "Verified" |
| Soft evidence, or no input at all | Checkbox; the click is checked, and more proof of work runs meanwhile | "Verify you are human" |
| Strong evidence | Interactive task. If the browser shows no contradictions, a long calculation is offered as an alternative | A puzzle |
| Explicit automation markers, or strong evidence combined with network evidence | Denied, with an optional support link | An error |

<p>
  <img src="docs/media/checkbox.png" alt="The checkbox: Verify you are human" width="300">
  <img src="docs/media/task.png" alt="A task: select every ring that has a gap" width="220">
</p>

Every task works by keyboard. **Strict mode** skips all device and interaction signals and uses proof of work only. It is also available as a separate image without the detection code.

The score, reason codes and route are available only to your server, at verification. Details are in [Architecture](docs/ARCHITECTURE.md), and every signal is in the [signal register](docs/SIGNALS.md).

## Limits

**No CAPTCHA reliably stops every bot and AI agent, and this one doesn't either.** It stops commodity automation and today's default agents, and puts a cost on the rest:

- **A real browser with humanised input usually passes**, and so does an agent in a real person's browser. In the lab, Patchright and rebrowser-playwright with humanised input pass; stock Playwright is denied, and hidden automation flags get a task ([results](docs/ADVERSARIAL_RESULTS.md)).
- **Human solver farms pass the task itself.** Only rate and reuse limits reach them.
- **All client signals can be forged**, and the code is open. A complete forgery passes unless this service terminates TLS, and even then it only gets more proof of work.
- **First visits are weaker than at global vendors**, because self-hosting has no cross-site reputation data.
- **False positives on people haven't been measured**, and rule weights are engineering estimates.
- **Strict mode doesn't detect bots.** It only raises the cost per request.

Keep per-account and per-action limits behind any form this protects.

## Privacy

Everything runs on your server. IP addresses aren't stored, and signals are evaluated once and discarded. **That doesn't make a deployment compliant by itself:** in the EU, reading device properties falls under ePrivacy Art. 5(3) even when self-hosted. [Privacy](docs/PRIVACY.md) has the analysis and the strict-mode guarantees. It isn't legal advice.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Operations](docs/OPERATIONS.md): configuration, rollout, TLS, monitoring
- [Protecting a whole site](docs/GATE.md)
- [Use cases](docs/USE_CASES.md): login, sign-up, single-page apps, mobile apps, feeds, agents, whole sites
- [Privacy](docs/PRIVACY.md)
- [Compatibility](docs/COMPATIBILITY.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Signal register](docs/SIGNALS.md)
- [Lab results](docs/LAB_RESULTS.md) and [adversarial results](docs/ADVERSARIAL_RESULTS.md)
- [Research report](docs/research/report.md) and [notes](docs/research/notes)

## License

[MIT](LICENSE). See [NOTICE](NOTICE) for JA4 attribution.
