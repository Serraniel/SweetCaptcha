# Use cases

What SweetCaptcha covers for common kinds of site, which settings to use, and what the site still has to do itself. Every case assumes you verify the token on your server with `siteverify` and reject a request when verification fails. A token proves one solved check, not who the visitor is.

## Login and password reset

**Covers:** credential stuffing and reset-mail flooding from commodity bots, which have to solve a check per attempt.

**Settings:** an `account` key sent to siteverify, a short `token_ttl` (the default 5 minutes is fine), an `action` per form (`login`, `reset`) so a token from one form is useless on the other, and `policy.bind_client` with `remoteip` sent to siteverify, so tokens bought from a solver farm don't work elsewhere.

**Still needed:** per-account limits and lockout with back-off ([per-account counts](OPERATIONS.md#counting-attempts-per-account) in siteverify help), because an attacker with real browsers or a solver farm still gets through at a cost. A reset endpoint must answer the same way whether or not the account exists. Don't put the check in front of a second factor; the account is already identified by then.

## Sign-up and comment spam

**Covers:** automated sign-ups and posts from scripts and default agents. Standard mode gives your backend a score and reason codes, so you can hold posts for review instead of rejecting them.

**Settings:** standard mode, and site rules that treat known hosting networks more strictly if your users rarely come from data centres (see [Site rules](OPERATIONS.md#site-rules)). Roll out in [shadow mode](OPERATIONS.md#roll-out-in-shadow-mode) first to see how many real people would be affected.

**Still needed:** content filtering and rate limits per account and per address. People paid to post spam pass any CAPTCHA.

## Single-page apps and API calls

**Covers:** any API call your app can attach a token to.

**How:** render the widget with `data-execution="execute"` (Turnstile-style) or call `sweetcaptcha.execute(id, {action})`, which resolves with a token, and send it in a header or the request body. Verify it in the API handler. Tokens are single-use, so request a new one per protected call and call `sweetcaptcha.reset(id)` after using one. For reCAPTCHA v3-style scoring without any visible step, set `policy.score_only: true` and decide on the score yourself.

**Still needed:** don't protect every call. Protect the ones that cost you (sign-up, sending, search, checkout) and use ordinary session rate limits for the rest.

## Native mobile apps

**Covers:** nothing directly. There is no native SDK, and the checks rely on a browser.

**What works today:** for the steps that need it (sign-up, login), load a page from your own domain in a WebView, with the widget on it, and pass the token to your app and on to your backend. The page's host must be in the site's `hostnames`, and the widget frame only loads into pages from those hosts. Pages loaded from local files, `data:` URLs or custom schemes have no such host, so the frame refuses them. If the page ships inside the app, give it an https origin: on Android, `WebViewAssetLoader` serves app assets from `https://appassets.androidplatform.net`, which you can list in `hostnames` (only for that site); on iOS, load the page with `loadHTMLString(_:baseURL:)` and a base URL on your own domain. The widget stores nothing in the browser and sends no cookies, so the WebViews' third-party storage rules do not affect it. Android System WebView reports its own brand in Client Hints; the lab checks that this profile is scored like Chrome for Android. Tests on real devices, including WKWebView and proof-of-work times on phones, are still open (#144). Platform attestation (App Attest on iOS, Play Integrity on Android) is a better fit for proving that requests come from your real app, and SweetCaptcha does not replace it. For your own automated clients, use a gate's machine tokens instead.

## Feed readers, uptime monitors and other non-browser clients

**Covers:** whole-site gates let them through by rule, so they never see a challenge.

**Settings:** in the gate, `allow.paths` for feeds and well-known files (`/feed/`, `/robots.txt`, `/.well-known/`), `allow.tokens` for your own monitors and scripts (create one with `sweetcaptcha token`), `allow.verified_crawlers` for search engines, and `allow.signed_agents` for agents that sign their requests. Keep `deny.paths` for areas such as `/admin/` that always need a pass. See [Protecting a whole site](GATE.md).

## AI agents that act for a person

**Covers:** agents that identify themselves. A site that lists them in `signed_agents` gets a token reported as `via: agent` with the agent's name and a score of 0, so your backend can allow what you want agents to do (reading, searching) and refuse the rest. Agents that hide are treated like any other automation.

**Still needed:** a policy for what agents may do on your site, and the same limits you apply to people.

## Visitors without JavaScript

**Covers:** nothing. Every mode needs JavaScript, because the proof of work runs in the browser.

**Still needed:** a `<noscript>` message with a contact route on forms that matter, and the same on a gate's page, which already shows one. If many of your visitors browse without scripts, use a gate's allow rules for read-only pages and keep the check only on forms.

## Protecting a whole site

**Covers:** scraping and request floods on every page behind a reverse proxy, with one check per visitor for the pass lifetime (12 hours by default) instead of one per form.

**Settings:** a gate per site, as described in [Protecting a whole site](GATE.md). The site's `actions` must allow `gate`. Pair it with the allow rules above so feeds, monitors and search engines keep working.

**Still needed:** a gate is not access control. Pages that need a login still need one, and a pass is bound to the browser and network, not to a person.

## People who cannot do the tasks

Every task has a keyboard path. A minute before a task expires, it says so and offers more time, which keeps the same task, up to about 35 minutes in all. In standard mode a visitor whose browser shows no contradictions can choose a longer calculation instead (the wait path). Keep `wait_fallback` on and set `support_url`, so that anyone denied has a route to a person. The [lab](../lab/README.md) runs keyboard-only, reduced-motion, forced-colour and 200% zoom checks on every change; tests with screen-reader, switch and voice-control users are still open.
