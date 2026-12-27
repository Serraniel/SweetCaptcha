# @sweetcaptcha/server

Verify SweetCaptcha tokens from Node and decide what to accept. Talks only to your own SweetCaptcha server and has no dependencies.

> Not published yet. Until it is, build it from this repository: `cd packages && npm ci && npm run build`.

```js
import { accept, verify } from '@sweetcaptcha/server';

const result = await verify({
  url: 'https://captcha.example.com',
  secret: process.env.SWEETCAPTCHA_SECRET,
  token: req.body['sc-response'],
  remoteIp: req.ip,        // only matters for sites with bind_client
  account: req.body.email, // optional: per-account counts, hashed on the server
});

const decision = accept(result, { actions: ['login'], minScore: 0.5, maxPerAccount10m: 5 });
if (!decision.ok) return res.status(403).send('Please try again.');
```

## verify(options)

Calls the native endpoint (`/v1/siteverify`), or a compatibility endpoint with `flavour: 'recaptcha' | 'hcaptcha' | 'turnstile'`, and returns one shape whatever the flavour:

| Field | Meaning |
|---|---|
| `success` | The token is genuine, unused and for this site. |
| `errorCodes` | The server's codes, or `network-error`, `timeout`, `bad-response`. |
| `score` | 0 to 1, higher is more likely human, in every flavour (hCaptcha's own score is inverted; this one is not). |
| `mode`, `via`, `reasons` | How the token was earned. `via` is one of `silent`, `checkbox`, `puzzle`, `wait`, `score`, `shadow`, `pow`, `agent`, `test`. |
| `agent` | The signed agent's name, when `via` is `agent`. |
| `account` | `{ tenMinutes, hour }` verification counts, when `account` was sent. |
| `hostname`, `action`, `cdata`, `challengeTs` | As issued. |

It never throws. A network error, a timeout (default 5 seconds, `timeoutMs`), a redirect or an unreadable answer is a failed verification.

## accept(result, policy)

Checks more than `success`:

| Option | Default | Refuses with |
|---|---|---|
| `allowVia` | every way except `agent` and `test` | `via` |
| `actions` | any | `action` |
| `hostnames` | any | `hostname` |
| `minScore` | 0.5; not applied in strict mode or to agents | `score` |
| `maxPerAccount10m` | no limit | `account` |

A failed verification is refused with `not-verified`.
