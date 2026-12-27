// A minimal reverse proxy in front of a test site, asking SweetCaptcha before
// each request the way nginx auth_request, Caddy forward_auth and Traefik
// ForwardAuth do. It connects from 127.0.0.2, the only proxy the lab config
// trusts, so plain lab clients on 127.0.0.1 are never treated as proxied.
import http from 'node:http';

export const GATE = 'http://localhost:18090';
// Public lab value; its hash is in lab/config.yaml.
export const MONITOR_TOKEN = 'sct_z7AilPsTlEu-aaqMCyUvJGTnjO7wOqgkTnainR39jvU';
// Public lab key pair for a signed agent; the public half is in lab/config.yaml.
export const AGENT_KEY = { kty: 'OKP', crv: 'Ed25519', x: 'AD4NB9QSR2jkSIBAJNw5Zl5BDJRj0irXp0OlQzCJt8M', d: '35RYOcdbPehk8IxRl7seiyfS8GH3TwtHLjsOzT_iveI' };
const UPSTREAM = { host: '127.0.0.1', port: 18080, localAddress: '127.0.0.2' };

function forward(req, path, headers) {
  return new Promise((resolve, reject) => {
    const up = http.request({ ...UPSTREAM, method: req.method, path, headers }, resolve);
    up.on('error', reject);
    if (path.startsWith('/gate/auth')) up.end();
    else req.pipe(up);
  });
}

function relay(up, res) {
  const headers = { ...up.headers };
  delete headers.connection;
  res.writeHead(up.statusCode, headers);
  up.pipe(res);
}

export function startGate() {
  const server = http.createServer(async (req, res) => {
    const fwd = {
      'x-forwarded-host': req.headers.host ?? '',
      'x-forwarded-proto': 'http',
      'x-forwarded-for': req.socket.remoteAddress ?? '',
    };
    try {
      if (req.url.startsWith('/.sweetcaptcha/')) {
        relay(await forward(req, req.url, { ...req.headers, ...fwd, host: '127.0.0.1:18080' }), res);
        return;
      }
      const auth = await forward(req, '/gate/auth', {
        ...fwd,
        'x-forwarded-uri': req.url,
        'x-forwarded-method': req.method,
        cookie: req.headers.cookie ?? '',
        accept: req.headers.accept ?? '',
        'user-agent': req.headers['user-agent'] ?? '',
        authorization: req.headers.authorization ?? '',
        // nginx auth_request passes every request header; these carry an
        // agent's HTTP message signature.
        'signature-input': req.headers['signature-input'] ?? '',
        signature: req.headers.signature ?? '',
        'signature-agent': req.headers['signature-agent'] ?? '',
      });
      if (auth.statusCode !== 200) {
        relay(auth, res);
        return;
      }
      auth.resume();
      // Pass the decision on, as nginx can with auth_request_set, so tests see why.
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'x-sweetcaptcha-gate': auth.headers['x-sweetcaptcha-gate'] ?? '' });
      res.end(`<!doctype html><title>Protected</title><h1>Protected page</h1><p id="path">${encodeURI(req.url)}</p>`);
    } catch (e) {
      res.writeHead(502);
      res.end(String(e));
    }
  });
  return new Promise((resolve) => server.listen(18090, '127.0.0.1', () => resolve(server)));
}
