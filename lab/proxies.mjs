// Runs the reverse-proxy configurations from docs/GATE.md, as written there,
// in front of the lab server, and checks the gate end to end through each:
// HTTP clients, allow rules, and a browser that passes the check and lands
// back on the page it asked for. Needs Docker.
import { execFileSync } from 'node:child_process';
import { createHash, createPrivateKey, randomUUID, sign as cryptoSign } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import { join } from 'node:path';
import { chromium } from 'playwright-core';
import { AGENT_KEY, MONITOR_TOKEN } from './gate.mjs';
import { BASE, CHROME_UA, buildAndStart, executablePath, out, results, root, scenario, waitReady } from './lib.mjs';

const IMAGES = {
  nginx: 'nginx:1.29-alpine@sha256:5616878291a2eed594aee8db4dade5878cf7edcb475e59193904b198d9b830de',
  caddy: 'caddy:2.10-alpine@sha256:4c6e91c6ed0e2fa03efd5b44747b625fec79bc9cd06ac5235a779726618e530d',
  traefik: 'traefik:v3.6@sha256:31267173a15b4944e797a76ffd9c419707c8d8b32fe5b610f80cd0cfa05f372d',
};
const APP = 'http://127.0.0.1:18097';
const dir = join(out, 'proxies');
mkdirSync(dir, { recursive: true });

// A fenced block of GATE.md, found by its heading and language.
function docBlock(heading, lang) {
  const doc = readFileSync(join(root, 'docs', 'GATE.md'), 'utf8');
  const block = doc.split(`### ${heading}\n`)[1]?.match(new RegExp('```' + lang + '\\n([\\s\\S]*?)```'))?.[1];
  if (!block) throw new Error(`no ${lang} block under "### ${heading}" in docs/GATE.md`);
  return block;
}

// Each proxy runs the documented block with only the addresses changed. The
// HTTPS variant (tls) adds only the lab certificate: the pass cookie must then
// be Secure with the __Host- prefix, which needs X-Forwarded-Proto on every
// route.
const certs = ['-v', `${join(out, 'cert.pem')}:/certs/cert.pem:ro`, '-v', `${join(out, 'key.pem')}:/certs/key.pem:ro`];
const proxies = {
  nginx: {
    port: 18096, tlsPort: 18100,
    start(tls) {
      const locations = docBlock('nginx', 'nginx').replaceAll('http://sweetcaptcha:8080', 'http://127.0.0.1:18080').replace('http://app;', `${APP};`);
      writeFileSync(join(dir, 'locations.conf'), locations);
      const listen = tls ? `listen 127.0.0.1:${this.tlsPort} ssl;\n    ssl_certificate /certs/cert.pem;\n    ssl_certificate_key /certs/key.pem;` : `listen 127.0.0.1:${this.port};`;
      const conf = join(dir, `nginx${tls ? '-tls' : ''}.conf`);
      writeFileSync(conf, `events {}\nhttp {\n  server {\n    ${listen}\n    include /etc/nginx/locations.conf;\n  }\n}\n`);
      return ['-v', `${conf}:/etc/nginx/nginx.conf:ro`, '-v', `${join(dir, 'locations.conf')}:/etc/nginx/locations.conf:ro`, ...certs, IMAGES.nginx];
    },
  },
  caddy: {
    port: 18098, tlsPort: 18101,
    start(tls) {
      const site = tls ? `https://localhost:${this.tlsPort} {\n  tls /certs/cert.pem /certs/key.pem` : `http://localhost:${this.port} {`;
      const caddyfile = docBlock('Caddy', 'caddyfile').replace('blog.example.com {', site)
        .replaceAll('sweetcaptcha:8080', '127.0.0.1:18080').replace('app:80', APP.replace('http://', ''));
      const file = join(dir, `Caddyfile${tls ? '-tls' : ''}`);
      writeFileSync(file, caddyfile);
      return ['-v', `${file}:/etc/caddy/Caddyfile:ro`, ...certs, IMAGES.caddy];
    },
  },
  traefik: {
    port: 18099, tlsPort: 18102,
    // Asks for ?redirect=absolute: Traefik would resolve a relative one
    // against SweetCaptcha's own address.
    absolute: true,
    start(tls) {
      let dynamic = docBlock('Traefik', 'yaml').replaceAll('blog.example.com', 'localhost')
        .replaceAll('http://sweetcaptcha:8080', 'http://127.0.0.1:18080').replace('http://app:80', APP);
      if (tls) {
        dynamic = dynamic.replace(/^( +)service: (app|sweetcaptcha)$/gm, '$1service: $2\n$1tls: {}')
          + 'tls:\n  certificates:\n    - {certFile: /certs/cert.pem, keyFile: /certs/key.pem}\n';
      }
      const file = join(dir, `traefik${tls ? '-tls' : ''}.yml`);
      writeFileSync(file, dynamic);
      return ['-v', `${file}:/etc/traefik/dynamic.yml:ro`, ...certs, IMAGES.traefik,
        `--entrypoints.web.address=127.0.0.1:${tls ? this.tlsPort : this.port}`, '--providers.file.filename=/etc/traefik/dynamic.yml'];
    },
  },
};
for (const p of Object.values(proxies)) {
  p.site = `http://localhost:${p.port}`;
  p.tlsSite = `https://localhost:${p.tlsPort}`;
}

// node:http sends only the headers given, as curl does. fetch would add
// Sec-Fetch-Mode: cors, which marks a request as an API call.
function get(base, path, headers = {}, method = 'GET', localAddress = undefined) {
  return new Promise((resolve, reject) => {
    const req = http.request(`${base}${path}`, { method, headers, localAddress, family: localAddress ? 4 : undefined }, (res) => {
      let body = '';
      res.setEncoding('utf8');
      res.on('data', (d) => { body += d; });
      res.on('end', () => resolve({ status: res.statusCode, location: res.headers.location ?? null, body }));
    });
    req.on('error', reject);
    req.end(method === 'POST' ? 'message=hello' : undefined);
  });
}

// Ready means the route works: Traefik answers 404 until it has loaded its
// configuration. The URL is an allow path, so it reaches the app.
async function waitFor(url) {
  for (let i = 0; i < 150; i++) {
    if (await fetch(url).then((r) => r.ok, () => false)) return;
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`${url} did not come up`);
}

// The browser loses the pass cookie, as when it blocks cookies for the site.
// The check page must then say so, and must not send the check again by
// itself, which would only loop.
async function cookiesBlocked(site) {
  const b = await chromium.launch({ headless: true, executablePath, channel: executablePath ? undefined : 'chromium', args: ['--disable-blink-features=AutomationControlled'] });
  try {
    const ctx = await b.newContext({ userAgent: CHROME_UA(b.version().split('.')[0]) });
    const page = await ctx.newPage();
    let passes = 0;
    await page.route('**/.sweetcaptcha/pass', async (route) => {
      passes++;
      // route.fetch shares the context's cookie jar, so the cookie is cleared
      // there as well as left out of the answer.
      const res = await route.fetch({ maxRedirects: 0 });
      await ctx.clearCookies();
      const headers = Object.fromEntries(Object.entries(res.headers()).filter(([k]) => k !== 'set-cookie'));
      await route.fulfill({ response: res, headers });
    });
    await page.goto(`${site}/docs`);
    const alert = page.locator('p[role="alert"]');
    await alert.waitFor({ timeout: 45000 }).catch(async (e) => { throw new Error(`${e.message.split('\n')[0]} at ${page.url()} after ${passes} passes: ${(await page.locator('h1').textContent().catch(() => '?'))}`); });
    await page.waitForTimeout(8000);
    const text = (await alert.textContent()) ?? '';
    if (!/cookies/i.test(text)) return { result: 'other-alert', reasons: [text] };
    return passes === 1 ? { result: 'told', reasons: [] } : { result: 'loops', reasons: [`${passes} passes`] };
  } finally {
    await b.close();
  }
}

async function waitForTls(url) {
  const ok = () => new Promise((resolve) => {
    https.get(url, { ca: readFileSync(join(out, 'cert.pem')) }, (res) => { res.resume(); resolve(res.statusCode === 200); }).on('error', () => resolve(false));
  });
  for (let i = 0; i < 150; i++) {
    if (await ok()) return;
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`${url} did not come up`);
}

// A browser opens a protected page, passes the check, must land on that page,
// and must load the next one on its pass. Over HTTPS the pass cookie must be
// the Secure __Host- one, or the check and the pass would disagree on its name.
async function browse(site, tls) {
  const b = await chromium.launch({ headless: true, executablePath, channel: executablePath ? undefined : 'chromium', args: ['--disable-blink-features=AutomationControlled'] });
  try {
    const ctx = await b.newContext({ userAgent: CHROME_UA(b.version().split('.')[0]), ignoreHTTPSErrors: tls });
    const page = await ctx.newPage();
    const reports = [];
    page.on('console', (m) => { if (/Content Security Policy|Trusted|Refused|Mixed Content/i.test(m.text())) reports.push(m.text().slice(0, 160)); });
    await page.goto(`${site}/docs?a=1&b=2`);
    await page.waitForURL(`${site}/docs?a=1&b=2`, { timeout: 45000 });
    if ((await page.locator('h1').textContent()) !== 'App page') return { result: 'not-app', reasons: [] };
    const cookies = (await ctx.cookies(site)).filter((c) => c.name.endsWith('sc-pass'));
    const want = tls ? '__Host-sc-pass' : 'sc-pass';
    if (cookies.length !== 1 || cookies[0].name !== want || cookies[0].secure !== tls || !cookies[0].httpOnly) {
      return { result: 'wrong-cookie', reasons: cookies.map((c) => `${c.name} secure=${c.secure} httpOnly=${c.httpOnly}`) };
    }
    const next = await page.goto(`${site}/other`);
    if (next.status() !== 200 || (await page.locator('h1').textContent()) !== 'App page') return { result: 'pass-not-kept', reasons: [String(next.status())] };
    return reports.length ? { result: 'csp-reports', reasons: reports } : { result: 'pass', reasons: [] };
  } finally {
    await b.close();
  }
}

// The lab trusts forwarded headers only from 127.0.0.2, where its own gate
// proxy connects from. These proxies connect from 127.0.0.1.
// The network rule lets 127.0.0.3 through, and 10.99.0.0/16, which no client
// here really has, so a spoofed X-Forwarded-For would show.
const config = readFileSync(join(root, 'lab', 'config.yaml'), 'utf8').replace('trusted_proxies: [127.0.0.2/32]', 'trusted_proxies: [127.0.0.1/32]')
  .replace('      paths: [/feed/]\n', '      paths: [/feed/]\n      networks: [10.99.0.0/16, 127.0.0.3/32]\n');
if (!config.includes('127.0.0.1/32') || !config.includes('10.99.0.0/16')) throw new Error('lab/config.yaml: trusted_proxies or allow.paths line not found');
writeFileSync(join(dir, 'config.yaml'), config);

const app = http.createServer((_, res) => {
  res.writeHead(200, { 'content-type': 'text/html' });
  res.end('<!doctype html><title>App</title><h1>App page</h1>');
});
await new Promise((r) => app.listen(18097, '127.0.0.1', r));
const proc = buildAndStart(join(dir, 'config.yaml'));
const started = [];
try {
  await waitReady();
  // LAB_PROXIES=nginx,caddy picks some; CI runs all.
  const only = process.env.LAB_PROXIES?.split(',');
  for (const [name, p] of Object.entries(proxies).filter(([n]) => !only || only.includes(n))) {
    execFileSync('docker', ['run', '-d', '--rm', '--name', `sc-lab-${name}`, '--network', 'host', ...p.start(false)]);
    started.push(name);
    await waitFor(`${p.site}/feed/`);
    await scenario(`${name} from GATE.md: pages redirect to the check with the return path encoded, API calls get 401, allow paths pass`, 'Reverse proxy', 'documented', async () => {
      const page = await get(p.site, '/docs?a=1&b=2', { accept: 'text/html' });
      const api = await get(p.site, '/api/x', { accept: 'application/json' });
      const feed = await get(p.site, '/feed/rss.xml');
      const gate = await get(p.site, '/.sweetcaptcha/gate?r=/docs', { accept: 'text/html' });
      const got = { page: `${page.status} ${page.location}`, api: api.status, feed: feed.status, gate: gate.status };
      const location = `${p.absolute ? p.site : ''}/.sweetcaptcha/gate?r=%2Fdocs%3Fa%3D1%26b%3D2`;
      const ok = got.page === `302 ${location}` && got.api === 401 && got.feed === 200 && got.gate === 200;
      return { result: ok ? 'documented' : 'differs', reasons: [JSON.stringify(got)] };
    });
    // Section 3 of GATE.md: machines pass by Authorization or by signature,
    // so each proxy has to pass those headers to the check.
    await scenario(`${name} from GATE.md: a monitor token and a signed agent pass, a wrong token does not`, 'Reverse proxy', 'documented', async () => {
      const priv = createPrivateKey({ key: AGENT_KEY, format: 'jwk' });
      const keyid = createHash('sha256').update(JSON.stringify({ crv: AGENT_KEY.crv, kty: AGENT_KEY.kty, x: AGENT_KEY.x })).digest('base64url');
      const now = Math.floor(Date.now() / 1000);
      const agent = '"https://lab-agent.example"';
      const params = `("@authority" "signature-agent");created=${now};expires=${now + 60};keyid="${keyid}";alg="ed25519";nonce="${randomUUID()}";tag="web-bot-auth"`;
      const base = `"@authority": ${new URL(p.site).host}\n"signature-agent": ${agent}\n"@signature-params": ${params}`;
      const signed = { 'signature-agent': agent, 'signature-input': `sig1=${params}`, signature: `sig1=:${cryptoSign(null, Buffer.from(base), priv).toString('base64')}:` };
      const got = {
        token: (await get(p.site, '/docs', { accept: 'text/html', authorization: `Bearer ${MONITOR_TOKEN}` })).status,
        wrongToken: (await get(p.site, '/docs', { accept: 'text/html', authorization: 'Bearer sct_wrong' })).status,
        agent: (await get(p.site, '/docs', { accept: 'text/html', ...signed })).status,
      };
      const ok = got.token === 200 && got.wrongToken === 302 && got.agent === 200;
      return { result: ok ? 'documented' : 'differs', reasons: [JSON.stringify(got)] };
    });
    // allow.networks and the pass's network binding use the client address.
    // A client from 127.0.0.4 must not borrow an allowed one by sending its
    // own X-Forwarded-For; 127.0.0.3 itself passes, so the address does arrive.
    await scenario(`${name} from GATE.md: allow.networks sees the real client, not a spoofed X-Forwarded-For`, 'Reverse proxy', 'documented', async () => {
      const html = { accept: 'text/html' };
      const got = {
        allowed: (await get(p.site, '/docs', html, 'GET', '127.0.0.3')).status,
        spoofedNetwork: (await get(p.site, '/docs', { ...html, 'x-forwarded-for': '10.99.0.1' }, 'GET', '127.0.0.4')).status,
        spoofedAllowedHost: (await get(p.site, '/docs', { ...html, 'x-forwarded-for': '127.0.0.3' }, 'GET', '127.0.0.4')).status,
        other: (await get(p.site, '/docs', html, 'GET', '127.0.0.4')).status,
      };
      const ok = got.allowed === 200 && got.spoofedNetwork === 302 && got.spoofedAllowedHost === 302 && got.other === 302;
      return { result: ok ? 'documented' : 'differs', reasons: [JSON.stringify(got)] };
    });
    // A visitor's own forwarded headers must not get it past the check: each
    // proxy has to replace them, or the gate has to see the disagreement.
    // 127.0.0.1 is the lab's report-only gate, which lets everything through.
    await scenario(`${name} from GATE.md: forwarded headers a visitor sends cannot skip the check`, 'Reverse proxy', 'documented', async () => {
      const spoofs = {
        'x-forwarded-uri': '/feed/rss.xml',
        'x-original-uri': '/feed/rss.xml',
        'x-forwarded-host': '127.0.0.1',
        'x-forwarded-method': 'OPTIONS',
      };
      const got = {};
      for (const [h, v] of Object.entries(spoofs)) got[h] = (await get(p.site, '/docs', { accept: 'text/html', [h]: v })).status;
      const passed = Object.entries(got).filter(([, status]) => status === 200);
      return { result: passed.length ? 'bypassed' : 'documented', reasons: [JSON.stringify(got)] };
    });
    // GATE.md says each proxy passes Sec-Fetch-Mode, Referer and
    // Accept-Language, which this answer needs: the check page in the
    // visitor's language, saying the form was not sent, and returning to the
    // page the form was on.
    await scenario(`${name} from GATE.md: a form sent without a pass gets the check page in the visitor's language, returning to the form`, 'Reverse proxy', 'documented', async () => {
      const r = await get(p.site, '/contact/send', {
        accept: 'text/html', 'sec-fetch-mode': 'navigate', 'accept-language': 'de-DE,de;q=0.9',
        referer: `${p.site}/contact?topic=a`, 'content-type': 'application/x-www-form-urlencoded',
      }, 'POST');
      const got = { status: r.status, lang: /<html lang="([^"]+)"/.exec(r.body)?.[1] ?? null, r: /name="r" value="([^"]*)"/.exec(r.body)?.[1] ?? null };
      const ok = got.status === 401 && got.lang === 'de' && got.r === '/contact?topic=a';
      return { result: ok ? 'documented' : 'differs', reasons: [JSON.stringify(got)] };
    });
    await scenario(`${name} from GATE.md: a browser passes the check, lands on the page it asked for, and browses on`, 'Reverse proxy', 'pass', () => browse(p.site, false));
    await scenario(`${name} from GATE.md: a browser that drops the pass cookie is told to allow cookies, and does not loop`, 'Reverse proxy', 'told', () => cookiesBlocked(p.site));
    execFileSync('docker', ['run', '-d', '--rm', '--name', `sc-lab-${name}-tls`, '--network', 'host', ...p.start(true)]);
    started.push(`${name}-tls`);
    await waitForTls(`${p.tlsSite}/feed/`);
    await scenario(`${name} from GATE.md over HTTPS: the pass cookie is Secure with the __Host- prefix, and the browser browses on`, 'Reverse proxy', 'pass', () => browse(p.tlsSite, true));
  }
  // Every request above came through a documented configuration, so the gate
  // must never have seen one with headers missing.
  await scenario('Documented proxies send every header the gate needs: gate_proxy_incomplete stays 0', 'Reverse proxy', 'documented', async () => {
    const res = await fetch(`${BASE}/admin/api/stats?days=1`, { headers: { authorization: 'Bearer lab-admin-token' } });
    const site = (await res.json()).sites.find((x) => x.name === 'lab-gated');
    const n = site?.summary.counters.gate_proxy_incomplete ?? 0;
    return { result: res.ok && site && n === 0 ? 'documented' : 'incomplete', reasons: [`gate_proxy_incomplete=${n}`] };
  });
} finally {
  for (const name of started) {
    try {
      execFileSync('docker', ['rm', '-f', `sc-lab-${name}`], { stdio: 'ignore' });
    } catch {
      // Already gone.
    }
  }
  proc.kill();
  app.close();
}

const failed = results.filter((r) => !r.ok);
writeFileSync(join(out, 'proxies.json'), JSON.stringify(results, null, 2));
console.log(failed.length ? `${failed.length} proxy run(s) failed.` : 'Proxy runs passed.');
process.exit(failed.length ? 1 : 0);
