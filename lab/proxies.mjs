// Runs the reverse-proxy configuration from docs/GATE.md, as written there,
// in front of the lab server, and checks the gate end to end through it: HTTP
// clients, allow rules, and a browser that passes the check and lands back
// on the page it asked for. Needs Docker.
import { execFileSync } from 'node:child_process';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import { join } from 'node:path';
import { chromium } from 'playwright-core';
import { CHROME_UA, buildAndStart, executablePath, out, results, root, scenario, waitReady } from './lib.mjs';

const NGINX = 'nginx:1.29-alpine@sha256:5616878291a2eed594aee8db4dade5878cf7edcb475e59193904b198d9b830de';
const SITE = 'http://localhost:18096';

// The nginx block of GATE.md, with only the upstream addresses changed.
function nginxSnippet() {
  const doc = readFileSync(join(root, 'docs', 'GATE.md'), 'utf8');
  const block = doc.split('### nginx')[1]?.match(/```nginx\n([\s\S]*?)```/)?.[1];
  if (!block) throw new Error('no nginx block under "### nginx" in docs/GATE.md');
  return block.replaceAll('http://sweetcaptcha:8080', 'http://127.0.0.1:18080').replace('http://app;', 'http://127.0.0.1:18097;');
}

function startNginx() {
  const dir = join(out, 'nginx');
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, 'locations.conf'), nginxSnippet());
  writeFileSync(join(dir, 'nginx.conf'), `events {}
http {
  server {
    listen 127.0.0.1:18096;
    # Test glue: the lab trusts forwarded headers only from 127.0.0.2.
    proxy_bind 127.0.0.2;
    include /etc/nginx/locations.conf;
  }
  # The protected application.
  server {
    listen 127.0.0.1:18097;
    location / { default_type text/html; return 200 '<!doctype html><title>App</title><h1>App page</h1>'; }
  }
}
`);
  execFileSync('docker', ['run', '-d', '--rm', '--name', 'sc-lab-nginx', '--network', 'host',
    '-v', `${join(dir, 'nginx.conf')}:/etc/nginx/nginx.conf:ro`, '-v', `${join(dir, 'locations.conf')}:/etc/nginx/locations.conf:ro`, NGINX]);
}

// node:http sends only the headers given, as curl does. fetch would add
// Sec-Fetch-Mode: cors, which marks a request as an API call.
function get(path, headers = {}) {
  return new Promise((resolve, reject) => {
    http.get(`${SITE}${path}`, { headers }, (res) => {
      res.resume();
      resolve({ status: res.statusCode, location: res.headers.location ?? null });
    }).on('error', reject);
  });
}

async function waitFor(url) {
  for (let i = 0; i < 100; i++) {
    if (await fetch(url).then(() => true, () => false)) return;
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`${url} did not come up`);
}

const proc = buildAndStart();
try {
  await waitReady();
  startNginx();
  await waitFor(`${SITE}/feed/`);
  await scenario('nginx from GATE.md: pages redirect to the check with the return path encoded, API calls get 401, allow paths pass', 'Reverse proxy', 'documented', async () => {
    const page = await get('/docs?a=1&b=2', { accept: 'text/html' });
    const api = await get('/api/x', { accept: 'application/json' });
    const feed = await get('/feed/rss.xml');
    const gate = await get('/.sweetcaptcha/gate?r=/docs', { accept: 'text/html' });
    const got = { page: `${page.status} ${page.location}`, api: api.status, feed: feed.status, gate: gate.status };
    const ok = got.page === '302 /.sweetcaptcha/gate?r=%2Fdocs%3Fa%3D1%26b%3D2' && got.api === 401 && got.feed === 200 && got.gate === 200;
    return { result: ok ? 'documented' : 'differs', reasons: [JSON.stringify(got)] };
  });
  await scenario('nginx from GATE.md: a browser passes the check, lands on the page it asked for, and browses on', 'Reverse proxy', 'pass', async () => {
    const b = await chromium.launch({ headless: true, executablePath, channel: executablePath ? undefined : 'chromium', args: ['--disable-blink-features=AutomationControlled'] });
    try {
      const ctx = await b.newContext({ userAgent: CHROME_UA(b.version().split('.')[0]) });
      const page = await ctx.newPage();
      const reports = [];
      page.on('console', (m) => { if (/Content Security Policy|Trusted|Refused/i.test(m.text())) reports.push(m.text().slice(0, 160)); });
      await page.goto(`${SITE}/docs?a=1&b=2`);
      await page.waitForURL(`${SITE}/docs?a=1&b=2`, { timeout: 45000 });
      if ((await page.locator('h1').textContent()) !== 'App page') return { result: 'not-app', reasons: [] };
      const next = await page.goto(`${SITE}/other`);
      if (next.status() !== 200 || (await page.locator('h1').textContent()) !== 'App page') return { result: 'pass-not-kept', reasons: [String(next.status())] };
      return reports.length ? { result: 'csp-reports', reasons: reports } : { result: 'pass', reasons: [] };
    } finally {
      await b.close();
    }
  });
} finally {
  try {
    execFileSync('docker', ['rm', '-f', 'sc-lab-nginx'], { stdio: 'ignore' });
  } catch {
    // Not started.
  }
  proc.kill();
}

const failed = results.filter((r) => !r.ok);
writeFileSync(join(out, 'proxies.json'), JSON.stringify(results, null, 2));
console.log(failed.length ? `${failed.length} proxy run(s) failed.` : 'Proxy runs passed.');
process.exit(failed.length ? 1 : 0);
