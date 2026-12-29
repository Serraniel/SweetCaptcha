// The attacker lab. It runs the real binary and real Chromium against each attacker
// tier, and fails when an expected outcome changes. It is a regression suite for
// the detection rules and the source of the dated figures in docs/LAB_RESULTS.md.
//
// A headless, CDP-driven browser cannot stand in for a real person, so passing here
// says nothing about false positives on people. That needs testing on real devices.
import { createHash, createPrivateKey, generateKeyPairSync, randomUUID, sign as cryptoSign } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import http from 'node:http';
import { join } from 'node:path';
import { chromium } from 'playwright-core';
import { AGENT_KEY, GATE, MONITOR_TOKEN, startGate } from './gate.mjs';
import { BASE, CHROME_UA, TLS_BASE, agentStyleForm, bezierPath, buildAndStart, centre, executablePath, here, humanClickCheckbox, humanStyleForm, moveLikePerson, out, outcome, results, root, scenario, secrets, verify, waitReady, widgetFrame } from './lib.mjs';

async function withBrowser(opts, fn) {
  // Full Chromium in new headless mode. Playwright's default headless shell is a
  // different, far more detectable browser.
  const browser = await chromium.launch({ headless: true, executablePath, channel: executablePath ? undefined : 'chromium', ...opts });
  try {
    return await fn(browser);
  } finally {
    await browser.close();
  }
}


function solveSha256(pow) {
  const salt = Buffer.from(pow.salt, 'base64');
  const nonces = [];
  for (let i = 0; i < pow.count; i++) {
    const buf = Buffer.alloc(24);
    salt.copy(buf);
    buf.writeUInt32BE(i, 16);
    for (let n = 0; ; n++) {
      buf.writeUInt32BE(n, 20);
      const h = createHash('sha256').update(buf).digest();
      if (h.readUInt32BE(0) >>> (32 - pow.bits) === 0) {
        nonces.push(n);
        break;
      }
    }
  }
  return nonces;
}

const browserHeaders = (ua) => ({
  'Content-Type': 'application/json',
  'User-Agent': ua,
  'Accept-Language': 'en-US,en;q=0.9',
  'Sec-Fetch-Site': 'same-origin',
  'Sec-Fetch-Mode': 'cors',
  'Sec-Fetch-Dest': 'empty',
});

async function httpBot(ua, makeSignals, base = BASE, key = 'lab_standard') {
  const headers = browserHeaders(ua);
  const ch = await (await fetch(`${base}/v1/challenge`, {
    method: 'POST', headers, body: JSON.stringify({ sitekey: key, hostname: 'localhost' }),
  })).json();
  const body = { c: ch.c, nonces: solveSha256(ch.pow), signals: makeSignals?.(ch.collect?.nonce) };
  const res = await (await fetch(`${base}/v1/submit`, { method: 'POST', headers, body: JSON.stringify(body) })).json();
  if (res.status === 'pass') {
    const v = await verify(res.token, key, base);
    return { result: v.success ? 'pass' : 'rejected', via: v.via, score: v.score, reasons: v.reasons ?? [] };
  }
  return { result: res.status, reasons: [] };
}

function keyed(nonce, value) {
  return createHash('sha256').update(`${nonce}:${value}`).digest('hex').slice(0, 16);
}

function forgedSignals(ua, major) {
  return (nonce) => {
    const h = { ua: keyed(nonce, ua), platform: 'x', langs: 'x', cores: 'x', tz: 'x' };
    return {
      v: 1, secure: true, auto: { webdriver: false, artefacts: [] }, tamper: [], hash: h, worker: h, iframe: h,
      engine: { family: 'v8', evalLen: 33 }, uach: { chromiumMajor: major, mobile: false, platform: 'Linux' },
      device: { platform: 'Linux x86_64', touch: 0, pointer: 'fine', langs: 2, gpu: 'intel', gpuApi: 'opengl', canvasStable: true },
      trap: false,
      beh: { mode: 'mouse', moves: 60, clicks: 1, noApproach: 0, straightness: 0.8, speedCv: 0.7, dirChanges: 5, keys: 8, keyMedianMs: 120, keyCv: 0.4 },
    };
  };
}

// Records reads of device properties and storage in every frame. Installed in the
// page's own world, so it sees exactly what scripts on the page do.
const INSTRUMENT = () => {
  const reads = [];
  window.__labReads = reads;
  // Only count calls made by this service's scripts. Playwright's own injected
  // helpers run in the same world and install input listeners of their own.
  const ours = () => /\/v1\/(assets|api\.js)|\/(recaptcha\/api|1\/api|turnstile\/v0\/api)\.js/.test(new Error().stack ?? '');
  const note = (entry) => { if (ours()) reads.push(entry); };
  const watch = (proto, label, names) => {
    for (const name of names) {
      const d = proto && Object.getOwnPropertyDescriptor(proto, name);
      if (!d) continue;
      const wrap = d.get ? { get() { note(`${label}.${name}`); return d.get.call(this); } }
        : typeof d.value === 'function' ? { value(...a) { note(`${label}.${name}`); return d.value.apply(this, a); } } : null;
      if (wrap) Object.defineProperty(proto, name, { ...d, ...wrap });
    }
  };
  watch(Navigator.prototype, 'navigator', ['userAgent', 'platform', 'languages', 'language', 'hardwareConcurrency', 'deviceMemory', 'maxTouchPoints', 'webdriver', 'plugins', 'vendor', 'userAgentData', 'permissions', 'connection', 'getBattery', 'mediaDevices']);
  watch(Screen.prototype, 'screen', ['width', 'height', 'availWidth', 'availHeight', 'colorDepth', 'pixelDepth']);
  watch(HTMLCanvasElement.prototype, 'canvas', ['getContext', 'toDataURL', 'toBlob']);
  watch(Document.prototype, 'document', ['cookie']);
  watch(Storage.prototype, 'storage', ['getItem', 'setItem']);
  watch(Window.prototype ?? {}, 'window', ['localStorage', 'sessionStorage', 'indexedDB']);
  watch(Intl.DateTimeFormat.prototype, 'intl', ['resolvedOptions']);
  watch(window, 'window', ['matchMedia', 'outerWidth', 'outerHeight', 'localStorage', 'sessionStorage', 'indexedDB']);
  const add = EventTarget.prototype.addEventListener;
  EventTarget.prototype.addEventListener = function (type, ...rest) {
    if (/^(pointer|mouse|key|touch|wheel|scroll|device|paste|input)/.test(type)) note(`listen.${type}`);
    return add.call(this, type, ...rest);
  };
};

// Runs the audit against a site. It is also pointed at a standard site, where it must
// find reads: otherwise a clean strict result would prove nothing.
async function audit(key) {
  return withBrowser({}, async (browser) => {
    const ctx = await browser.newContext();
    await ctx.addInitScript(INSTRUMENT);
    const page = await ctx.newPage();
    const requests = [];
    page.on('request', (r) => requests.push(r));
    await page.goto(`${BASE}/demo/?provider=native&k=${key}`);
    await page.locator('#send').click();
    await outcome(page, key);
    // Reads are gathered in a fresh load, since the form navigation discards them.
    const page2 = await ctx.newPage();
    const requests2 = [];
    page2.on('request', (r) => requests2.push(r));
    await page2.goto(`${BASE}/demo/?provider=native&k=${key}`);
    await page2.waitForTimeout(2500);
    const frame = page2.frames().find((f) => f.url().includes('/v1/frame'));
    const findings = [];
    for (const f of [page2.mainFrame(), frame]) {
      findings.push(...(await f.evaluate(() => window.__labReads ?? [])));
    }
    if (key === 'lab_strict' && !(await page2.locator('#sc-response').inputValue())) findings.push('no token');
    const urls = [...requests, ...requests2].map((r) => new URL(r.url()));
    for (const u of urls) {
      if (u.origin !== BASE && u.protocol !== 'data:') findings.push(`third-party request: ${u.origin}`);
      if (/signals/.test(u.pathname)) findings.push(`collector loaded: ${u.pathname}`);
    }
    const submits = requests2.filter((r) => r.url().endsWith('/v1/submit'));
    for (const s of submits) {
      const keys = Object.keys(JSON.parse(s.postData()));
      if (keys.some((k) => k !== 'c' && k !== 'nonces')) findings.push(`extra submit field: ${keys}`);
    }
    if ((await ctx.cookies()).length) findings.push('cookies set');
    const stored = await frame.evaluate(() => {
      // Storage is read here with the instrumented getters bypassed by length only.
      return [localStorage.length, sessionStorage.length];
    }).catch(() => [0, 0]);
    if (stored[0] || stored[1]) findings.push('storage used');
    return { result: findings.length ? 'violation' : 'clean', reasons: [...new Set(findings)] };
  });
}

async function providerForms() {
  return withBrowser({}, async (browser) => {
    const reasons = [];
    for (const [provider, field] of [['native', 'sc-response'], ['recaptcha', 'g-recaptcha-response'], ['hcaptcha', 'h-captcha-response'], ['turnstile', 'cf-turnstile-response']]) {
      const page = await browser.newPage();
      await page.goto(`${BASE}/demo/?provider=${provider}&k=lab_strict`);
      await page.waitForFunction((n) => document.querySelector(`input[name="${n}"]`)?.value, field, { timeout: 15000 });
      await page.locator('#send').click();
      await page.waitForURL('**/demo/verify');
      const r = JSON.parse(await page.locator('#result').textContent());
      if (!r.success) reasons.push(`${provider}: ${JSON.stringify(r)}`);
      await page.close();
    }
    return { result: reasons.length ? 'failed' : 'pass', reasons };
  });
}

async function programmaticApis() {
  return withBrowser({}, async (browser) => {
    const reasons = [];
    const page = await browser.newPage();
    await page.goto(`${BASE}/demo/?provider=recaptcha&k=lab_strict`);
    await page.waitForFunction(() => window.grecaptcha);
    const v3 = await page.evaluate(() => new Promise((res, rej) => {
      grecaptcha.ready(() => grecaptcha.execute('lab_strict', { action: 'login' }).then(res, rej));
    }));
    const v = await verify(v3, 'lab_strict');
    if (!v.success || v.action !== 'login') reasons.push(`recaptcha v3: ${JSON.stringify(v)}`);
    await page.close();

    const p2 = await browser.newPage();
    await p2.goto(`${BASE}/demo/?provider=turnstile&k=lab_strict`);
    await p2.waitForFunction(() => window.turnstile);
    const ts = await p2.evaluate(() => new Promise((res, rej) => {
      const d = document.createElement('div');
      document.body.append(d);
      turnstile.render(d, { sitekey: 'lab_strict', action: 'signup', cData: 'abc', callback: res, 'error-callback': rej, 'response-field': false });
    }));
    const tv = await (await fetch(`${BASE}/turnstile/v0/siteverify`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ secret: secrets.lab_strict, response: ts }),
    })).json();
    if (!tv.success || tv.action !== 'signup' || tv.cdata !== 'abc') reasons.push(`turnstile: ${JSON.stringify(tv)}`);
    await p2.close();

    const p3 = await browser.newPage();
    await p3.goto(`${BASE}/demo/?provider=hcaptcha&k=lab_strict`);
    await p3.waitForFunction(() => window.hcaptcha);
    const h = await p3.evaluate(() => {
      const d = document.createElement('div');
      document.body.append(d);
      const id = hcaptcha.render(d, { sitekey: 'lab_strict', size: 'invisible' });
      return hcaptcha.execute(id, { async: true });
    });
    const hv = await verify(h.response, 'lab_strict');
    if (!hv.success) reasons.push(`hcaptcha: ${JSON.stringify(hv)}`);
    await p3.close();
    return { result: reasons.length ? 'failed' : 'pass', reasons };
  });
}


async function chromiumMajor() {
  return withBrowser({}, async (browser) => Number(browser.version().split('.')[0]));
}

async function run() {
  const major = await chromiumMajor();
  const ua = CHROME_UA(major);

  // Clients with no browser at all.
  await scenario('HTTP client naming itself', 'HTTP client', 'deny', () => httpBot('python-requests/2.32', null));
  await scenario('HTTP client claiming Chrome, no signals', 'HTTP client', 'puzzle', () => httpBot(ua, null));
  await scenario('HTTP client with a fully forged signal document', 'Forged protocol', 'pass', () => httpBot(ua, forgedSignals(ua, major)));
  await scenario('Same forgery, native TLS: handshake exposes it', 'Forged protocol', 'interact', () => httpBot(ua, forgedSignals(ua, major), TLS_BASE));

  // Browser automation at increasing levels of effort.
  await scenario('Stock Playwright, headless', 'Stock automation', 'deny', () => withBrowser({}, async (b) => {
    const page = await b.newPage();
    await page.goto(`${BASE}/demo/?k=lab_standard`);
    await agentStyleForm(page);
    return outcome(page, 'lab_standard');
  }));
  await scenario('Automation flag hidden, UA spoofed, agent-style input', 'Default agent', 'puzzle', () => withBrowser(
    { args: ['--disable-blink-features=AutomationControlled'] }, async (b) => {
      const ctx = await b.newContext({ userAgent: ua });
      const page = await ctx.newPage();
      await page.goto(`${BASE}/demo/?k=lab_standard`);
      await agentStyleForm(page);
      const r = await outcome(page, 'lab_standard');
      return r.via === 'stepup' ? { ...r, result: 'stepup-pass' } : r;
    }));
  await scenario('Script patches webdriver and languages', 'JS-patched stealth', ['puzzle', 'deny'], () => withBrowser({}, async (b) => {
    const ctx = await b.newContext({ userAgent: ua });
    await ctx.addInitScript(() => {
      Object.defineProperty(Navigator.prototype, 'webdriver', { get: () => false, configurable: true });
      Object.defineProperty(Navigator.prototype, 'languages', { get: () => ['en-US', 'en'], configurable: true });
    });
    const page = await ctx.newPage();
    await page.goto(`${BASE}/demo/?k=lab_standard`);
    await agentStyleForm(page);
    const r = await outcome(page, 'lab_standard');
    return r.via === 'stepup' ? { ...r, result: 'stepup-pass' } : r;
  }));
  await scenario('Flag hidden, UA spoofed, humanised pointer and typing', 'Humanised browser', ['pass', 'checkbox-pass'], () => withBrowser(
    { args: ['--disable-blink-features=AutomationControlled'] }, async (b) => {
      const ctx = await b.newContext({ userAgent: ua });
      const page = await ctx.newPage();
      await page.goto(`${BASE}/demo/?k=lab_standard`);
      await humanStyleForm(page);
      const r = await outcome(page, 'lab_standard');
      return r.via === 'checkbox' ? { ...r, result: 'checkbox-pass' } : r;
    }));
  // An integrating site on another origin, with the strict CSP the README
  // recommends (script-src and frame-src for the captcha host, Trusted Types),
  // must work without a single CSP report, standard-mode collector included.
  await scenario('Integrating site on another origin, strict CSP and Trusted Types: humanised visitor passes', 'Integration', ['pass', 'checkbox-pass'], async () => {
    const csp = `default-src 'none'; script-src ${BASE}; frame-src ${BASE}; require-trusted-types-for 'script'; trusted-types sweetcaptcha; base-uri 'none'; form-action 'self'`;
    const host = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => { body += c; });
      req.on('end', () => {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'content-security-policy': csp });
        if (req.method === 'POST') {
          const token = new URLSearchParams(body).get('sc-response') ?? '';
          res.end(`<!doctype html><title>Sent</title><pre id="token">${encodeURIComponent(token)}</pre>`);
          return;
        }
        res.end(`<!doctype html><title>Shop</title><form method="post"><label>Name <input id="name" name="name"></label>
<div class="sweetcaptcha" data-sitekey="lab_standard"></div><button id="send">Send</button></form>
<script src="${BASE}/v1/api.js" async defer></script>`);
      });
    });
    await new Promise((r) => host.listen(18095, '127.0.0.1', r));
    try {
      return await withBrowser({ args: ['--disable-blink-features=AutomationControlled'] }, async (b) => {
        const ctx = await b.newContext({ userAgent: ua });
        const page = await ctx.newPage();
        const reports = [];
        page.on('console', (m) => { if (/Content Security Policy|Trusted|Refused/i.test(m.text())) reports.push(m.text().slice(0, 160)); });
        page.on('pageerror', (e) => reports.push(String(e).slice(0, 160)));
        await page.goto('http://localhost:18095/checkout');
        await page.waitForFunction(() => document.querySelector('iframe'));
        await humanStyleForm(page);
        const sent = await page.locator('#token').textContent({ timeout: 45000 }).catch(() => null);
        if (reports.length) return { result: 'csp-reports', reasons: reports };
        if (sent === null) return { ...(await outcome(page, 'lab_standard', 2000)), reasons: ['form not sent'] };
        const v = await verify(decodeURIComponent(sent), 'lab_standard');
        if (!v.success) return { result: 'rejected', reasons: v['error-codes'] ?? [] };
        return { result: v.via === 'checkbox' ? 'checkbox-pass' : 'pass', score: v.score, reasons: v.reasons ?? [] };
      });
    } finally {
      host.close();
    }
  });
  await scenario('Agent waits, then clicks the checkbox directly', 'Default agent', 'puzzle', () => withBrowser(
    { args: ['--disable-blink-features=AutomationControlled'] }, async (b) => {
      const ctx = await b.newContext({ userAgent: ua });
      const page = await ctx.newPage();
      await page.goto(`${BASE}/demo/?k=lab_standard`);
      await widgetFrame(page).locator('button.check').waitFor({ timeout: 15000 });
      await widgetFrame(page).locator('button.check').click();
      return outcome(page, 'lab_standard');
    }));
  // How LLM browser agents act: they read the page, pause for seconds while the
  // model thinks, then act in one step: one pointer move onto the target and a
  // click, or a value set on a field. Expectations are what the rules should do
  // today; a change here means a rule stopped (or started) catching the pattern.
  const agentPatterns = async (b, act) => {
    const ctx = await b.newContext({ userAgent: ua });
    const page = await ctx.newPage();
    await page.goto(`${BASE}/demo/?k=lab_standard`);
    await act(page);
    let r = await outcome(page, 'lab_standard');
    if (r.result === 'checkbox') {
      await page.waitForTimeout(2500);
      const [x, y] = await centre(widgetFrame(page).locator('button.check'));
      await page.mouse.move(x, y);
      await page.mouse.down();
      await page.mouse.up();
      r = await outcome(page, 'lab_standard');
    }
    return r.via === 'stepup' ? { ...r, result: 'stepup-pass' } : r;
  };
  const stealth = { args: ['--disable-blink-features=AutomationControlled'] };
  const think = (page) => page.waitForTimeout(2000 + Math.random() * 1500);
  await scenario('Agent pattern: think, teleport-click the field, type, teleport-click send', 'LLM agent pattern', 'puzzle', () => withBrowser(stealth, (b) => agentPatterns(b, async (page) => {
    await think(page);
    const [fx, fy] = await centre(page.locator('#name'));
    await page.mouse.move(fx, fy);
    await page.mouse.down();
    await page.mouse.up();
    await page.keyboard.type('Agent Smith', { delay: 35 });
    await think(page);
    const [sx, sy] = await centre(page.locator('#send'));
    await page.mouse.move(sx, sy);
    await page.mouse.down();
    await page.mouse.up();
  })));
  await scenario('Agent pattern: think, set the value with no key events, click by element', 'LLM agent pattern', 'puzzle', () => withBrowser(stealth, (b) => agentPatterns(b, async (page) => {
    await think(page);
    await page.locator('#name').fill('Agent Smith');
    await think(page);
    await page.locator('#send').click();
  })));
  await scenario('Agent pattern: keyboard only, as some agents drive forms', 'LLM agent pattern', ['puzzle', 'checkbox-pass', 'stepup-pass', 'pass'], () => withBrowser(stealth, (b) => agentPatterns(b, async (page) => {
    await think(page);
    await page.keyboard.press('Tab');
    await page.keyboard.type('Agent Smith', { delay: 70 });
    await think(page);
    await page.keyboard.press('Enter');
  })));
  await scenario('Visitor who does not move, then ticks the checkbox', 'Humanised browser', 'checkbox-pass', () => withBrowser(
    { args: ['--disable-blink-features=AutomationControlled'] }, async (b) => {
      const ctx = await b.newContext({ userAgent: ua });
      const page = await ctx.newPage();
      await page.goto(`${BASE}/demo/?k=lab_standard`);
      await humanClickCheckbox(page);
      let r = await outcome(page, 'lab_standard');
      if (r.result === 'checkbox') r = await outcome(page, 'lab_standard');
      // The token is in the form now; send it the way a person would.
      await page.locator('#send').click();
      r = await outcome(page, 'lab_standard');
      return r.via === 'checkbox' ? { ...r, result: 'checkbox-pass' } : r;
    }));

  // Settings real people use, which must not lock them out.
  await scenario('Compatibility: JIT disabled, humanised input', 'Compatibility', ['pass', 'checkbox-pass'], () => withBrowser(
    { args: ['--disable-blink-features=AutomationControlled', '--js-flags=--jitless'] }, async (b) => {
      const ctx = await b.newContext({ userAgent: ua });
      const page = await ctx.newPage();
      await page.goto(`${BASE}/demo/?k=lab_standard`);
      await humanStyleForm(page);
      const r = await outcome(page, 'lab_standard', 90000);
      return r.via === 'checkbox' ? { ...r, result: 'checkbox-pass' } : r;
    }));
  // A user-agent switcher makes Chromium claim to be Firefox. The engine then
  // contradicts the claim, which is hard evidence: such visitors get a task, and
  // the help page tells them to turn the switcher off for the site.
  // An app showing the widget in Android System WebView: its own Client Hints
  // brand and the "; wv" User-Agent token. Emulated through CDP for the page,
  // its frames and (via the context) its workers, as a real WebView would be
  // consistent. env_software_gpu and env_default_viewport are lab artefacts.
  await scenario('Compatibility: Android WebView profile, humanised input, scored on a shadow site', 'Compatibility', 'clean', () => withBrowser(stealth, async (b) => {
    const wv = `Mozilla/5.0 (Linux; Android 14; Pixel 8 Build/AP2A.240805.005; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/${major}.0.0.0 Mobile Safari/537.36`;
    const ctx = await b.newContext({ userAgent: wv, viewport: { width: 412, height: 915 }, deviceScaleFactor: 2.625, isMobile: true, hasTouch: true });
    const page = await ctx.newPage();
    const brands = [{ brand: 'Android WebView', version: String(major) }, { brand: 'Chromium', version: String(major) }, { brand: 'Not_A Brand', version: '24' }];
    await (await ctx.newCDPSession(page)).send('Emulation.setUserAgentOverride', {
      userAgent: wv, acceptLanguage: 'en-US,en',
      userAgentMetadata: { brands, fullVersionList: brands, platform: 'Android', platformVersion: '14.0.0', architecture: '', model: 'Pixel 8', mobile: true },
    });
    await page.goto(`${BASE}/demo/?k=lab_shadow`);
    await humanStyleForm(page);
    const r = await outcome(page, 'lab_shadow');
    if (r.result !== 'pass') return r;
    const extra = r.reasons.filter((x) => !['env_software_gpu', 'env_default_viewport'].includes(x));
    return { result: extra.length ? 'flagged' : 'clean', score: r.score, reasons: r.reasons };
  }));
  await scenario('Compatibility: user-agent switcher claiming Firefox', 'Compatibility', 'puzzle', () => withBrowser(
    { args: ['--disable-blink-features=AutomationControlled'] }, async (b) => {
      const ctx = await b.newContext({ userAgent: 'Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0' });
      const page = await ctx.newPage();
      await page.goto(`${BASE}/demo/?k=lab_standard`);
      await humanStyleForm(page);
      return outcome(page, 'lab_standard');
    }));

  // A careless scraper: it parses the frame's raw HTML and fetches every link, then
  // forges a perfect signal document. The hidden link gives it away.
  await scenario('Raw-HTML scraper following every link, then forging signals', 'Forged protocol', ['interact', 'puzzle'], async () => {
    const html = await (await fetch(`${BASE}/v1/frame?k=lab_standard`, { headers: { 'User-Agent': ua } })).text();
    const links = [...html.matchAll(/href="([^"]+)"/g)].map((m) => m[1]).filter((h) => h.startsWith('/v1/t/'));
    for (const href of links) await fetch(BASE + href, { headers: { 'User-Agent': ua } });
    const trap = links[0]?.slice('/v1/t/'.length) ?? '';
    const headers = browserHeaders(ua);
    const ch = await (await fetch(`${BASE}/v1/challenge`, { method: 'POST', headers, body: JSON.stringify({ sitekey: 'lab_standard', hostname: 'localhost', trap }) })).json();
    const body = { c: ch.c, nonces: solveSha256(ch.pow), signals: forgedSignals(ua, major)(ch.collect?.nonce) };
    const res = await (await fetch(`${BASE}/v1/submit`, { method: 'POST', headers, body: JSON.stringify(body) })).json();
    return { result: links.length ? res.status : 'no-link', reasons: [] };
  });

  await scenario('Network memory: a clean visitor after three forged requests from the same network', 'Mechanics', 'remembered', async () => {
    for (let i = 0; i < 3; i++) await httpBot(ua, null, BASE, 'lab_netmem');
    const r = await httpBot(ua, forgedSignals(ua, major), BASE, 'lab_netmem');
    const hit = (r.reasons ?? []).includes('net_recent_failures');
    return { ...r, result: hit && r.result !== 'deny' ? 'remembered' : `missed-${r.result}` };
  });

  // Mechanics.
  await scenario('Strict mode: no device reads, storage, or third parties', 'Privacy', 'clean', () => audit('lab_strict'));
  await scenario('Audit control: the same audit does find reads on a standard site', 'Privacy', 'violation', async () => {
    const r = await audit('lab_standard');
    return { result: r.result, reasons: [] };
  });
  await scenario('Strict mode: all four provider form flows', 'Compatibility', 'pass', providerForms);
  await scenario('Base proof of work: time to token in strict mode, this machine', 'Mechanics', 'fast', () => withBrowser({}, async (b) => {
    const times = [];
    for (let i = 0; i < 5; i++) {
      const page = await b.newPage();
      const started = Date.now();
      await page.goto(`${BASE}/demo/?k=lab_strict`);
      await page.waitForFunction(() => document.querySelector('input[name="sc-response"]')?.value, null, { timeout: 15000 });
      times.push(Date.now() - started);
      await page.close();
    }
    times.sort((a, b) => a - b);
    const median = times[2];
    // Target: about 0.2 s of work on a desktop, plus page and frame load.
    return { result: median < 1500 ? 'fast' : 'slow', reasons: [`median ${median} ms`, `max ${times[4]} ms`] };
  }));
  await scenario('reCAPTCHA v3, Turnstile and hCaptcha JavaScript APIs', 'Compatibility', 'pass', programmaticApis);
  await scenario('Checkbox step, with scrypt proof of work in the browser', 'Mechanics', 'pass', () => withBrowser(
    { args: ['--disable-blink-features=AutomationControlled'] }, async (b) => {
      const ctx = await b.newContext({ userAgent: ua });
      const page = await ctx.newPage();
      await page.goto(`${BASE}/demo/?k=lab_stepup`);
      await humanStyleForm(page);
      const first = await outcome(page, 'lab_stepup');
      if (first.result !== 'checkbox') return { ...first, result: 'unexpected-' + first.result };
      const send = await centre(page.locator('#send'));
      await humanClickCheckbox(page, send);
      const r = await outcome(page, 'lab_stepup');
      return r.via === 'checkbox' ? r : { ...r, result: 'unexpected-' + r.result };
    }));
  await scenario('Puzzle interface, then the wait path', 'Mechanics', 'pass', () => withBrowser(
    { args: ['--disable-blink-features=AutomationControlled'] }, async (b) => {
      const ctx = await b.newContext({ userAgent: ua, viewport: { width: 900, height: 760 } });
      const page = await ctx.newPage();
      await page.goto(`${BASE}/demo/?k=lab_puzzle`);
      await humanStyleForm(page);
      const r = await outcome(page, 'lab_puzzle');
      if (r.result !== 'puzzle') return r;
      const frame = page.frames().find((f) => f.url().includes('/v1/frame'));
      // Sending the form opens the pending task as a popup at the widget.
      await frame.locator('dialog .modal-head').waitFor({ timeout: 5000 }).catch(() => { throw new Error('task did not open on send'); });
      await page.screenshot({ path: join(out, 'puzzle.png') });
      // The language menu redraws the same task in another language, keeps the
      // focus on the menu, and switches the text direction for Arabic.
      const heading = await frame.locator('dialog h1').textContent();
      const task = await frame.locator('dialog .modal-head + *').innerHTML().catch(() => '');
      await frame.locator('.lang select').selectOption('de');
      const german = await frame.locator('dialog h1').textContent();
      const focused = await frame.locator(':focus').evaluate((e) => e.tagName).catch(() => '');
      await frame.locator('.lang select').selectOption('ar');
      const dir = await frame.locator('html').getAttribute('dir');
      await frame.locator('.lang select').selectOption('en');
      const back = await frame.locator('dialog h1').textContent();
      if (german === heading || focused !== 'SELECT' || dir !== 'rtl' || back !== heading) {
        return { result: 'language-menu-broken', reasons: [JSON.stringify({ heading, german, focused, dir, back })] };
      }
      if (task && (await frame.locator('dialog .modal-head + *').innerHTML().catch(() => '')) === '') {
        return { result: 'task-lost-on-language-change', reasons: [] };
      }
      // The popup must stay inside a small viewport.
      await page.setViewportSize({ width: 360, height: 480 });
      await page.waitForTimeout(200);
      const box = await page.locator('iframe').boundingBox();
      if (box.x < 0 || box.y < 0 || box.x + box.width > 360 || box.y + box.height > 480) {
        return { result: 'popup-outside-viewport', reasons: [JSON.stringify(box)] };
      }
      await page.setViewportSize({ width: 900, height: 760 });
      // Escape closes the task and leaves the checkbox. Ticking it reopens the task.
      await page.keyboard.press('Escape');
      await frame.locator('button.check').waitFor({ timeout: 5000 }).catch(() => { throw new Error('Escape did not close the task'); });
      if (await frame.locator('dialog').count()) return { result: 'dialog-not-closed', reasons: [] };
      // A click elsewhere on the page must also close it.
      await humanClickCheckbox(page, await centre(page.locator('#send')));
      await frame.locator('dialog .modal-head').waitFor({ timeout: 5000 }).catch(() => { throw new Error('ticking did not reopen the task'); });
      // The popup is placed by the host page after a message from the frame.
      await page.waitForFunction(() => document.querySelector('iframe')?.style.position === 'fixed');
      await page.mouse.click(5, 5);
      await frame.locator('button.check').waitFor({ timeout: 5000 }).catch(() => { throw new Error('outside click did not close the task'); });
      await humanClickCheckbox(page, await centre(page.locator('#send')));
      await frame.locator('dialog .modal-head').waitFor({ timeout: 5000 }).catch(() => { throw new Error('second reopen failed'); });
      await frame.getByRole('button', { name: /can't do this task/ }).click();
      // Closing the task cancelled the held submission, so send again once verified.
      await page.waitForFunction(() => document.querySelector('input[name="sc-response"]')?.value, null, { timeout: 60000 });
      await page.locator('#send').click();
      await page.waitForURL('**/demo/verify', { timeout: 10000 });
      const after = await outcome(page, 'lab_puzzle');
      return after.via === 'wait' ? after : { ...after, result: 'unexpected-' + after.result };
    }));
  await scenario('Frame refuses a host not on the allow list', 'Mechanics', 'blocked', () => withBrowser({}, async (b) => {
    const page = await b.newPage();
    const denied = new Promise((res) => {
      page.on('console', (m) => { if (/frame-ancestors/.test(m.text())) res(true); });
    });
    await page.goto(`http://127.0.0.1:18080/demo/?k=lab_standard`);
    const seen = await Promise.race([denied, new Promise((r) => setTimeout(() => r(false), 4000))]);
    return { result: seen ? 'blocked' : 'loaded', reasons: [] };
  }));
  await scenario('Real browser TLS handshake is not flagged', 'Mechanics', 'clean', () => withBrowser(
    { args: ['--disable-blink-features=AutomationControlled'] }, async (b) => {
      const ctx = await b.newContext({ userAgent: ua, ignoreHTTPSErrors: true });
      const page = await ctx.newPage();
      await page.goto(`${TLS_BASE}/demo/?k=lab_standard`);
      await humanStyleForm(page);
      const r = await outcome(page, 'lab_standard');
      const bad = (r.reasons ?? []).filter((x) => x.startsWith('net_tls'));
      return { ...r, result: r.result === 'pass' && !bad.length ? 'clean' : `flagged-${r.result}` };
    }));

  // A whole site behind the gate, through a forward-auth proxy.
  const gate = await startGate();
  try {
    await scenario('Gate: a browser is sent to the check, passes, and returns to the page it asked for', 'Gate', 'pass', () => withBrowser({}, async (b) => {
      const ctx = await b.newContext({ userAgent: ua });
      const page = await ctx.newPage();
      await page.goto(`${GATE}/docs/page?a=1&b=two`);
      const challenged = page.url().includes('/.sweetcaptcha/gate');
      await page.waitForURL(`${GATE}/docs/page?a=1&b=two`, { timeout: 45000 });
      const cookie = (await ctx.cookies()).find((c) => c.name === 'sc-pass');
      await page.goto(`${GATE}/other`);
      const direct = page.url() === `${GATE}/other` && (await page.locator('h1').textContent()) === 'Protected page';
      if (!challenged) return { result: 'not-challenged', reasons: [] };
      if (!cookie?.httpOnly || cookie.sameSite !== 'Lax') return { result: 'weak-cookie', reasons: [JSON.stringify(cookie)] };
      return { result: direct ? 'pass' : 'challenged-again', reasons: [] };
    }));
    await scenario('Gate: a form sent after the pass is gone says it was not sent, and the check returns to the form', 'Gate', 'explained', () => withBrowser({}, async (b) => {
      const ctx = await b.newContext({ userAgent: ua, locale: 'de-DE' });
      const page = await ctx.newPage();
      await page.goto(`${GATE}/form-page`);
      await page.waitForURL(`${GATE}/form-page`, { timeout: 45000 });
      // The pass expires while the visitor fills in a form.
      await ctx.clearCookies();
      const refused = page.waitForResponse((r) => r.url().endsWith('/comment') && r.request().method() === 'POST');
      await page.evaluate(() => {
        const f = document.createElement('form');
        f.method = 'post';
        f.action = '/comment';
        f.innerHTML = '<input name="text" value="hello">';
        document.body.append(f);
        f.submit();
      });
      const r = await refused;
      const body = await r.text();
      const explained = r.status() === 401 && body.includes('role="alert"') && body.includes('Formular') && body.includes('name="r" value="/form-page"');
      await page.waitForURL(`${GATE}/form-page`, { timeout: 45000 });
      const back = (await page.locator('#path').textContent()) === '/form-page';
      return { result: explained && back ? 'explained' : 'unexplained', reasons: [`status=${r.status()}`, `explained=${explained}`, `back=${back}`] };
    }));
    await scenario('Gate: a pass over pass_per_minute is sent back to the check, and a new solve continues', 'Gate', 'rechecked', () => withBrowser({}, async (b) => {
      const ctx = await b.newContext({ userAgent: ua });
      const page = await ctx.newPage();
      await page.goto(`${GATE}/start`);
      await page.waitForURL(`${GATE}/start`, { timeout: 45000 });
      // Same-origin requests carry the pass. A script's request that is
      // refused gets 401, as it would behind nginx.
      const statuses = await page.evaluate(async () => {
        const out = [];
        for (let i = 0; i < 25; i++) out.push((await fetch(`/r/${i}`, { redirect: 'manual', headers: { accept: 'text/html' } })).status);
        return out;
      });
      const allowed = statuses.filter((t) => t === 200).length;
      // Allowed requests first, then only refusals.
      const ordered = statuses.every((t, i) => t === (i < allowed ? 200 : 401));
      const shown = await page.goto(`${GATE}/after`);
      const rechecked = page.url().includes('/.sweetcaptcha/gate');
      // The check page says why it is shown again.
      const explained = rechecked && (await shown.text()).includes('role="status"');
      await page.waitForURL(`${GATE}/after`, { timeout: 45000 });
      const back = (await page.locator('#path').textContent()) === '/after';
      // The start page and the browser's own requests, such as /favicon.ico,
      // also count, so a few of the 20 are used before the loop starts.
      const ok = ordered && allowed >= 15 && allowed < 20 && rechecked && explained && back;
      return { result: ok ? 'rechecked' : 'unexpected', reasons: [`allowed=${allowed}`, `ordered=${ordered}`, `rechecked=${rechecked}`, `explained=${explained}`, `back=${back}`] };
    }));
    await scenario('Gate: a pass copied to another browser does not work', 'Gate', 'refused', () => withBrowser({}, async (b) => {
      const ctx = await b.newContext({ userAgent: ua });
      const page = await ctx.newPage();
      await page.goto(`${GATE}/`);
      await page.waitForURL(`${GATE}/`, { timeout: 45000 });
      const pass = (await ctx.cookies()).find((c) => c.name === 'sc-pass');
      const r = await fetch(`${GATE}/`, { redirect: 'manual', headers: { cookie: `sc-pass=${pass.value}`, accept: 'text/html', 'user-agent': 'curl/8.11' } });
      return { result: r.status === 302 ? 'refused' : `status-${r.status}`, reasons: [] };
    }));
    await scenario('Gate: HTTP clients get a redirect for pages and 401 for API calls', 'Gate', 'challenged', async () => {
      const page = await fetch(`${GATE}/x`, { redirect: 'manual', headers: { accept: 'text/html' } });
      const api = await fetch(`${GATE}/api/x`, { redirect: 'manual', headers: { accept: 'application/json' } });
      const ok = page.status === 302 && page.headers.get('location')?.includes('/.sweetcaptcha/gate') && api.status === 401;
      return { result: ok ? 'challenged' : `${page.status}-${api.status}`, reasons: [] };
    });
    await scenario('Gate: a report_only gate lets an HTTP client through and names what it would do', 'Gate', 'reported', async () => {
      const r = await fetch('http://127.0.0.1:18090/x', { redirect: 'manual', headers: { accept: 'text/html' } });
      const h = r.headers.get('x-sweetcaptcha-gate') ?? '';
      return { result: r.status === 200 && h.startsWith('allow; reason=report-only; would=challenge') ? 'reported' : `${r.status} ${h}`, reasons: [] };
    });
    await scenario('Gate: allow rules for feeds and a monitor token, a deny path, and path tricks', 'Gate', 'rules-hold', async () => {
      const get = async (path, headers = {}) => (await fetch(`${GATE}${path}`, { redirect: 'manual', headers: { accept: 'text/html', ...headers } })).status;
      const got = {
        feed: await get('/feed/rss.xml'),
        privateFeed: await get('/feed/private/x'),
        traversal: await get('/feed/../admin'),
        encoded: await get('/feed/%2e%2e/admin'),
        monitor: await get('/admin', { authorization: `Bearer ${MONITOR_TOKEN}` }),
        wrongToken: await get('/admin', { authorization: 'Bearer sct_wrong' }),
      };
      const want = { feed: 200, privateFeed: 302, traversal: 302, encoded: 302, monitor: 200, wrongToken: 302 };
      const bad = Object.keys(want).filter((k) => got[k] !== want[k]);
      return { result: bad.length ? 'rule-broken' : 'rules-hold', reasons: bad.map((k) => `${k}=${got[k]}`) };
    });
    // An agent signing its requests as the webbotauth drafts describe.
    await scenario('Gate: a signed agent is let through, a replayed or foreign signature is not, and its rate limit holds', 'Gate', 'agent-rules-hold', async () => {
      const priv = createPrivateKey({ key: AGENT_KEY, format: 'jwk' });
      const canon = JSON.stringify({ crv: AGENT_KEY.crv, kty: AGENT_KEY.kty, x: AGENT_KEY.x });
      const keyid = createHash('sha256').update(canon).digest('base64url');
      const authority = new URL(GATE).host;
      const sign = (nonce, key = priv) => {
        const now = Math.floor(Date.now() / 1000);
        const agent = '"https://lab-agent.example"';
        const params = `("@authority" "signature-agent");created=${now};expires=${now + 60};keyid="${keyid}";alg="ed25519";nonce="${nonce}";tag="web-bot-auth"`;
        const base = `"@authority": ${authority}\n"signature-agent": ${agent}\n"@signature-params": ${params}`;
        return { 'signature-agent': agent, 'signature-input': `sig1=${params}`, signature: `sig1=:${cryptoSign(null, Buffer.from(base), key).toString('base64')}:` };
      };
      const get = async (headers) => {
        const r = await fetch(`${GATE}/docs`, { redirect: 'manual', headers: { accept: 'text/html', ...headers } });
        return `${r.status} ${r.headers.get('x-sweetcaptcha-gate') ?? ''}`.trim();
      };
      const first = sign(randomUUID());
      const got = {
        signed: await get(first),
        replayed: await get(first),
        foreignKey: await get(sign(randomUUID(), generateKeyPairSync('ed25519').privateKey)),
        unsigned: await get({}),
      };
      // per_minute is 5 and one request counted already; the sixth is refused.
      for (let i = 0; i < 4; i++) got[`signed${i + 2}`] = await get(sign(randomUUID()));
      got.overLimit = await get(sign(randomUUID()));
      const want = {
        signed: '200 allow; reason=agent=lab-agent', replayed: '302 challenge', foreignKey: '302 challenge', unsigned: '302 challenge',
        signed2: '200 allow; reason=agent=lab-agent', signed5: '200 allow; reason=agent=lab-agent',
        overLimit: '403 deny; reason=agent-limit=lab-agent',
      };
      const bad = Object.keys(want).filter((k) => got[k] !== want[k]);
      return { result: bad.length ? 'agent-rule-broken' : 'agent-rules-hold', reasons: bad.map((k) => `${k}=${got[k]}`) };
    });
  } finally {
    gate.close();
  }

  return { major };
}

function report(major) {
  const date = new Date().toISOString().slice(0, 10);
  const lines = [
    '# Lab results', '',
    `Run on ${date} against Chromium ${major}, by \`npm run lab\` in \`lab/\`. This file is generated.`, '',
    'These are outcomes against one browser on one machine. They show how the rules behave against each tool, not how often real attacks succeed, and they contain no test with real people. See the limits in the README.', '',
    '| Scenario | Tier | Outcome | Expected | Reason codes |', '|---|---|---|---|---|',
  ];
  for (const r of results) {
    const reasons = (r.reasons ?? []).map((x) => `\`${x}\``).join(' ');
    lines.push(`| ${r.name} | ${r.tier} | ${r.result}${r.via ? ` (${r.via}, score ${r.score})` : ''} | ${r.expected} | ${reasons.replaceAll('|', '/')} |`);
  }
  lines.push('');
  writeFileSync(process.env.LAB_REPORT ?? join(out, 'results.md'), lines.join('\n'));
}

const server = buildAndStart();
let failed = true;
try {
  await waitReady();
  const { major } = await run();
  report(major);
  failed = results.some((r) => !r.ok);
} finally {
  server.kill();
}
console.log(failed ? '\nLab failed.' : '\nLab passed.');
process.exit(failed ? 1 : 0);
