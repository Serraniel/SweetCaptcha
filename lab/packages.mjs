// Runs the npm packages in packages/ against the lab server in a real browser:
// each framework component is bundled into a small app, which gets a token
// that the Node helper then verifies. Needs `npm ci && npm run build` in
// packages/ and `npm ci` in web/ (for esbuild).
import { writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { chromium } from 'playwright-core';
import { BASE, CHROME_UA, buildAndStart, executablePath, here, out, results, root, scenario, waitReady } from './lib.mjs';

const require = createRequire(join(root, 'web', 'package.json'));
const esbuild = require('esbuild');
const { accept, verify } = await import(join(root, 'packages', 'server', 'dist', 'index.js'));

const APP = 'http://localhost:18999';
const secret = 'lab-strict-secret-value';

async function bundle(entry) {
  const r = await esbuild.build({
    entryPoints: [join(here, 'apps', entry)],
    bundle: true, write: false, format: 'esm', minify: true,
    nodePaths: [join(root, 'packages', 'node_modules')],
    define: { 'process.env.NODE_ENV': '"development"', __VUE_OPTIONS_API__: 'true', __VUE_PROD_DEVTOOLS__: 'false', __VUE_PROD_HYDRATION_MISMATCH_DETAILS__: 'false' },
    logLevel: 'error',
  });
  return r.outputFiles[0].text;
}

// The app is served from a real local server, on another origin than the
// captcha: a routed page would count as public, and Chromium's local network
// protection would then block the widget script on localhost.
async function withApp(js, fn) {
  const app = createServer((req, res) => {
    if (req.url === '/app.js') {
      res.writeHead(200, { 'content-type': 'text/javascript' });
      return res.end(js);
    }
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end('<!doctype html><html lang="en"><title>app</title><div id="app"></div><script type="module" src="/app.js"></script>');
  });
  await new Promise((r) => app.listen(18999, '127.0.0.1', r));
  const browser = await chromium.launch({ headless: true, executablePath, channel: executablePath ? undefined : 'chromium' });
  try {
    const major = browser.version().split('.')[0];
    const page = await (await browser.newContext({ userAgent: CHROME_UA(major) })).newPage();
    await page.goto(`${APP}/`);
    return await fn(page);
  } finally {
    await browser.close();
    app.close();
  }
}

const frames = (page) => page.locator('iframe[src*="/v1/frame"]').count();

async function exercise(page) {
  // Strict mode: proof of work only, so the visible widget passes by itself.
  await page.locator('#token:not(:empty)').waitFor({ timeout: 30000 });
  const token = await page.locator('#token').textContent();
  const first = await verify({ url: BASE, secret, token });
  const decision = accept(first, { actions: ['login'], hostnames: ['localhost'] });
  if (!decision.ok) return { result: 'rejected', reasons: [decision.reason, ...first.errorCodes] };
  if ((await verify({ url: BASE, secret, token })).success) return { result: 'replayed', reasons: [] };
  // The invisible widget runs on execute() through the component's ref.
  await page.click('#run');
  await page.locator('#exec:not(:empty)').waitFor({ timeout: 30000 });
  const second = await verify({ url: BASE, secret, token: await page.locator('#exec').textContent() });
  if (!accept(second, { actions: ['signup'] }).ok) return { result: 'execute-rejected', reasons: second.errorCodes };
  // One frame per widget, even after StrictMode's double mount. Changing the
  // sitekey replaces the widget; unmounting removes it.
  const before = await frames(page);
  if (before !== 2) return { result: 'mount-leaked', reasons: [`${before} frames for 2 widgets`] };
  await page.click('#rekey');
  await page.waitForTimeout(500);
  if ((await frames(page)) !== before) return { result: 'rekey-leaked', reasons: [`${before} -> ${await frames(page)}`] };
  await page.click('#hide');
  await page.waitForTimeout(300);
  if ((await frames(page)) !== before - 1) return { result: 'unmount-leaked', reasons: [`${before} -> ${await frames(page)}`] };
  return { result: 'pass', via: first.via, reasons: [] };
}

const proc = buildAndStart();
try {
  await waitReady();
  const react = await bundle('react.mjs');
  await scenario('React component: token, execute() by ref, re-render and unmount', 'Packages', 'pass', () => withApp(react, exercise));
  const vue = await bundle('vue.mjs');
  await scenario('Vue component: token, execute() by ref, re-render and unmount', 'Packages', 'pass', () => withApp(vue, exercise));
} finally {
  proc.kill();
}

const failed = results.filter((r) => !r.ok);
writeFileSync(join(out, 'packages.json'), JSON.stringify(results, null, 2));
console.log(failed.length ? `${failed.length} package run(s) failed.` : 'Package runs passed.');
process.exit(failed.length ? 1 : 0);
