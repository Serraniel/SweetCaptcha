// Records the README's demo GIF and screenshots from the lab server, so they can
// be refreshed after the interface changes: npm run media (needs ImageMagick).
// The browser is driven by a script, so the pictures show the interface, not a
// detection result.
import { spawn, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { chromium } from 'playwright-core';
import { GATE, startGate } from './gate.mjs';
import { BASE, CHROME_UA, executablePath, out, root, waitReady, widgetFrame } from './lib.mjs';

const media = join(root, 'docs', 'media');
const version = JSON.parse(readFileSync(join(root, '.release-please-manifest.json'), 'utf8'))['.'];

const b = spawnSync('go', ['build', '-ldflags', `-X github.com/Serraniel/SweetCaptcha/internal/edition.Version=${version}`,
  '-o', join(out, 'sweetcaptcha'), './cmd/sweetcaptcha'], { cwd: root, stdio: 'inherit' });
if (b.status !== 0) throw new Error('go build failed');
const server = spawn(join(out, 'sweetcaptcha'), ['serve', '--config', 'lab/config.yaml'], { cwd: root, stdio: 'ignore' });
const gate = await startGate();

// Fills in and sends the demo form, which is what starts a check that ends at
// a checkbox or a task.
async function send(page) {
  await page.waitForFunction(() => document.querySelector('iframe'));
  await page.fill('input[name="name"]', 'Ada');
  await page.click('#send');
}

async function withPage(opts, fn) {
  const browser = await chromium.launch({ headless: true, executablePath, channel: executablePath ? undefined : 'chromium', args: ['--disable-blink-features=AutomationControlled'] });
  try {
    const major = browser.version().split('.')[0];
    const ctx = await browser.newContext({ userAgent: CHROME_UA(major), viewport: { width: 640, height: 480 }, deviceScaleFactor: 1, ...opts });
    return await fn(await ctx.newPage());
  } finally {
    await browser.close();
  }
}

// demo.gif: the form verifying by itself, in the light and then the dark theme.
async function demoGif() {
  const frames = mkdtempSync(join(tmpdir(), 'sc-media-'));
  let n = 0;
  for (const theme of ['light', 'dark']) {
    await withPage({ colorScheme: theme }, async (page) => {
      await page.goto(`${BASE}/demo/?k=lab_shadow&theme=${theme}`, { waitUntil: 'commit' });
      const form = page.locator('form');
      await form.waitFor();
      for (let i = 0; i < 40; i++) {
        await form.screenshot({ path: join(frames, `${String(n++).padStart(4, '0')}.png`) });
        await page.waitForTimeout(60);
      }
    });
  }
  const r = spawnSync('magick', ['-delay', '8', '-loop', '0', join(frames, '*.png'), '-layers', 'Optimize', join(media, 'demo.gif')], { stdio: 'inherit' });
  rmSync(frames, { recursive: true });
  if (r.status !== 0) throw new Error('magick failed');
}

// checkbox.png: what a visitor with unclear evidence sees.
async function checkbox() {
  await withPage({}, async (page) => {
    await page.goto(`${BASE}/demo/?k=lab_stepup&theme=light`);
    await send(page);
    await widgetFrame(page).locator('button.check').waitFor({ timeout: 20000 });
    await page.waitForTimeout(300);
    await page.locator('form').screenshot({ path: join(media, 'checkbox.png') });
  });
}

// task.png: an interactive task, opened from the checkbox.
async function task() {
  await withPage({ viewport: { width: 640, height: 800 } }, async (page) => {
    await page.goto(`${BASE}/demo/?k=lab_family_gap_rings&theme=light`);
    await send(page);
    const head = () => widgetFrame(page).locator('dialog .modal-head');
    // The task opens by itself after sending, or behind the checkbox.
    for (let i = 0; i < 100 && !(await head().count()); i++) {
      const box = widgetFrame(page).locator('button.check[data-task]');
      if (await box.count()) await box.click().catch(() => undefined);
      await page.waitForTimeout(200);
    }
    await head().waitFor({ timeout: 5000 });
    await page.waitForTimeout(500);
    // The frame covers the window while a task is open, so the dialog's box in
    // the frame is also its box in the page.
    const r = await widgetFrame(page).locator('dialog').boundingBox();
    await page.screenshot({ path: join(media, 'task.png'), clip: r });
  });
}

// gate.png: the page a gate shows before a visitor's first request.
async function gatePage() {
  await withPage({ viewport: { width: 640, height: 520 } }, async (page) => {
    // Holding back the widget's answer keeps the page on screen; a browser
    // that passes would otherwise go straight through to the site.
    await page.route('**/v1/submit', () => undefined);
    await page.goto(`${GATE}/`);
    await page.waitForFunction(() => document.querySelector('iframe'));
    await page.waitForTimeout(1500);
    await page.screenshot({ path: join(media, 'gate.png') });
  });
}

try {
  await waitReady();
  await demoGif();
  await checkbox();
  await task();
  await gatePage();
  console.log(`Media written to docs/media for ${version}.`);
} finally {
  server.kill();
  gate.close();
}
