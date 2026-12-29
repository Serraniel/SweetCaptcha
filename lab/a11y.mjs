// Accessibility runs: every path a visitor can need, completed by keyboard alone,
// plus reduced motion, forced colours, 200% zoom and an axe-core scan of each
// screen. These are automated checks only. They do not replace tests with
// people who use assistive technology, which the README lists as open.
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { chromium } from 'playwright-core';
import { GATE, startGate } from './gate.mjs';
import { BASE, CHROME_UA, buildAndStart, executablePath, out, results, scenario, waitReady, widgetFrame } from './lib.mjs';

const axeSource = readFileSync(createRequire(import.meta.url).resolve('axe-core/axe.min.js'), 'utf8');
const FAMILIES = ['line-trace', 'gap-rings', 'rotate-match', 'kinetic', 'stack-order'];
const key = (family) => `lab_family_${family.replace(/-/g, '_')}`;

async function withContext(opts, fn) {
  const browser = await chromium.launch({ headless: true, executablePath, channel: executablePath ? undefined : 'chromium', args: ['--disable-blink-features=AutomationControlled'] });
  try {
    const major = browser.version().split('.')[0];
    // bypassCSP lets the test inject axe-core; the pages themselves are unchanged.
    const ctx = await browser.newContext({ userAgent: CHROME_UA(major), bypassCSP: true, ...opts });
    return await fn(await ctx.newPage());
  } finally {
    await browser.close();
  }
}

// Serious and critical axe-core findings in a page or frame.
// A browser whose default font size the user has raised, as Chromium's
// settings allow; zoom is tested separately. Text sized in rem follows it.
async function withLargeFont(px, fn) {
  const dir = mkdtempSync(join(tmpdir(), 'sc-font-'));
  mkdirSync(join(dir, 'Default'));
  writeFileSync(join(dir, 'Default', 'Preferences'), JSON.stringify({ webkit: { webprefs: { default_font_size: px } } }));
  const probe = await chromium.launch({ headless: true, executablePath, channel: executablePath ? undefined : 'chromium' });
  const major = probe.version().split('.')[0];
  await probe.close();
  const ctx = await chromium.launchPersistentContext(dir, { headless: true, executablePath, channel: executablePath ? undefined : 'chromium', bypassCSP: true, userAgent: CHROME_UA(major), args: ['--disable-blink-features=AutomationControlled'] });
  try {
    return await fn(ctx.pages()[0] ?? await ctx.newPage());
  } finally {
    await ctx.close();
    rmSync(dir, { recursive: true, force: true });
  }
}

// WCAG AAA contrast (7:1), for people who ask the system for more contrast.
async function enhancedContrast(target) {
  await target.addScriptTag({ content: axeSource });
  return target.evaluate(async () => {
    const r = await window.axe.run(document, { runOnly: ['color-contrast-enhanced'], resultTypes: ['violations'] });
    return r.violations.flatMap((v) => v.nodes.map((n) => n.target.join(' ')));
  });
}

async function axe(target, include) {
  await target.addScriptTag({ content: axeSource });
  const found = await target.evaluate(async (sel) => {
    const r = await window.axe.run(sel ? document.querySelector(sel) : document, { resultTypes: ['violations'] });
    return r.violations.map((v) => ({ id: v.id, impact: v.impact, nodes: v.nodes.length }));
  }, include ?? null);
  return found.filter((v) => v.impact === 'serious' || v.impact === 'critical').map((v) => `${v.id}×${v.nodes}`);
}

// Describes the focused element, looking into the widget frame when it has focus.
// A page may navigate between key presses, when a held form goes through by
// itself. Then there is no focused element to report yet.
async function focused(page) {
  try {
    return await focusedNow(page);
  } catch (e) {
    if (/context was destroyed|navigat|detached/i.test(String(e))) return 'navigating';
    throw e;
  }
}

async function focusedNow(page) {
  const top = await page.evaluate(() => {
    const a = document.activeElement;
    return a?.tagName === 'IFRAME' ? 'IFRAME' : a ? (a.id || a.tagName) : '';
  });
  if (top !== 'IFRAME') return top;
  return widgetFrame(page).evaluate(() => {
    const a = document.activeElement;
    if (!a) return '';
    if (a.matches('input[type=range]')) return `range:${a.getAttribute('aria-label')}`;
    // Two rows of a task can share labels, so the position tells controls apart.
    const index = [...document.querySelectorAll('dialog button, dialog input, dialog select, dialog a')].indexOf(a);
    return `${a.tagName}.${a.className}#${index}:${(a.getAttribute('aria-label') || a.textContent || '').trim().slice(0, 30)}`;
  });
}

async function tabTo(page, test, max = 150) {
  const seen = new Set();
  for (let i = 0; i < max; i++) {
    await page.keyboard.press('Tab');
    const f = await focused(page);
    if (test(f)) return f;
    seen.add(f.slice(0, 24));
  }
  const frame = await widgetFrame(page)?.locator('#root').innerText().catch(() => '') ?? 'no frame';
  throw new Error(`focus never reached the target at ${new URL(page.url()).pathname}; widget: ${frame.replace(/\s+/g, ' ').slice(0, 80)}; stops: ${[...seen].join(', ').slice(0, 200)}`);
}

// Fills the demo form and sends it with the keyboard only.
async function keyboardForm(page) {
  await page.waitForTimeout(600);
  await tabTo(page, (f) => f === 'name');
  await page.keyboard.type('Keyboard Person', { delay: 110 });
  await tabTo(page, (f) => f === 'send');
  await page.keyboard.press('Enter');
}

async function openTaskByKeyboard(page, family) {
  await page.goto(`${BASE}/demo/?k=${key(family)}`);
  await keyboardForm(page);
  const frame = () => widgetFrame(page);
  await page.waitForFunction(() => document.querySelector('iframe'));
  for (let i = 0; i < 100 && !(await frame()?.locator('dialog .modal-head').count().catch(() => 0)); i++) {
    // The task may first show as a checkbox: tick it with the keyboard.
    if (await frame()?.locator('button.check[data-task]').count().catch(() => 0)) {
      try {
        await tabTo(page, (f) => f.startsWith('BUTTON.check'));
        await page.keyboard.press('Space');
      } catch (e) {
        // The task can open on its own while focus travels to the checkbox,
        // which then no longer exists. That is the state this loop waits for.
        if (!(await frame()?.locator('dialog .modal-head').count().catch(() => 0))) throw e;
      }
    }
    await page.waitForTimeout(200);
  }
  await frame().locator('dialog .modal-head').waitFor({ timeout: 5000 });
  return frame();
}

// Every control of a task must be reachable by Tab and usable by keyboard.
async function keyboardTask(page, family) {
  const frame = await openTaskByKeyboard(page, family);
  const controls = await frame.locator('dialog .choice, dialog .cell, dialog input[type=range], dialog .primary').count();
  const seen = new Set();
  for (let i = 0; i < controls + 12; i++) {
    await page.keyboard.press('Tab');
    seen.add(await focused(page));
  }
  const reached = [...seen].filter((f) => /choice|cell|primary|range:/.test(f)).length;
  if (reached < controls) return { result: 'unreachable', reasons: [`${reached} of ${controls} controls reached by Tab`] };
  // Operate the first control by keyboard and check that it reports its state.
  const first = frame.locator('dialog .choice, dialog .cell, dialog input[type=range]').first();
  await first.focus();
  if (await first.evaluate((e) => e.matches('input[type=range]'))) {
    await page.keyboard.press('ArrowRight');
    if ((await first.inputValue()) === '0') return { result: 'slider-not-operable', reasons: [] };
    // It announces an angle, and End is one step back from the start.
    const said = await first.getAttribute('aria-valuetext');
    if (!said || said.trim() === (await first.inputValue())) return { result: 'slider-no-angle', reasons: [String(said)] };
    await page.keyboard.press('End');
    if ((await first.inputValue()) !== '357') return { result: 'slider-end', reasons: [await first.inputValue()] };
  } else {
    await page.keyboard.press('Space');
    if ((await first.getAttribute('aria-pressed')) !== 'true') return { result: 'choice-not-operable', reasons: [] };
  }
  const violations = await axe(frame);
  return violations.length ? { result: 'axe', reasons: violations } : { result: 'keyboard-ok', reasons: [] };
}

async function run() {
  for (const family of FAMILIES) {
    await scenario(`Keyboard only: ${family} task, all controls reachable and operable, no serious axe findings`, 'Accessibility', 'keyboard-ok',
      () => withContext({}, (page) => keyboardTask(page, family)));
  }
  // Right to left: the same task checks with the widget in Arabic, plus the
  // direction and no horizontal overflow, which mirrored layouts often break.
  for (const family of FAMILIES) {
    await scenario(`Right to left (ar): ${family} task, keyboard and axe as above, no overflow`, 'Accessibility', 'keyboard-ok',
      () => withContext({ locale: 'ar' }, async (page) => {
        const res = await keyboardTask(page, family);
        if (res.result !== 'keyboard-ok') return res;
        const frame = widgetFrame(page);
        const { lang, dir, overflow } = await frame.evaluate(() => ({
          lang: document.documentElement.lang,
          dir: document.documentElement.dir,
          overflow: document.documentElement.scrollWidth > document.documentElement.clientWidth + 1,
        }));
        if (lang !== 'ar' || dir !== 'rtl') return { result: 'not-rtl', reasons: [`lang=${lang}`, `dir=${dir}`] };
        return overflow ? { result: 'horizontal-scroll', reasons: [] } : res;
      }));
  }
  await scenario('Keyboard only: the wait path from a task to a verified form', 'Accessibility', 'pass', () => withContext({}, async (page) => {
    await openTaskByKeyboard(page, 'line-trace');
    await tabTo(page, (f) => /can't do this task/i.test(f));
    await page.keyboard.press('Enter');
    // The form was sent while the task was open, so it goes through by itself
    // once the wait is done.
    await page.waitForURL('**/demo/verify', { timeout: 60000 });
    const data = JSON.parse(await page.locator('#result').textContent());
    return { result: data.success ? 'pass' : 'rejected', via: data.via, reasons: data.reasons ?? [] };
  }));
  await scenario('Keyboard only: the checkbox step', 'Accessibility', 'pass', () => withContext({}, async (page) => {
    await page.goto(`${BASE}/demo/?k=lab_stepup`);
    await keyboardForm(page);
    await widgetFrame(page).locator('button.check').waitFor({ timeout: 20000 });
    // The form was sent before the checkbox appeared, so it may go through by
    // itself once verification completes; stop tabbing if it has.
    const reached = await tabTo(page, (f) => f.startsWith('BUTTON.check') || page.url().includes('/demo/verify'));
    if (reached.startsWith('BUTTON.check')) await page.keyboard.press('Space');
    await page.waitForFunction(() => location.pathname.includes('/demo/verify') || document.querySelector('input[name="sc-response"]')?.value, null, { timeout: 60000 });
    // The held submission usually goes through by itself now; send the form by
    // keyboard only if it has not after a moment.
    await page.waitForURL('**/demo/verify', { timeout: 3000 }).catch(() => undefined);
    if (!page.url().includes('/demo/verify')) {
      const f = await tabTo(page, (x) => x === 'send' || page.url().includes('/demo/verify'));
      if (f === 'send') await page.keyboard.press('Enter');
    }
    await page.waitForURL('**/demo/verify', { timeout: 10000 });
    const data = JSON.parse(await page.locator('#result').textContent());
    return { result: data.success ? 'pass' : 'rejected', via: data.via, reasons: data.reasons ?? [] };
  }));
  // When a token expires, the widget resets. If the checkbox comes back, it
  // says why, and a live region announces it once.
  await scenario('Expired token: the checkbox comes back and says why', 'Accessibility', 'explained', () => withContext({}, async (page) => {
    await page.goto(`${BASE}/demo/?k=lab_expiry`);
    const frame = widgetFrame(page);
    await frame.locator('button.check').click({ timeout: 20000 });
    await page.waitForFunction(() => document.querySelector('input[name="sc-response"]')?.value, null, { timeout: 30000 });
    await page.waitForFunction(() => !document.querySelector('input[name="sc-response"]')?.value, null, { timeout: 40000 });
    await frame.locator('button.check').waitFor({ timeout: 20000 });
    await page.waitForTimeout(300);
    const shown = (await frame.locator('button.check .status').textContent()).trim();
    const told = (await frame.locator('.sr-live').textContent()).trim();
    if (!/expired/i.test(shown) || shown !== told) return { result: 'unexplained', reasons: [shown, told] };
    const violations = await axe(frame);
    return violations.length ? { result: 'axe', reasons: violations } : { result: 'explained', reasons: [] };
  }));
  // Shortly before a task expires, it offers more time, and keeps the task.
  await scenario('Task time limit: warned before it expires, and more time keeps the task', 'Accessibility', 'extended', () => withContext({}, async (page) => {
    // The fake clock runs at normal speed until it is moved forward.
    await page.clock.install();
    const frame = await openTaskByKeyboard(page, 'gap-rings');
    const before = await frame.locator('dialog .stage img').getAttribute('src');
    await page.clock.fastForward('03:40');
    const note = frame.locator('.time-note');
    await note.waitFor({ timeout: 5000 });
    if ((await note.locator('[role=alert]').count()) !== 1) return { result: 'not-announced', reasons: [] };
    const violations = await axe(frame);
    if (violations.length) return { result: 'axe', reasons: violations };
    const extended = page.waitForResponse((r) => r.url().includes('/v1/extend'));
    await note.locator('button').focus();
    await page.keyboard.press('Enter');
    if ((await (await extended).json()).status !== 'ok') return { result: 'extend-refused', reasons: [] };
    await note.waitFor({ state: 'detached', timeout: 5000 });
    const after = await frame.locator('dialog .stage img').getAttribute('src');
    return { result: before === after ? 'extended' : 'task-replaced', reasons: [] };
  }));
  // Screen readers announce the frame by its title, so it follows the widget's
  // language.
  for (const [locale, title] of [['en-US', 'Verification'], ['de-DE', 'Verifizierung'], ['ar', 'التحقق']]) {
    await scenario(`Widget frame title in the widget's language (${locale})`, 'Accessibility', 'titled', () => withContext({ locale }, async (page) => {
      await page.goto(`${BASE}/demo/?k=lab_standard`);
      await page.waitForFunction((want) => document.querySelector('iframe')?.title === want, title, { timeout: 15000 }).catch(() => undefined);
      const got = await page.locator('iframe').first().getAttribute('title');
      return got === title ? { result: 'titled', reasons: [] } : { result: 'wrong-title', reasons: [String(got)] };
    }));
  }
  await scenario('Reduced motion: the moving task starts still and plays on request', 'Accessibility', 'still-then-plays', () => withContext({ reducedMotion: 'reduce' }, async (page) => {
    const frame = await openTaskByKeyboard(page, 'kinetic');
    const film = frame.locator('.film');
    const before = await film.evaluate((e) => getComputedStyle(e).animationPlayState);
    await frame.locator('#motion-toggle').focus();
    await page.keyboard.press('Space');
    const after = await film.evaluate((e) => getComputedStyle(e).animationPlayState);
    return { result: before === 'paused' && after === 'running' ? 'still-then-plays' : `${before}-${after}`, reasons: [] };
  }));
  await scenario('Forced colours: checkbox and task stay visible, no serious axe findings', 'Accessibility', 'visible', () => withContext({ forcedColors: 'active' }, async (page) => {
    await page.goto(`${BASE}/demo/?k=lab_stepup`);
    await keyboardForm(page);
    const frame = widgetFrame(page);
    await frame.locator('button.check').waitFor({ timeout: 20000 });
    const box = await frame.locator('button.check .box').evaluate((e) => {
      const s = getComputedStyle(e);
      return { w: e.getBoundingClientRect().width, border: s.borderStyle !== 'none' && parseFloat(s.borderWidth) > 0 };
    });
    if (!box.w || !box.border) return { result: 'checkbox-invisible', reasons: [JSON.stringify(box)] };
    const violations = [...await axe(frame), ...await axe(page, '.sweetcaptcha')];
    return violations.length ? { result: 'axe', reasons: violations } : { result: 'visible', reasons: [] };
  }));
  await scenario('200% zoom: a task fits the window and every control can be reached', 'Accessibility', 'fits', () => withContext({ viewport: { width: 640, height: 400 } }, async (page) => {
    const frame = await openTaskByKeyboard(page, 'gap-rings');
    const box = await page.locator('iframe').boundingBox();
    if (box.x < 0 || box.y < 0 || box.x + box.width > 640 || box.y + box.height > 400) return { result: 'outside-window', reasons: [JSON.stringify(box)] };
    if (await frame.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth + 1)) return { result: 'horizontal-scroll', reasons: [] };
    await tabTo(page, (f) => f.startsWith('BUTTON.primary'));
    const inView = await frame.locator('dialog .primary').evaluate((e) => {
      const r = e.getBoundingClientRect();
      return r.top >= 0 && r.bottom <= innerHeight;
    });
    return { result: inView ? 'fits' : 'submit-out-of-view', reasons: [] };
  }));
  // Forced colours replace backgrounds and border colours with system colours,
  // so a selected choice or cell must still look different from the others.
  for (const family of FAMILIES) {
    await scenario(`Forced colours: ${family} task shows which answers are selected`, 'Accessibility', 'distinct', () => withContext({ forcedColors: 'active' }, async (page) => {
      const frame = await openTaskByKeyboard(page, family);
      const controls = frame.locator('dialog .choice, dialog .cell');
      if ((await controls.count()) < 2) return { result: 'distinct', reasons: ['no selectable answers'] };
      await controls.first().focus();
      await page.keyboard.press('Space');
      if ((await controls.first().getAttribute('aria-pressed')) !== 'true') return { result: 'not-pressed', reasons: [] };
      const look = (loc) => loc.evaluate((e) => {
        const s = getComputedStyle(e);
        return [s.backgroundColor, s.color, s.borderTopColor, s.borderTopStyle, s.borderTopWidth, s.outlineStyle, s.outlineColor].join(' ');
      });
      // Compare with focus moved away, so the focus ring does not count.
      await frame.locator('dialog .modal-head').click({ position: { x: 2, y: 2 } }).catch(() => {});
      const on = await look(controls.first());
      const off = await look(controls.nth(1));
      return on === off ? { result: 'selection-invisible', reasons: [on] } : { result: 'distinct', reasons: [] };
    }));
  }
  // Target size (WCAG 2.5.8): controls are at least 24 by 24 CSS pixels.
  // Links inside running text are exempt.
  const smallTargets = (target, scope) => target.evaluate((scope) => [...document.querySelectorAll(`${scope} button, ${scope} input:not([type=hidden]), ${scope} select, ${scope} a`)]
    .filter((e) => {
      if (e.closest('[aria-hidden=true]')) return false;
      // A visually hidden input is operated through its visible label.
      const label = e.labels?.[0];
      const r = (label && getComputedStyle(e).opacity === '0' ? label : e).getBoundingClientRect();
      if (!r.width || !r.height) return false;
      if (e.tagName === 'A' && getComputedStyle(e).display === 'inline' && e.parentElement?.textContent.trim() !== e.textContent.trim()) return false;
      return r.width < 24 - 0.5 || r.height < 24 - 0.5;
    })
    .map((e) => `${e.tagName}.${e.className}:${Math.round(e.getBoundingClientRect().width)}x${Math.round(e.getBoundingClientRect().height)}:${(e.getAttribute('aria-label') || e.textContent).trim().slice(0, 20)}`), scope);
  for (const family of FAMILIES) {
    await scenario(`Target size: ${family} task controls are at least 24 px`, 'Accessibility', 'large-enough', () => withContext({}, async (page) => {
      const frame = await openTaskByKeyboard(page, family);
      const small = await smallTargets(frame, 'dialog');
      return small.length ? { result: 'small-targets', reasons: small } : { result: 'large-enough', reasons: [] };
    }));
  }
  // Text spacing (WCAG 1.4.12): with the spacing a user may set, nothing is
  // cut off, including in the widget's fixed-height resting frame.
  const SPACING = '* { line-height: 1.5 !important; letter-spacing: .12em !important; word-spacing: .16em !important; } p { margin-bottom: 2em !important; }';
  const clipped = (target) => target.evaluate(() => {
    const out = [];
    if (document.documentElement.scrollHeight > innerHeight + 1 && getComputedStyle(document.documentElement).overflowY === 'hidden') out.push('document');
    for (const e of document.querySelectorAll('body *')) {
      const s = getComputedStyle(e);
      // Content hidden from everyone on purpose, such as the bot trap link.
      if (!/hidden|clip/.test(s.overflowX + s.overflowY) || !e.textContent.trim() || e.closest('[aria-hidden=true]')) continue;
      if (e.scrollWidth > e.clientWidth + 1 || e.scrollHeight > e.clientHeight + 1) out.push(`${e.tagName}.${e.className}`);
    }
    return out;
  });
  await scenario('Checkbox widget: controls are at least 24 px, and all text shows with text spacing', 'Accessibility', 'fits', () => withContext({}, async (page) => {
    await page.goto(`${BASE}/demo/?k=${key('line-trace')}`);
    await page.waitForFunction(() => document.querySelector('iframe'));
    const frame = widgetFrame(page);
    await frame.locator('button.check, .brand').first().waitFor({ timeout: 15000 });
    const small = await smallTargets(frame, 'body');
    if (small.length) return { result: 'small-targets', reasons: small };
    await frame.addStyleTag({ content: SPACING });
    await page.waitForTimeout(300);
    const height = (await page.locator('iframe').boundingBox()).height;
    const content = await frame.evaluate(() => document.documentElement.scrollHeight);
    const cut = await clipped(frame);
    if (content > height + 1) cut.push(`frame content ${content}px in a ${Math.round(height)}px frame`);
    return cut.length ? { result: 'clipped', reasons: cut } : { result: 'fits', reasons: [] };
  }));
  await scenario('Larger default font (24 px): widget and help text grow, and the widget still fits', 'Accessibility', 'fits', () => withLargeFont(24, async (page) => {
    await page.goto(`${BASE}/demo/?k=${key('line-trace')}`);
    await page.waitForFunction(() => document.querySelector('iframe'));
    const frame = widgetFrame(page);
    await frame.locator('button.check, .brand').first().waitFor({ timeout: 15000 });
    await page.waitForTimeout(300);
    const reasons = [];
    const size = await frame.evaluate(() => parseFloat(getComputedStyle(document.body).fontSize));
    if (size < 20) reasons.push(`widget text ${size}px`);
    const height = (await page.locator('iframe').boundingBox()).height;
    const content = await frame.evaluate(() => document.documentElement.scrollHeight);
    reasons.push(...await clipped(frame));
    if (content > height + 1) reasons.push(`frame content ${content}px in a ${Math.round(height)}px frame`);
    await page.goto(`${BASE}/v1/help?k=lab_standard&l=en`);
    const help = await page.evaluate(() => parseFloat(getComputedStyle(document.body).fontSize));
    if (help < 22) reasons.push(`help text ${help}px`);
    return reasons.length ? { result: 'not-scaled-or-clipped', reasons } : { result: 'fits', reasons: [] };
  }));
  // A network over the hard limit is told to wait, and the longer message must
  // still fit the widget, with text spacing too.
  const LANGS = ['en', 'de', 'fr', 'es', 'pt', 'it', 'nl', 'pl', 'cs', 'sv', 'ru', 'uk', 'tr', 'ar', 'hi', 'id', 'vi', 'zh-CN', 'zh-TW', 'ja', 'ko'];
  // Plus the plain failure in Ukrainian, whose texts are among the longest.
  const errorCases = [...LANGS.map((l) => [l, 'rate-limited']), ['uk', 'challenge-failed']];
  for (const [locale, code] of errorCases) await scenario(`Error ${code} (${locale}): the widget says what happened, and the text fits`, 'Accessibility', 'fits', () => withContext({ locale }, async (page) => {
    await page.route('**/v1/challenge', (r) => r.fulfill({ status: code === 'rate-limited' ? 429 : 503, contentType: 'application/json', body: JSON.stringify({ error: code }) }));
    await page.goto(`${BASE}/demo/?k=lab_standard`);
    await page.waitForFunction(() => document.querySelector('iframe'));
    const frame = widgetFrame(page);
    await frame.locator('.badge [role=status]').waitFor({ timeout: 15000 });
    const text = await frame.locator('.badge [role=status]').textContent();
    const failed = await frame.evaluate(() => document.documentElement.lang);
    if (text.length < 8) return { result: 'wrong-message', reasons: [text, failed] };
    await frame.addStyleTag({ content: SPACING });
    await page.waitForTimeout(300);
    const height = (await page.locator('iframe').boundingBox()).height;
    const content = await frame.evaluate(() => document.documentElement.scrollHeight);
    const cut = await clipped(frame);
    if (content > height + 1) cut.push(`frame content ${content}px in a ${Math.round(height)}px frame`);
    return cut.length ? { result: 'clipped', reasons: cut } : { result: 'fits', reasons: [] };
  }));
  for (const family of FAMILIES) {
    await scenario(`Text spacing: ${family} task shows all its text`, 'Accessibility', 'fits', () => withContext({}, async (page) => {
      const frame = await openTaskByKeyboard(page, family);
      await frame.addStyleTag({ content: SPACING });
      await page.waitForTimeout(300);
      const cut = await clipped(frame);
      return cut.length ? { result: 'clipped', reasons: cut } : { result: 'fits', reasons: [] };
    }));
  }
  // Dark mode: the same task checks with the system in dark mode, so axe also
  // checks the dark colours for contrast.
  for (const family of FAMILIES) {
    await scenario(`Dark mode: ${family} task, keyboard and axe as above`, 'Accessibility', 'keyboard-ok',
      () => withContext({ colorScheme: 'dark' }, (page) => keyboardTask(page, family)));
  }
  // Reflow (WCAG 1.4.10): at 320 CSS pixels wide, the width of 400% zoom on a
  // 1280-pixel screen, nothing may need scrolling sideways.
  const sideways = (target) => target.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth + 1);
  for (const family of FAMILIES) {
    await scenario(`Reflow at 320 px: ${family} task fits the width`, 'Accessibility', 'reflows', () => withContext({ viewport: { width: 320, height: 480 } }, async (page) => {
      const frame = await openTaskByKeyboard(page, family);
      const box = await page.locator('iframe').boundingBox();
      if (box.x < 0 || box.x + box.width > 320 + 1) return { result: 'outside-width', reasons: [JSON.stringify(box)] };
      if (await sideways(page)) return { result: 'page-scrolls-sideways', reasons: [] };
      if (await sideways(frame)) return { result: 'frame-scrolls-sideways', reasons: [] };
      return { result: 'reflows', reasons: [] };
    }));
  }
  // Every control reached by Tab shows where focus is (WCAG 2.4.7): an outline
  // or a box shadow while it has keyboard focus.
  const focusRing = async (target, page, steps) => {
    const missing = [];
    for (let i = 0; i < steps; i++) {
      await page.keyboard.press('Tab');
      const f = await target.evaluate(() => {
        const e = document.activeElement;
        if (!e || e === document.body || e.tagName === 'IFRAME') return null;
        const s = getComputedStyle(e);
        const ring = (s.outlineStyle !== 'none' && parseFloat(s.outlineWidth) > 0) || s.boxShadow !== 'none';
        return ring ? null : `${e.tagName}${e.id ? '#' + e.id : ''}.${e.className}`;
      });
      if (f) missing.push(f);
    }
    return [...new Set(missing)];
  };
  // The gate's page, with the widget held back so the page stays as a visitor
  // first sees it. The widget's own screens are scanned above.
  const gate = await startGate();
  try {
    await scenario('Focus is visible on the gate, help and admin pages', 'Accessibility', 'visible', () => withContext({}, async (page) => {
      const missing = [];
      await page.route('**/v1/submit', () => undefined);
      await page.goto(`${GATE}/`);
      await page.waitForFunction(() => document.querySelector('iframe'));
      missing.push(...(await focusRing(page, page, 6)).map((m) => `gate ${m}`));
      await page.goto(`${BASE}/v1/help?k=lab_standard&l=en`);
      missing.push(...(await focusRing(page, page, 6)).map((m) => `help ${m}`));
      await page.goto(`${BASE}/admin/`);
      missing.push(...(await focusRing(page, page, 4)).map((m) => `admin ${m}`));
      return missing.length ? { result: 'invisible-focus', reasons: missing } : { result: 'visible', reasons: [] };
    }));
    for (const hl of ['en', 'de', 'ar']) {
      await scenario(`Gate page (${hl}): no serious axe findings, language menu usable by keyboard`, 'Accessibility', 'clean', () => withContext({}, async (page) => {
        await page.route('**/v1/api.js*', (route) => route.abort());
        await page.goto(`${GATE}/.sweetcaptcha/gate?r=/docs&hl=${hl}`);
        const violations = await axe(page);
        if (violations.length) return { result: 'axe', reasons: violations };
        await tabTo(page, (f) => f === 'hl');
        await page.keyboard.press('Tab');
        await page.keyboard.press('Enter');
        await page.waitForLoadState();
        return { result: new URL(page.url()).searchParams.get('r') === '/docs' ? 'clean' : 'return-path-lost', reasons: [] };
      }));
    }
    // The page's other states: a failed check, and a check shown again after
    // pass_per_minute. Each adds a message that must be announced.
    for (const hl of ['en', 'ar']) {
      await scenario(`Gate page (${hl}), failed check: no serious axe findings, error announced`, 'Accessibility', 'clean', () => withContext({}, async (page) => {
        await page.route('**/v1/api.js*', (route) => route.abort());
        await page.goto(`${GATE}/.sweetcaptcha/gate?r=/docs&hl=${hl}`);
        // Submitting without a token is what a failed or expired check looks like.
        await Promise.all([page.waitForNavigation(), page.evaluate(() => document.getElementById('gate').submit())]);
        if ((await page.locator('html').getAttribute('lang')) !== hl) return { result: 'wrong-language', reasons: [] };
        const alert = await page.locator('[role=alert]').count();
        if (!alert) return { result: 'no-alert', reasons: [] };
        const violations = await axe(page);
        return violations.length ? { result: 'axe', reasons: violations } : { result: 'clean', reasons: [] };
      }));
      await scenario(`Gate page (${hl}), checked again after pass_per_minute: no serious axe findings, reason announced`, 'Accessibility', 'clean', () => withContext({}, async (page) => {
        await page.goto(`${GATE}/start`);
        await page.waitForURL(`${GATE}/start`, { timeout: 45000 });
        await page.evaluate(async () => {
          for (let i = 0; i < 25; i++) await fetch(`/r/${i}`, { redirect: 'manual' });
        });
        // Hold the widget back so the page stays as the visitor sees it.
        await page.route('**/v1/api.js*', (route) => route.abort());
        const after = await fetch(`${GATE}/after`, { redirect: 'manual', headers: { accept: 'text/html', cookie: (await page.context().cookies()).map((c) => `${c.name}=${c.value}`).join('; '), 'user-agent': await page.evaluate(() => navigator.userAgent) } });
        if (after.status !== 302) return { result: 'not-rechecked', reasons: [String(after.status)] };
        // The page reads the pass itself, so it can be opened in any language.
        await page.goto(`${GATE}/.sweetcaptcha/gate?r=/after&hl=${hl}`);
        if ((await page.locator('html').getAttribute('lang')) !== hl) return { result: 'wrong-language', reasons: [] };
        if (!(await page.locator('[role=status]').count())) return { result: 'no-status', reasons: [] };
        const violations = await axe(page);
        return violations.length ? { result: 'axe', reasons: violations } : { result: 'clean', reasons: [] };
      }));
    }
    await scenario('Target size: gate page controls are at least 24 px', 'Accessibility', 'large-enough', () => withContext({}, async (page) => {
      await page.route('**/v1/api.js*', (route) => route.abort());
      await page.goto(`${GATE}/.sweetcaptcha/gate?r=/docs&hl=en`);
      const small = await smallTargets(page, 'body');
      return small.length ? { result: 'small-targets', reasons: small } : { result: 'large-enough', reasons: [] };
    }));
    await scenario('Gate page in dark mode: no serious axe findings', 'Accessibility', 'clean', () => withContext({ colorScheme: 'dark' }, async (page) => {
      await page.route('**/v1/api.js*', (route) => route.abort());
      await page.goto(`${GATE}/.sweetcaptcha/gate?r=/docs&hl=en`);
      const violations = await axe(page);
      return violations.length ? { result: 'axe', reasons: violations } : { result: 'clean', reasons: [] };
    }));
    await scenario('Gate page in forced colours: controls keep visible edges, no serious axe findings', 'Accessibility', 'visible', () => withContext({ forcedColors: 'active' }, async (page) => {
      await page.route('**/v1/api.js*', (route) => route.abort());
      await page.goto(`${GATE}/.sweetcaptcha/gate?r=/docs&hl=en`);
      // Buttons drawn only by a background colour vanish in forced colours,
      // so each control needs a border or outline of its own.
      const invisible = await page.evaluate(() => [...document.querySelectorAll('button, select')].filter((e) => {
        const s = getComputedStyle(e);
        return !(parseFloat(s.borderTopWidth) > 0 && s.borderTopStyle !== 'none') && !(parseFloat(s.outlineWidth) > 0 && s.outlineStyle !== 'none');
      }).map((e) => e.tagName + ':' + e.textContent.trim().slice(0, 20)));
      if (invisible.length) return { result: 'edgeless-controls', reasons: invisible };
      const violations = await axe(page);
      return violations.length ? { result: 'axe', reasons: violations } : { result: 'visible', reasons: [] };
    }));
    for (const hl of ['en', 'ar']) {
      await scenario(`Reflow at 320 px: gate page (${hl}) fits the width`, 'Accessibility', 'reflows', () => withContext({ viewport: { width: 320, height: 480 } }, async (page) => {
        await page.route('**/v1/api.js*', (route) => route.abort());
        await page.goto(`${GATE}/.sweetcaptcha/gate?r=/docs&hl=${hl}`);
        return (await sideways(page)) ? { result: 'page-scrolls-sideways', reasons: [] } : { result: 'reflows', reasons: [] };
      }));
    }
  } finally {
    gate.close();
  }
  for (const hl of ['en', 'ar']) {
    await scenario(`Reflow at 320 px: help page (${hl}) fits the width`, 'Accessibility', 'reflows', () => withContext({ viewport: { width: 320, height: 480 } }, async (page) => {
      await page.goto(`${BASE}/v1/help?k=lab_standard&l=${hl}`);
      return (await sideways(page)) ? { result: 'page-scrolls-sideways', reasons: [] } : { result: 'reflows', reasons: [] };
    }));
  }
  // The admin page, after loading stats with the lab's admin token, by
  // keyboard only: token field, period menu, then Load.
  for (const scheme of ['light', 'dark']) {
    await scenario(`Admin page (${scheme}): usable by keyboard, no serious axe findings`, 'Accessibility', 'clean', () => withContext({ colorScheme: scheme }, async (page) => {
      const errors = [];
      page.on('pageerror', (e) => errors.push(String(e).slice(0, 200)));
      await page.goto(`${BASE}/admin/`);
      await page.keyboard.press('Tab');
      if ((await page.evaluate(() => document.activeElement?.id)) !== 't') return { result: 'token-not-first', reasons: [] };
      await page.keyboard.type('lab-admin-token');
      const stats = page.waitForResponse((r) => r.url().includes('/admin/api/stats'), { timeout: 10000 });
      await page.keyboard.press('Enter');
      const status = (await stats).status();
      if (status !== 200) return { result: 'stats-failed', reasons: [String(status)] };
      if (!(await page.locator('#o .card').first().waitFor({ timeout: 5000 }).then(() => true, () => false))) {
        return { result: 'not-rendered', reasons: [...errors, `e=${await page.locator('#e').textContent()}`] };
      }
      const violations = await axe(page);
      return violations.length ? { result: 'axe', reasons: violations } : { result: 'clean', reasons: [] };
    }));
  }
  await scenario('Admin page in forced colours: controls keep visible edges', 'Accessibility', 'visible', () => withContext({ forcedColors: 'active' }, async (page) => {
    await page.goto(`${BASE}/admin/`);
    const invisible = await page.evaluate(() => [...document.querySelectorAll('button, select, input')].filter((e) => {
      const s = getComputedStyle(e);
      return !(parseFloat(s.borderTopWidth) > 0 && s.borderTopStyle !== 'none') && !(parseFloat(s.outlineWidth) > 0 && s.outlineStyle !== 'none');
    }).map((e) => e.tagName + ':' + (e.id || e.textContent.trim().slice(0, 20))));
    return invisible.length ? { result: 'edgeless-controls', reasons: invisible } : { result: 'visible', reasons: [] };
  }));
  await scenario('Focus is visible in a task', 'Accessibility', 'visible', () => withContext({}, async (page) => {
    const frame = await openTaskByKeyboard(page, 'line-trace');
    const missing = await focusRing(frame, page, 20);
    return missing.length ? { result: 'invisible-focus', reasons: missing } : { result: 'visible', reasons: [] };
  }));
  // prefers-contrast: more raises muted text, edges and the accent to 7:1.
  for (const scheme of ['light', 'dark']) {
    await scenario(`More contrast (${scheme}): widget, task, help, gate and admin text reach 7:1`, 'Accessibility', 'aaa', () => withContext({ colorScheme: scheme, contrast: 'more' }, async (page) => {
      const low = [];
      await page.goto(`${BASE}/demo/?k=lab_standard`);
      await page.waitForFunction(() => document.querySelector('iframe'));
      await widgetFrame(page)?.locator('button.check').waitFor({ timeout: 10000 });
      low.push(...(await enhancedContrast(widgetFrame(page))).map((t) => `checkbox ${t}`));
      const task = await openTaskByKeyboard(page, 'line-trace');
      low.push(...(await enhancedContrast(task)).map((t) => `task ${t}`));
      await page.goto(`${BASE}/v1/help?k=lab_standard&l=en`);
      low.push(...(await enhancedContrast(page)).map((t) => `help ${t}`));
      const gate = await startGate();
      try {
        await page.route('**/v1/api.js*', (route) => route.abort());
        await page.goto(`${GATE}/.sweetcaptcha/gate?r=/docs&hl=en`);
        low.push(...(await enhancedContrast(page)).map((t) => `gate ${t}`));
        await page.unroute('**/v1/api.js*');
      } finally {
        gate.close();
      }
      await page.goto(`${BASE}/admin/`);
      await page.fill('#t', 'lab-admin-token');
      await page.keyboard.press('Enter');
      await page.locator('#o .card').first().waitFor({ timeout: 5000 });
      low.push(...(await enhancedContrast(page)).map((t) => `admin ${t}`));
      return low.length ? { result: 'below-7:1', reasons: low } : { result: 'aaa', reasons: [] };
    }));
  }
  await scenario('Help page in forced colours: controls keep visible edges, no serious axe findings', 'Accessibility', 'visible', () => withContext({ forcedColors: 'active' }, async (page) => {
    await page.goto(`${BASE}/v1/help?k=lab_standard&l=en`);
    const invisible = await page.evaluate(() => [...document.querySelectorAll('button, select, a')].filter((e) => {
      const s = getComputedStyle(e);
      if (e.tagName === 'A') return s.textDecorationLine === 'none' && !(parseFloat(s.borderBottomWidth) > 0);
      return !(parseFloat(s.borderTopWidth) > 0 && s.borderTopStyle !== 'none') && !(parseFloat(s.outlineWidth) > 0 && s.outlineStyle !== 'none');
    }).map((e) => e.tagName + ':' + e.textContent.trim().slice(0, 20)));
    if (invisible.length) return { result: 'edgeless-controls', reasons: invisible };
    const violations = await axe(page);
    return violations.length ? { result: 'axe', reasons: violations } : { result: 'visible', reasons: [] };
  }));
  await scenario('Help page in dark mode: no serious axe findings', 'Accessibility', 'clean', () => withContext({ colorScheme: 'dark' }, async (page) => {
    await page.goto(`${BASE}/v1/help?k=lab_standard&l=en`);
    const violations = await axe(page);
    return violations.length ? { result: 'axe', reasons: violations } : { result: 'clean', reasons: [] };
  }));
  for (const hl of ['en', 'de', 'ar']) {
    await scenario(`Help page (${hl}): no serious axe findings`, 'Accessibility', 'clean', () => withContext({}, async (page) => {
      await page.goto(`${BASE}/v1/help?k=lab_standard&l=${hl}`);
      const html = page.locator('html');
      if ((await html.getAttribute('lang')) !== hl || ((await html.getAttribute('dir')) === 'rtl') !== (hl === 'ar')) return { result: 'wrong-language', reasons: [] };
      const violations = await axe(page);
      return violations.length ? { result: 'axe', reasons: violations } : { result: 'clean', reasons: [] };
    }));
  }
}

const proc = buildAndStart();
try {
  await waitReady();
  await run();
} finally {
  proc.kill();
}
const lines = ['# Accessibility runs', '', '| Scenario | Outcome | Expected | Notes |', '|---|---|---|---|'];
for (const r of results) lines.push(`| ${r.name} | ${r.result} | ${r.expected} | ${[...(r.reasons ?? []), r.error ?? ''].filter(Boolean).join(' ')} |`);
writeFileSync(join(out, 'a11y.md'), lines.join('\n') + '\n');
const failed = results.filter((r) => !r.ok);
console.log(failed.length ? `\n${failed.length} accessibility run(s) failed.` : '\nAccessibility runs passed.');
process.exit(failed.length ? 1 : 0);
