import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

// Just enough DOM for the loader: script elements that load or fail on demand.
const scripts = [];
function makeScript() {
  const handlers = {};
  const el = {
    src: '', async: false, nonce: '', removed: false,
    addEventListener: (t, fn) => (handlers[t] = fn),
    remove() { this.removed = true; },
    fire: (t) => handlers[t]?.(),
  };
  return el;
}
globalThis.window = globalThis;
globalThis.document = {
  createElement: (tag) => { assert.equal(tag, 'script'); return makeScript(); },
  head: { appendChild: (el) => scripts.push(el) },
};

const { loadSweetCaptcha } = await import('../dist/index.js');
const api = { render() { return 1; } };

test('injects the script once and resolves with the API', async () => {
  const a = loadSweetCaptcha({ url: 'https://captcha.example.com/some/page', nonce: 'n1' });
  const b = loadSweetCaptcha({ url: 'https://captcha.example.com' });
  assert.equal(a, b);
  assert.equal(scripts.length, 1);
  assert.equal(scripts[0].src, 'https://captcha.example.com/v1/api.js?render=explicit');
  assert.equal(scripts[0].nonce, 'n1');
  assert.equal(scripts[0].async, true);
  window.sweetcaptcha = api;
  scripts[0].fire('load');
  assert.equal(await a, api);
  delete window.sweetcaptcha;
});

test('a failed load rejects, is removed, and is tried again next time', async () => {
  const url = 'https://down.example.com';
  const p = loadSweetCaptcha({ url });
  const el = scripts.at(-1);
  el.fire('error');
  await assert.rejects(p, /failed to load/);
  assert.equal(el.removed, true);
  const again = loadSweetCaptcha({ url });
  assert.notEqual(again, p);
  assert.equal(scripts.at(-1).src, `${url}/v1/api.js?render=explicit`);
  scripts.at(-1).fire('load');
  await assert.rejects(again, /without the API/);
});

test('times out', async () => {
  const p = loadSweetCaptcha({ url: 'https://slow.example.com', timeoutMs: 20 });
  await assert.rejects(p, /timed out/);
  assert.equal(scripts.at(-1).removed, true);
});

test('rejects a bad url and uses an API already on the page', async () => {
  await assert.rejects(loadSweetCaptcha({ url: 'not a url' }), /invalid url/);
  window.sweetcaptcha = api;
  const n = scripts.length;
  assert.equal(await loadSweetCaptcha({ url: 'https://other.example.com' }), api);
  assert.equal(scripts.length, n);
  delete window.sweetcaptcha;
});

// The typed options must stay a subset of what the widget understands.
test('every typed option is one the widget reads', () => {
  const keys = (src, name) => {
    const body = src.match(new RegExp(`interface ${name} \\{([\\s\\S]*?)\\n\\}`))[1];
    return [...body.matchAll(/^\s*'?([\w-]+)'?\??:/gm)].map((m) => m[1]);
  };
  const widget = keys(readFileSync(new URL('../../../web/src/loader/api.ts', import.meta.url), 'utf8'), 'Options');
  const typed = keys(readFileSync(new URL('../src/index.ts', import.meta.url), 'utf8'), 'RenderOptions');
  assert.ok(widget.length > 10 && typed.length > 10);
  for (const k of typed) assert.ok(widget.includes(k), `${k} is not a widget option`);
});
