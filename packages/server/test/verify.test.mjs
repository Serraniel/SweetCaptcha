import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { test } from 'node:test';
import { accept, parseResponse, verify } from '../dist/index.js';

// A stand-in SweetCaptcha server that records requests and answers with handler.
async function fake(handler) {
  const seen = [];
  const srv = createServer((req, res) => {
    let body = '';
    req.on('data', (c) => (body += c));
    req.on('end', () => {
      seen.push({ path: req.url, form: new URLSearchParams(body) });
      handler(req, res);
    });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  return { url: `http://127.0.0.1:${srv.address().port}`, seen, close: () => srv.close() };
}

const json = (body, status = 200) => (_req, res) => {
  res.writeHead(status, { 'content-type': 'application/json' });
  res.end(JSON.stringify(body));
};

const native = {
  success: true, challenge_ts: '2026-12-27T10:00:00Z', hostname: 'shop.example.com', score: 0.83,
  action: 'login', cdata: 'x', mode: 'standard', via: 'silent', reasons: ['env_software_gpu'],
  account: { '10m': 2, '1h': 5 },
};

test('native answer, with every option sent', async () => {
  const s = await fake(json(native));
  try {
    const r = await verify({ url: s.url, secret: 'sec', token: 'tok', remoteIp: '198.51.100.7', siteKey: 'key', account: 'user-1', idempotencyKey: 'i' });
    assert.deepEqual(r, {
      success: true, errorCodes: [], reasons: ['env_software_gpu'], hostname: 'shop.example.com',
      challengeTs: '2026-12-27T10:00:00Z', action: 'login', cdata: 'x', score: 0.83, mode: 'standard',
      via: 'silent', account: { tenMinutes: 2, hour: 5 },
    });
    assert.equal(s.seen[0].path, '/v1/siteverify');
    assert.deepEqual(Object.fromEntries(s.seen[0].form), {
      secret: 'sec', response: 'tok', remoteip: '198.51.100.7', sitekey: 'key', idempotency_key: 'i', account: 'user-1',
    });
  } finally {
    s.close();
  }
});

test('compatibility flavours read the sweetcaptcha object', async () => {
  const ext = { mode: 'standard', via: 'puzzle', score: 0.6, reasons: [] };
  const answers = {
    recaptcha: [{ success: true, score: 0.6, action: 'a', hostname: 'h', sweetcaptcha: ext }, '/recaptcha/api/siteverify'],
    // hCaptcha's own score runs the other way; the helper uses SweetCaptcha's.
    hcaptcha: [{ success: true, score: 0.4, hostname: 'h', sweetcaptcha: ext }, '/siteverify'],
    turnstile: [{ success: true, action: 'a', hostname: 'h', 'error-codes': [], sweetcaptcha: ext }, '/turnstile/v0/siteverify'],
  };
  for (const [flavour, [body, path]] of Object.entries(answers)) {
    const s = await fake(json(body));
    try {
      const r = await verify({ url: s.url, secret: 's', token: 't', flavour });
      assert.equal(s.seen[0].path, path, flavour);
      assert.equal(r.success, true, flavour);
      assert.equal(r.score, 0.6, flavour);
      assert.equal(r.via, 'puzzle', flavour);
    } finally {
      s.close();
    }
  }
});

test('failures are returned, never thrown', async () => {
  const bad = await fake(json({ success: false, 'error-codes': ['timeout-or-duplicate'] }));
  const broken = await fake((_req, res) => res.end('<html>'));
  const down = await fake(json({}, 502));
  const slow = await fake((_req, res) => setTimeout(() => json(native)(_req, res), 500));
  try {
    assert.deepEqual((await verify({ url: bad.url, secret: 's', token: 't' })).errorCodes, ['timeout-or-duplicate']);
    assert.deepEqual((await verify({ url: broken.url, secret: 's', token: 't' })).errorCodes, ['bad-response']);
    assert.deepEqual((await verify({ url: down.url, secret: 's', token: 't' })).errorCodes, ['bad-response']);
    assert.deepEqual((await verify({ url: slow.url, secret: 's', token: 't', timeoutMs: 50 })).errorCodes, ['timeout']);
    assert.deepEqual((await verify({ url: 'http://127.0.0.1:1', secret: 's', token: 't' })).errorCodes, ['network-error']);
    assert.deepEqual((await verify({ url: 'not a url', secret: 's', token: 't' })).errorCodes, ['bad-request']);
    assert.deepEqual((await verify({ url: bad.url, secret: '', token: 't' })).errorCodes, ['missing-input-secret']);
    assert.deepEqual((await verify({ url: bad.url, secret: 's', token: '' })).errorCodes, ['missing-input-response']);
    assert.equal(bad.seen.length, 1, 'no request without secret or token');
  } finally {
    for (const s of [bad, broken, down, slow]) s.close();
  }
});

test('odd answers fail closed', () => {
  const odd = [
    [null, 'native'], ['yes', 'native'], [{}, 'native'], [{ success: 'true' }, 'native'],
    [{ success: true }, 'recaptcha'], [{ success: true, sweetcaptcha: 1 }, 'turnstile'],
  ];
  for (const [body, flavour] of odd) {
    assert.equal(parseResponse(body, flavour).success, false, JSON.stringify(body));
  }
  assert.equal(parseResponse({ success: false }).errorCodes[0], 'unknown-error');
  // Values of the wrong type are dropped, not passed on.
  const r = parseResponse({ success: true, score: '1', via: 7, reasons: [1, 'a'], account: { '10m': 'x' } });
  assert.equal(r.score, undefined);
  assert.equal(r.via, undefined);
  assert.deepEqual(r.reasons, ['a']);
  assert.equal(r.account, undefined);
});

test('accept checks via, action, host, score and account counts', () => {
  const ok = parseResponse(native);
  assert.deepEqual(accept(ok), { ok: true });
  assert.deepEqual(accept({ ...ok, success: false }), { ok: false, reason: 'not-verified' });
  assert.deepEqual(accept({ ...ok, score: 0.3 }), { ok: false, reason: 'score' });
  assert.deepEqual(accept({ ...ok, score: 0.3 }, { minScore: 0.2 }), { ok: true });
  assert.deepEqual(accept(ok, { actions: ['signup'] }), { ok: false, reason: 'action' });
  assert.deepEqual(accept(ok, { actions: ['login'], hostnames: ['other.example'] }), { ok: false, reason: 'hostname' });
  assert.deepEqual(accept(ok, { maxPerAccount10m: 1 }), { ok: false, reason: 'account' });
  assert.deepEqual(accept({ ...ok, via: 'wait' }, { allowVia: ['silent', 'checkbox'] }), { ok: false, reason: 'via' });
  // Agents and test tokens are refused unless allowed; an agent is not scored.
  const agent = { ...ok, via: 'agent', agent: 'helper', score: 0 };
  assert.deepEqual(accept(agent), { ok: false, reason: 'via' });
  assert.deepEqual(accept(agent, { allowVia: ['agent'] }), { ok: true });
  assert.deepEqual(accept({ ...ok, via: 'test' }), { ok: false, reason: 'via' });
  // A strict-mode score says nothing about the visitor.
  assert.deepEqual(accept({ ...ok, mode: 'strict', via: 'pow', score: 0.5 }, { minScore: 0.9 }), { ok: true });
  assert.deepEqual(accept({ ...ok, via: undefined }), { ok: false, reason: 'via' });
});
