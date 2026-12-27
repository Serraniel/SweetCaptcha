// Runs against a real SweetCaptcha binary when SWEETCAPTCHA_BIN names one; CI
// builds it. Skipped otherwise, so the unit tests need no Go toolchain.
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { accept, verify } from '../dist/index.js';

const bin = process.env.SWEETCAPTCHA_BIN;
const port = 18180 + Math.floor(Math.random() * 500);
const url = `http://127.0.0.1:${port}`;
let proc;

// Test values only.
const config = `server:
  listen: "127.0.0.1:${port}"
store:
  type: memory
secret:
  master_key: "${'7465737420'.repeat(6)}74657374"
sites:
  - name: pkg-test
    sitekey: pkg_test
    secret: pkg-test-secret-value
    mode: standard
    test_mode: pass
    hostnames: [localhost]
`;

async function token(action = 'login') {
  const res = await fetch(`${url}/v1/challenge`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ sitekey: 'pkg_test', hostname: 'localhost', action }),
  });
  const body = await res.json();
  assert.equal(body.status, 'pass', JSON.stringify(body));
  return body.token;
}

before(async () => {
  if (!bin) return;
  const dir = mkdtempSync(join(tmpdir(), 'sc-pkg-'));
  writeFileSync(join(dir, 'config.yaml'), config);
  proc = spawn(bin, ['serve', '--config', join(dir, 'config.yaml')], { stdio: 'ignore' });
  for (let i = 0; i < 100; i++) {
    try {
      if ((await fetch(`${url}/healthz`)).ok) return;
    } catch {
      // not up yet
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error('server did not start');
});

after(() => proc?.kill());

test('verifies a real token in every flavour', { skip: !bin && 'SWEETCAPTCHA_BIN not set' }, async () => {
  for (const flavour of ['native', 'recaptcha', 'hcaptcha', 'turnstile']) {
    const t = await token();
    const r = await verify({ url, secret: 'pkg-test-secret-value', token: t, flavour, account: 'user-1' });
    assert.equal(r.success, true, `${flavour}: ${r.errorCodes}`);
    assert.equal(r.via, 'test', flavour);
    assert.equal(r.score, 0.9, flavour);
    assert.equal(r.hostname, 'localhost', flavour);
    assert.equal(r.mode, 'standard', flavour);
    assert.ok(r.account && r.account.tenMinutes >= 1, flavour);
    // Test tokens are refused by default. The hCaptcha answer has no action.
    assert.deepEqual(accept(r), { ok: false, reason: 'via' });
    assert.equal(accept(r, { allowVia: ['test'], actions: ['login'] }).ok, flavour !== 'hcaptcha', flavour);
    // Like the providers' test keys, a test_mode token can be verified again.
    assert.equal((await verify({ url, secret: 'pkg-test-secret-value', token: t, flavour })).success, true, `${flavour} again`);
  }
  const wrong = await verify({ url, secret: 'not-the-secret', token: await token() });
  assert.equal(wrong.success, false);
});
