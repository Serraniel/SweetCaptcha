# @sweetcaptcha/client

Load the SweetCaptcha widget from your SweetCaptcha server, with types. The widget is not bundled: it always comes from your server, so its version matches the server's, and this package adds nothing to what the widget collects.

> Not published yet. Until it is, build it from this repository: `cd packages && npm ci && npm run build`.

```js
import { loadSweetCaptcha } from '@sweetcaptcha/client';

const api = await loadSweetCaptcha({ url: 'https://captcha.example.com', nonce: cspNonce });
const id = api.render('#captcha', {
  sitekey: 'YOUR_SITEKEY',
  action: 'login',
  callback: (token) => { form.elements.token.value = token; },
  'error-callback': (code) => console.warn('captcha error', code),
});
// For execution: 'execute' or size: 'invisible':
const token = await api.execute(id);
```

`loadSweetCaptcha` injects `<url>/v1/api.js?render=explicit` once per server and resolves with `window.sweetcaptcha`. Every call returns the same promise, so components can call it freely. A failed or timed-out load (default 15 seconds) rejects and is tried again on the next call. On the server (no `document`) it rejects.

With a Content Security Policy, allow your SweetCaptcha host in `script-src` and `frame-src`, or pass a `nonce`.

The API: `render(container, options)`, `execute(id?, { action? })`, `reset(id?)`, `getResponse(id?)`, `remove(id?)` and `ready(fn)`. `RenderOptions` types every widget option; see [Operations](../../docs/OPERATIONS.md) for what each does.
