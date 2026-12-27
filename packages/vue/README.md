# @sweetcaptcha/vue

The SweetCaptcha widget as a Vue 3 component (Vue 3.3 or later). It loads the widget script from your SweetCaptcha server through [@sweetcaptcha/client](../client/README.md).

> Not published yet. Until it is, build it from this repository: `cd packages && npm ci && npm run build`.

```vue
<script setup>
import { ref } from 'vue';
import { SweetCaptcha } from '@sweetcaptcha/vue';
const token = ref('');
</script>

<template>
  <form method="post" action="/login">
    <SweetCaptcha url="https://captcha.example.com" sitekey="YOUR_SITEKEY" action="login" @verify="token = $event" />
    <button :disabled="!token">Sign in</button>
  </form>
</template>
```

The widget also puts the token into a hidden `sc-response` field of the surrounding form, unless `:response-field="false"`.

For an invisible check, use a template ref: `<SweetCaptcha ref="captcha" size="invisible" … />`, then `await captcha.value.execute('signup')`.

Props: `url` and `sitekey` (required), `action`, `cdata`, `theme`, `size`, `language`, `execution`, `appearance`, `response-field`, `response-field-name`, `refresh-expired`, `tabindex` and `nonce` (a CSP nonce for the widget script). Events: `verify(token)`, `expire`, `error(code)`, `timeout` and `load-error(error)`. Exposed: `execute(action?)`, `reset()` and `getResponse()`.

Changing a prop replaces the widget; unmounting removes it. The lab (`npm run packages` in `lab/`) runs the component in Chromium and checks that no widget is leaked.

Verify the token on your server, for example with [@sweetcaptcha/server](../server/README.md).
