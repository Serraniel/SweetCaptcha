// A small app using @sweetcaptcha/vue, bundled by packages.mjs. Same page as
// react.mjs, so the same checks apply.
import { createApp, h, ref } from 'vue';
import { SweetCaptcha } from '@sweetcaptcha/vue';

const url = 'http://localhost:18080';

createApp({
  setup() {
    const token = ref('');
    const exec = ref('');
    const shown = ref(true);
    const key = ref('lab_strict');
    const invisible = ref(null);
    return () => h('main', null, [
      shown.value ? h(SweetCaptcha, { url, sitekey: key.value, action: 'login', onVerify: (t) => (token.value = t), id: 'visible' }) : null,
      h('output', { id: 'token' }, token.value),
      h(SweetCaptcha, { url, sitekey: 'lab_strict', size: 'invisible', ref: invisible, id: 'invisible' }),
      h('button', { id: 'run', onClick: async () => (exec.value = await invisible.value.execute('signup')) }, 'execute'),
      h('output', { id: 'exec' }, exec.value),
      h('button', { id: 'hide', onClick: () => (shown.value = false) }, 'hide'),
      h('button', { id: 'rekey', onClick: () => (key.value = 'lab_standard') }, 'rekey'),
    ]);
  },
}).mount('#app');
