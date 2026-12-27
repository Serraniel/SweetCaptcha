// A small app using @sweetcaptcha/react, bundled by packages.mjs.
import { StrictMode, createElement as h, useRef, useState } from 'react';
import { createRoot } from 'react-dom/client';
import { SweetCaptcha } from '@sweetcaptcha/react';

const url = 'http://localhost:18080';

function App() {
  const [token, setToken] = useState('');
  const [shown, setShown] = useState(true);
  const [key, setKey] = useState('lab_strict');
  const invisible = useRef(null);
  return h('main', null,
    shown ? h(SweetCaptcha, { url, sitekey: key, action: 'login', onVerify: setToken, id: 'visible' }) : null,
    h('output', { id: 'token' }, token),
    h(SweetCaptcha, { url, sitekey: 'lab_strict', size: 'invisible', ref: invisible, id: 'invisible' }),
    h('button', { id: 'run', onClick: async () => {
      document.getElementById('exec').textContent = await invisible.current.execute('signup');
    } }, 'execute'),
    h('output', { id: 'exec' }),
    h('button', { id: 'hide', onClick: () => setShown(false) }, 'hide'),
    h('button', { id: 'rekey', onClick: () => setKey('lab_standard') }, 'rekey'),
  );
}

// StrictMode mounts every effect twice in development, which must not leak widgets.
createRoot(document.getElementById('app')).render(h(StrictMode, null, h(App)));
