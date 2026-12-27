# @sweetcaptcha/react

The SweetCaptcha widget as a React component (React 18 or later). It loads the widget script from your SweetCaptcha server through [@sweetcaptcha/client](../client/README.md).

> Not published yet. Until it is, build it from this repository: `cd packages && npm ci && npm run build`.

```jsx
import { SweetCaptcha } from '@sweetcaptcha/react';

function Login() {
  const [token, setToken] = useState('');
  return (
    <form method="post" action="/login">
      {/* … */}
      <SweetCaptcha url="https://captcha.example.com" sitekey="YOUR_SITEKEY" action="login" onVerify={setToken} />
      <button disabled={!token}>Sign in</button>
    </form>
  );
}
```

The widget also puts the token into a hidden `sc-response` field of the surrounding form, unless `responseField={false}`.

For an invisible check, run it through a ref:

```jsx
const captcha = useRef(null);
<SweetCaptcha ref={captcha} url={url} sitekey={key} size="invisible" />
const token = await captcha.current.execute('signup');
```

| Prop | Widget option |
|---|---|
| `url`, `sitekey` | Required. |
| `action`, `cdata`, `theme`, `size`, `language`, `execution`, `appearance`, `tabIndex` | As the `data-*` options. |
| `responseField`, `responseFieldName`, `refreshExpired` | `response-field`, `response-field-name`, `refresh-expired`. |
| `nonce` | CSP nonce for the widget script. |
| `onVerify(token)`, `onExpire()`, `onError(code)`, `onTimeout()` | The widget's callbacks. |
| `onLoadError(error)` | The widget script could not be loaded. |

The ref has `execute(action?)`, `reset()` and `getResponse()`. Changing `url`, `sitekey` or a display option replaces the widget; changing callbacks does not. Unmounting removes it. The lab (`npm run packages` in `lab/`) runs the component in Chromium under StrictMode and checks that no widget is leaked.

Verify the token on your server, for example with [@sweetcaptcha/server](../server/README.md).
