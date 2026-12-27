// Loads the widget script from your SweetCaptcha server. The widget itself is
// not bundled: it always comes from the server, so its version matches the
// server's. This package adds nothing to what the widget collects.

export type Theme = 'auto' | 'light' | 'dark';
export type Size = 'normal' | 'compact' | 'flexible' | 'invisible';

/** Options for render(), the same as the widget's data-* attributes. */
export interface RenderOptions {
  sitekey: string;
  /** Action name, checked again at verification. */
  action?: string;
  /** Up to 255 characters handed back by siteverify. */
  cdata?: string;
  theme?: Theme;
  size?: Size;
  tabindex?: number;
  /** Language code, or 'auto' for the browser's. */
  language?: string;
  /** 'render' runs at once; 'execute' waits for execute(). */
  execution?: 'render' | 'execute';
  /** 'always'; 'execute' shows the widget only once executed; 'interaction-only' only if a step is needed. */
  appearance?: 'always' | 'execute' | 'interaction-only';
  /** Put the token into a hidden form field. Default true. */
  'response-field'?: boolean;
  /** Name of that field. Default sc-response. */
  'response-field-name'?: string;
  /** What to do when a token expires: 'auto', 'manual' or 'never'. */
  'refresh-expired'?: 'auto' | 'manual' | 'never';
  callback?: (token: string) => void;
  'expired-callback'?: () => void;
  'error-callback'?: (code: string) => void;
  'timeout-callback'?: () => void;
}

/** The widget's API, as window.sweetcaptcha provides it. */
export interface SweetCaptchaApi {
  render(container: string | HTMLElement, options: RenderOptions): number;
  /** Runs the check and resolves with the token. */
  execute(id?: number, options?: { action?: string }): Promise<string>;
  reset(id?: number): void;
  getResponse(id?: number): string;
  remove(id?: number): void;
  ready(fn: () => void): void;
}

export interface LoadOptions {
  /** Base URL of your SweetCaptcha server, for example https://captcha.example.com */
  url: string;
  /** A CSP nonce for the script element. */
  nonce?: string;
  /** Milliseconds before giving up. Default 15000. */
  timeoutMs?: number;
}

declare global {
  interface Window {
    sweetcaptcha?: SweetCaptchaApi;
  }
}

const loading = new Map<string, Promise<SweetCaptchaApi>>();

function scriptUrl(base: string): string {
  const u = new URL('/v1/api.js', base);
  // Components render widgets themselves; nothing on the page is rendered automatically.
  u.searchParams.set('render', 'explicit');
  return u.href;
}

/**
 * Injects the widget script once per server and resolves with its API. Calling
 * it again, from any component, returns the same promise. A failed load is not
 * cached, so a later call tries again.
 */
export function loadSweetCaptcha(opts: LoadOptions): Promise<SweetCaptchaApi> {
  let src: string;
  try {
    src = scriptUrl(opts.url);
  } catch {
    return Promise.reject(new Error('SweetCaptcha: invalid url'));
  }
  const cached = loading.get(src);
  if (cached) return cached;
  const p = new Promise<SweetCaptchaApi>((resolve, reject) => {
    if (typeof document === 'undefined') {
      reject(new Error('SweetCaptcha: no document (server-side rendering?)'));
      return;
    }
    if (window.sweetcaptcha) {
      resolve(window.sweetcaptcha);
      return;
    }
    const el = document.createElement('script');
    el.src = src;
    el.async = true;
    if (opts.nonce) el.nonce = opts.nonce;
    const timer = setTimeout(() => fail(new Error('SweetCaptcha: script load timed out')), opts.timeoutMs ?? 15000);
    function fail(e: Error): void {
      clearTimeout(timer);
      el.remove();
      loading.delete(src);
      reject(e);
    }
    el.addEventListener('load', () => {
      clearTimeout(timer);
      if (window.sweetcaptcha) resolve(window.sweetcaptcha);
      else fail(new Error('SweetCaptcha: script loaded without the API'));
    });
    el.addEventListener('error', () => fail(new Error('SweetCaptcha: script failed to load')));
    document.head.appendChild(el);
  });
  loading.set(src, p);
  return p;
}
