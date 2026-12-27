import { createElement, forwardRef, useEffect, useImperativeHandle, useRef } from 'react';
import { loadSweetCaptcha, type RenderOptions, type SweetCaptchaApi } from '@sweetcaptcha/client';

export interface SweetCaptchaProps {
  /** Base URL of your SweetCaptcha server. */
  url: string;
  sitekey: string;
  action?: string;
  cdata?: string;
  theme?: RenderOptions['theme'];
  size?: RenderOptions['size'];
  language?: string;
  execution?: RenderOptions['execution'];
  appearance?: RenderOptions['appearance'];
  /** Put the token into a hidden form field as well. Default true. */
  responseField?: boolean;
  responseFieldName?: string;
  refreshExpired?: RenderOptions['refresh-expired'];
  tabIndex?: number;
  /** CSP nonce for the widget script. */
  nonce?: string;
  onVerify?: (token: string) => void;
  onExpire?: () => void;
  onError?: (code: string) => void;
  onTimeout?: () => void;
  /** The widget script could not be loaded. */
  onLoadError?: (error: Error) => void;
  className?: string;
  id?: string;
}

export interface SweetCaptchaHandle {
  /** Runs the check, for execution 'execute' or size 'invisible', and resolves with the token. */
  execute(action?: string): Promise<string>;
  reset(): void;
  getResponse(): string;
}

/**
 * Renders the widget. Changing url, sitekey or a display option renders a new
 * widget; changing the callbacks does not.
 */
export const SweetCaptcha = forwardRef<SweetCaptchaHandle, SweetCaptchaProps>(function SweetCaptcha(props, ref) {
  const host = useRef<HTMLDivElement>(null);
  const widget = useRef<{ api: SweetCaptchaApi; id: number } | null>(null);
  const ready = useRef<Promise<{ api: SweetCaptchaApi; id: number }> | null>(null);
  const latest = useRef(props);
  latest.current = props;

  const { url, sitekey, action, cdata, theme, size, language, execution, appearance, responseField, responseFieldName, refreshExpired, tabIndex, nonce } = props;

  useEffect(() => {
    let cancelled = false;
    let resolveReady: (w: { api: SweetCaptchaApi; id: number }) => void = () => undefined;
    let rejectReady: (e: Error) => void = () => undefined;
    ready.current = new Promise((res, rej) => {
      resolveReady = res;
      rejectReady = rej;
    });
    // Nobody may be waiting; avoid an unhandled rejection.
    ready.current.catch(() => undefined);
    const options: RenderOptions = {
      sitekey,
      callback: (t) => latest.current.onVerify?.(t),
      'expired-callback': () => latest.current.onExpire?.(),
      'error-callback': (c) => latest.current.onError?.(c),
      'timeout-callback': () => latest.current.onTimeout?.(),
    };
    const set = <K extends keyof RenderOptions>(k: K, v: RenderOptions[K] | undefined) => {
      if (v !== undefined) options[k] = v;
    };
    set('action', action);
    set('cdata', cdata);
    set('theme', theme);
    set('size', size);
    set('language', language);
    set('execution', execution);
    set('appearance', appearance);
    set('response-field', responseField);
    set('response-field-name', responseFieldName);
    set('refresh-expired', refreshExpired);
    set('tabindex', tabIndex);
    loadSweetCaptcha(nonce === undefined ? { url } : { url, nonce }).then(
      (api) => {
        if (cancelled || !host.current) return;
        const w = { api, id: api.render(host.current, options) };
        widget.current = w;
        resolveReady(w);
      },
      (e: Error) => {
        rejectReady(e);
        if (!cancelled) latest.current.onLoadError?.(e);
      },
    );
    return () => {
      cancelled = true;
      rejectReady(new Error('SweetCaptcha: widget was removed'));
      const w = widget.current;
      widget.current = null;
      w?.api.remove(w.id);
    };
  }, [url, sitekey, action, cdata, theme, size, language, execution, appearance, responseField, responseFieldName, refreshExpired, tabIndex, nonce]);

  useImperativeHandle(ref, () => ({
    async execute(a?: string) {
      const w = await ready.current!;
      return w.api.execute(w.id, a === undefined ? undefined : { action: a });
    },
    reset() {
      const w = widget.current;
      w?.api.reset(w.id);
    },
    getResponse() {
      const w = widget.current;
      return w ? w.api.getResponse(w.id) : '';
    },
  }), []);

  return createElement('div', { ref: host, className: props.className, id: props.id });
});
