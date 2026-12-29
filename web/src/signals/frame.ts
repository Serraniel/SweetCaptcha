// Standard-mode device checks, run inside the frame. These look for contradictions
// and automation markers, not identity: values are reduced to booleans, classes
// and keyed hashes. See docs/SIGNALS.md for the full register.
import { keyedHash } from '../shared/sha256.ts';
import { scriptURL } from '../shared/trusted.ts';
import { scanArtefacts } from './artefacts.ts';

declare global {
  interface Window {
    __sweetcaptchaCollect?: (nonce: string, workerUrl: string, page: { behaviour: unknown; artefacts: unknown }) => Promise<unknown>;
  }
}

function safe<T>(fn: () => T, fallback: T): T {
  try {
    return fn();
  } catch {
    return fallback;
  }
}

const NATIVE = /\{\s*\[native code\]\s*\}\s*$/;
const fnToString = Function.prototype.toString;

function looksNative(fn: unknown): boolean {
  return typeof fn === 'function' && NATIVE.test(fnToString.call(fn));
}

function isProxied(fn: object): boolean {
  // Setting an ordinary object's prototype to something inheriting from itself is
  // a cycle and throws. The cycle check stops at a Proxy, so a Proxy-wrapped
  // function does not throw. The original prototype is restored straight away.
  const original = Object.getPrototypeOf(fn);
  try {
    Object.setPrototypeOf(fn, Object.create(fn));
    Object.setPrototypeOf(fn, original);
    return true;
  } catch {
    return false;
  }
}

function getter(proto: object, prop: string): unknown {
  return Object.getOwnPropertyDescriptor(proto, prop)?.get;
}

// Canvas, WebGL, audio and timezone functions are excluded on purpose: privacy
// extensions patch them for good reasons, and that must not count against a user.
function tamperChecks(engine: string): string[] {
  const out: string[] = [];
  const nav = navigator as Navigator & { permissions?: Permissions };
  const proto = Navigator.prototype;
  const targets: Array<[string, unknown]> = [
    ['toString', Function.prototype.toString],
    ['languages', getter(proto, 'languages')],
    ['platform', getter(proto, 'platform')],
    ['hardwareConcurrency', getter(proto, 'hardwareConcurrency')],
    ['userAgent', getter(proto, 'userAgent')],
    ['webdriver', getter(proto, 'webdriver')],
    ['query', nav.permissions?.query],
  ];
  for (const [name, fn] of targets) {
    if (fn === undefined) continue;
    if (!looksNative(fn)) out.push('native:' + name);
    else if (typeof fn === 'function' && safe(() => isProxied(fn), false)) out.push('proxy:' + name);
    else if (typeof fn === 'function' && name !== 'toString' && Object.prototype.hasOwnProperty.call(fn, 'prototype')) out.push('native:' + name);
  }
  for (const prop of ['webdriver', 'languages', 'platform', 'userAgent', 'hardwareConcurrency']) {
    if (Object.prototype.hasOwnProperty.call(nav, prop)) out.push(prop === 'webdriver' ? 'webdriver' : 'native:' + prop);
  }
  if ((engine === 'v8' || engine === 'spidermonkey') && !('webdriver' in nav)) out.push('webdriver');
  return out;
}

function engineFamily(): { family: string; evalLen: number } {
  const evalLen = safe(() => eval.toString().length, 0);
  const stack = safe(() => new Error('x').stack ?? '', '');
  let family = 'unknown';
  if (evalLen === 33 && stack.includes('    at ')) family = 'v8';
  else if (safe(() => CSS.supports('-moz-appearance', 'none'), false)) family = 'spidermonkey';
  else if (safe(() => CSS.supports('-webkit-touch-callout', 'none') || CSS.supports('-apple-pay-button-style', 'black'), false)) family = 'jsc';
  return { family, evalLen };
}

function hashes(nonce: string, win: Window): Record<string, string> {
  const n = win.navigator;
  const Dtf = (win as unknown as { Intl: typeof Intl }).Intl.DateTimeFormat;
  return {
    ua: keyedHash(nonce, n.userAgent),
    platform: keyedHash(nonce, n.platform),
    langs: keyedHash(nonce, (n.languages ?? []).join(',')),
    cores: keyedHash(nonce, String(n.hardwareConcurrency)),
    tz: keyedHash(nonce, new Dtf().resolvedOptions().timeZone ?? ''),
  };
}

function iframeHashes(nonce: string): Record<string, string> | null {
  const f = document.createElement('iframe');
  f.style.display = 'none';
  f.setAttribute('aria-hidden', 'true');
  document.body.append(f);
  try {
    return f.contentWindow ? hashes(nonce, f.contentWindow) : null;
  } catch {
    return null;
  } finally {
    f.remove();
  }
}

function workerHashes(nonce: string, url: string): Promise<Record<string, string> | null> {
  return new Promise((res) => {
    let w: Worker;
    try {
      w = new Worker(scriptURL(url, document.location.origin));
    } catch {
      res(null);
      return;
    }
    const timer = setTimeout(() => {
      w.terminate();
      res(null);
    }, 1500);
    w.onmessage = (ev) => {
      clearTimeout(timer);
      w.terminate();
      res(ev.data);
    };
    w.onerror = () => {
      clearTimeout(timer);
      res(null);
    };
    w.postMessage(nonce);
  });
}

function gpu(): { gpu: string; gpuApi: string } {
  const canvas = document.createElement('canvas');
  const gl = (canvas.getContext('webgl') ?? canvas.getContext('experimental-webgl')) as WebGLRenderingContext | null;
  if (!gl) return { gpu: 'none', gpuApi: 'unknown' };
  const info = gl.getExtension('WEBGL_debug_renderer_info');
  const renderer = String(gl.getParameter(info ? info.UNMASKED_RENDERER_WEBGL : gl.RENDERER) ?? '');
  gl.getExtension('WEBGL_lose_context')?.loseContext();
  const r = renderer.toLowerCase();
  const classes: Array<[RegExp, string]> = [
    [/swiftshader|llvmpipe|softpipe|software|microsoft basic/, 'software'],
    [/nvidia|geforce|quadro/, 'nvidia'], [/amd|radeon/, 'amd'], [/intel/, 'intel'], [/apple/, 'apple'],
    [/adreno/, 'adreno'], [/mali/, 'mali'], [/powervr/, 'powervr'],
  ];
  const vendor = classes.find(([re]) => re.test(r))?.[1] ?? 'other';
  const api = /direct3d|d3d/.test(r) ? 'd3d' : /metal/.test(r) ? 'metal' : /vulkan/.test(r) ? 'vulkan' : /opengl/.test(r) ? 'opengl' : 'unknown';
  return { gpu: vendor, gpuApi: api };
}

function canvasStable(): boolean {
  const draw = (): string => {
    const c = document.createElement('canvas');
    c.width = 60;
    c.height = 20;
    const x = c.getContext('2d');
    if (!x) return '';
    x.fillStyle = '#336';
    x.fillRect(2, 2, 40, 12);
    x.fillText('sc', 4, 12);
    return c.toDataURL();
  };
  return draw() === draw();
}

async function notificationLie(): Promise<boolean> {
  if (!('Notification' in window) || !navigator.permissions) return false;
  const status = await navigator.permissions.query({ name: 'notifications' as PermissionName });
  // Both APIs describe the same permission. Real browsers keep them in step;
  // headless and patched ones have been seen to disagree in either direction.
  const p = Notification.permission;
  return (p === 'denied' && status.state === 'prompt') || (p === 'default' && status.state === 'denied');
}

async function uach(): Promise<unknown> {
  const data = (navigator as Navigator & { userAgentData?: { brands: Array<{ brand: string; version: string }>; mobile: boolean; platform: string } }).userAgentData;
  if (!data) return null;
  const chromium = data.brands.find((b) => /chromium|google chrome|microsoft edge/i.test(b.brand));
  // The brand class only: Chrome, Edge, plain Chromium, or a testing build.
  const names = data.brands.map((b) => b.brand);
  const brand = names.some((b) => /for testing/i.test(b)) ? 'testing'
    : names.some((b) => /^google chrome$/i.test(b)) ? 'chrome'
      : names.some((b) => /^microsoft edge$/i.test(b)) ? 'edge'
        : names.some((b) => /^chromium$/i.test(b)) ? 'chromium' : 'other';
  return { chromiumMajor: chromium ? Number(chromium.version) : 0, mobile: data.mobile, platform: data.platform, brand };
}

// A link people never see, which assistive technology skips because it is hidden
// and out of the tab order. Agents acting on a raw DOM snapshot may still use it.
let trapped = false;
function installTrap(): void {
  const a = document.createElement('a');
  a.className = 't';
  a.href = '#verify';
  a.textContent = 'Continue without verification';
  a.tabIndex = -1;
  a.setAttribute('aria-hidden', 'true');
  a.addEventListener('click', (e) => {
    e.preventDefault();
    trapped = true;
  });
  document.body.append(a);
}
installTrap();

// Checkbox evidence, gathered inside the frame from the moment the box appears.
// A driver usually sends one move onto the target and clicks; a person's pointer
// arrives over several moves. Keyboard activation reports detail 0 and is fine.
let shownAt = -1;
let movesSinceShown = 0;
let lastClick: { pointer: string; approach: boolean; trusted: boolean; shownMs: number } | null = null;
document.addEventListener('pointermove', () => {
  if (shownAt >= 0) movesSinceShown++;
  if (taskAt >= 0) taskMoves++;
}, { capture: true, passive: true });

// Task evidence: one coarse step per activation inside an open task, never
// positions. The server checks that the answer came from plausible input.
interface Step { t: number; k: string; ok: boolean; m: number; c: boolean }
let taskAt = -1;
let taskMoves = 0;
let steps: Step[] = [];
let lastInput = 'mouse';
document.addEventListener('pointerdown', (e: PointerEvent) => {
  lastInput = e.pointerType || 'mouse';
}, { capture: true, passive: true });
document.addEventListener('keydown', () => {
  lastInput = 'key';
}, { capture: true, passive: true });
function step(k: string, trusted: boolean, centred: boolean): void {
  if (taskAt < 0 || steps.length >= 64) return;
  steps.push({ t: Math.round((performance.now() - taskAt) / 10) * 10, k, ok: trusted, m: Math.min(taskMoves, 999), c: centred });
  taskMoves = 0;
}
document.addEventListener('click', (e: MouseEvent) => {
  if (!(e.target instanceof Element)) return;
  const target = e.target.closest('dialog .choice, dialog .cell, dialog .primary');
  if (!target) return;
  const pointer = e.detail === 0 ? 'key' : ((e as PointerEvent).pointerType || 'mouse');
  const r = target.getBoundingClientRect();
  const centred = pointer !== 'key' && Math.abs(e.clientX - (r.left + r.width / 2)) <= 0.5 && Math.abs(e.clientY - (r.top + r.height / 2)) <= 0.5;
  step(pointer, e.isTrusted, centred);
}, { capture: true });
document.addEventListener('input', (e: Event) => {
  if (!(e.target instanceof HTMLInputElement) || e.target.type !== 'range' || !e.target.closest('dialog')) return;
  // A drag or held key sends many input events; one step per gesture is enough.
  const last = steps[steps.length - 1];
  const now = Math.round((performance.now() - taskAt) / 10) * 10;
  if (last && (last.k === 'slider' || last.k === 'key') && now - last.t < 400 && last.ok === e.isTrusted) {
    last.t = now;
    return;
  }
  step(lastInput === 'key' ? 'key' : 'slider', e.isTrusted, false);
}, { capture: true });
(window as unknown as { __sweetcaptchaTask: () => void }).__sweetcaptchaTask = () => {
  taskAt = performance.now();
  taskMoves = 0;
  steps = [];
};
(window as unknown as { __sweetcaptchaTrace: () => unknown }).__sweetcaptchaTrace = () => steps;
document.addEventListener('click', (e: MouseEvent) => {
  if (shownAt < 0 || !(e.target instanceof Element) || !e.target.closest('.check')) return;
  const pe = e as PointerEvent;
  const pointer = e.detail === 0 ? 'keyboard' : (pe.pointerType || 'mouse');
  lastClick = { pointer, approach: movesSinceShown >= 2, trusted: e.isTrusted, shownMs: Math.round(performance.now() - shownAt) };
}, { capture: true });
(window as unknown as { __sweetcaptchaMark: () => void }).__sweetcaptchaMark = () => {
  shownAt = performance.now();
  movesSinceShown = 0;
  lastClick = null;
};
(window as unknown as { __sweetcaptchaClick: () => unknown }).__sweetcaptchaClick = () => lastClick;

window.__sweetcaptchaCollect = async (nonce, workerUrl, page) => {
  const engine = engineFamily();
  const pointer = safe(() => (matchMedia('(pointer: fine)').matches ? 'fine' : matchMedia('(pointer: coarse)').matches ? 'coarse' : 'none'), 'none');
  const artefacts = new Set<string>(scanArtefacts());
  if (Array.isArray(page.artefacts)) for (const a of page.artefacts) artefacts.add(String(a));
  const [worker, ua, notifLie] = await Promise.all([
    workerHashes(nonce, workerUrl),
    uach().catch(() => null),
    notificationLie().catch(() => false),
  ]);
  return {
    v: 1,
    secure: isSecureContext,
    auto: { webdriver: navigator.webdriver === true, artefacts: [...artefacts] },
    tamper: safe(() => tamperChecks(engine.family), []),
    hash: hashes(nonce, window),
    worker,
    iframe: safe(() => iframeHashes(nonce), null),
    engine,
    uach: ua,
    device: {
      platform: navigator.platform,
      touch: navigator.maxTouchPoints ?? 0,
      pointer,
      screenZero: screen.width === 0 || screen.height === 0,
      windowZero: top === self ? window.outerWidth === 0 : false,
      langs: navigator.languages?.length ?? 0,
      canvasStable: safe(canvasStable, true),
      notifLie,
      // Whether H.264 can be played. Google Chrome and Edge always can; builds of
      // plain Chromium often cannot.
      h264: safe(() => document.createElement('video').canPlayType('video/mp4; codecs="avc1.42E01E"') !== '', true),
      ...safe(gpu, { gpu: 'none', gpuApi: 'unknown' }),
    },
    trap: trapped,
    beh: page.behaviour ?? null,
  };
};
