// Verification helper for SweetCaptcha tokens. It talks to your own SweetCaptcha
// server only, and fails closed: a network error, a timeout or an unreadable
// answer is a failed verification, never an exception.

/** How the visitor earned the token. */
export type Via =
  | 'silent'
  | 'checkbox'
  | 'puzzle'
  | 'wait'
  | 'score'
  | 'shadow'
  | 'pow'
  | 'agent'
  | 'test'
  | (string & {});

/** Which siteverify endpoint to call. All of them carry SweetCaptcha's fields. */
export type Flavour = 'native' | 'recaptcha' | 'hcaptcha' | 'turnstile';

export interface VerifyOptions {
  /** Base URL of your SweetCaptcha server, for example https://captcha.example.com */
  url: string;
  /** The site's secret. */
  secret: string;
  /** The token the widget put into the form. */
  token: string;
  /** The visitor's address, for sites with bind_client. */
  remoteIp?: string;
  /** Expected site key; a token for another site then fails. */
  siteKey?: string;
  /** Lets a retried request get the same answer (Turnstile endpoint only). */
  idempotencyKey?: string;
  /** A key for the account the visitor acts on, to get per-account counts. */
  account?: string;
  /** Endpoint style. Default native. */
  flavour?: Flavour;
  /** Milliseconds before giving up. Default 5000. */
  timeoutMs?: number;
  /** A fetch implementation, for tests or custom agents. Default globalThis.fetch. */
  fetch?: typeof fetch;
}

export interface AccountCounts {
  /** Verifications for this account in the last ten minutes. */
  tenMinutes: number;
  /** Verifications for this account in the last hour. */
  hour: number;
}

export interface VerifyResult {
  success: boolean;
  /** Error codes as the server sent them, or network-error, timeout, bad-response. */
  errorCodes: string[];
  hostname?: string;
  /** When the token was issued, as an ISO 8601 string. */
  challengeTs?: string;
  action?: string;
  cdata?: string;
  /** 0 to 1, higher is more likely human. Always this direction, whatever the flavour. */
  score?: number;
  mode?: 'standard' | 'strict' | (string & {});
  via?: Via;
  reasons: string[];
  /** Name of the signed agent, when via is agent. */
  agent?: string;
  account?: AccountCounts;
}

const paths: Record<Flavour, string> = {
  native: '/v1/siteverify',
  recaptcha: '/recaptcha/api/siteverify',
  hcaptcha: '/siteverify',
  turnstile: '/turnstile/v0/siteverify',
};

function failed(code: string): VerifyResult {
  return { success: false, errorCodes: [code], reasons: [] };
}

/** Verifies a token. It never throws; check success, and then use accept(). */
export async function verify(opts: VerifyOptions): Promise<VerifyResult> {
  const flavour = opts.flavour ?? 'native';
  if (!opts.secret) return failed('missing-input-secret');
  if (!opts.token) return failed('missing-input-response');
  let endpoint: URL;
  try {
    endpoint = new URL(paths[flavour], opts.url);
  } catch {
    return failed('bad-request');
  }
  const form = new URLSearchParams({ secret: opts.secret, response: opts.token });
  if (opts.remoteIp) form.set('remoteip', opts.remoteIp);
  if (opts.siteKey) form.set('sitekey', opts.siteKey);
  if (opts.idempotencyKey) form.set('idempotency_key', opts.idempotencyKey);
  if (opts.account) form.set('account', opts.account);
  const doFetch = opts.fetch ?? globalThis.fetch;
  let body: unknown;
  try {
    const res = await doFetch(endpoint, {
      method: 'POST',
      body: form,
      headers: { accept: 'application/json' },
      redirect: 'error',
      signal: AbortSignal.timeout(opts.timeoutMs ?? 5000),
    });
    if (!res.ok) return failed('bad-response');
    const text = await res.text();
    try {
      body = JSON.parse(text);
    } catch {
      return failed('bad-response');
    }
  } catch (e) {
    const name = (e as { name?: string } | null)?.name;
    return failed(name === 'TimeoutError' || name === 'AbortError' ? 'timeout' : 'network-error');
  }
  return parseResponse(body, flavour);
}

function str(v: unknown): string | undefined {
  return typeof v === 'string' ? v : undefined;
}

function num(v: unknown): number | undefined {
  return typeof v === 'number' && Number.isFinite(v) ? v : undefined;
}

function strings(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
}

function counts(v: unknown): AccountCounts | undefined {
  if (typeof v !== 'object' || v === null) return undefined;
  const o = v as Record<string, unknown>;
  const tenMinutes = num(o['10m']);
  const hour = num(o['1h']);
  return tenMinutes === undefined || hour === undefined ? undefined : { tenMinutes, hour };
}

/**
 * Reads a siteverify answer of any flavour into one shape. Exported for sites
 * that call the endpoint themselves.
 */
export function parseResponse(body: unknown, flavour: Flavour = 'native'): VerifyResult {
  if (typeof body !== 'object' || body === null || typeof (body as { success?: unknown }).success !== 'boolean') {
    return failed('bad-response');
  }
  const o = body as Record<string, unknown>;
  const out: VerifyResult = { success: o.success === true, errorCodes: strings(o['error-codes']), reasons: [] };
  if (!out.success) {
    if (out.errorCodes.length === 0) out.errorCodes = ['unknown-error'];
    return out;
  }
  // On compatibility endpoints SweetCaptcha's own fields sit under sweetcaptcha.
  const ext = (flavour === 'native' ? o : o.sweetcaptcha) as Record<string, unknown> | undefined;
  if (typeof ext !== 'object' || ext === null) return failed('bad-response');
  const set = <K extends keyof VerifyResult>(k: K, v: VerifyResult[K] | undefined) => {
    if (v !== undefined) out[k] = v;
  };
  set('hostname', str(o.hostname));
  set('challengeTs', str(o.challenge_ts));
  set('action', str(o.action));
  set('cdata', str(o.cdata));
  set('score', num(ext.score));
  set('mode', str(ext.mode));
  set('via', str(ext.via));
  set('agent', str(ext.agent));
  set('account', counts(ext.account));
  out.reasons = strings(ext.reasons);
  return out;
}

export interface Policy {
  /** Lowest score to accept. Default 0.5. Ignored for tokens from strict mode. */
  minScore?: number;
  /** Ways of earning a token to accept. Default every one except agent and test. */
  allowVia?: Via[];
  /** Actions to accept; when set, a token for another action is refused. */
  actions?: string[];
  /** Hostnames to accept; when set, a token from another host is refused. */
  hostnames?: string[];
  /** Most verifications per account in ten minutes, when account was sent. */
  maxPerAccount10m?: number;
}

export interface Decision {
  ok: boolean;
  /** Why the token was refused: not-verified, via, action, hostname, score, account. */
  reason?: 'not-verified' | 'via' | 'action' | 'hostname' | 'score' | 'account';
}

const humanVia: Via[] = ['silent', 'checkbox', 'puzzle', 'wait', 'score', 'shadow', 'pow'];

/**
 * Decides whether to accept a verified token for an action. It checks score
 * and via, not only success, as the operations guide recommends.
 */
export function accept(result: VerifyResult, policy: Policy = {}): Decision {
  if (!result.success) return { ok: false, reason: 'not-verified' };
  const allow = policy.allowVia ?? humanVia;
  if (!result.via || !allow.includes(result.via)) return { ok: false, reason: 'via' };
  if (policy.actions && !(result.action !== undefined && policy.actions.includes(result.action))) {
    return { ok: false, reason: 'action' };
  }
  if (policy.hostnames && !(result.hostname !== undefined && policy.hostnames.includes(result.hostname))) {
    return { ok: false, reason: 'hostname' };
  }
  // A strict-mode score carries no information about the visitor; an agent's
  // score is 0 by design, so allowing agents means not scoring them.
  if (result.mode !== 'strict' && result.via !== 'agent') {
    if ((result.score ?? 0) < (policy.minScore ?? 0.5)) return { ok: false, reason: 'score' };
  }
  if (policy.maxPerAccount10m !== undefined && result.account && result.account.tenMinutes > policy.maxPerAccount10m) {
    return { ok: false, reason: 'account' };
  }
  return { ok: true };
}
