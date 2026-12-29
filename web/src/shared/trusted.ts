// A page that enforces Trusted Types refuses a plain string as a script or
// worker URL. scriptURL asks once for a policy named "sweetcaptcha" that
// accepts only URLs on the given origin, and returns the URL as the page
// needs it. Without Trusted Types, the string is returned unchanged.

interface ScriptURLPolicy { createScriptURL(url: string): string }
type Factory = { createPolicy(name: string, rules: ScriptURLPolicy): ScriptURLPolicy };

// The widget frame runs several bundles, and a page may hold only one policy
// of a name, so the first bundle shares its policy through this global.
type Shared = { trustedTypes?: Factory; __sweetcaptchaPolicy?: ScriptURLPolicy | null };

export function scriptURL(url: string, origin: string): string {
  const g = globalThis as unknown as Shared;
  const tt = g.trustedTypes;
  if (!tt) return url;
  if (g.__sweetcaptchaPolicy === undefined) {
    try {
      g.__sweetcaptchaPolicy = tt.createPolicy('sweetcaptcha', {
        createScriptURL: (u) => {
          if (new URL(u, origin).origin !== origin) throw new TypeError('sweetcaptcha: script from another origin');
          return u;
        },
      });
    } catch {
      g.__sweetcaptchaPolicy = null;
    }
  }
  const policy = g.__sweetcaptchaPolicy;
  return policy ? policy.createScriptURL(url) : url;
}
