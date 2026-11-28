// fx-common guard: Turnstile human check and the Workers rate limit binding (patterns from the leadwithfx worker).
import { HttpError } from './core.mjs';

/** True when the Turnstile token is valid, or when TURNSTILE_SECRET is not set (check switched off). */
export async function humanOk(env, token, ip) {
  if (!env.TURNSTILE_SECRET) return true;
  if (typeof token !== 'string' || token.length < 10 || token.length > 2048) return false;
  try {
    const form = new URLSearchParams({ secret: env.TURNSTILE_SECRET, response: token });
    if (ip) form.set('remoteip', ip);
    const r = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', { method: 'POST', body: form });
    const d = await r.json();
    return !!(d && d.success);
  } catch { return false; }
}

/** Throws 429 when the LIMITER binding says this key is over its limit. Carries on if the binding is missing or fails. */
export async function rateLimit(env, key) {
  if (!env.LIMITER) return;
  let ok = true;
  try { ({ success: ok } = await env.LIMITER.limit({ key })); } catch { return; }
  if (!ok) throw new HttpError(429, 'Too many requests. Please wait a minute and try again.');
}

export const clientIp = (req) => req.headers.get('cf-connecting-ip') || '';
