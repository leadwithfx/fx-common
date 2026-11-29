// fx-common core: errors, time, Web Crypto helpers, D1 helper and input validation.
// No dependencies; runs on Cloudflare Workers and Node 22+.

export class HttpError extends Error { constructor(status, msg) { super(msg); this.status = status; } }
export const bad = (m) => new HttpError(400, m);
/** ISO 8601 UTC without milliseconds, e.g. 2026-11-29T08:00:00Z. */
export const iso = (ms = Date.now()) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z');

/* ---------- crypto ---------- */
const enc = new TextEncoder();
export const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
export const b64url = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
export const randToken = (n = 32) => b64url(crypto.getRandomValues(new Uint8Array(n)));
export const randHex = (n) => hex(crypto.getRandomValues(new Uint8Array(n)));
export const sha256 = async (s) => hex(await crypto.subtle.digest('SHA-256', enc.encode(s)));
export const uid = () => crypto.randomUUID();
export const unhex = (h) => Uint8Array.from(h.match(/../g) || [], (x) => parseInt(x, 16));
/** PBKDF2-SHA256 hash of a secret (a PIN or password). 100000 iterations is the most Workers allows. Returns hex. */
export async function hashSecret(secret, saltHex, iterations = 100000) {
  const key = await crypto.subtle.importKey('raw', enc.encode(String(secret)), 'PBKDF2', false, ['deriveBits']);
  return hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: unhex(saltHex), iterations }, key, 256));
}
/** Checks a secret against a stored hash in constant time. */
export async function checkSecret(secret, saltHex, hash, iterations = 100000) {
  return safeEqual(await hashSecret(secret, saltHex, iterations), String(hash));
}
export async function hmac(secret, msg) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return hex(await crypto.subtle.sign('HMAC', key, enc.encode(msg)));
}
/** Constant-time string compare, for signatures and tokens. */
export function safeEqual(a, b) {
  a = String(a); b = String(b);
  if (a.length !== b.length) return false;
  let x = 0; for (let i = 0; i < a.length; i++) x |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return x === 0;
}

/* ---------- D1 ---------- */
/** Thin wrapper: d.one / d.all / d.run with bound args, d.q for batch statements. */
export const db = (DB, { chunk = 0 } = {}) => {
  const q = (sql, ...a) => DB.prepare(sql).bind(...a);
  return {
    q,
    all: async (sql, ...a) => (await q(sql, ...a).all()).results,
    one: (sql, ...a) => q(sql, ...a).first(),
    run: (sql, ...a) => q(sql, ...a).run(),
    batch: async (stmts) => { if (!chunk) return DB.batch(stmts); for (let i = 0; i < stmts.length; i += chunk) await DB.batch(stmts.slice(i, i + chunk)); },
  };
};

/* ---------- validation (throws HttpError 400 with a message safe to show users) ---------- */
const blank = (v) => v === undefined || v === null || v === '';
export const str = (v, name, min, max) => {
  if (typeof v !== 'string') throw bad(`${name} is required`);
  const s = v.trim();
  if (s.length < min || s.length > max) throw bad(`${name} must be ${min} to ${max} characters`);
  return s;
};
export const optStr = (v, name, max) => (blank(v) ? null : str(v, name, 1, max));
export const int = (v, name, min, max) => {
  const n = Number(v);
  if (!Number.isInteger(n) || n < min || n > max) throw bad(`${name} must be a whole number from ${min} to ${max}`);
  return n;
};
export const optInt = (v, name, min, max) => (blank(v) ? null : int(v, name, min, max));
export const date = (v, name) => {
  if (typeof v !== 'string' || Number.isNaN(Date.parse(v))) throw bad(`${name} must be a date and time`);
  return iso(Date.parse(v));
};
export const optDate = (v, name) => (blank(v) ? null : date(v, name));
export const oneOf = (v, name, list) => { if (!list.includes(v)) throw bad(`${name} must be one of: ${list.join(', ')}`); return v; };
export const isEmail = (s) => typeof s === 'string' && s.trim().length <= 254 && /^[^\s@<>"]+@[^\s@<>"]+\.[^\s@<>"]+$/.test(s.trim());
export const htmlEsc = (x) => String(x ?? '').replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]));
