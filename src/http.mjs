// fx-common http: router, JSON responses, cookies, CSRF header check, security headers and static assets.
import { HttpError, bad, db } from './core.mjs';

export const DEFAULT_CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

export const parseCookies = (h) => Object.fromEntries((h || '').split(';').map((s) => s.trim().split('=')).filter((p) => p[0]).map((p) => [p[0], p.slice(1).join('=')]));
export const cookie = (name, value, { maxAge, path = '/', secure, sameSite = 'Lax' }) =>
  `${name}=${value}; HttpOnly; SameSite=${sameSite}; Path=${path}; Max-Age=${maxAge}${secure ? '; Secure' : ''}`;

/** JSON (or plain text) response with no-store and nosniff. Header values may be arrays (e.g. several Set-Cookie). */
export function send(status, body, headers) {
  const isText = typeof body === 'string';
  const h = new Headers({ 'Content-Type': isText ? 'text/plain; charset=utf-8' : 'application/json; charset=utf-8',
    'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer' });
  for (const [k, v] of Object.entries(headers || {})) { if (Array.isArray(v)) v.forEach((x) => h.append(k, x)); else h.set(k, v); }
  return new Response(isText ? body : JSON.stringify(body), { status, headers: h });
}

export async function readJson(req, limit = 64 * 1024) {
  const text = await req.text();
  if (text.length > limit) throw new HttpError(413, 'Request too large');
  if (!text) return {};
  try { const v = JSON.parse(text); return v && typeof v === 'object' ? v : {}; } catch { throw bad('Invalid JSON'); }
}

/** Serves ASSETS with security headers added. */
export async function serveStatic(req, env, url, csp = DEFAULT_CSP) {
  if (req.method !== 'GET' && req.method !== 'HEAD') return send(405, 'Method not allowed');
  const res = await env.ASSETS.fetch(new Request(url.toString(), { method: req.method, headers: req.headers }));
  const h = new Headers(res.headers);
  h.set('Cache-Control', 'no-cache'); h.set('X-Content-Type-Options', 'nosniff'); h.set('Content-Security-Policy', csp);
  h.set('Referrer-Policy', 'no-referrer'); h.set('X-Frame-Options', 'DENY');
  if (url.protocol === 'https:') h.set('Strict-Transport-Security', 'max-age=31536000');
  return new Response(res.body, { status: res.status, headers: h });
}

/**
 * Creates an app with a route table and a Worker fetch handler.
 * Handlers get a context c = { req, env, ctx, d, url, query, params, body, secure, cookies, user }.
 * They return an object (200 JSON) or [status, body, headers].
 *
 * options.csrfHeader: [name, value] every non-GET request must carry (default ['x-requested-with', 'fx']).
 * options.loadUser(c): sets c.user from the session cookie. googleAuth() sets this for you.
 * options.apiPrefix: paths handled by routes; everything else goes to ASSETS (default '/api/').
 */
export function createApp({ csrfHeader = ['x-requested-with', 'fx'], loadUser, apiPrefix = '/api/', extraPaths = ['/healthz'], csp = DEFAULT_CSP, bodyLimit = 64 * 1024 } = {}) {
  const routes = [];
  let userLoader = loadUser;
  const route = (method, pattern, handler) => {
    const keys = [];
    const re = new RegExp('^' + pattern.replace(/:(\w+)/g, (_, k) => { keys.push(k); return '([^/]+)'; }) + '$');
    routes.push({ method, re, keys, handler });
  };
  route('GET', '/healthz', () => ({ ok: true }));

  async function fetch(req, env, ctx) {
    try {
      const url = new URL(req.url);
      if (!url.pathname.startsWith(apiPrefix) && !extraPaths.includes(url.pathname)) return await serveStatic(req, env, url, csp);
      const r = routes.find((x) => x.method === req.method && x.re.test(url.pathname));
      if (!r) throw new HttpError(404, 'Not found');
      // CSRF: a cross-site form or image cannot set a custom header, so every state change requires one.
      if (req.method !== 'GET' && req.headers.get(csrfHeader[0]) !== csrfHeader[1]) throw new HttpError(403, 'Missing header');
      const m = r.re.exec(url.pathname);
      const c = { req, env, ctx, d: db(env.DB), url, query: url.searchParams, secure: url.protocol === 'https:', body: {}, user: null,
        cookies: parseCookies(req.headers.get('cookie')), params: Object.fromEntries(r.keys.map((k, i) => [k, decodeURIComponent(m[i + 1])])) };
      if (userLoader) await userLoader(c);
      if (req.method !== 'GET') c.body = await readJson(req, bodyLimit);
      const out = await r.handler(c);
      return Array.isArray(out) ? send(out[0], out[1], out[2]) : send(200, out);
    } catch (e) {
      if (e instanceof HttpError) return send(e.status, { error: e.message });
      console.error(e); return send(500, { error: 'Something went wrong' });
    }
  }
  return { route, fetch, routes, setLoadUser: (fn) => { userLoader = fn; } };
}
