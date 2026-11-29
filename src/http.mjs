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

/** A plain 503 holding page for an app that has been switched off. */
export const holdingPage = (title, message) => `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>${title}</title></head><body style="font-family:system-ui,sans-serif;text-align:center;padding:12vh 24px;color:#1b1e4b"><h1 style="font-size:26px">${title}</h1><p style="font-size:18px">${message}</p></body></html>`;

/**
 * Per-app kill switch. The KV key switch:<name> set to "off" returns a 503 holding page; delete the key to bring the app back.
 * Needs a KV binding named REQUESTS. Returns a Response when the app is off, otherwise null. Never throws: a KV fault leaves the app on.
 */
export async function killSwitch(env, name, { title = 'Back soon', message = 'We are taking a short break. Please try again later.' } = {}) {
  try {
    if (!env.REQUESTS || (await env.REQUESTS.get('switch:' + name)) !== 'off') return null;
  } catch { return null; }
  return new Response(holdingPage(title, message), { status: 503, headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'Retry-After': '3600', 'X-Robots-Tag': 'noindex' } });
}

export async function readJson(req, limit = 64 * 1024) {
  const text = await req.text();
  if (text.length > limit) throw new HttpError(413, 'Request too large');
  if (!text) return {};
  try { const v = JSON.parse(text); return v && typeof v === 'object' ? v : {}; } catch { throw bad('Invalid JSON'); }
}

/** Serves ASSETS with security headers added. */
/** options: cacheControl(url) returns the Cache-Control value (default no-cache); plain404 answers a missing file with a text 404 instead of the asset's own page. */
export async function serveStatic(req, env, url, csp = DEFAULT_CSP, { cacheControl, plain404 } = {}) {
  if (req.method !== 'GET' && req.method !== 'HEAD') return send(405, 'Method not allowed');
  const res = await env.ASSETS.fetch(new Request(url.toString(), { method: req.method, headers: req.headers }));
  if (plain404 && res.status === 404) return send(404, 'Not found');
  const h = new Headers(res.headers);
  h.set('Cache-Control', cacheControl ? cacheControl(url) : 'no-cache'); h.set('X-Content-Type-Options', 'nosniff'); h.set('Content-Security-Policy', csp);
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
 * options.appName: checked against the kill switch (KV key switch:<appName>) before anything else; options.holding is { title, message } for its page.
 * options.context(c): async hook that adds app fields to c (a store, the client address) after the session is loaded and before the body is read.
 * options.staticHandler(req, env, url): replaces the default static serving (for apps with gated pages).
 * options.afterRoute(c, out): runs after a successful non-GET handler.
 * route(method, pattern, handler, { limit }): limit overrides the body size limit for that route.
 */
export function createApp({ csrfHeader = ['x-requested-with', 'fx'], loadUser, apiPrefix = '/api/', extraPaths = ['/healthz'], csp = DEFAULT_CSP, bodyLimit = 64 * 1024,
  appName, holding, context, staticHandler, afterRoute } = {}) {
  const routes = [];
  let userLoader = loadUser;
  const route = (method, pattern, handler, opts = {}) => {
    const keys = [];
    const re = new RegExp('^' + pattern.replace(/:(\w+)/g, (_, k) => { keys.push(k); return '([^/]+)'; }) + '$');
    routes.push({ method, re, keys, handler, opts });
  };
  route('GET', '/healthz', async (c) => {
    // Answers 200 only when the app can reach its database, so the monitor sees a broken binding as down.
    if (c.env.DB) { try { await c.env.DB.prepare('SELECT 1').first(); } catch { throw new HttpError(503, 'Database unavailable'); } }
    return { ok: true, app: appName || null };
  });

  async function fetch(req, env, ctx) {
    try {
      if (appName) { const off = await killSwitch(env, appName, holding); if (off) return off; }
      const url = new URL(req.url);
      if (!url.pathname.startsWith(apiPrefix) && !extraPaths.includes(url.pathname)) return await (staticHandler ? staticHandler(req, env, url) : serveStatic(req, env, url, csp));
      const r = routes.find((x) => x.method === req.method && x.re.test(url.pathname));
      if (!r) throw new HttpError(404, 'Not found');
      // CSRF: a cross-site form or image cannot set a custom header, so every state change requires one.
      if (req.method !== 'GET' && req.headers.get(csrfHeader[0]) !== csrfHeader[1]) throw new HttpError(403, 'Missing header');
      const m = r.re.exec(url.pathname);
      const c = { req, env, ctx, d: db(env.DB), url, query: url.searchParams, secure: url.protocol === 'https:', body: {}, user: null,
        cookies: parseCookies(req.headers.get('cookie')), params: Object.fromEntries(r.keys.map((k, i) => [k, decodeURIComponent(m[i + 1])])) };
      if (userLoader) await userLoader(c);
      if (context) await context(c);
      if (req.method !== 'GET') c.body = await readJson(req, r.opts.limit || bodyLimit);
      const out = await r.handler(c);
      if (afterRoute && req.method !== 'GET') await afterRoute(c, out);
      return Array.isArray(out) ? send(out[0], out[1], out[2]) : send(200, out);
    } catch (e) {
      if (e instanceof HttpError) return send(e.status, { error: e.message });
      console.error(e); return send(500, { error: 'Something went wrong' });
    }
  }
  return { route, fetch, routes, setLoadUser: (fn) => { userLoader = fn; } };
}
