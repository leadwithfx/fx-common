// fx-common auth: Google sign-in (OpenID Connect authorization code flow) and database sessions.
// Needs a `sessions(id TEXT PRIMARY KEY, user_id TEXT, expires_at TEXT)` table (sql/sessions.sql).
// The app owns its users table: it passes findUser and upsertUser callbacks.
import { HttpError, iso, randHex, randToken, sha256 } from './core.mjs';
import { cookie } from './http.mjs';

export const adminEmails = (env) => String(env.ADMIN_EMAILS || '').split(',').map((x) => x.trim().toLowerCase()).filter(Boolean);
/** Same-site paths only, so the sign-in redirect cannot be used to send people to another site. */
export const safeNext = (v) => (typeof v === 'string' && /^\/(?![/\\])[\w\-./?=&%#]*$/.test(v) ? v : '/');
export const jwtPayload = (t) => {
  const p = String(t).split('.')[1] || '';
  const bin = atob(p.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(p.length / 4) * 4, '='));
  return JSON.parse(new TextDecoder().decode(Uint8Array.from(bin, (ch) => ch.charCodeAt(0))));
};

/**
 * The Google sign-in plumbing without any session or user logic: start redirect, state cookie, token exchange and claim checks.
 * Use it when the app decides for itself who may sign in (roles, invite lists, approval queues).
 *
 * options:
 *   oauthCookie        name of the short-lived state cookie (default 'fx_oauth')
 *   carry(c)           returns a string kept with the state across the Google round trip (for example the role the person chose). It is stored after the first dot of the state cookie.
 *   onClaims(c, claims, carried, back)  called with checked claims; returns a response tuple, e.g. a redirect with Set-Cookie headers. back(why) redirects to failPath + why and clears the state cookie.
 *   failPath           where to send people when sign-in fails (default '/?login=')
 *   enabled(env)       whether sign-in is configured (default: client id and secret are set)
 *   requireSub         reject tokens without a subject claim (default true)
 *   clearCookie(c)     returns the Set-Cookie value that clears the state cookie; use it in onClaims
 */
export function googleFlow(app, { oauthCookie: cookieNameOverride, cookieName = 'fx', carry, onClaims, failPath = '/?login=', enabled, requireSub = true }) {
  const cname = cookieNameOverride || cookieName + '_oauth';
  const on = enabled || ((env) => !!(env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET));
  const redirectUri = (c) => c.url.origin + '/api/auth/google/callback';
  const stateCookie = (c, v, maxAge) => cookie(cname, v, { maxAge, path: '/api/auth/google', secure: c.secure });

  app.route('GET', '/api/auth/google/start', (c) => {
    if (!on(c.env)) throw new HttpError(404, 'Google sign-in is not set up');
    const state = randHex(16), carried = carry ? String(carry(c) ?? '') : '';
    const q = new URLSearchParams({ client_id: c.env.GOOGLE_CLIENT_ID, redirect_uri: redirectUri(c), response_type: 'code', scope: 'openid email profile', state, prompt: 'select_account' });
    return [302, '', { Location: (c.env.GOOGLE_AUTH_URL || 'https://accounts.google.com/o/oauth2/v2/auth') + '?' + q, 'Set-Cookie': stateCookie(c, state + '.' + carried, 600) }];
  });

  app.route('GET', '/api/auth/google/callback', async (c) => {
    const raw = String(c.cookies[cname] || ''), dot = raw.indexOf('.');
    const saved = dot > 0 ? raw.slice(0, dot) : raw, carried = dot > 0 ? raw.slice(dot + 1) : '';   // a cookie with no carried value is still a valid state
    const back = (why) => [302, '', { Location: failPath + why, 'Set-Cookie': stateCookie(c, '', 0) }];
    if (!on(c.env)) throw new HttpError(404, 'Google sign-in is not set up');
    const state = c.query.get('state'), code = c.query.get('code');
    if (!state || !saved || state !== saved || !code) return back('denied');
    try {
      const r = await fetch(c.env.GOOGLE_TOKEN_URL || 'https://oauth2.googleapis.com/token', {
        method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ code, client_id: c.env.GOOGLE_CLIENT_ID, client_secret: c.env.GOOGLE_CLIENT_SECRET, redirect_uri: redirectUri(c), grant_type: 'authorization_code' }) });
      if (!r.ok) return back('failed');
      // The ID token comes straight from Google's token endpoint over TLS, so its signature does not need checking (Google OIDC docs).
      const claims = jwtPayload((await r.json()).id_token);
      const okIss = claims.iss === 'https://accounts.google.com' || claims.iss === 'accounts.google.com';
      const email = String(claims.email || '').toLowerCase();
      if (!okIss || claims.aud !== c.env.GOOGLE_CLIENT_ID || !(claims.exp * 1000 > Date.now()) || claims.email_verified !== true || !email || (requireSub && !claims.sub)) return back('denied');
      c.clearOauth = stateCookie(c, '', 0);
      return await onClaims(c, { ...claims, email }, carried, back);
    } catch (e) { console.error(e); return back('failed'); }
  });
  return { enabled: on };
}

/**
 * Adds Google sign-in, logout and a session loader to an app from createApp().
 * For apps with one user table and one session table. Apps with their own sign-in rules use googleFlow() instead.
 *
 * options:
 *   cookieName       session cookie name, e.g. 'efx_session'
 *   findUser(d, id)  returns the signed-in user row for a session's user_id (or null)
 *   upsertUser(c, { sub, email, name, isAdmin })  creates or updates the user; returns { id, ttlMs }
 *   failPath         where to send people when sign-in fails (default '/?login=')
 */
export function googleAuth(app, { cookieName, findUser, upsertUser, failPath = '/?login=' }) {
  const sessionCookie = (c, token, maxAge) => cookie(cookieName, token, { maxAge, secure: c.secure });

  async function createSession(d, userId, ttlMs) {
    const token = randToken();
    await d.run('INSERT INTO sessions(id,user_id,expires_at) VALUES(?,?,?)', await sha256(token), userId, iso(Date.now() + ttlMs));
    await d.run('DELETE FROM sessions WHERE expires_at < ?', iso());
    return token;
  }
  async function loadUser(c) {
    c.token = c.cookies[cookieName] || null;
    if (!c.token) return;
    const s = await c.d.one('SELECT user_id FROM sessions WHERE id=? AND expires_at>?', await sha256(c.token), iso());
    c.user = s ? await findUser(c.d, s.user_id) : null;
  }

  const flow = googleFlow(app, {
    cookieName, failPath,
    carry: (c) => encodeURIComponent(safeNext(c.query.get('next'))),
    onClaims: async (c, claims, carried) => {
      const next = safeNext(decodeURIComponent(carried));
      const name = String(claims.name || '').trim().slice(0, 80) || null;
      const u = await upsertUser(c, { sub: claims.sub, email: claims.email, name, isAdmin: adminEmails(c.env).includes(claims.email) });
      const token = await createSession(c.d, u.id, u.ttlMs);
      return [302, '', { Location: next, 'Set-Cookie': [sessionCookie(c, token, Math.floor(u.ttlMs / 1000)), c.clearOauth] }];
    },
  });

  app.route('POST', '/api/logout', async (c) => {
    if (c.token) await c.d.run('DELETE FROM sessions WHERE id=?', await sha256(c.token));
    return [200, { ok: true }, { 'Set-Cookie': sessionCookie(c, '', 0) }];
  });

  app.setLoadUser(loadUser);
  return { loadUser, createSession, enabled: flow.enabled };
}
