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
 * Adds Google sign-in, logout and a session loader to an app from createApp().
 *
 * options:
 *   cookieName       session cookie name, e.g. 'efx_session'
 *   findUser(d, id)  returns the signed-in user row for a session's user_id (or null)
 *   upsertUser(c, { sub, email, name, isAdmin })  creates or updates the user; returns { id, ttlMs }
 *   failPath         where to send people when sign-in fails (default '/?login=')
 */
export function googleAuth(app, { cookieName, findUser, upsertUser, failPath = '/?login=' }) {
  const on = (env) => !!(env.GOOGLE_CLIENT_ID && env.GOOGLE_CLIENT_SECRET);
  const redirectUri = (c) => c.url.origin + '/api/auth/google/callback';
  const oauthCookie = (c, v, maxAge) => cookie(cookieName + '_oauth', v, { maxAge, path: '/api/auth/google', secure: c.secure });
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

  app.route('GET', '/api/auth/google/start', (c) => {
    if (!on(c.env)) throw new HttpError(404, 'Google sign-in is not set up');
    const state = randHex(16), next = safeNext(c.query.get('next'));
    const q = new URLSearchParams({ client_id: c.env.GOOGLE_CLIENT_ID, redirect_uri: redirectUri(c), response_type: 'code', scope: 'openid email profile', state, prompt: 'select_account' });
    return [302, '', { Location: (c.env.GOOGLE_AUTH_URL || 'https://accounts.google.com/o/oauth2/v2/auth') + '?' + q,
      'Set-Cookie': oauthCookie(c, state + '.' + encodeURIComponent(next), 600) }];
  });

  app.route('GET', '/api/auth/google/callback', async (c) => {
    const raw = String(c.cookies[cookieName + '_oauth'] || '');
    const dot = raw.indexOf('.'), saved = dot > 0 ? raw.slice(0, dot) : '', next = safeNext(decodeURIComponent(raw.slice(dot + 1)));
    const back = (why) => [302, '', { Location: failPath + why, 'Set-Cookie': oauthCookie(c, '', 0) }];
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
      if (!okIss || claims.aud !== c.env.GOOGLE_CLIENT_ID || !(claims.exp * 1000 > Date.now()) || claims.email_verified !== true || !email || !claims.sub) return back('denied');
      const name = String(claims.name || '').trim().slice(0, 80) || null;
      const u = await upsertUser(c, { sub: claims.sub, email, name, isAdmin: adminEmails(c.env).includes(email) });
      const token = await createSession(c.d, u.id, u.ttlMs);
      return [302, '', { Location: next, 'Set-Cookie': [sessionCookie(c, token, Math.floor(u.ttlMs / 1000)), oauthCookie(c, '', 0)] }];
    } catch (e) { console.error(e); return back('failed'); }
  });

  app.route('POST', '/api/logout', async (c) => {
    if (c.token) await c.d.run('DELETE FROM sessions WHERE id=?', await sha256(c.token));
    return [200, { ok: true }, { 'Set-Cookie': sessionCookie(c, '', 0) }];
  });

  app.setLoadUser(loadUser);
  return { loadUser, createSession, enabled: on };
}
