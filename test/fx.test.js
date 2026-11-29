// fx-common tests: validation, crypto, router + CSRF, Google sign-in + sessions, outbox retry, guard.
import test from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import fs from 'node:fs';
import path from 'node:path';
import { str, int, date, oneOf, isEmail, safeEqual, hmac, iso, createApp, googleAuth, googleFlow, createOutbox, rateLimit, humanOk, safeNext, HttpError, killSwitch, hashSecret, checkSecret, randHex, sendBrevo, db } from '../src/index.mjs';
import { makeD1 } from '../dev/host.mjs';

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'fx-'));
const sqlDir = path.join(path.dirname(new URL(import.meta.url).pathname), '..', 'sql');
const migDir = path.join(tmp, 'mig');
fs.mkdirSync(migDir);
for (const f of fs.readdirSync(sqlDir)) fs.copyFileSync(path.join(sqlDir, f), path.join(migDir, f));
fs.writeFileSync(path.join(migDir, 'zz_users.sql'), 'CREATE TABLE users(id TEXT PRIMARY KEY, sub TEXT, email TEXT UNIQUE, admin INTEGER);');
test.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

test('validation throws 400 with readable messages', () => {
  assert.equal(str('  hi  ', 'Name', 1, 5), 'hi');
  assert.throws(() => str('', 'Name', 1, 5), (e) => e instanceof HttpError && e.status === 400 && /Name/.test(e.message));
  assert.throws(() => int('3.5', 'Count', 0, 9), /whole number/);
  assert.equal(date('2026-11-29T08:00:00.123Z', 'When'), '2026-11-29T08:00:00Z');
  assert.throws(() => oneOf('x', 'Kind', ['a']), /one of: a/);
  assert.equal(isEmail('a@b.co'), true);
  assert.equal(isEmail('a@b'), false);
});

test('crypto helpers', async () => {
  assert.equal(safeEqual('abc', 'abc'), true);
  assert.equal(safeEqual('abc', 'abd'), false);
  assert.equal((await hmac('k', 'm')).length, 64);
  assert.match(iso(0), /^1970-01-01T00:00:00Z$/);
  assert.equal(safeNext('/a?b=1#c'), '/a?b=1#c');
  assert.equal(safeNext('//evil.com'), '/');
  assert.equal(safeNext('https://evil.com'), '/');
});

test('router: params, CSRF header, errors and static fallthrough', async () => {
  const app = createApp();
  app.route('GET', '/api/things/:id', (c) => ({ id: c.params.id }));
  app.route('POST', '/api/things', (c) => [201, { got: c.body.x }]);
  app.route('GET', '/api/boom', () => { throw new Error('secret detail'); });
  const env = { DB: makeD1(':memory:'), ASSETS: { fetch: async () => new Response('page') } };
  const call = (m, p, body, h = {}) => app.fetch(new Request('http://x' + p, { method: m, headers: h, body: body && JSON.stringify(body) }), env, null);
  assert.deepEqual(await (await call('GET', '/api/things/a%20b')).json(), { id: 'a b' });
  assert.equal((await call('POST', '/api/things', { x: 1 })).status, 403);
  const ok = await call('POST', '/api/things', { x: 1 }, { 'x-requested-with': 'fx' });
  assert.equal(ok.status, 201);
  const boom = await call('GET', '/api/boom');
  assert.equal(boom.status, 500);
  assert.doesNotMatch(await boom.text(), /secret detail/);
  assert.equal((await call('GET', '/api/nope')).status, 404);
  const page = await call('GET', '/index.html');
  assert.equal(await page.text(), 'page');
  assert.match(page.headers.get('content-security-policy'), /default-src 'self'/);
  assert.equal((await call('GET', '/healthz')).status, 200);
});

test('Google sign-in: state check, claim checks, session cookie, logout', async () => {
  const DB = makeD1(path.join(tmp, 'auth.db'), migDir);
  let claims;
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (u) => (String(u).includes('token') ? new Response(JSON.stringify({ id_token: 'x.' + Buffer.from(JSON.stringify(claims)).toString('base64url') + '.y' })) : realFetch(u));
  try {
    const app = createApp();
    googleAuth(app, {
      cookieName: 't_session',
      findUser: (d, id) => d.one('SELECT * FROM users WHERE id=?', id),
      upsertUser: async (c, u) => {
        await c.d.run('INSERT INTO users(id,sub,email,admin) VALUES(?,?,?,?) ON CONFLICT(email) DO UPDATE SET sub=excluded.sub', u.sub, u.sub, u.email, u.isAdmin ? 1 : 0);
        return { id: u.sub, ttlMs: 3600000 };
      },
    });
    const app2 = app;
    app2.route('GET', '/api/me', (c) => ({ user: c.user && c.user.email }));
    const env = { DB, ASSETS: null, GOOGLE_CLIENT_ID: 'cid', GOOGLE_CLIENT_SECRET: 's', ADMIN_EMAILS: 'Boss@x.com' };
    let jar = '';
    const call = async (p, m = 'GET') => {
      const r = await app2.fetch(new Request('https://app.test' + p, { method: m, headers: { cookie: jar, 'x-requested-with': 'fx' } }), env, null);
      for (const s of r.headers.getSetCookie()) { const kv = s.split(';')[0]; const k = kv.split('=')[0]; jar = jar.split('; ').filter((x) => x && !x.startsWith(k + '=')).concat(kv).join('; '); }
      return r;
    };
    const start = await call('/api/auth/google/start?next=/after');
    const state = new URL(start.headers.get('location')).searchParams.get('state');
    claims = { iss: 'https://accounts.google.com', aud: 'other', exp: Date.now() / 1000 + 60, email_verified: true, email: 'boss@x.com', sub: 'u1' };
    assert.match((await call(`/api/auth/google/callback?state=${state}&code=c`)).headers.get('location'), /login=denied/, 'wrong audience');
    await call('/api/auth/google/start');
    const state2 = new URL((await call('/api/auth/google/start?next=/after')).headers.get('location')).searchParams.get('state');
    claims.aud = 'cid';
    const cb = await call(`/api/auth/google/callback?state=${state2}&code=c`);
    assert.equal(cb.headers.get('location'), '/after');
    assert.match(cb.headers.getSetCookie().join(), /t_session=[^;]{40,}; HttpOnly; SameSite=Lax; Path=\/; Max-Age=3600; Secure/);
    assert.equal((await (await call('/api/me')).json()).user, 'boss@x.com');
    assert.equal((await DB.prepare('SELECT admin FROM users').first()).admin, 1, 'ADMIN_EMAILS is case-insensitive');
    await call('/api/logout', 'POST');
    assert.equal((await (await call('/api/me')).json()).user, null);
  } finally { globalThis.fetch = realFetch; }
});

test('outbox: sends, retries with backoff, drops null renders', async () => {
  const DB = makeD1(path.join(tmp, 'mail.db'), migDir);
  let fail = true;
  const box = createOutbox(async (env, d, template, p) => {
    if (template === 'skip') return null;
    if (fail) throw new Error('render failed');
    return { subject: 'Hi ' + p.n, html: '<p>x</p>', text: 'x' };
  });
  const env = { DB, DRY_RUN: '1' };
  globalThis.__mail = [];
  await box.queue({ d: { run: (s, ...a) => DB.prepare(s).bind(...a).run() }, env }, 'a@x.com', 'hello', { n: 1 });
  let row = await DB.prepare('SELECT * FROM email_outbox').first();
  assert.equal(row.attempts, 1);
  assert.ok(Date.parse(row.next_try_at) > Date.now() + 4 * 60000, 'first retry about 5 minutes later');
  fail = false;
  await DB.prepare('UPDATE email_outbox SET next_try_at=?').bind(iso(0)).run();
  await box.drain(env);
  assert.equal(globalThis.__mail[0].subject, 'Hi 1');
  assert.equal(await DB.prepare('SELECT * FROM email_outbox').first(), null);
  await box.queue({ d: { run: (s, ...a) => DB.prepare(s).bind(...a).run() }, env }, 'a@x.com', 'skip', {});
  assert.equal(await DB.prepare('SELECT * FROM email_outbox').first(), null);
});

test('guard: rate limit and Turnstile switch off cleanly', async () => {
  await rateLimit({}, 'k');
  await assert.rejects(rateLimit({ LIMITER: { limit: async () => ({ success: false }) } }, 'k'), (e) => e.status === 429);
  await rateLimit({ LIMITER: { limit: async () => { throw new Error('down'); } } }, 'k');
  assert.equal(await humanOk({}, null), true);
  assert.equal(await humanOk({ TURNSTILE_SECRET: 's' }, 'short'), false);
});

test('kill switch: off key returns a 503 holding page, deleting it restores the app', async () => {
  const kv = new Map();
  const env = { DB: makeD1(':memory:'), ASSETS: { fetch: async () => new Response('page') }, REQUESTS: { get: async (k) => kv.get(k) ?? null } };
  const app = createApp({ appName: 'demo', holding: { title: 'Demo is resting', message: 'Back soon.' } });
  app.route('GET', '/api/ping', () => ({ ok: true }));
  const call = (p) => app.fetch(new Request('http://x' + p), env, null);
  assert.equal((await call('/api/ping')).status, 200);
  kv.set('switch:demo', 'off');
  const off = await call('/api/ping');
  assert.equal(off.status, 503);
  assert.equal(off.headers.get('cache-control'), 'no-store');
  assert.equal(off.headers.get('retry-after'), '3600');
  assert.equal(off.headers.get('x-robots-tag'), 'noindex');
  assert.match(await off.text(), /Demo is resting/);
  assert.equal((await call('/index.html')).status, 503, 'static pages are held too');
  kv.set('switch:other', 'off');
  kv.delete('switch:demo');
  assert.equal((await call('/api/ping')).status, 200, 'other apps keys do not affect this one');
  assert.equal(await killSwitch({}, 'demo'), null, 'no KV binding leaves the app on');
  assert.equal(await killSwitch({ REQUESTS: { get: async () => { throw new Error('kv down'); } } }, 'demo'), null, 'a KV fault leaves the app on');
});

test('router hooks: context, afterRoute, staticHandler and a per-route body limit', async () => {
  const seen = [];
  const app = createApp({ context: async (c) => { c.extra = 'hi'; }, afterRoute: async (c) => { seen.push(c.url.pathname); }, staticHandler: async () => new Response('custom'), bodyLimit: 20 });
  app.route('POST', '/api/small', (c) => ({ extra: c.extra }));
  app.route('POST', '/api/big', (c) => ({ n: JSON.stringify(c.body).length }), { limit: 1000 });
  const env = { DB: makeD1(':memory:') };
  const call = (p, body) => app.fetch(new Request('http://x' + p, { method: 'POST', headers: { 'x-requested-with': 'fx' }, body: JSON.stringify(body) }), env, null);
  assert.deepEqual(await (await call('/api/small', { a: 1 })).json(), { extra: 'hi' });
  assert.equal((await call('/api/small', { text: 'x'.repeat(50) })).status, 413);
  assert.equal((await call('/api/big', { text: 'x'.repeat(50) })).status, 200);
  assert.deepEqual(seen, ['/api/small', '/api/big']);
  assert.equal(await (await app.fetch(new Request('http://x/page'), env, null)).text(), 'custom');
  const arr = await app.fetch(new Request('http://x/api/big', { method: 'POST', headers: { 'x-requested-with': 'fx' }, body: '[1,2]' }), env, null);
  assert.equal((await arr.json()).n, 5, 'array bodies are passed through');
});

test('PBKDF2 secrets and chunked batches', async () => {
  const salt = randHex(16);
  const h = await hashSecret('1234', salt);
  assert.equal(h.length, 64);
  assert.equal(await checkSecret('1234', salt, h), true);
  assert.equal(await checkSecret('1235', salt, h), false);
  const calls = [];
  const d = db({ prepare: (q) => ({ bind: () => q }), batch: async (x) => { calls.push(x.length); } }, { chunk: 50 });
  await d.batch(Array.from({ length: 120 }, (_, i) => i));
  assert.deepEqual(calls, [50, 50, 20]);
});

test('googleFlow: carried value survives the round trip and onClaims decides the outcome', async () => {
  let claims;
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (u) => (String(u).includes('token') ? new Response(JSON.stringify({ id_token: 'x.' + Buffer.from(JSON.stringify(claims)).toString('base64url') + '.y' })) : realFetch(u));
  try {
    const app = createApp();
    googleFlow(app, { oauthCookie: 'my_oauth', carry: (c) => c.query.get('as') || 'admin', requireSub: false,
      onClaims: async (c, cl, carried, back) => (cl.email === 'no@x.com' ? back('noaccess') : [302, '', { Location: '/' + carried, 'Set-Cookie': c.clearOauth }]) });
    const env = { DB: makeD1(':memory:'), GOOGLE_CLIENT_ID: 'cid', GOOGLE_CLIENT_SECRET: 's' };
    let jar = '';
    const call = async (p) => {
      const r = await app.fetch(new Request('https://app.test' + p, { headers: { cookie: jar } }), env, null);
      for (const sc of r.headers.getSetCookie()) { const kv = sc.split(';')[0]; const k = kv.split('=')[0]; jar = jar.split('; ').filter((x) => x && !x.startsWith(k + '=')).concat(kv).join('; '); }
      return r;
    };
    const start = await call('/api/auth/google/start?as=student');
    assert.match(start.headers.getSetCookie().join(), /my_oauth=[0-9a-f]{32}\.student; HttpOnly; SameSite=Lax; Path=\/api\/auth\/google; Max-Age=600/);
    const state = new URL(start.headers.get('location')).searchParams.get('state');
    claims = { iss: 'https://accounts.google.com', aud: 'cid', exp: Date.now() / 1000 + 60, email_verified: true, email: 'Kid@x.com' };
    const cb = await call(`/api/auth/google/callback?state=${state}&code=c`);
    assert.equal(cb.headers.get('location'), '/student');
    assert.match(cb.headers.getSetCookie().join(), /my_oauth=; .*Max-Age=0/);
    assert.match((await call('/api/auth/google/callback?state=zzz&code=c')).headers.get('location'), /login=denied/, 'state cookie is gone');
    jar = 'my_oauth=' + state;   // a state cookie with nothing carried is still accepted, and onClaims sees an empty value
    claims.email = 'kid@x.com';
    assert.equal((await call(`/api/auth/google/callback?state=${state}&code=c`)).headers.get('location'), '/');
    const s2 = new URL((await call('/api/auth/google/start')).headers.get('location')).searchParams.get('state');
    claims.email = 'no@x.com';
    assert.match((await call(`/api/auth/google/callback?state=${s2}&code=c`)).headers.get('location'), /login=noaccess/);
  } finally { globalThis.fetch = realFetch; }
});

test('sendBrevo passes sender and reply-to through (dry run)', async () => {
  globalThis.__mail = [];
  await sendBrevo({ DRY_RUN: '1' }, { to: 'a@b.co', subject: 's', html: 'h', text: 't', from: { email: 'f@x.com', name: 'F' }, replyTo: 'r@x.com' });
  assert.deepEqual(globalThis.__mail[0].from, { email: 'f@x.com', name: 'F' });
  assert.equal(globalThis.__mail[0].replyTo, 'r@x.com');
});

test('health: records uptime, alerts once after three failures, and again on recovery', async () => {
  const { runMonitor, statusSummary, statusHtml } = await import('../src/health.mjs');
  const store = new Map();
  const REQUESTS = { get: async (k) => store.get(k) ?? null, put: async (k, v) => { store.set(k, v); }, delete: async (k) => { store.delete(k); } };
  const env = { REQUESTS, ALERT_EMAIL: 'me@example.com', DRY_RUN: '1' };
  globalThis.__mail = [];
  const t = [{ name: 'site', url: 'https://x/' }];
  const down = async () => [{ name: 'site', url: 'https://x/', ok: false, status: 503, ms: 5 }];
  const up = async () => [{ name: 'site', url: 'https://x/', ok: true, status: 200, ms: 5 }];
  await runMonitor(env, t, { check: down }); await runMonitor(env, t, { check: down });
  assert.equal(globalThis.__mail.length, 0);
  const third = await runMonitor(env, t, { check: down });
  assert.equal(third.alerts[0].kind, 'down'); assert.equal(globalThis.__mail.length, 1);
  await runMonitor(env, t, { check: down });
  assert.equal(globalThis.__mail.length, 1);
  const back = await runMonitor(env, t, { check: up });
  assert.equal(back.alerts[0].kind, 'recovered'); assert.equal(globalThis.__mail.length, 2);
  const s = await statusSummary(env);
  assert.equal(s.apps[0].uptime, 20);
  assert.match(statusHtml(s), /Up/);
  assert.match(statusHtml(null), /No checks/);
});

test('healthz: 200 with the app name, 503 when the database fails', async () => {
  const app = createApp({ appName: 'demo' });
  const ok = await app.fetch(new Request('https://x/healthz'), { DB: { prepare: () => ({ first: async () => ({}) }) } }, {});
  assert.equal(ok.status, 200); assert.deepEqual(await ok.json(), { ok: true, app: 'demo' });
  const bad = await app.fetch(new Request('https://x/healthz'), { DB: { prepare: () => ({ first: async () => { throw new Error('down'); } }) } }, {});
  assert.equal(bad.status, 503);
});

test('access: verifies the signed token and ignores the plain header once configured', async () => {
  const { verifyAccessJwt, accessEmail } = await import('../src/access.mjs');
  const kp = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
  const jwk = { ...(await crypto.subtle.exportKey('jwk', kp.publicKey)), kid: 'k1', alg: 'RS256' };
  const team = 'team.cloudflareaccess.com', aud = 'AUD1', now = 1_800_000_000_000;
  const enc = (o) => btoa(JSON.stringify(o)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const mint = async (claims, key = kp.privateKey) => {
    const head = enc({ alg: 'RS256', kid: 'k1' }), body = enc(claims);
    const sig = new Uint8Array(await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, new TextEncoder().encode(head + '.' + body)));
    return head + '.' + body + '.' + btoa(String.fromCharCode(...sig)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  };
  const fetchFn = async () => new Response(JSON.stringify({ keys: [jwk] }));
  const good = { iss: 'https://' + team, aud: [aud], email: 'Me@Example.com', exp: now / 1000 + 600 };
  const opts = { team, aud, fetchFn, now };
  assert.equal(await verifyAccessJwt(await mint(good), opts), 'me@example.com');
  assert.equal(await verifyAccessJwt(await mint({ ...good, exp: now / 1000 - 1 }), opts), null);
  assert.equal(await verifyAccessJwt(await mint({ ...good, aud: ['other'] }), opts), null);
  assert.equal(await verifyAccessJwt(await mint({ ...good, iss: 'https://evil.example.com' }), opts), null);
  const other = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign', 'verify']);
  assert.equal(await verifyAccessJwt(await mint(good, other.privateKey), opts), null);
  assert.equal(await verifyAccessJwt('a.b.c', opts), null);
  const forged = new Request('https://x/', { headers: { 'Cf-Access-Authenticated-User-Email': 'owner@example.com' } });
  assert.equal(await accessEmail(forged, { ACCESS_TEAM: team, ACCESS_AUD: aud }, opts), null);
  assert.equal(await accessEmail(forged, {}), 'owner@example.com');
  const signed = new Request('https://x/', { headers: { 'Cf-Access-Jwt-Assertion': await mint(good) } });
  assert.equal(await accessEmail(signed, { ACCESS_TEAM: team, ACCESS_AUD: aud }, opts), 'me@example.com');
});

test('health: the shown response time is the median of recent passes, so one cold start is not a slow app', async () => {
  const { runMonitor, statusSummary } = await import('../src/health.mjs');
  const store = new Map();
  const REQUESTS = { get: async (k) => store.get(k) ?? null, put: async (k, v) => { store.set(k, v); }, delete: async (k) => { store.delete(k); } };
  const env = { REQUESTS };
  const t = [{ name: 'a', url: 'https://x/' }];
  for (const ms of [60, 70, 4000]) await runMonitor(env, t, { check: async () => [{ name: 'a', url: 'https://x/', ok: true, status: 200, ms }] });
  const s = await statusSummary(env);
  assert.equal(s.apps[0].ms, 70); assert.equal(s.apps[0].last, 4000);
});
