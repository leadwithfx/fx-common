// fx-common access: identity from Cloudflare Access, verified from its signed token (Cf-Access-Jwt-Assertion).
// The plain Cf-Access-Authenticated-User-Email header is only trustworthy on a hostname that an Access application covers,
// so a Worker served on several hostnames reads the signed token instead and ignores the plain header once it is configured.
// Settings: ACCESS_TEAM (for example lively-wildflower-5fc2.cloudflareaccess.com) and ACCESS_AUD (the application's AUD tag). Neither is secret.

const b64uToBytes = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(s.length / 4) * 4, '=')), (c) => c.charCodeAt(0));
const keyCache = new Map(); // team -> { at, keys }
const KEY_TTL_MS = 60 * 60 * 1000;

async function signingKeys(team, fetchFn, now) {
  const hit = keyCache.get(team);
  if (hit && now - hit.at < KEY_TTL_MS) return hit.keys;
  const r = await fetchFn(`https://${team}/cdn-cgi/access/certs`);
  if (!r.ok) throw new Error('certs ' + r.status);
  const keys = (await r.json()).keys || [];
  keyCache.set(team, { at: now, keys });
  return keys;
}

/** Returns the verified lower-case email in an Access token, or null. Never throws. */
export async function verifyAccessJwt(token, { team, aud, fetchFn = fetch, now = Date.now() } = {}) {
  try {
    if (!token || !team || !aud) return null;
    const [h, p, s] = String(token).split('.');
    if (!h || !p || !s) return null;
    const dec = new TextDecoder();
    const header = JSON.parse(dec.decode(b64uToBytes(h)));
    if (header.alg !== 'RS256') return null;
    let jwk = (await signingKeys(team, fetchFn, now)).find((k) => k.kid === header.kid);
    if (!jwk) { keyCache.delete(team); jwk = (await signingKeys(team, fetchFn, now)).find((k) => k.kid === header.kid); }
    if (!jwk) return null;
    const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    const ok = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, b64uToBytes(s), new TextEncoder().encode(h + '.' + p));
    if (!ok) return null;
    const c = JSON.parse(dec.decode(b64uToBytes(p)));
    const auds = Array.isArray(c.aud) ? c.aud : [c.aud];
    if (c.iss !== 'https://' + team || !auds.includes(aud)) return null;
    const t = Math.floor(now / 1000);
    if (typeof c.exp !== 'number' || c.exp <= t || (typeof c.nbf === 'number' && c.nbf > t + 60)) return null;
    return typeof c.email === 'string' && c.email ? c.email.trim().toLowerCase() : null;
  } catch { return null; }
}

/**
 * The signed-in email for a request, or null.
 * When ACCESS_TEAM and ACCESS_AUD are set, only a verified token counts (the plain header is ignored, so it cannot be forged).
 * When they are not set, it falls back to the plain header, which is only safe on hostnames that Access covers.
 */
export async function accessEmail(request, env, opts = {}) {
  if (env.ACCESS_TEAM && env.ACCESS_AUD) return verifyAccessJwt(request.headers.get('Cf-Access-Jwt-Assertion'), { team: env.ACCESS_TEAM, aud: env.ACCESS_AUD, ...opts });
  return (request.headers.get('Cf-Access-Authenticated-User-Email') || '').trim().toLowerCase() || null;
}
