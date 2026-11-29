// fx-common health: synthetic endpoint checks, a rolling uptime record in KV, e-mail alerts, and a status view.
// One monitor Worker runs checkTargets on a cron trigger and stores the result. Any app can then show it with statusSummary.
// Needs the shared KV namespace bound as REQUESTS. Keys: health:latest, health:hist, health:ms, health:fails:<name>, health:alerted:<name>.
import { sendBrevo } from './mail.mjs';
import { htmlEsc } from './core.mjs';

const HIST_LEN = 288; // 24 hours at one check every 5 minutes
const MS_KEEP = 5; // response times kept per target; the status view shows their median so one cold start does not read as a slow app
const median = (a) => { const b = [...a].sort((x, y) => x - y); return b[Math.floor(b.length / 2)]; };

/** Fetches each target { name, url, expect } and returns [{ name, url, ok, status, ms }]. expect is a substring the body must contain (optional). */
export async function checkTargets(targets, { fetchFn = fetch, timeoutMs = 8000, now = () => Date.now() } = {}) {
  return Promise.all(targets.map(async (t) => {
    const t0 = now();
    try {
      const r = await fetchFn(t.url, { redirect: 'follow', signal: AbortSignal.timeout(timeoutMs) });
      let ok = r.ok;
      if (ok && t.expect) ok = (await r.text()).includes(t.expect);
      return { name: t.name, url: t.url, ok, status: r.status, ms: now() - t0 };
    } catch { return { name: t.name, url: t.url, ok: false, status: 0, ms: now() - t0 }; }
  }));
}

const getJson = async (kv, k, fallback) => { try { return JSON.parse((await kv.get(k)) || 'null') ?? fallback; } catch { return fallback; } };

/**
 * Runs the checks, records them, and e-mails env.ALERT_EMAIL when a target fails failAfter times in a row (once), and again when it recovers.
 * Never throws: a KV or mail fault must not stop the cron trigger.
 */
export async function runMonitor(env, targets, { failAfter = 3, now = Date.now(), check = checkTargets } = {}) {
  const results = await check(targets);
  const out = { results, alerts: [] };
  if (!env.REQUESTS) return out;
  try {
    const hist = await getJson(env.REQUESTS, 'health:hist', {});
    const msHist = await getJson(env.REQUESTS, 'health:ms', {});
    for (const r of results) {
      if (r.ok) { msHist[r.name] = [...(msHist[r.name] || []), r.ms].slice(-MS_KEEP); r.last = r.ms; r.ms = median(msHist[r.name]); }
      hist[r.name] = ((hist[r.name] || '') + (r.ok ? '1' : '0')).slice(-HIST_LEN);
      const fk = 'health:fails:' + r.name, ak = 'health:alerted:' + r.name;
      if (r.ok) {
        if (await env.REQUESTS.get(ak)) { out.alerts.push({ name: r.name, kind: 'recovered' }); await env.REQUESTS.delete(ak); await notify(env, r.name + ' is back', r.name + ' is responding again (' + r.url + ').'); }
        await env.REQUESTS.delete(fk);
      } else {
        const n = Number((await env.REQUESTS.get(fk)) || 0) + 1;
        await env.REQUESTS.put(fk, String(n), { expirationTtl: 86400 });
        if (n === failAfter) { out.alerts.push({ name: r.name, kind: 'down' }); await env.REQUESTS.put(ak, '1', { expirationTtl: 7 * 86400 }); await notify(env, r.name + ' is not responding', r.name + ' failed ' + failAfter + ' checks in a row (' + r.url + ', last status ' + r.status + ').'); }
      }
    }
    await env.REQUESTS.put('health:hist', JSON.stringify(hist));
    await env.REQUESTS.put('health:ms', JSON.stringify(msHist));
    await env.REQUESTS.put('health:latest', JSON.stringify({ at: new Date(now).toISOString(), results }));
  } catch (e) { console.error('monitor', e); }
  return out;
}

async function notify(env, subject, text) {
  if (!env.ALERT_EMAIL || (!env.BREVO_API_KEY && env.DRY_RUN !== '1')) return;
  try { await sendBrevo(env, { to: env.ALERT_EMAIL, subject: 'Lead with FX: ' + subject, html: '<p>' + htmlEsc(text) + '</p>', text, from: env.FROM_EMAIL ? { email: env.FROM_EMAIL, name: 'Lead with FX monitor' } : undefined }); } catch (e) { console.error('notify', e); }
}

/** Latest check plus 24 hour uptime per target: { at, apps: [{ name, url, ok, status, ms, uptime }] }, or null when nothing is recorded. */
export async function statusSummary(env) {
  if (!env.REQUESTS) return null;
  const latest = await getJson(env.REQUESTS, 'health:latest', null);
  if (!latest) return null;
  const hist = await getJson(env.REQUESTS, 'health:hist', {});
  return { at: latest.at, apps: latest.results.map((r) => { const h = hist[r.name] || ''; return { ...r, uptime: h ? Math.round((1000 * [...h].filter((c) => c === '1').length) / h.length) / 10 : null }; }) };
}

/** A small self-contained HTML status view. The caller decides who may see it. */
export function statusHtml(s, { title = 'Status' } = {}) {
  const rows = !s ? '<p>No checks recorded yet.</p>' : s.apps.map((a) => `<tr><td>${htmlEsc(a.name)}</td><td style="color:${a.ok ? '#1a7f4b' : '#b42318'};font-weight:600">${a.ok ? 'Up' : 'Down'}</td><td>${a.ms} ms</td><td>${a.uptime == null ? '' : a.uptime + '%'}</td></tr>`).join('');
  const table = !s ? rows : `<table style="margin:0 auto;border-collapse:collapse;text-align:left"><thead><tr><th style="padding:6px 16px">App</th><th style="padding:6px 16px">Now</th><th style="padding:6px 16px">Response</th><th style="padding:6px 16px">24 h uptime</th></tr></thead><tbody>${rows}</tbody></table><p style="color:#667">Last check ${htmlEsc(s.at)}. Checked every 5 minutes.</p>`;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>${htmlEsc(title)}</title></head><body style="font-family:system-ui,sans-serif;text-align:center;padding:8vh 24px;color:#12294D"><h1>${htmlEsc(title)}</h1>${table}</body></html>`;
}
