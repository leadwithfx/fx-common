// fx-common mail: Brevo transactional email through a D1 outbox with retry (pattern from the leadwithfx worker).
// Needs the email_outbox table (sql/email_outbox.sql).
import { db, iso } from './core.mjs';

/** from is { email, name } and replyTo an address; both are optional (the sender defaults to MAIL_FROM). */
export async function sendBrevo(env, { to, subject, html, text, from, replyTo }) {
  if (env.DRY_RUN === '1') { (globalThis.__mail ||= []).push({ to, subject, html, text, from, replyTo }); return; }
  if (!env.BREVO_API_KEY) throw new Error('BREVO_API_KEY is not set');
  const r = await fetch('https://api.brevo.com/v3/smtp/email', { method: 'POST',
    headers: { 'api-key': env.BREVO_API_KEY, 'content-type': 'application/json', accept: 'application/json' },
    body: JSON.stringify({ sender: from || { email: env.MAIL_FROM, name: env.MAIL_FROM_NAME || 'Lead with FX' }, to: [{ email: to }], subject, htmlContent: html, textContent: text, ...(replyTo ? { replyTo: { email: replyTo } } : {}) }) });
  if (!r.ok) throw new Error('Brevo ' + r.status);
}

/**
 * Creates an outbox bound to the app's templates.
 * render(env, d, template, payload) returns { subject, html, text }, or null to drop the message.
 */
export function createOutbox(render, { maxAttempts = 8, batch = 20, baseDelayMs = 5 * 60000 } = {}) {
  /** Sends what is due. Failed sends retry with backoff (5, 10, 20... minutes) and stop after maxAttempts. */
  async function drain(env) {
    const d = db(env.DB);
    const rows = await d.all('SELECT * FROM email_outbox WHERE next_try_at<=? AND attempts<? ORDER BY id LIMIT ?', iso(), maxAttempts, batch);
    for (const row of rows) {
      try {
        const m = await render(env, d, row.template, JSON.parse(row.payload));
        if (m) await sendBrevo(env, { to: row.to_email, ...m });
        await d.run('DELETE FROM email_outbox WHERE id=?', row.id);
      } catch (e) {
        await d.run('UPDATE email_outbox SET attempts=attempts+1, next_try_at=?, last_error=? WHERE id=?', iso(Date.now() + baseDelayMs * 2 ** row.attempts), String(e.message).slice(0, 300), row.id);
      }
    }
  }
  /** Queues a message and tries to send it straight away (after the response, when ctx is available). */
  async function queue(c, to, template, payload) {
    await c.d.run('INSERT INTO email_outbox(to_email,template,payload) VALUES(?,?,?)', to, template, JSON.stringify(payload));
    const p = drain(c.env).catch((e) => console.error('outbox', e));
    if (c.ctx && c.ctx.waitUntil) c.ctx.waitUntil(p); else await p;
  }
  return { drain, queue };
}
