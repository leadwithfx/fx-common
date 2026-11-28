// fx-common browser helpers: fetch wrapper with the CSRF header, tiny DOM builder, formatting, sign-in bar.
// Unbranded: pages get their look from the app's theme.css (design tokens) on top of fx-common base.css.
export const api = async (method, url, body) => {
  const res = await fetch(url, { method, headers: { 'Content-Type': 'application/json', 'X-Requested-With': 'fx' }, body: body === undefined ? undefined : JSON.stringify(body) });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Something went wrong');
  return data;
};
export const $ = (sel, root = document) => root.querySelector(sel);
export const el = (tag, attrs = {}, ...kids) => {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) { if (k === 'class') n.className = v; else if (k.startsWith('on')) n.addEventListener(k.slice(2), v); else if (v !== null && v !== undefined && v !== false) n.setAttribute(k, v); }
  for (const k of kids.flat()) if (k !== null && k !== undefined && k !== false) n.append(k instanceof Node ? k : String(k));
  return n;
};
export const money = (cents) => (cents ? '$' + (cents / 100).toFixed(cents % 100 ? 2 : 0) : 'Free');
export const when = (s) => new Date(s).toLocaleString('en-AU', { timeZone: 'Australia/Sydney', dateStyle: 'full', timeStyle: 'short' });
export const signInUrl = () => '/api/auth/google/start?next=' + encodeURIComponent(location.pathname + location.search + location.hash);
/** Fills #bar with the app name and sign-in links. options.brand: app name; options.links(user): extra links. */
export async function header({ brand = document.title, links } = {}) {
  const { user } = await api('GET', '/api/me');
  const bar = $('#bar');
  if (bar) {
    bar.replaceChildren(el('a', { href: '/', class: 'brand' }, brand), el('span', { class: 'grow' }),
      user ? [...(links ? links(user) : []),
        el('button', { class: 'link', onclick: async () => { await api('POST', '/api/logout'); location.reload(); } }, 'Sign out')]
        : el('a', { href: signInUrl(), class: 'btn' }, 'Sign in with Google'));
  }
  return user;
}
export const flash = (msg, bad) => { const f = $('#flash'); if (!f) return alert(msg); f.textContent = msg; f.className = bad ? 'flash bad' : 'flash'; f.hidden = false; f.scrollIntoView({ block: 'nearest' }); };
