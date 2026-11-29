// fx-common dev host: runs a Worker on Node with a SQLite file standing in for D1, and a folder standing in for ASSETS.
// For local runs and tests only. Needs Node 22.5+ (node:sqlite).
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.mjs': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8',
  '.json': 'application/json', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon', '.webp': 'image/webp', '.webmanifest': 'application/manifest+json', '.ttf': 'font/ttf' };

const arg = (v) => (v === undefined ? null : typeof v === 'boolean' ? Number(v) : v);
class Stmt {
  constructor(db, sql, args = []) { this.db = db; this.sql = sql; this.args = args; }
  bind(...a) { return new Stmt(this.db, this.sql, a.map(arg)); }
  async first() { const r = this.db.prepare(this.sql).get(...this.args); return r ? { ...r } : null; }
  async all() { return { results: this.db.prepare(this.sql).all(...this.args).map((r) => ({ ...r })), success: true, meta: {} }; }
  async run() { const r = this.db.prepare(this.sql).run(...this.args); return { success: true, meta: { last_row_id: Number(r.lastInsertRowid), changes: r.changes } }; }
}

/** Minimal D1 look-alike over node:sqlite. Applies every .sql file in migrationsDir, in name order, once. */
export function makeD1(file, migrationsDir) {
  const db = new DatabaseSync(file);
  db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; CREATE TABLE IF NOT EXISTS _migrations(name TEXT PRIMARY KEY)');
  if (migrationsDir) {
    for (const f of fs.readdirSync(migrationsDir).filter((x) => x.endsWith('.sql')).sort()) {
      if (db.prepare('SELECT 1 FROM _migrations WHERE name=?').get(f)) continue;
      db.exec(fs.readFileSync(path.join(migrationsDir, f), 'utf8'));
      db.prepare('INSERT INTO _migrations(name) VALUES(?)').run(f);
    }
  }
  return {
    prepare: (sql) => new Stmt(db, sql),
    async batch(stmts) {
      db.exec('BEGIN');
      try { const out = []; for (const s of stmts) out.push(await s.run()); db.exec('COMMIT'); return out; }
      catch (e) { db.exec('ROLLBACK'); throw e; }
    },
  };
}

/** ASSETS look-alike: serves files from publicDir; /x serves x.html, like Cloudflare's html_handling default. */
export function makeAssets(publicDir) {
  const root = path.resolve(publicDir);
  return {
    async fetch(request) {
      let p = decodeURIComponent(new URL(request.url).pathname);
      if (p.endsWith('/')) p += 'index.html';
      else if (!path.extname(p)) p += '.html';
      const file = path.normalize(path.join(root, p));
      if (p.includes('..') || !file.startsWith(root + path.sep) || !fs.existsSync(file) || !fs.statSync(file).isFile()) return new Response('Not found', { status: 404 });
      return new Response(fs.readFileSync(file), { headers: { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream' } });
    },
  };
}

/**
 * Starts a local HTTP server for a Worker.
 * options: worker (the default export), publicDir, migrationsDir, dbFile, envKeys (read live from process.env), extraEnv (fixed extra bindings, e.g. a fake EMAIL), port, host.
 * Sets cf-connecting-ip from the socket address, as Cloudflare does.
 */
export function startHost({ worker, publicDir, migrationsDir, dbFile, envKeys = [], extraEnv = {}, port = Number(process.env.PORT) || 3000, host = process.env.HOST || '127.0.0.1', name = 'Worker' }) {
  fs.mkdirSync(path.dirname(dbFile), { recursive: true });
  const env = { DB: makeD1(dbFile, migrationsDir), ASSETS: makeAssets(publicDir), ...extraEnv };
  for (const k of envKeys) Object.defineProperty(env, k, { get: () => process.env[k], enumerable: true });
  const ctx = { waitUntil: (p) => { Promise.resolve(p).catch((e) => console.error(e)); } };
  const server = http.createServer(async (req, res) => {
    const chunks = []; for await (const ch of req) chunks.push(ch);
    const headers = new Headers(); for (const [k, v] of Object.entries(req.headers)) headers.set(k, Array.isArray(v) ? v.join(', ') : v);
    headers.set('cf-connecting-ip', req.socket.remoteAddress || '?');
    const body = req.method === 'GET' || req.method === 'HEAD' ? undefined : Buffer.concat(chunks);
    const r = await worker.fetch(new Request(`http://${req.headers.host || 'localhost'}${req.url}`, { method: req.method, headers, body }), env, ctx);
    const out = {}; r.headers.forEach((v, k) => { out[k] = v; });
    const cookies = r.headers.getSetCookie(); if (cookies.length) out['set-cookie'] = cookies;
    res.writeHead(r.status, out); res.end(Buffer.from(await r.arrayBuffer()));
  });
  return new Promise((resolve) => server.listen(port, host, () => { console.log(`${name} (local) on http://localhost:${server.address().port}`); resolve({ server, env }); }));
}
