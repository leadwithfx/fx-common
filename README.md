# fx-common

Shared building blocks for Freddie Xavier's Cloudflare Worker apps (EventFX, Tiny Skool, the Lead with FX site). Built with Claude.

fx-common holds behaviour only. Each app keeps its own brand: colours, fonts and logo live in the app's `theme.css` as design tokens, on top of the unbranded `ui/base.css` here.

## Modules

| Import | What it gives you |
| --- | --- |
| `fx-common/core` | `HttpError`, `iso`, Web Crypto helpers (`randToken`, `sha256`, `hmac`, `safeEqual`, `hashSecret`, `checkSecret`), D1 wrapper `db()` (optional batch chunking), validators (`str`, `int`, `date`, `oneOf`, `isEmail`), `htmlEsc` |
| `fx-common/http` | `createApp()` router with CSRF header check, JSON errors, security headers and static assets, a per-app kill switch (`appName`), and hooks (`context`, `afterRoute`, `staticHandler`, per-route body limit); `killSwitch`, `send`, `cookie`, `parseCookies` |
| `fx-common/auth` | `googleAuth(app, { cookieName, findUser, upsertUser })`: Google sign-in (OIDC code flow), database sessions, logout, `ADMIN_EMAILS`. `googleFlow(app, { carry, onClaims })`: the same sign-in plumbing for apps that decide who may sign in themselves |
| `fx-common/mail` | `createOutbox(render)`: Brevo transactional email through a D1 outbox with retry backoff; `sendBrevo` (sender and reply-to can be set per message) |
| `fx-common/guard` | `humanOk` (Turnstile), `rateLimit` (Workers rate limit binding), `clientIp` |
| `fx-common/dev` | `startHost()`: runs a Worker on Node with SQLite standing in for D1, for local runs and tests |
| `ui/fx.js`, `ui/base.css` | Browser kit: fetch wrapper with the CSRF header, DOM builder, sign-in bar, unbranded layout using design tokens |
| `src/health.mjs` | Endpoint checks, rolling uptime record, e-mail alerts and a status view (see STANDARDS.md, Observability) |
| `src/access.mjs` | Verified Cloudflare Access identity from the signed token (see STANDARDS.md, Gated areas) |
| `sql/` | Tables the modules need (`sessions`, `email_outbox`); copy into the app's migrations |

`fx-common` (the root import) re-exports everything except the Node-only dev host.

Team rules (the per-app kill switch, hostnames and repo rules) are in [STANDARDS.md](STANDARDS.md).

## Using it in an app

```jsonc
// package.json
"dependencies": { "fx-common": "github:leadwithfx/fx-common#<commit sha>" }   // needs build credentials while this repo is private
```

```js
import { createApp, googleAuth, createOutbox } from 'fx-common';
const app = createApp();
googleAuth(app, { cookieName: 'app_session', findUser, upsertUser });
app.route('GET', '/api/things/:id', (c) => ({ id: c.params.id }));
export default { fetch: app.fetch };
```

Apps pin a commit (each release is listed below), so a change here never reaches an app until that app moves its pin. While this repo is private, apps copy it into `vendor/fx-common` at the pinned commit with a sync script (Tiny Skool has `scripts/sync-fx-common.sh`), so a Cloudflare build needs no token.

## Releases

| Version | Commit | Notes |
| --- | --- | --- |
| 0.2.2 | see git log | `googleFlow` accepts a state cookie with no carried value |
| 0.2.1 | see git log | Dev host: extra bindings, client address header, more file types |
| 0.2.0 | `47cbe84` | Kill switch and hooks in `createApp`, `googleFlow`, PBKDF2 helpers, per-message sender in `sendBrevo` |
| 0.1.0 | `2e5bbab` | First release: router, Google sign-in, sessions, Brevo outbox, guard, dev host, browser kit |

## Migration plan

| App | Replaces with fx-common | Keeps its own |
| --- | --- | --- |
| EventFX | Done in v0.1.0: router, sign-in, sessions, outbox, dev host, browser kit | Events, bookings, theme |
| learning-quest (Tiny Skool) | Done 29 Nov 2026 on v0.2.2: router, CSRF check, kill switch, Google sign-in plumbing, Brevo send, PBKDF2 helpers, dev host | Student and staff session tables, sign-in rules, pages, lessons, quests, AI features, theme |
| leadwithfx site worker | Brevo outbox, Turnstile, rate limit, validation | Quiz and subscribe flows, theme |

## Tests

```
npm test
```

## Licence

All rights reserved. The repo is private.
