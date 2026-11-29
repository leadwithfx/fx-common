# Standards

These apply to every app in the leadwithfx GitHub account and Cloudflare account. fx-common holds the code. This file holds the rules.

## Per-app kill switch

Any app can be switched off without a deploy and without touching the others.

- State lives in the `REQUESTS` KV namespace, one key per app: `switch:<app>`.
- Names in use: `portfolio`, `coaching`, `tinyskool`. New apps use the app's own name, for example `goals` and `events`.
- Set the key to `off` to switch the app off. Delete the key to bring it back.
- Check the key at the start of `fetch`, before any routing. If it is `off`, return a 503 holding page with `Cache-Control: no-store`, `Retry-After: 3600` and `X-Robots-Tag: noindex`.
- Expect up to about a minute before the change reaches every edge location. The state survives deploys.
- Bind the namespace to the Worker as `REQUESTS`. Do not reuse or delete the data keys that share the namespace.
- Test each new app: set the key to `off`, confirm the 503 page, delete the key, confirm the app returns.

## Hostnames

- Apps use `<app>.leadwithfx.com`. Tiny Skool keeps its own domain, tinyskool.com.
- A new hostname can be added to an existing Worker as a custom domain. Use one Worker for apps that share code and secrets, and a separate Worker when they do not.
- Build every redirect and callback URL from the request (`new URL(request.url).origin`), never from a fixed constant, so each hostname stays on its own host.
- Add each hostname's Google sign-in callback to the OAuth client's authorised redirect URIs. Google can take from a few minutes to a few hours to apply the change.
- Keep one switch key per app, even when apps share a Worker, so one hostname can be paused alone.

## Repositories

- Every repo is private except `leadwithfx`, the public profile repo.
- Apps pin fx-common by commit SHA and move the pin deliberately. fx-common is private, so apps copy it into `vendor/fx-common` with a sync script and record the commit, which means a Cloudflare build needs no GitHub token.
- The kill switch comes from fx-common: pass `appName` to `createApp` and the `switch:<appName>` check runs before anything else.
- Secrets live in Cloudflare settings, never in a repo.
- Decisions that shape an app are written as ADRs in that app's `docs/adr/`.

## Observability

Every app is watched from one place and can be seen on one page. A new app is not finished until it is on the monitor.

1. **Health route.** Each app answers `GET /healthz` with `{ ok: true, app }` and 200 when it can reach its database, and 503 when it cannot. `createApp` provides this route, and apps that do not use `createApp` add the same route by hand. The route is public and returns no data.
2. **Monitor target.** Add the app to `TARGETS` in the clarity-report Worker (name and `/healthz` URL). The monitor checks every target every 5 minutes, keeps a rolling 24-hour record in the shared KV namespace (`health:*` keys), and emails `ALERT_EMAIL` after three failed checks in a row, then again on recovery. The status page shows the median response time of the last five passing checks, so a single cold start does not read as a slow app. Add the target in the same change that first deploys the app.
3. **Status page.** The portfolio Worker shows the record at `/admin/status` for the owner only, through `statusSummary` and `statusHtml` from the health module.
4. **Traffic.** Turn on Cloudflare Web Analytics for the zone (automatic setup, cookieless) when the first hostname goes live.
5. **Errors.** The Cloudflare monitor "Worker errors rising" (Observability, Monitors) covers every Worker on the account, so a new Worker needs no extra step.
6. **Logs.** Write one JSON line per notable event with `console.log(JSON.stringify({ event, ... }))`, and keep Workers observability enabled in `wrangler.jsonc`. Never log email addresses, tokens or message bodies.

Decision owner: Freddie Xavier. Known limit: the monitor runs on the same platform as the apps, so a platform-wide outage would silence it too.

## Gated areas (Cloudflare Access)

1. **Cover every hostname.** An Access application only protects the hostnames and paths listed in its destinations. When a Worker gains a hostname, add that hostname with the same gated paths to the Access application in the same change. A Worker served on a hostname that Access does not cover receives no identity from Access.
2. **Read the signed token, never the plain header.** Use `accessEmail(request, env)` from the access module, with `ACCESS_TEAM` and `ACCESS_AUD` set in `wrangler.jsonc` (neither is secret). With both set, only a verified `Cf-Access-Jwt-Assertion` counts and the plain `Cf-Access-Authenticated-User-Email` header is ignored, because a visitor can send that header on any hostname Access does not cover.
3. **Decide the role in the Worker.** Access proves who the person is. The Worker still decides what that person may do (owner by `OWNER_EMAIL`, others from stored records).

Decision owner: Freddie Xavier. First applied to the portfolio Worker on 29 Nov 2026 after a review found its custom hostnames outside the Access application.

