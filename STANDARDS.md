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
