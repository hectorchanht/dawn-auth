# @dawn-studio/auth

**[繁體中文](README.md) | [English](README.en.md)**

The Dawn Studio **app-auth standard**, extracted from OpenMusic (the reference implementation, live since 2026-10-20):

- **Magic link** — click to sign in (15-min, single-use; mail-scanner-safe: the link lands on a page that POSTs the token, so prefetch can't burn it)
- **6-digit code** — in the same email, typed into the app (the native path: no browser, no deep link)
- **Google sign-in** — no Firebase, no new infra: Google only proves identity via ID token (RS256 vs Google JWKS); the app's own session infra takes over

Link and code are **two credentials for one login intent**: either consumes it; both single-use, 15-min; the code dies after 5 wrong attempts. Same-email Google + magic-link + code resolve to **one user row** (upsert by email). Sessions slide: 30 days from the last extension, at most 180 days from sign-in. They are stored as `SHA-256('session:'+token)` in D1, carried in an httpOnly cookie on web and as `Authorization: Bearer` on native.

Edge-safe (Web Crypto only), **zero runtime dependencies**, framework-agnostic.

## Install

```bash
npm i @dawn-studio/auth
```

npm has 0.2.1. For a newer version, use the prebuilt file of its GitHub release as the
dependency: `"@dawn-studio/auth": "https://github.com/hectorchanht/dawn-auth/releases/download/v0.6.1/dawn-studio-auth-0.6.1.tgz"`.
Pinning `github:hectorchanht/dawn-auth#<sha>` works on Cloudflare Pages and GitHub Actions,
but Cloudflare Workers Builds fails on it (OwnerLedgr, 2026-12-28). To add a release:
`npm pack`, then `gh release create v<version> <file>.tgz`.

## Setup

```ts
import { defineAuth, createD1Store } from '@dawn-studio/auth';

// One call per app. `from` is REQUIRED (own-domain rule: every app sends from its
// own domain — never a borrowed one). Missing `from` throws at boot, not at the
// first sign-in attempt.
export const auth = defineAuth({
  appName: 'Clipbin',
  domain: 'clipbin.lol',
  from: 'Clipbin <login@clipbin.lol>',
  resendApiKey: process.env.RESEND_API_KEY,
  googleClientId: 'YOUR-WEB-CLIENT-ID.apps.googleusercontent.com', // public, not a secret
  nativeSchemes: ['clipbin://'], // omit for web-only apps
});

export const store = createD1Store(env.ACCOUNTS_DB);
```

Apply `schema.sql` to a **dedicated** D1 database (PII isolation: emails live here, never in the analytics DB):

```bash
wrangler d1 execute accounts --file=node_modules/@dawn-studio/auth/schema.sql
```

### Upgrading a database from before 0.4.0

`users` has a `deleted_at` column since 0.4.0. `schema.sql` cannot add it to an existing table, so apply the migration once:

```bash
wrangler d1 execute accounts --remote --file=node_modules/@dawn-studio/auth/migrations/0001_users_deleted_at.sql
```

Package and migration can ship in either order: without the column, sign-in works as before.

### Deleting a user

Soft delete by default: `UPDATE users SET deleted_at = <epoch ms> WHERE id = ?`. The user's sessions stop working at once. Signing in again with the same address opens a new, empty account; the old row stays, with its email renamed to `deleted:<id>:<email>`. To restore a user, set `deleted_at` back to `NULL` (and the email, if it was renamed).

A soft-deleted row still holds the email. For an erasure request (GDPR Art. 17), really delete the row and record the reason.

An app with its own `AuthStore` applies the same rules in `findUserByEmail`, `createUser` and `findSessionUser`.

### Databases from before 0.5.0

From 0.5.0 `sessions` has `created_at`, which the 180-day cap counts from. Apply once:

```bash
wrangler d1 execute accounts --remote --file=node_modules/@dawn-studio/auth/migrations/0002_sessions_created_at.sql
```

Package first or migration first, both work: without the column, sessions keep their fixed 30 days. An app with its own `AuthStore` gets sliding sessions by adding `findSession` and `extendSession`.

### Without a migration step

An app that cannot apply SQL before its code deploys calls this before the store reads or writes a session (since 0.6.0):

```ts
await ensureAuthSchema(env.ACCOUNTS_DB); // once per isolate; only adds
```

It creates `sessions` when the app has no such table, and adds the two columns above. `users` must already exist. Use this or the migration files, not both: the files fail on a column that is already there.

### Subdomain sign-in

An app whose `domain` is on `dawnstudio.app` sets its cookie for `.dawnstudio.app`. The cookie then reaches every subdomain, but one sign-in for two apps also needs the same `cookieName` **and** the same accounts database: a session is a row in the database that issued it. Do not share a `cookieName` between apps with separate databases, because each sign-in would overwrite the other app's session. A browser refuses this cookie on any other host (a `workers.dev` preview, localhost): use `cookie: { domain: '' }` there.

### Decision: no shared accounts database (2026-12-28)

Each app keeps its own accounts database. Reasons:

- **It would reach few apps.** Only hosts on `dawnstudio.app` can share a cookie. `openmusic.lol`, `clipbin.lol`, `holdr.lol`, `ownerledgr.com` and `pennyvest.space` cannot, whatever the database.
- **The apps on that domain mostly do not use the cookie.** OpenMovies and OpenQ sign in with a bearer token, so a shared database alone would still not sign anyone in elsewhere.
- **It saves little.** An active user now signs in once per 180 days in each app, not once a month.
- **It costs a lot.** User ids are different in every app and other tables point at them, so each app needs an id migration. Afterwards one leak, outage or bad migration reaches every app, and all emails sit in one place.

If one sign-in is wanted later, build one sign-in page (for example `accounts.dawnstudio.app`) that proves the email and sends the browser back with a single-use code, as OpenID Connect does. Each app exchanges the code for its own session and matches the user by email. That works on every domain and needs no shared database. Reopen this when people really use several Dawn apps, or when two apps need the same person's data.

## Server routes

The service layer owns the semantics; your routes own the HTTP shape (guards, CORS, body parsing). SvelteKit example:

```ts
// POST /api/auth/magic-link
import { requestMagicLink, requestIp } from '@dawn-studio/auth';
export const POST = async ({ request }) => {
  const { email, scheme } = await request.json();
  const result = await requestMagicLink(store, auth, {
    email, scheme,
    origin: new URL(request.url).origin,
    ip: requestIp(request),
  });
  return Response.json(result === 'ok' ? { ok: true } : { ok: false, err: result },
    { status: result === 'ok' ? 200 : result === 'rate-limited' ? 429 : 400 });
};

// POST /api/auth/verify  (the /auth/magic landing page POSTs the token here)
import { verifyMagicToken, sessionCookie } from '@dawn-studio/auth';
export const POST = async ({ request }) => {
  const { token } = await request.json();
  const r = await verifyMagicToken(store, auth, token);
  if (!r.ok) return Response.json({ ok: false, err: 'invalid-token' }, { status: 400 });
  return new Response(JSON.stringify({ user: r.user, token: r.sessionToken, scheme: r.scheme }), {
    headers: { 'content-type': 'application/json', 'Set-Cookie': sessionCookie(r.sessionToken, auth) },
  });
};

// POST /api/auth/verify-code, POST /api/auth/google — same shape, via
// verifyCode(store, auth, { email, code, ip }) and
// signInWithGoogle(store, auth, { idToken, ip }).

// GET /api/auth/session
import { getSession } from '@dawn-studio/auth';
export const GET = async ({ request }) => {
  const s = await getSession(store, auth, request); // cookie OR bearer
  // Always 200; null = signed out. The renewed cookie keeps an active browser signed in.
  return Response.json({ user: s?.user ?? null }, { headers: s?.setCookie ? { 'Set-Cookie': s.setCookie } : {} });
};
// Every other route that only needs the user: getSessionUser(store, auth, request).

// POST /api/auth/logout
import { destroySession } from '@dawn-studio/auth';
export const POST = async ({ request }) => {
  const { clearCookie } = await destroySession(store, auth, request);
  return new Response(JSON.stringify({ ok: true }), {
    headers: { 'content-type': 'application/json', 'Set-Cookie': clearCookie },
  });
};
```

Result unions (map each to your status / i18n key — the lib never localizes):

| function | results |
|---|---|
| `requestMagicLink` | `ok` · `invalid-email` · `invalid-scheme` · `rate-limited` · `not-configured` · `send-failed` |
| `verifyMagicToken` | `{ok:true,…}` · `{ok:false, reason:'invalid-token'}` (one refusal for unknown/used/expired — no oracle) |
| `verifyCode` | `ok` · `invalid` · `invalid-code` · `too-many-attempts` · `rate-limited` |
| `signInWithGoogle` | `{ok:true,…}` · `{ok:false, reason:'invalid-token'|'rate-limited'|'not-configured'}` |

`requestLinkMessages` / `verifyCodeMessages` / `googleSignInMessages` provide default English copy.

## Browser client

Framework-agnostic (React/Vue/Svelte/vanilla). Web uses the httpOnly cookie; native (Capacitor etc.) persists the bearer and sends it as `Authorization: Bearer`.

```ts
import { DawnAuthClient } from '@dawn-studio/auth';

export const authClient = new DawnAuthClient({
  isNative: () => Capacitor.isNativePlatform(), // default false (web)
  tokenStorageKey: 'clipbin:auth-token:v1',
  onNativeGoogleSignOut: async () => { /* release Play-Services identity */ },
});

authClient.subscribe(({ user, ready }) => { /* render */ });
await authClient.load(); // boot probe: GET /api/auth/session

await authClient.requestLink(email, { scheme: 'clipbin://' }); // 'ok' | 'rate-limited' | … (one retry on network failure, then a differential probe; diag in client.lastLinkDiag)
await authClient.verify(tokenFromUrl);        // magic-link landing page
await authClient.verifyCode(email, code);     // native path
await authClient.signInWithGoogle(idToken);   // GIS button / Play Services
await authClient.adoptNativeToken(token);     // deep-link callback handler
await authClient.logout();
```

## What each module does

| module | contents |
|---|---|
| `config` | `defineAuth()` + `DEFAULT_AUTH_CONFIG` — validated app config (branding, cookie, schemes, TTLs, rate limits, mailer override) |
| `core` | pure primitives: token/code minting, SHA-256 helpers, cookie + bearer extraction, deep-link build/parse, `diagLine` (the real error), constant-time compare |
| `google` | `verifyGoogleIdToken` — RS256 vs Google JWKS (kid-matched), aud/iss/exp/email_verified; never throws |
| `email` | the **Dawn Email Standard**: `renderDawnEmail` (generic header/content/footer layout, bulletproof CTA, copyable code card, schema.org JSON-LD, light + dark, preheader), `buildSignInEmail` on top of it (en + zh-Hant), `checkDawnEmailStandard` — the render gate, and `checkSignInPair` — magic link + code in the same email |
| `store` | `AuthStore` interface + `createD1Store()` (the house backend); `rateLimit` fixed-window helper |
| `schema` | `ensureAuthSchema()` — creates `sessions` and adds missing columns from inside the app |
| `service` | the three flows + `getSessionUser` / `destroySession` — never-throw, typed results |
| `client` | `DawnAuthClient` — browser session client, web + native bearer seam |
| `messages` | default English UI copy for the result unions |

## Options

`defineAuth()` exposes every knob a reasonable app would want; zero-config defaults keep the APP AUTH STANDARD semantics (magic link + code, mutual burn, single-use, 15-min TTL, 5 attempts):

```ts
defineAuth({
  appName: 'Clipbin',
  domain: 'clipbin.lol',
  from: 'Clipbin <login@clipbin.lol>', // REQUIRED (own-domain rule)
  resendApiKey: process.env.RESEND_API_KEY,
  googleClientId: '….apps.googleusercontent.com',

  // --- code + attempts ---
  codeLength: 8,          // default 6 (validated 4–9)
  maxCodeAttempts: 3,     // default 5; email copy ({attempts}) follows automatically

  // --- session cookie attrs (beyond cookieName) ---
  cookie: {
    sameSite: 'Strict',   // default 'Lax'
    secure: true,          // default true
    path: '/',             // default '/'
    domain: '.clipbin.lol',// default: '.dawnstudio.app' on that domain, else host-only
    httpOnly: true,        // default true
  },

  // --- email copy (placeholders: {app} {code} {email} {domain} {ttl} {attempts}) ---
  emailCopy: {
    subject: '你的登入碼 {code}',   // default 'Use code {code} to sign in to {app}'
    greeting: '你好，',               // + codeIntro / codeLabel / codeNote / linkIntro /
  },                                   //   ctaLabel / linkNote / footerSent / footerBrand
  // buildEmail: (p) => ({ subject, html, text }), // full redesign escape hatch

  // --- lifecycle hook (fire-and-forget; a throwing listener never breaks auth) ---
  onEvent: (e) => {
    // e.type: 'link.requested' | 'link.failed' | 'link.verified' |
    //         'code.verified' | 'code.failed' |
    //         'google.signed-in' | 'google.failed' | 'session.destroyed'
    analytics.track('auth', e);
  },

  googleCertsTtlMs: 30 * 60 * 1000, // default 1h
  // every other knob: see the Options tables below
});
```

### Server — `defineAuth(config)`

Every default lives in the frozen, exported **`DEFAULT_AUTH_CONFIG`** — the one copy the code itself reads (read or spread it; never re-declare the numbers in an app). `MAX_CODE_ATTEMPTS`, `SESSION_MAX_AGE_SECONDS` and `GOOGLE_CERTS_URL` are derived from it.

| option | type | default | why |
|---|---|---|---|
| `appName` | `string` | — (required) | brand name in the email + UI copy |
| `domain` | `string` | — (required) | email footer domain |
| `from` | `string` | — (required) | own-domain rule: no default, so a misconfigured app fails closed |
| `resendApiKey` | `string` | — | needed by `requestMagicLink` with the default mailer |
| `googleClientId` | `string` | — | the `aud` every Google ID token must carry; needed by `signInWithGoogle` |
| `cookieName` | `string` | `'<slug>_session'` | derived from `appName` |
| `cookie` | `{ sameSite, secure, path, domain, httpOnly }` | `{ sameSite: 'Lax', secure: true, path: '/', httpOnly: true }` | `domain` defaults to `.dawnstudio.app` for an app on that domain, otherwise host-only; `''` forces host-only. See [Subdomain sign-in](#subdomain-sign-in) |
| `nativeSchemes` | `string[]` | `[]` | exact-match deep-link allowlist; empty = web-only, the scheme field is refused |
| `magicPagePath` | `string` | `'/auth/magic'` | where the emailed link lands |
| `brandColor` | hex `string` | `'#00c2b8'` (Dawn teal) | email accent; also the fallback for a bad hex |
| `magicLinkTtlMs` | `number` | `900000` (15 min) | link + code lifetime; the email's `{ttl}` follows |
| `sessionTtlMs` | `number` | `2592000000` (30 days) | idle lifetime of the session row + cookie; use in its second half extends it |
| `sessionMaxAgeMs` | `number` ≥ `sessionTtlMs` | `15552000000` (180 days) | absolute lifetime from sign-in; set it equal to `sessionTtlMs` to turn the sliding off |
| `codeLength` | `number` 4–9 | `6` | validated at boot (rejection sampling stays inside uint32) |
| `maxCodeAttempts` | `number` ≥ 1 | `5` | wrong guesses before a code dies; the email's `{attempts}` follows |
| `googleCertsTtlMs` | `number` | `3600000` (1 h) | how long fetched Google JWKS are trusted |
| `magicLinkLimits` | `{ perEmail, perIp }` | 3/email + 10/IP per 10 min | mail-send abuse cap |
| `verifyCodeLimits` | `{ perEmail, perIp }` | 10/email + 50/IP per 10 min | brute-force cap on top of `maxCodeAttempts` |
| `googleLimits` | `{ perIp, perEmail }` | 10/IP + 10/email per 10 min | Google tokens cost an attacker nothing to mint |
| `resendUrl` | `string` | `'https://api.resend.com/emails'` | point the default mailer at a proxy / regional endpoint |
| `mailerUserAgent` | `string` | desktop Chrome UA | load-bearing: Resend's Cloudflare front door 403s (error 1010) bare default UAs |
| `googleMaxTokenLength` | `number` ≥ 1 | `8192` | longer Google tokens are refused before any crypto runs |
| `googleCertsUrl` | `string` | `'https://www.googleapis.com/oauth2/v3/certs'` | JWKS mirror / test endpoint; the cert cache is keyed by URL |
| `emailCopy` | `EmailCopy` | `DEFAULT_EMAIL_COPY` (per locale) | replace only the strings you set |
| `buildEmail` | `(p) => { subject, html, text }` | `buildSignInEmail` | full redesign escape hatch |
| `onEvent` | `(e: AuthEvent) => void` | none | lifecycle hook; a throwing listener never breaks auth |
| `mailer` | `(msg) => Promise<boolean>` | `sendViaResend` | swap the sender without touching call sites |

Fixed on purpose (not options): the hash namespaces `magic:` / `code:` / `session:` — they are security-critical, and changing one would orphan every live token.

### Browser client — `new DawnAuthClient(options)`

Literal defaults live in the frozen, exported **`DEFAULT_CLIENT_OPTIONS`**.

| option | type | default | why |
|---|---|---|---|
| `baseUrl` | `string` | `''` (same origin) | API origin when the client and server differ, e.g. `'https://api.app.lol'` |
| `routes` | `Partial<DawnAuthRoutes>` | `/api/auth/{session,magic-link,verify,verify-code,google,logout}` | merged over the defaults: set only the paths your server mounts elsewhere |
| `isNative` | `boolean \| () => boolean` | `false` | `true` on Capacitor etc. — enables the bearer seam |
| `storage` | `{ getItem, setItem, removeItem }` | guarded `localStorage` | where the native bearer persists |
| `tokenStorageKey` | `string` | `'dawn:auth-token:v1'` | storage key for the native bearer — set a per-app key |
| `codeLength` | `number` | `6` | must match the server's `codeLength` (client-side shape check) |
| `requestTimeoutMs` | `number` | `15000` | timeout for sign-in POSTs |
| `probeTimeoutMs` | `number` | `8000` | timeout for the post-failure differential probe |
| `fetchImpl` | `typeof fetch` | `globalThis.fetch` | inject for tests / custom transports |
| `onNativeGoogleSignOut` | `() => Promise<void>` | none | release the Play-Services identity on logout |

`DawnAuthRoutes` keys: `session`, `magicLink`, `verify`, `verifyCode`, `google`, `logout`.

## Dawn Email Standard (0.2.2)

Every customer-facing Dawn email (Hector, 2026-11-18) is a themed template, never a raw link:
header / content / footer; one big table **CTA button** as the primary 1-click path (no
naked token URL in the HTML); the code in a **copyable card** for cross-device use;
**schema.org** `EmailMessage` + `ViewAction` JSON-LD; **light and dark** (light inline,
dark via `prefers-color-scheme` + Outlook.com `[data-ogsc]`, `color-scheme` meta); a
hidden **preheader**; a **plain-text** part; copy in the user's **app language**.

```ts
import { buildSignInEmail, renderDawnEmail, checkDawnEmailStandard, checkSignInPair } from '@dawn-studio/auth';

// sign-in mail — the button ink is picked for WCAG contrast against brandColor
const mail = buildSignInEmail({ appName, domain, brandColor, link, code, toEmail, locale: 'zh-HK' });

// any other email (receipt, gift, alert) — same shell
const html = renderDawnEmail({ appName, domain, theme: { brandColor }, locale: 'en',
  preheader, description, intro: ['Hi there,', '…'], action: { label: 'Open receipt', url }, footer: ['…'] });

// THE GATE — put this in every repo's tests, one line per email the repo sends:
expect(checkDawnEmailStandard(mail)).toEqual([]);

// SIGN-IN PAIR — any email that sends a magic link also carries the 6-digit code, and
// vice versa, in HTML (code as visible text, link as an href) AND plain text:
expect(checkSignInPair(mail, { link, code })).toEqual([]);
```

`requestMagicLink(store, auth, { email, origin, ip, locale })` passes `locale` through.
Built-in copy: `en`, `zh-Hant` (every `zh*` tag); others fall back to `en`; `emailCopy`
overrides still win.

## Security notes

- Raw tokens **never touch the database** — only `SHA-256('magic:'|… 'code:'|'session:'+token)` are stored. A DB leak hands out no usable credential.
- One refusal shape for unknown/used/expired/wrong (`invalid-token` / `invalid-code`) — no oracle for guessing.
- Code hashes compared in constant time; the 6-digit space is never indexed (lookup is by email).
- Google certs are cached 1h per isolate; `email_verified` must be boolean `true`.
- The Resend send carries a browser User-Agent — Resend's front door 403s bare UAs (error 1010).

## Migrating an app (from OpenMusic's inline copy)

OpenMusic's `src/lib/auth/auth-core.ts` + the five `/api/auth/*` routes + `src/lib/stores/auth.svelte.ts` map 1:1 onto this lib. Deltas:

- constants → `defineAuth()` fields (`SESSION_COOKIE_NAME` → `cookieName`, `GOOGLE_WEB_CLIENT_ID` → `googleClientId`, `NATIVE_APP_SCHEME` → `nativeSchemes`, `DEFAULT_MAGIC_LINK_FROM` → `from`)
- `verifyGoogleIdToken(token)` → `verifyGoogleIdToken(token, { clientId })`
- `buildSignInEmail(link, code, to)` → `buildSignInEmail({ appName, domain, brandColor, link, code, toEmail })`
- routes → thin wrappers over `requestMagicLink` / `verifyMagicToken` / `verifyCode` / `signInWithGoogle` / `getSessionUser` / `destroySession` with a `createD1Store(env.ACCOUNTS_DB)`
- the Svelte store → `DawnAuthClient` (or keep the store and call the service from routes only)

`user_sync` / the sync envelope stays per-app — it is data, not auth.

## License

Apache-2.0 — Dawn Studio.
