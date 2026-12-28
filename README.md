# @dawn-studio/auth

**[繁體中文](README.md) | [English](README.en.md)**

Dawn Studio 的 **app-auth 標準**，抽取自 OpenMusic（參考實作，自 2026-10-20 起上線）：

- **Magic link**：按一下即登入（15 分鐘有效，只能使用一次；不受郵件掃描器影響：連結開啟的頁面才以 POST 送出 token，所以 prefetch 不會把它用掉）
- **6 位數字登入碼**：在同一封電郵內，於 app 中輸入（native 路徑：不需瀏覽器，不需 deep link）
- **Google 登入**：不用 Firebase，不需新基建：Google 只以 ID token 證明身份（RS256，對照 Google JWKS）；之後由 app 自己的 session 基建接手

連結與登入碼是**同一次登入意圖的兩個憑證**：任何一個都可完成登入，並令兩者同時失效；兩者均只能使用一次，15 分鐘有效；登入碼輸錯 5 次即作廢。同一電郵的 Google + magic link + 登入碼會對應到**同一個 user row**（按電郵 upsert）。Session 會自動延長：由上次延長起計 30 日，由登入起計最多 180 日。以 `SHA-256('session:'+token)` 儲存於 D1；web 以 httpOnly cookie 傳送，native 則以 `Authorization: Bearer` 傳送。

Edge-safe（只用 Web Crypto），**零 runtime dependency**，不限 framework。

## 安裝 Install

```bash
npm i @dawn-studio/auth
```

npm 上為 0.2.1。如需較新版本，以其 GitHub release 的 prebuilt 檔作 dependency：
`"@dawn-studio/auth": "https://github.com/hectorchanht/dawn-auth/releases/download/v0.6.1/dawn-studio-auth-0.6.1.tgz"`。
Pin `github:hectorchanht/dawn-auth#<sha>` 在 Cloudflare Pages 及 GitHub Actions 可用，
但 Cloudflare Workers Builds 會失敗（OwnerLedgr，2026-12-28）。新增 release：
`npm pack`，再 `gh release create v<version> <file>.tgz`。

## 設定 Setup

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

把 `schema.sql` 套用到**專用**的 D1 資料庫（PII 隔離：電郵只存放在此，絕不放入 analytics DB）：

```bash
wrangler d1 execute accounts --file=node_modules/@dawn-studio/auth/schema.sql
```

### 升級 0.4.0 之前的資料庫

由 0.4.0 起，`users` 有 `deleted_at` 欄位。`schema.sql` 不能為現有 table 加欄位，須套用 migration 一次：

```bash
wrangler d1 execute accounts --remote --file=node_modules/@dawn-studio/auth/migrations/0001_users_deleted_at.sql
```

package 與 migration 先後皆可：未有該欄位時，登入一切如舊。

### 刪除用戶

預設 soft delete：`UPDATE users SET deleted_at = <epoch ms> WHERE id = ?`。該用戶的 session 即時失效。以同一電郵再登入，會開立全新的空帳戶；舊 row 保留，其電郵改為 `deleted:<id>:<email>`。如要還原，把 `deleted_at` 設回 `NULL`（電郵若已改名，亦須改回）。

soft delete 後的 row 仍存有電郵。遇上資料刪除要求（GDPR Art. 17），須真正刪除該 row，並記錄原因。

自行實作 `AuthStore` 的 app，須在 `findUserByEmail`、`createUser` 及 `findSessionUser` 套用相同規則。

### 升級 0.5.0 之前的資料庫

由 0.5.0 起，`sessions` 有 `created_at` 欄位，180 日上限由此起計。須套用一次：

```bash
wrangler d1 execute accounts --remote --file=node_modules/@dawn-studio/auth/migrations/0002_sessions_created_at.sql
```

package 與 migration 先後皆可：未有該欄位時，session 維持固定 30 日。自行實作 `AuthStore` 的 app，加入 `findSession` 及 `extendSession` 即可自動延長。

### 無法先行 migration 的 app

若 app 無法在 code deploy 之前套用 SQL，可於 store 讀寫 session 之前呼叫（由 0.6.0 起）：

```ts
await ensureAuthSchema(env.ACCOUNTS_DB); // 每個 isolate 一次；只增不減
```

若未有 `sessions` table 則建立，並補上述兩個欄位。`users` 須已存在。此法與 migration 檔案只選其一：欄位已存在時，migration 檔案會失敗。

### Subdomain 登入

`domain` 位於 `dawnstudio.app` 的 app，cookie 會設於 `.dawnstudio.app`，所有 subdomain 均會收到。但要兩個 app 只登入一次，還須使用相同 `cookieName` **及**同一個帳戶資料庫，因為 session 是簽發它的資料庫內的一行。資料庫不同的 app 切勿共用 `cookieName`，否則每次登入都會覆蓋另一個 app 的 session。其他 host（`workers.dev` preview、localhost）的瀏覽器會拒收此 cookie，該處請用 `cookie: { domain: '' }`。

### 決定：不設共用帳戶資料庫（2026-12-28）

每個 app 保留自己的帳戶資料庫。理由：

- **受惠 app 少。** 只有 `dawnstudio.app` 之下的 host 可共用 cookie；`openmusic.lol`、`clipbin.lol`、`holdr.lol`、`ownerledgr.com`、`pennyvest.space` 無論用哪個資料庫均不可。
- **該 domain 上的 app 大多不用 cookie。** OpenMovies 與 OpenQ 以 bearer token 登入，單靠共用資料庫，仍不能在另一 app 自動登入。
- **節省有限。** 活躍用戶現時每個 app 每 180 日才登入一次，而非每月一次。
- **代價大。** 各 app 的 user id 不同，且有其他 table 引用，故每個 app 均須做 id migration。其後一次外洩、故障或錯誤 migration 會波及全部 app，所有 email 亦集中一處。

日後若要一次登入，應建立單一登入頁（例如 `accounts.dawnstudio.app`）：驗證 email 後，帶一次性 code 將瀏覽器送回 app，做法與 OpenID Connect 相同。各 app 以 code 換取自己的 session，並以 email 對應用戶。此法適用於任何 domain，亦無須共用資料庫。待用戶確實同時使用多個 Dawn app，或兩個 app 需要同一人的資料時，再重新考慮。

## 伺服器 route

Service 層負責語意；你的 route 負責 HTTP 形式（guard、CORS、body parsing）。SvelteKit 例子：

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

結果 union（每項對應到你的 status／i18n key；本 lib 從不作本地化）：

| function | 結果 |
|---|---|
| `requestMagicLink` | `ok` · `invalid-email` · `invalid-scheme` · `rate-limited` · `not-configured` · `send-failed` |
| `verifyMagicToken` | `{ok:true,…}` · `{ok:false, reason:'invalid-token'}`（不存在／已使用／已過期一律同一種拒絕，不洩露線索） |
| `verifyCode` | `ok` · `invalid` · `invalid-code` · `too-many-attempts` · `rate-limited` |
| `signInWithGoogle` | `{ok:true,…}` · `{ok:false, reason:'invalid-token'|'rate-limited'|'not-configured'}` |

`requestLinkMessages` / `verifyCodeMessages` / `googleSignInMessages` 提供預設英文文案。

## 瀏覽器 client

不限 framework（React/Vue/Svelte/vanilla）。Web 使用 httpOnly cookie；native（Capacitor 等）會保存 bearer，並以 `Authorization: Bearer` 送出。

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

## 各 module 的職責

| module | 內容 |
|---|---|
| `config` | `defineAuth()` + `DEFAULT_AUTH_CONFIG`：經驗證的 app 設定（品牌、cookie、scheme、TTL、rate limit、mailer override） |
| `core` | 純 function 基元：產生 token／登入碼、SHA-256 helper、抽取 cookie + bearer、建立／解析 deep link、`diagLine`（真正的錯誤）、constant-time compare |
| `google` | `verifyGoogleIdToken`：RS256 對照 Google JWKS（按 kid 配對），檢查 aud/iss/exp/email_verified；從不 throw |
| `email` | **Dawn 電郵標準**：`renderDawnEmail`（通用 header/content/footer 版面、bulletproof CTA、可複製的登入碼卡片、schema.org JSON-LD、淺色 + 深色、preheader）、建基於其上的 `buildSignInEmail`（en + zh-Hant）、render gate `checkDawnEmailStandard`，以及 `checkSignInPair`：magic link + 登入碼須在同一封電郵內 |
| `store` | `AuthStore` interface + `createD1Store()`（Dawn 的標準 backend）；`rateLimit` fixed-window helper |
| `schema` | `ensureAuthSchema()` — 由 app 自行建立 `sessions` 及補齊欄位 |
| `service` | 三個登入流程 + `getSessionUser` / `destroySession`：從不 throw，結果均有 type |
| `client` | `DawnAuthClient`：瀏覽器 session client，web + native bearer 接口 |
| `messages` | 各結果 union 的預設英文 UI 文案 |

## 選項 Options

`defineAuth()` 開放一般 app 合理需要的所有設定；不作任何設定時，預設值保持 APP AUTH STANDARD 的語意（magic link + 登入碼、互相作廢、只能使用一次、15 分鐘 TTL、5 次嘗試）：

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

### 伺服器：`defineAuth(config)`

所有預設值均位於已 freeze 並 export 的 **`DEFAULT_AUTH_CONFIG`**，亦即程式碼本身讀取的唯一一份（可讀取或 spread；切勿在 app 內重新宣告這些數字）。`MAX_CODE_ATTEMPTS`、`SESSION_MAX_AGE_SECONDS` 及 `GOOGLE_CERTS_URL` 均由它衍生。

| 選項 | type | 預設 | 原因 |
|---|---|---|---|
| `appName` | `string` | —（必填） | 電郵 + UI 文案中的品牌名稱 |
| `domain` | `string` | —（必填） | 電郵 footer 的 domain |
| `from` | `string` | —（必填） | 自有 domain 規則：不設預設值，設定有誤的 app 會 fail closed |
| `resendApiKey` | `string` | — | 以預設 mailer 使用 `requestMagicLink` 時需要 |
| `googleClientId` | `string` | — | 每個 Google ID token 必須帶有的 `aud`；`signInWithGoogle` 需要 |
| `cookieName` | `string` | `'<slug>_session'` | 由 `appName` 衍生 |
| `cookie` | `{ sameSite, secure, path, domain, httpOnly }` | `{ sameSite: 'Lax', secure: true, path: '/', httpOnly: true }` | app 位於 `dawnstudio.app` 時，`domain` 預設為 `.dawnstudio.app`，否則為 host-only；`''` 強制 host-only。見「Subdomain 登入」 |
| `nativeSchemes` | `string[]` | `[]` | 完全相符的 deep-link allowlist；留空 = 只限 web，並拒絕 scheme 欄位 |
| `magicPagePath` | `string` | `'/auth/magic'` | 電郵連結的目的頁面 |
| `brandColor` | hex `string` | `'#00c2b8'`（Dawn teal） | 電郵強調色；hex 無效時亦以此作 fallback |
| `magicLinkTtlMs` | `number` | `900000`（15 分鐘） | 連結 + 登入碼的有效期；電郵的 `{ttl}` 隨之改變 |
| `sessionTtlMs` | `number` | `2592000000`（30 日） | session row + cookie 的閒置有效期；在後半段使用即延長 |
| `sessionMaxAgeMs` | `number` ≥ `sessionTtlMs` | `15552000000`（180 日） | 由登入起計的絕對上限；設為與 `sessionTtlMs` 相同即關閉自動延長 |
| `codeLength` | `number` 4–9 | `6` | 啟動時驗證（rejection sampling 保持在 uint32 之內） |
| `maxCodeAttempts` | `number` ≥ 1 | `5` | 登入碼作廢前可輸錯的次數；電郵的 `{attempts}` 隨之改變 |
| `googleCertsTtlMs` | `number` | `3600000`（1 小時） | 已取得的 Google JWKS 可信任多久 |
| `magicLinkLimits` | `{ perEmail, perIp }` | 每 10 分鐘 3 次/email + 10 次/IP | 防止濫發郵件的上限 |
| `verifyCodeLimits` | `{ perEmail, perIp }` | 每 10 分鐘 10 次/email + 50 次/IP | 在 `maxCodeAttempts` 之上的 brute-force 上限 |
| `googleLimits` | `{ perIp, perEmail }` | 每 10 分鐘 10 次/IP + 10 次/email | 攻擊者產生 Google token 毫無成本 |
| `resendUrl` | `string` | `'https://api.resend.com/emails'` | 讓預設 mailer 指向 proxy／地區 endpoint |
| `mailerUserAgent` | `string` | 桌面版 Chrome UA | 不可或缺：Resend 前端的 Cloudflare 會以 403（error 1010）拒絕簡陋的預設 UA |
| `googleMaxTokenLength` | `number` ≥ 1 | `8192` | 更長的 Google token 在執行任何 crypto 之前即被拒絕 |
| `googleCertsUrl` | `string` | `'https://www.googleapis.com/oauth2/v3/certs'` | JWKS mirror／測試 endpoint；cert cache 以 URL 為 key |
| `emailCopy` | `EmailCopy` | `DEFAULT_EMAIL_COPY`（按 locale） | 只取代你有設定的字串 |
| `buildEmail` | `(p) => { subject, html, text }` | `buildSignInEmail` | 完全重新設計電郵時的 escape hatch |
| `onEvent` | `(e: AuthEvent) => void` | 無 | lifecycle hook；listener throw 亦不會影響 auth |
| `mailer` | `(msg) => Promise<boolean>` | `sendViaResend` | 更換寄送服務而不必改動 call site |

刻意固定（不是選項）：hash namespace `magic:` / `code:` / `session:`。它們對安全至關重要，改動任何一個都會令所有有效 token 失效。

### 瀏覽器 client：`new DawnAuthClient(options)`

字面預設值位於已 freeze 並 export 的 **`DEFAULT_CLIENT_OPTIONS`**。

| 選項 | type | 預設 | 原因 |
|---|---|---|---|
| `baseUrl` | `string` | `''`（same origin） | client 與伺服器不同 origin 時的 API origin，例如 `'https://api.app.lol'` |
| `routes` | `Partial<DawnAuthRoutes>` | `/api/auth/{session,magic-link,verify,verify-code,google,logout}` | 與預設值合併：只需設定伺服器掛載於其他位置的 path |
| `isNative` | `boolean \| () => boolean` | `false` | 在 Capacitor 等環境為 `true`，啟用 bearer 接口 |
| `storage` | `{ getItem, setItem, removeItem }` | 受保護的 `localStorage` | native bearer 的保存位置 |
| `tokenStorageKey` | `string` | `'dawn:auth-token:v1'` | native bearer 的 storage key；請為每個 app 設定不同的 key |
| `codeLength` | `number` | `6` | 必須與伺服器的 `codeLength` 一致（client 端格式檢查） |
| `requestTimeoutMs` | `number` | `15000` | 登入 POST 的 timeout |
| `probeTimeoutMs` | `number` | `8000` | 失敗後 differential probe 的 timeout |
| `fetchImpl` | `typeof fetch` | `globalThis.fetch` | 供測試／自訂 transport 注入 |
| `onNativeGoogleSignOut` | `() => Promise<void>` | 無 | 登出時釋放 Play-Services 身份 |

`DawnAuthRoutes` 的 key：`session`、`magicLink`、`verify`、`verifyCode`、`google`、`logout`。

## Dawn 電郵標準（0.2.2）

每封面向客戶的 Dawn 電郵（Hector，2026-11-18）都是有主題的 template，絕不只是一條裸連結：
header / content / footer；以一個大型 table **CTA 按鈕**作為主要的 1-click 路徑（HTML 內
沒有外露的 token URL）；登入碼放在**可複製的卡片**，方便跨裝置使用；
**schema.org** `EmailMessage` + `ViewAction` JSON-LD；**淺色及深色**（淺色 inline，
深色經 `prefers-color-scheme` + Outlook.com `[data-ogsc]`、`color-scheme` meta）；
隱藏的 **preheader**；**純文字**部分；文案使用用戶的 **app 語言**。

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

`requestMagicLink(store, auth, { email, origin, ip, locale })` 會把 `locale` 傳遞下去。
內置文案：`en`、`zh-Hant`（所有 `zh*` tag）；其他語言 fallback 至 `en`；`emailCopy`
的 override 仍然優先。

## 安全注意事項

- 原始 token **從不進入資料庫**，只儲存 `SHA-256('magic:'|… 'code:'|'session:'+token)`。即使 DB 外洩，亦不會交出任何可用憑證。
- 不存在／已使用／已過期／錯誤一律以同一形式拒絕（`invalid-token` / `invalid-code`），不為猜測者提供線索。
- 登入碼 hash 以 constant time 比較；6 位數字空間從不建立 index（按電郵查找）。
- Google cert 在每個 isolate 內 cache 1 小時；`email_verified` 必須是 boolean `true`。
- 經 Resend 寄送時帶有瀏覽器 User-Agent，因為 Resend 前端會以 403 拒絕簡陋的 UA（error 1010）。

## 遷移 app（由 OpenMusic 的 inline 版本）

OpenMusic 的 `src/lib/auth/auth-core.ts` + 五個 `/api/auth/*` route + `src/lib/stores/auth.svelte.ts` 與本 lib 一一對應。差異如下：

- 常數 → `defineAuth()` 欄位（`SESSION_COOKIE_NAME` → `cookieName`、`GOOGLE_WEB_CLIENT_ID` → `googleClientId`、`NATIVE_APP_SCHEME` → `nativeSchemes`、`DEFAULT_MAGIC_LINK_FROM` → `from`）
- `verifyGoogleIdToken(token)` → `verifyGoogleIdToken(token, { clientId })`
- `buildSignInEmail(link, code, to)` → `buildSignInEmail({ appName, domain, brandColor, link, code, toEmail })`
- route → 以 `createD1Store(env.ACCOUNTS_DB)` 配合 `requestMagicLink` / `verifyMagicToken` / `verifyCode` / `signInWithGoogle` / `getSessionUser` / `destroySession` 的薄 wrapper
- Svelte store → `DawnAuthClient`（或保留 store，只在 route 呼叫 service）

`user_sync`／sync envelope 仍由各 app 自行處理：那是資料，不是 auth。

## 授權條款

Apache-2.0，Dawn Studio。
