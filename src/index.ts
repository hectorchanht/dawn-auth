// @dawn-studio/auth — the Dawn Studio app-auth standard.
//
// Magic link + 6-digit code + Google sign-in. Edge-safe, zero dependencies.
//
// Quick start:
//   import { defineAuth, createD1Store, requestMagicLink } from '@dawn-studio/auth';
//   const auth = defineAuth({ appName: 'Clipbin', domain: 'clipbin.lol',
//     from: 'Clipbin <login@clipbin.lol>', resendApiKey: process.env.RESEND_API_KEY,
//     googleClientId: '…' });
//   const store = createD1Store(env.ACCOUNTS_DB);
//   const result = await requestMagicLink(store, auth, { email, origin, ip });

export { defineAuth, DEFAULT_AUTH_CONFIG, DAWN_SSO_DOMAIN } from './config.js';
export type {
	AuthConfig,
	ResolvedAuthConfig,
	RateLimitConfig,
	MagicLinkRateLimits,
	VerifyCodeRateLimits,
	GoogleRateLimits
} from './config.js';

export {
	TOKEN_RE,
	CODE_RE,
	codeRe,
	MAX_CODE_ATTEMPTS,
	SESSION_MAX_AGE_SECONDS,
	isAllowedScheme,
	randomToken,
	randomCode,
	sha256hex,
	sha256hexN,
	timingSafeEqual,
	isValidEmail,
	getSessionTokenFromCookie,
	getSessionCookieTokens,
	getBearerToken,
	getAuthToken,
	buildSessionCookie,
	clearSessionCookie,
	clientIp,
	diagLine,
	buildAuthCallbackUrl,
	parseAuthCallbackUrl,
	escapeHtml
} from './core.js';
export type { AccountUser, SessionCookieAttrs, ResolvedSessionCookieAttrs } from './core.js';

export {
	GOOGLE_CERTS_URL,
	GOOGLE_ALLOWED_ISSUERS,
	verifyGoogleIdToken,
	__resetGoogleCerts
} from './google.js';
export type { GoogleJwk, GoogleJwks, GoogleIdTokenResult, VerifyGoogleIdTokenOptions } from './google.js';

export {
	buildSignInEmail,
	resolveEmailCopy,
	ttlText,
	DEFAULT_EMAIL_COPY,
	EMAIL_COPY_BY_LOCALE,
	EMAIL_PALETTES,
	resolveEmailLocale,
	resolveEmailTheme,
	renderDawnEmail,
	checkDawnEmailStandard,
	checkSignInPair,
	contrastRatio,
	relativeLuminance,
	inkOn
} from './email.js';
export type {
	SignInEmailParams,
	SignInEmail,
	EmailCopy,
	EmailLocale,
	EmailTheme,
	DawnEmailLayout,
	RenderedEmail
} from './email.js';

export { createD1Store, rateLimit } from './store.js';
export { ensureAuthSchema } from './schema.js';
export type { AuthStore, MagicTokenRow, SessionInsert, SessionRecord, RateRow, D1Like } from './store.js';

export {
	issueSessionForEmail,
	sendViaResend,
	requestMagicLink,
	verifyMagicToken,
	verifyCode,
	signInWithGoogle,
	getSession,
	getSessionUser,
	destroySession,
	sessionCookie,
	requestIp
} from './service.js';
export type {
	RequestLinkResult,
	VerifyCodeResult,
	SessionIssued,
	VerifyMagicTokenResult,
	VerifyCodeServiceResult,
	GoogleSignInResult,
	AuthEvent,
	CurrentSession,
	RequestMagicLinkInput,
	VerifyCodeInput,
	GoogleSignInInput
} from './service.js';

export { DawnAuthClient, DEFAULT_CLIENT_OPTIONS } from './client.js';
export type {
	VerifyResult,
	AuthSnapshot,
	DawnAuthClientOptions,
	DawnAuthRoutes,
	ClientRequestLinkResult,
	ClientVerifyCodeResult
} from './client.js';

export { requestLinkMessages, verifyCodeMessages, googleSignInMessages } from './messages.js';
