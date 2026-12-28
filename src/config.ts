// @dawn-studio/auth — app configuration. Every OpenMusic-specific value is a field
// here; nothing about one app's identity is baked into the lib.

import type { ResolvedSessionCookieAttrs, SessionCookieAttrs } from './core.js';
import type { EmailCopy, SignInEmail, SignInEmailParams } from './email.js';
import type { AuthEvent } from './service.js';

/** Rate-limit knobs for one guarded operation. */
export interface RateLimitConfig {
	/** Max hits per key per window (default per operation — see DEFAULT_AUTH_CONFIG). */
	max: number;
	/** Window length in ms (default 10 min). */
	windowMs: number;
}

export interface MagicLinkRateLimits {
	perEmail: RateLimitConfig;
	perIp: RateLimitConfig;
}

export interface VerifyCodeRateLimits {
	perEmail: RateLimitConfig;
	perIp: RateLimitConfig;
}

export interface GoogleRateLimits {
	perIp: RateLimitConfig;
	perEmail: RateLimitConfig;
}

export interface AuthConfig {
	/** Display name used in the email + UI copy, e.g. 'OpenMusic'. */
	appName: string;
	/** Public domain for the email footer, e.g. 'openmusic.lol'. */
	domain: string;
	/**
	 * OWN-DOMAIN RULE (standing): every app sends from its OWN domain, never a
	 * borrowed one. e.g. 'OpenMusic <login@openmusic.lol>'. REQUIRED — there is no
	 * default, so a misconfigured app fails closed instead of sending from a
	 * stranger's domain.
	 */
	from: string;
	/** Resend API key (sending-only, domain-scoped). REQUIRED for requestMagicLink. */
	resendApiKey?: string;
	/**
	 * Google Web OAuth client ID (the `aud` every ID token must carry). PUBLIC —
	 * baked into the web bundle + APK, never a secret. REQUIRED for signInWithGoogle.
	 */
	googleClientId?: string;
	/** Session cookie name, e.g. 'openmusic_session'. Defaults to '<slug>_session'. */
	cookieName?: string;
	/**
	 * Native deep-link scheme(s) for the post-redeem handoff, e.g. ['openmusic://'].
	 * STRICT exact-match allowlist — never `javascript:`, never `https:`. Empty =
	 * the scheme field is rejected outright (web-only app).
	 */
	nativeSchemes?: string[];
	/** Path of the magic-link landing page, e.g. '/auth/magic'. Default '/auth/magic'. */
	magicPagePath?: string;
	/** Brand color for the email CTA. Default Dawn teal '#00c2b8'. */
	brandColor?: string;
	/** Magic-link/code lifetime in ms. Default 15 min (matches the email copy). */
	magicLinkTtlMs?: number;
	/** Idle session lifetime in ms: a session dies this long after its last extension.
	 *  Default 30 days. Any signed-in request in the second half extends it. */
	sessionTtlMs?: number;
	/**
	 * Absolute session lifetime in ms, counted from sign-in: no amount of use extends a
	 * session past it. Default 180 days (or sessionTtlMs when that is longer). Set it equal
	 * to sessionTtlMs to turn the sliding off. Must be >= sessionTtlMs.
	 */
	sessionMaxAgeMs?: number;
	/**
	 * Sign-in code length in digits. Default 6. Validated 4–9 at boot (the
	 * rejection-sampling math in randomCode needs the range inside uint32).
	 */
	codeLength?: number;
	/**
	 * A code dies after this many wrong guesses (per code_hash row, in the store).
	 * Default 5 (matches the APP AUTH STANDARD; the email copy reflects it).
	 */
	maxCodeAttempts?: number;
	/**
	 * Session cookie attributes beyond the name: sameSite / secure / path /
	 * domain / httpOnly. Defaults: HttpOnly, Secure, SameSite=Lax, Path=/.
	 * `domain` defaults to '.dawnstudio.app' for an app on that domain (see
	 * DAWN_SSO_DOMAIN), otherwise host-only. `domain: ''` forces host-only.
	 */
	cookie?: SessionCookieAttrs;
	/**
	 * Email copy overrides (subject + body strings, {app}/{code}/{email}/{domain}/
	 * {ttl}/{attempts} placeholders). Only the fields you set are replaced; the
	 * rest keep the house design. {ttl} and {attempts} are computed from
	 * magicLinkTtlMs / maxCodeAttempts automatically.
	 */
	emailCopy?: EmailCopy;
	/**
	 * Full email-builder escape hatch: replaces buildSignInEmail entirely.
	 * Receives the same params (plus the resolved copy); returns { subject, html, text }.
	 */
	buildEmail?: (p: SignInEmailParams) => SignInEmail;
	/**
	 * Lifecycle hook: link.requested / link.failed / link.verified / code.verified /
	 * code.failed / google.signed-in / google.failed / session.destroyed.
	 * Fire-and-forget — throwing inside the hook never breaks auth.
	 */
	onEvent?: (event: AuthEvent) => void;
	/**
	 * How long fetched Google certs are trusted (module-scope cache). Default 1 hour.
	 */
	googleCertsTtlMs?: number;
	/** requestMagicLink limits. Defaults: 3/email + 10/IP per 10 min. */
	magicLinkLimits?: MagicLinkRateLimits;
	/** verifyCode limits. Defaults: 10/email + 50/IP per 10 min. */
	verifyCodeLimits?: VerifyCodeRateLimits;
	/** signInWithGoogle limits. Defaults: 10/IP + 10/email per 10 min. */
	googleLimits?: GoogleRateLimits;
	/**
	 * Optional mailer override. Default sends via the Resend API. Signature mirrors
	 * the Resend /emails payload so swapping senders never changes call sites.
	 */
	mailer?: (msg: {
		from: string;
		to: string;
		subject: string;
		html: string;
		text: string;
	}) => Promise<boolean>;
	/** Resend send endpoint the default mailer POSTs to. Default 'https://api.resend.com/emails'. */
	resendUrl?: string;
	/**
	 * User-Agent the default mailer sends. Default: a desktop Chrome UA — load-bearing,
	 * Resend's Cloudflare front door answers bare default UAs with 403 / error 1010.
	 */
	mailerUserAgent?: string;
	/**
	 * Longest Google ID token signInWithGoogle will even parse (chars). Default 8192;
	 * anything longer is refused as 'invalid-token' before any crypto runs.
	 */
	googleMaxTokenLength?: number;
	/** JWKS endpoint for Google ID-token verification. Default Google's v3 certs URL. */
	googleCertsUrl?: string;
}

/** The domain whose subdomains share one cookie scope by default. */
export const DAWN_SSO_DOMAIN = 'dawnstudio.app';

/** '.dawnstudio.app' for that host and its subdomains, else undefined (host-only). */
function defaultCookieDomain(domain: string): string | undefined {
	const host = domain.toLowerCase();
	return host === DAWN_SSO_DOMAIN || host.endsWith(`.${DAWN_SSO_DOMAIN}`) ? `.${DAWN_SSO_DOMAIN}` : undefined;
}

const TEN_MIN = 10 * 60 * 1000;

const deepFreeze = <T>(o: T): T => {
	for (const v of Object.values(o as object)) if (v && typeof v === 'object') deepFreeze(v);
	return Object.freeze(o);
};

/**
 * Every default `defineAuth()` fills in — the ONE copy of these literals (frozen;
 * read or spread it, never re-declare the numbers). `cookieName` defaults to
 * '<slug>_session' (derived from appName, so it is not listed here). The hash
 * namespaces ('magic:' / 'code:' / 'session:') are deliberately NOT options:
 * they are security-critical and fixed.
 */
export const DEFAULT_AUTH_CONFIG = deepFreeze({
	cookie: { sameSite: 'Lax' as 'Lax' | 'Strict' | 'None', secure: true, path: '/', httpOnly: true },
	nativeSchemes: [] as string[],
	magicPagePath: '/auth/magic',
	/** Dawn teal. */
	brandColor: '#00c2b8',
	/** 15 min — matches the email copy's {ttl}. */
	magicLinkTtlMs: 15 * 60 * 1000,
	/** 30 days. */
	sessionTtlMs: 30 * 24 * 3600 * 1000,
	/** 180 days. */
	sessionMaxAgeMs: 180 * 24 * 3600 * 1000,
	codeLength: 6,
	maxCodeAttempts: 5,
	/** 1 hour. */
	googleCertsTtlMs: 60 * 60 * 1000,
	magicLinkLimits: {
		perEmail: { max: 3, windowMs: TEN_MIN },
		perIp: { max: 10, windowMs: TEN_MIN }
	},
	verifyCodeLimits: {
		perEmail: { max: 10, windowMs: TEN_MIN },
		perIp: { max: 50, windowMs: TEN_MIN }
	},
	googleLimits: {
		perIp: { max: 10, windowMs: TEN_MIN },
		perEmail: { max: 10, windowMs: TEN_MIN }
	},
	resendUrl: 'https://api.resend.com/emails',
	mailerUserAgent:
		'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36',
	googleMaxTokenLength: 8192,
	googleCertsUrl: 'https://www.googleapis.com/oauth2/v3/certs'
});

/** A fresh, mutable copy of a frozen rate-limit default. */
const limits = <T extends Record<string, RateLimitConfig>>(d: T): T =>
	Object.fromEntries(Object.entries(d).map(([k, v]) => [k, { ...v }])) as T;

/** Resolved config — every field concrete. `defineAuth()` returns this. */
export interface ResolvedAuthConfig {
	appName: string;
	domain: string;
	from: string;
	resendApiKey?: string;
	googleClientId?: string;
	cookieName: string;
	cookie: ResolvedSessionCookieAttrs;
	nativeSchemes: string[];
	magicPagePath: string;
	brandColor: string;
	magicLinkTtlMs: number;
	sessionTtlMs: number;
	sessionMaxAgeMs: number;
	codeLength: number;
	maxCodeAttempts: number;
	emailCopy?: EmailCopy;
	buildEmail?: (p: SignInEmailParams) => SignInEmail;
	onEvent?: (event: AuthEvent) => void;
	googleCertsTtlMs: number;
	magicLinkLimits: MagicLinkRateLimits;
	verifyCodeLimits: VerifyCodeRateLimits;
	googleLimits: GoogleRateLimits;
	mailer?: AuthConfig['mailer'];
	resendUrl: string;
	mailerUserAgent: string;
	googleMaxTokenLength: number;
	googleCertsUrl: string;
}

/**
 * Validate + fill defaults. Throws on a missing `from` (fail closed at boot, not
 * at the first sign-in attempt).
 */
export function defineAuth(cfg: AuthConfig): ResolvedAuthConfig {
	if (!cfg.from || !cfg.from.includes('@')) {
		throw new Error(
			`[@dawn-studio/auth] config.from is required (own-domain rule, e.g. '${cfg.appName} <login@${cfg.domain}>')`
		);
	}
	const slug = cfg.appName.toLowerCase().replace(/[^a-z0-9]+/g, '');
	const codeLength = cfg.codeLength ?? DEFAULT_AUTH_CONFIG.codeLength;
	if (!Number.isInteger(codeLength) || codeLength < 4 || codeLength > 9) {
		throw new Error(
			`[@dawn-studio/auth] config.codeLength must be an integer 4–9 (got ${cfg.codeLength})`
		);
	}
	const maxCodeAttempts = cfg.maxCodeAttempts ?? DEFAULT_AUTH_CONFIG.maxCodeAttempts;
	if (!Number.isInteger(maxCodeAttempts) || maxCodeAttempts < 1) {
		throw new Error(
			`[@dawn-studio/auth] config.maxCodeAttempts must be an integer >= 1 (got ${cfg.maxCodeAttempts})`
		);
	}
	const sameSite = cfg.cookie?.sameSite ?? DEFAULT_AUTH_CONFIG.cookie.sameSite;
	if (sameSite !== 'Lax' && sameSite !== 'Strict' && sameSite !== 'None') {
		throw new Error(
			`[@dawn-studio/auth] config.cookie.sameSite must be 'Lax' | 'Strict' | 'None' (got ${sameSite})`
		);
	}
	const sessionTtlMs = cfg.sessionTtlMs ?? DEFAULT_AUTH_CONFIG.sessionTtlMs;
	const sessionMaxAgeMs = cfg.sessionMaxAgeMs ?? Math.max(DEFAULT_AUTH_CONFIG.sessionMaxAgeMs, sessionTtlMs);
	if (!(sessionMaxAgeMs >= sessionTtlMs)) {
		throw new Error(
			`[@dawn-studio/auth] config.sessionMaxAgeMs must be >= sessionTtlMs (got ${sessionMaxAgeMs} < ${sessionTtlMs})`
		);
	}
	const googleMaxTokenLength = cfg.googleMaxTokenLength ?? DEFAULT_AUTH_CONFIG.googleMaxTokenLength;
	if (!Number.isInteger(googleMaxTokenLength) || googleMaxTokenLength < 1) {
		throw new Error(
			`[@dawn-studio/auth] config.googleMaxTokenLength must be an integer >= 1 (got ${cfg.googleMaxTokenLength})`
		);
	}
	return {
		appName: cfg.appName,
		domain: cfg.domain,
		from: cfg.from,
		resendApiKey: cfg.resendApiKey,
		googleClientId: cfg.googleClientId,
		cookieName: cfg.cookieName ?? `${slug}_session`,
		cookie: {
			sameSite,
			secure: cfg.cookie?.secure ?? DEFAULT_AUTH_CONFIG.cookie.secure,
			path: cfg.cookie?.path ?? DEFAULT_AUTH_CONFIG.cookie.path,
			domain: cfg.cookie?.domain ?? defaultCookieDomain(cfg.domain),
			httpOnly: cfg.cookie?.httpOnly ?? DEFAULT_AUTH_CONFIG.cookie.httpOnly
		},
		codeLength,
		maxCodeAttempts,
		emailCopy: cfg.emailCopy,
		buildEmail: cfg.buildEmail,
		onEvent: cfg.onEvent,
		googleCertsTtlMs: cfg.googleCertsTtlMs ?? DEFAULT_AUTH_CONFIG.googleCertsTtlMs,
		nativeSchemes: cfg.nativeSchemes ?? [...DEFAULT_AUTH_CONFIG.nativeSchemes],
		magicPagePath: cfg.magicPagePath ?? DEFAULT_AUTH_CONFIG.magicPagePath,
		brandColor: cfg.brandColor ?? DEFAULT_AUTH_CONFIG.brandColor,
		magicLinkTtlMs: cfg.magicLinkTtlMs ?? DEFAULT_AUTH_CONFIG.magicLinkTtlMs,
		sessionTtlMs,
		sessionMaxAgeMs,
		magicLinkLimits: cfg.magicLinkLimits ?? limits(DEFAULT_AUTH_CONFIG.magicLinkLimits),
		verifyCodeLimits: cfg.verifyCodeLimits ?? limits(DEFAULT_AUTH_CONFIG.verifyCodeLimits),
		googleLimits: cfg.googleLimits ?? limits(DEFAULT_AUTH_CONFIG.googleLimits),
		mailer: cfg.mailer,
		resendUrl: cfg.resendUrl ?? DEFAULT_AUTH_CONFIG.resendUrl,
		mailerUserAgent: cfg.mailerUserAgent ?? DEFAULT_AUTH_CONFIG.mailerUserAgent,
		googleMaxTokenLength,
		googleCertsUrl: cfg.googleCertsUrl ?? DEFAULT_AUTH_CONFIG.googleCertsUrl
	};
}
