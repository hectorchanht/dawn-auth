// 0.3.0 config surface (conv-458): DEFAULT_AUTH_CONFIG is the one copy of every
// defineAuth default, and the four formerly-hardcoded knobs (resendUrl,
// mailerUserAgent, googleMaxTokenLength, googleCertsUrl) reach the code that uses them.
// Each seam test fails if the knob is ignored (i.e. if the old literal comes back).
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	defineAuth,
	DEFAULT_AUTH_CONFIG,
	GOOGLE_CERTS_URL,
	MAX_CODE_ATTEMPTS,
	SESSION_MAX_AGE_SECONDS,
	requestMagicLink,
	sendViaResend,
	signInWithGoogle,
	verifyGoogleIdToken,
	__resetGoogleCerts,
	type AuthConfig
} from '../src/index.js';
import { memStore } from './helpers.js';

const BASE: AuthConfig = {
	appName: 'TestApp',
	domain: 'testapp.lol',
	from: 'TestApp <login@testapp.lol>',
	resendApiKey: 're_test_key',
	googleClientId: 'test-client-id.apps.googleusercontent.com'
};

const MSG = { from: 'a@testapp.lol', to: 'b@testapp.lol', subject: 's', html: '<p>h</p>', text: 't' };

/** A JWT-shaped token: valid header (so verification reaches the JWKS fetch), junk signature. */
const b64 = (o: unknown) => Buffer.from(JSON.stringify(o), 'utf8').toString('base64url');
const junkToken = `${b64({ alg: 'RS256', kid: 'k1' })}.${b64({ aud: 'x' })}.c2ln`;

function recordFetch(status = 200) {
	const calls: { url: string; init?: RequestInit }[] = [];
	vi.stubGlobal(
		'fetch',
		vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
			calls.push({ url: String(url), init });
			return new Response(status === 200 ? '{"id":"e1"}' : 'nope', { status });
		})
	);
	return calls;
}

afterEach(() => {
	vi.unstubAllGlobals();
	__resetGoogleCerts();
});

describe('DEFAULT_AUTH_CONFIG', () => {
	it('is deeply frozen', () => {
		expect(Object.isFrozen(DEFAULT_AUTH_CONFIG)).toBe(true);
		expect(Object.isFrozen(DEFAULT_AUTH_CONFIG.cookie)).toBe(true);
		expect(Object.isFrozen(DEFAULT_AUTH_CONFIG.magicLinkLimits.perEmail)).toBe(true);
		expect(Object.isFrozen(DEFAULT_AUTH_CONFIG.nativeSchemes)).toBe(true);
	});

	it('keeps the pre-0.3.0 defaults (15m TTL, 30d session, limits, accent)', () => {
		const TEN = 10 * 60 * 1000;
		expect(DEFAULT_AUTH_CONFIG).toMatchObject({
			magicLinkTtlMs: 15 * 60 * 1000,
			sessionTtlMs: 30 * 24 * 3600 * 1000,
			codeLength: 6,
			maxCodeAttempts: 5,
			googleCertsTtlMs: 3600000,
			brandColor: '#00c2b8',
			magicPagePath: '/auth/magic',
			magicLinkLimits: { perEmail: { max: 3, windowMs: TEN }, perIp: { max: 10, windowMs: TEN } },
			verifyCodeLimits: { perEmail: { max: 10, windowMs: TEN }, perIp: { max: 50, windowMs: TEN } },
			googleLimits: { perIp: { max: 10, windowMs: TEN }, perEmail: { max: 10, windowMs: TEN } },
			resendUrl: 'https://api.resend.com/emails',
			googleMaxTokenLength: 8192,
			googleCertsUrl: 'https://www.googleapis.com/oauth2/v3/certs'
		});
		expect(DEFAULT_AUTH_CONFIG.mailerUserAgent).toMatch(/^Mozilla\/5\.0 .*Chrome\//);
	});

	it('defineAuth fills every defaulted key from it — zero-config resolves to the defaults', () => {
		const cfg = defineAuth(BASE);
		for (const [k, v] of Object.entries(DEFAULT_AUTH_CONFIG)) {
			if (k === 'cookie') continue; // resolved cookie also carries domain: undefined
			expect((cfg as unknown as Record<string, unknown>)[k], k).toEqual(v);
		}
		expect(cfg.cookie).toEqual({ ...DEFAULT_AUTH_CONFIG.cookie, domain: undefined });
	});

	it('hands out mutable copies, never the frozen defaults themselves', () => {
		const cfg = defineAuth(BASE);
		expect(cfg.magicLinkLimits).not.toBe(DEFAULT_AUTH_CONFIG.magicLinkLimits);
		expect(cfg.magicLinkLimits.perEmail).not.toBe(DEFAULT_AUTH_CONFIG.magicLinkLimits.perEmail);
		expect(cfg.nativeSchemes).not.toBe(DEFAULT_AUTH_CONFIG.nativeSchemes);
		cfg.magicLinkLimits.perEmail.max = 99; // must not throw
		expect(DEFAULT_AUTH_CONFIG.magicLinkLimits.perEmail.max).toBe(3);
	});

	it('the legacy constants read the same object (no second copy)', () => {
		expect(MAX_CODE_ATTEMPTS).toBe(DEFAULT_AUTH_CONFIG.maxCodeAttempts);
		expect(SESSION_MAX_AGE_SECONDS * 1000).toBe(DEFAULT_AUTH_CONFIG.sessionTtlMs);
		expect(GOOGLE_CERTS_URL).toBe(DEFAULT_AUTH_CONFIG.googleCertsUrl);
	});

	it('rejects a non-positive googleMaxTokenLength at boot', () => {
		expect(() => defineAuth({ ...BASE, googleMaxTokenLength: 0 })).toThrow(/googleMaxTokenLength/);
		expect(() => defineAuth({ ...BASE, googleMaxTokenLength: 1.5 })).toThrow(/googleMaxTokenLength/);
	});
});

describe('resendUrl + mailerUserAgent', () => {
	it('sendViaResend defaults to the Resend endpoint and the browser UA', async () => {
		const calls = recordFetch();
		expect(await sendViaResend('k', MSG)).toBe(true);
		expect(calls[0]!.url).toBe(DEFAULT_AUTH_CONFIG.resendUrl);
		expect(new Headers(calls[0]!.init!.headers).get('user-agent')).toBe(DEFAULT_AUTH_CONFIG.mailerUserAgent);
	});

	it('requestMagicLink sends through the configured URL + UA', async () => {
		const calls = recordFetch();
		const cfg = defineAuth({ ...BASE, resendUrl: 'https://mail.proxy.test/send', mailerUserAgent: 'TestUA/1.0' });
		const r = await requestMagicLink(memStore(), cfg, { email: 'x@y.test', origin: 'https://testapp.lol', ip: '1.1.1.1' });
		expect(r).toBe('ok');
		expect(calls).toHaveLength(1);
		expect(calls[0]!.url).toBe('https://mail.proxy.test/send');
		expect(new Headers(calls[0]!.init!.headers).get('user-agent')).toBe('TestUA/1.0');
	});
});

describe('googleMaxTokenLength', () => {
	it('default 8192: a longer token is refused before any fetch', async () => {
		const calls = recordFetch();
		const r = await signInWithGoogle(memStore(), defineAuth(BASE), { idToken: 'a'.repeat(8193), ip: '1.1.1.1' });
		expect(r).toEqual({ ok: false, reason: 'invalid-token' });
		expect(calls).toHaveLength(0);
	});

	it('a configured cap refuses a token the default would let through', async () => {
		const calls = recordFetch(500);
		const short = defineAuth({ ...BASE, googleMaxTokenLength: 20 });
		expect(await signInWithGoogle(memStore(), short, { idToken: junkToken, ip: '1.1.1.1' })).toEqual({
			ok: false,
			reason: 'invalid-token'
		});
		expect(calls).toHaveLength(0); // refused on length, never reached the JWKS fetch
		await signInWithGoogle(memStore(), defineAuth(BASE), { idToken: junkToken, ip: '1.1.1.1' });
		expect(calls).toHaveLength(1); // default cap: it got as far as fetching certs
	});
});

describe('googleCertsUrl', () => {
	it('verifyGoogleIdToken fetches the default JWKS URL', async () => {
		const calls = recordFetch(500);
		const r = await verifyGoogleIdToken(junkToken, { clientId: 'x' });
		expect(r).toEqual({ ok: false, reason: 'certs-unavailable' });
		expect(calls[0]!.url).toBe(GOOGLE_CERTS_URL);
	});

	it('signInWithGoogle fetches the configured JWKS URL', async () => {
		const calls = recordFetch(500);
		const cfg = defineAuth({ ...BASE, googleCertsUrl: 'https://certs.mirror.test/jwks' });
		await signInWithGoogle(memStore(), cfg, { idToken: junkToken, ip: '1.1.1.1' });
		expect(calls.map((c) => c.url)).toEqual(['https://certs.mirror.test/jwks']);
	});

	it('the cert cache is keyed by URL — a different URL never reuses another URL’s keys', async () => {
		const calls: string[] = [];
		vi.stubGlobal(
			'fetch',
			vi.fn(async (url: string) => {
				calls.push(String(url));
				return new Response(JSON.stringify({ keys: [] }), { status: 200 });
			})
		);
		await verifyGoogleIdToken(junkToken, { clientId: 'x', certsUrl: 'https://a.test/jwks' });
		await verifyGoogleIdToken(junkToken, { clientId: 'x', certsUrl: 'https://a.test/jwks' });
		await verifyGoogleIdToken(junkToken, { clientId: 'x', certsUrl: 'https://b.test/jwks' });
		expect(calls).toEqual(['https://a.test/jwks', 'https://b.test/jwks']);
	});
});
