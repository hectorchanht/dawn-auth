// The branded sign-in email: identity is parameterized, structure is the house design.
import { describe, expect, it } from 'vitest';
import { buildSignInEmail } from '../src/index.js';

const P = {
	appName: 'Clipbin',
	domain: 'clipbin.lol',
	brandColor: '#00c2b8',
	link: 'https://clipbin.lol/auth/magic?token=abc',
	code: '123456',
	toEmail: 'user@example.com'
};

describe('buildSignInEmail', () => {
	it('leads with the code in the subject', () => {
		const { subject } = buildSignInEmail(P);
		expect(subject).toBe('Use code 123456 to sign in to Clipbin');
	});

	it('html carries the app name, big code box, CTA link, and footer', () => {
		const { html } = buildSignInEmail(P);
		expect(html).toContain('Clipbin');
		expect(html).toContain('123456');
		expect(html).toContain('user-select:all');
		expect(html).toContain('href="https://clipbin.lol/auth/magic?token=abc"');
		expect(html).toContain('Sign in to Clipbin');
		expect(html).toContain('#00c2b8');
		expect(html).toContain('Clipbin &middot; Dawn Studio &middot; clipbin.lol');
		expect(html).toContain('This message was sent to user@example.com at your request.');
	});

	it('text fallback carries code + link', () => {
		const { text } = buildSignInEmail(P);
		expect(text).toContain('Sign-in code: 123456');
		expect(text).toContain(P.link);
	});

	it('escapes the recipient address in html', () => {
		const { html } = buildSignInEmail({ ...P, toEmail: '<b>x@y.z</b>' });
		expect(html).not.toContain('<b>x@y.z</b>');
		expect(html).toContain('&lt;b&gt;x@y.z&lt;/b&gt;');
	});
});

// ---------------------------------------------------------------------------------------
// The Dawn Email Standard (Hector, 2026-11-18): the gate every repo calls on its emails.
import {
	checkDawnEmailStandard,
	contrastRatio,
	inkOn,
	resolveEmailLocale,
	renderDawnEmail,
	EMAIL_PALETTES
} from '../src/index.js';

const HS = {
	appName: 'HuntSteals',
	domain: 'huntsteals.com',
	brandColor: '#34d399',
	link: 'https://huntsteals.com/api/auth/verify?token=deadbeef&x=1',
	code: '042917',
	toEmail: 'buyer@example.com'
};

describe('Dawn Email Standard', () => {
	it('the sign-in email passes the standard gate (en and zh-Hant)', () => {
		expect(checkDawnEmailStandard(buildSignInEmail(P))).toEqual([]);
		expect(checkDawnEmailStandard(buildSignInEmail(HS))).toEqual([]);
		expect(checkDawnEmailStandard(buildSignInEmail({ ...HS, locale: 'zh-HK' }))).toEqual([]);
	});

	it('the gate FAILS the 2026-11-18 anti-example (bare token URL, no button, no branding)', () => {
		const anti = {
			subject: 'Sign in',
			html: `<p>Click to sign in: ${HS.link}</p>`,
			text: `Click to sign in: ${HS.link}`
		};
		const v = checkDawnEmailStandard(anti);
		expect(v).toContain('action: no table CTA button (data-dawn-cta inside a bgcolor cell)');
		expect(v).toContain('action: naked URL in visible HTML text');
		expect(v).toContain('schema.org: no JSON-LD block');
		expect(v).toContain('theme: no dark-mode media query');
		expect(v).toContain('structure: missing header section');
	});

	it('the gate catches a CTA whose label is the raw URL, and an http link', () => {
		const html = renderDawnEmail({
			appName: 'X', domain: 'x.app', theme: { brandColor: '#123456' }, preheader: 'p', description: 'd',
			intro: ['Hi'], action: { label: 'http://x.app/t', url: 'http://x.app/t' }, footer: ['X']
		});
		const v = checkDawnEmailStandard({ subject: 's', html, text: 'http://x.app/t' });
		expect(v).toContain('action: CTA href is not https');
		expect(v).toContain('action: CTA label is empty or a raw URL');
	});

	it('the gate catches HTML in the plain-text part and a text part missing the link', () => {
		const m = buildSignInEmail(HS);
		expect(checkDawnEmailStandard({ ...m, text: '<b>hi</b>' })).toContain('text: plain-text part contains HTML');
		expect(checkDawnEmailStandard({ ...m, text: 'code only' })).toContain('text: plain-text part lacks the action URL');
	});

	it('schema.org JSON-LD parses and its action URL is the CTA (with & intact)', () => {
		const { html } = buildSignInEmail(HS);
		const ld = JSON.parse(html.match(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/)![1]!);
		expect(ld['@type']).toBe('EmailMessage');
		expect(ld.potentialAction['@type']).toBe('ViewAction');
		expect(ld.potentialAction.url).toBe(HS.link);
		expect(ld.publisher.name).toBe('HuntSteals');
	});

	it('a hostile link cannot break out of the JSON-LD script or the href', () => {
		const link = 'https://x.app/v?t="><script>alert(1)</script>';
		const { html } = buildSignInEmail({ ...HS, link });
		expect(html).not.toContain('<script>alert(1)');
		expect(html.match(/<script/g)!.length).toBe(1);
	});

	it('light AND dark: inline light palette, dark overrides, color-scheme meta', () => {
		const { html } = buildSignInEmail(HS);
		expect(html).toContain('<meta name="color-scheme" content="light dark">');
		expect(html).toContain(`background-color:${EMAIL_PALETTES.light.card}`);
		expect(html).toMatch(/@media \(prefers-color-scheme: dark\)[\s\S]*\.ds-card \{ background-color: #141414 !important/);
		expect(html).toContain('[data-ogsc] .ds-text');
	});

	it('every text tone meets WCAG AA on its card in both palettes', () => {
		for (const pal of [EMAIL_PALETTES.light, EMAIL_PALETTES.dark]) {
			expect(contrastRatio(pal.text, pal.card)).toBeGreaterThanOrEqual(7);
			expect(contrastRatio(pal.muted, pal.card)).toBeGreaterThanOrEqual(7);
			expect(contrastRatio(pal.faint, pal.card)).toBeGreaterThanOrEqual(4.5);
			expect(contrastRatio(pal.faint, pal.bg)).toBeGreaterThanOrEqual(4.5);
		}
	});

	it('button ink is picked for contrast: dark text on HuntSteals mint, white on deep teal', () => {
		expect(inkOn('#34d399')).toBe('#0a0a0a');
		expect(contrastRatio(inkOn('#34d399'), '#34d399')).toBeGreaterThanOrEqual(4.5);
		expect(inkOn('#0f766e')).toBe('#ffffff');
		const { html } = buildSignInEmail(HS);
		expect(html).toMatch(/data-dawn-cta[^>]*color:#0a0a0a/);
	});

	it('a malformed brand colour cannot inject CSS (falls back to Dawn teal)', () => {
		const { html } = buildSignInEmail({ ...HS, brandColor: 'red;}</style><script>x' });
		expect(html).not.toContain('red;}');
		expect(html).toContain('#00c2b8');
	});

	it('header / content / footer sections, preheader, lang', () => {
		const { html } = buildSignInEmail(HS);
		expect(html).toMatch(/data-dawn-section="header"[\s\S]*data-dawn-section="content"[\s\S]*data-dawn-section="footer"/);
		expect(html).toContain('042917 is your HuntSteals sign-in code. It expires in 15 minutes.');
		expect(html).toContain('<html lang="en"');
	});

	it('email language follows the app language', () => {
		expect(resolveEmailLocale('zh-HK')).toBe('zh-Hant');
		expect(resolveEmailLocale('zh_TW')).toBe('zh-Hant');
		expect(resolveEmailLocale('en-GB')).toBe('en');
		expect(resolveEmailLocale(undefined)).toBe('en');
		const zh = buildSignInEmail({ ...HS, locale: 'zh-HK' });
		expect(zh.subject).toBe('HuntSteals 登入碼：042917');
		expect(zh.html).toContain('<html lang="zh-Hant"');
		expect(zh.html).toContain('登入 HuntSteals');
		expect(zh.html).toContain('15 分鐘');
		expect(zh.text).toContain('登入碼: 042917');
	});

	it('copy overrides still win over the locale defaults', () => {
		const m = buildSignInEmail({ ...HS, locale: 'zh-HK', copy: { ctaLabel: '立即登入' } });
		expect(m.html).toContain('立即登入');
	});
});

// ---------------------------------------------------------------------------------------
// Magic sign-in pair (conv-467, Dawn-App-Playbook §E): an email that sends a magic link
// carries the 6-digit code in the same email, and vice versa — in HTML AND plain text.
import { checkSignInPair } from '../src/index.js';

describe('Magic sign-in pair (link + code in the same email)', () => {
	const pair = { link: HS.link, code: HS.code };

	it('the shared sign-in email carries both, in HTML and plain text (en and zh-Hant)', () => {
		expect(checkSignInPair(buildSignInEmail(HS), pair)).toEqual([]);
		expect(checkSignInPair(buildSignInEmail({ ...HS, locale: 'zh-HK' }), pair)).toEqual([]);
	});

	it('FAILS a link-only email (no code anywhere)', () => {
		const html = renderDawnEmail({
			appName: 'X', domain: 'x.app', theme: { brandColor: '#123456' }, preheader: 'p', description: 'd',
			intro: ['Hi'], action: { label: 'Sign in', url: HS.link }, footer: ['X']
		});
		const v = checkSignInPair({ subject: 'Sign in', html, text: `Sign in: ${HS.link}` }, pair);
		expect(v).toContain('pair: HTML lacks the sign-in code');
		expect(v).toContain('pair: plain text lacks the sign-in code');
		expect(v).not.toContain('pair: HTML lacks the magic link');
	});

	it('FAILS a code-only email (no magic link anywhere)', () => {
		const html = renderDawnEmail({
			appName: 'X', domain: 'x.app', theme: { brandColor: '#123456' }, preheader: 'p', description: 'd',
			intro: ['Hi'], code: { label: 'Code', value: HS.code }, action: { label: 'Open X', url: 'https://x.app/' }, footer: ['X']
		});
		const v = checkSignInPair({ subject: `Code ${HS.code}`, html, text: `Code: ${HS.code}\nhttps://x.app/` }, pair);
		expect(v).toContain('pair: HTML lacks the magic link');
		expect(v).toContain('pair: plain text lacks the magic link');
		expect(v).not.toContain('pair: HTML lacks the sign-in code');
	});

	it('the code must be visible text, not hidden inside the link or an attribute', () => {
		const link = `https://x.app/verify?code=${HS.code}`;
		const html = `<p><a href="${link}">Sign in</a></p>`;
		const v = checkSignInPair({ subject: 's', html, text: `Code: ${HS.code}\n${link}` }, { link, code: HS.code });
		expect(v).toContain('pair: HTML lacks the sign-in code');
	});

	it('a link whose & is HTML-escaped still counts as present', () => {
		const html = `<p>${HS.code}</p><a href="${HS.link.replace(/&/g, '&amp;')}">Go</a>`;
		expect(checkSignInPair({ subject: 's', html, text: `${HS.code} ${HS.link}` }, pair)).toEqual([]);
	});

	it('rejects a code of the wrong shape (default 6 digits; codeLength overrides)', () => {
		const m = buildSignInEmail({ ...HS, code: '1234' });
		expect(checkSignInPair(m, { link: HS.link, code: '1234' })).toContain('pair: code is not 6 digits');
		expect(checkSignInPair(m, { link: HS.link, code: '1234' }, { codeLength: 4 })).toEqual([]);
	});
});
