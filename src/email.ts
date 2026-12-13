// @dawn-studio/auth — the Dawn Email Standard (Hector, 2026-11-18) and the sign-in email
// built on it.
//
// Every customer-facing Dawn email has the same shape:
//   header (app wordmark + brand accent) / content card / footer;
//   ONE big bulletproof table CTA button as the primary 1-click path (never a naked
//   token URL in the HTML);
//   the code (when there is one) in a copyable dashed card, for cross-device use;
//   schema.org JSON-LD (EmailMessage + ViewAction) so Gmail can parse the action;
//   light AND dark: light palette inline (works everywhere), dark palette via
//   `prefers-color-scheme` + Outlook.com `[data-ogsc]` overrides, `color-scheme` meta;
//   a hidden preheader (the inbox preview line);
//   a plain-text alternative;
//   copy in the user's app language (en, zh-Hant built in; others fall back to en).
//
// `renderDawnEmail` is the generic layout any Dawn email (receipts, gifts, alerts) can
// use; `buildSignInEmail` is the sign-in mail on top of it; `checkDawnEmailStandard` is
// the render gate every repo's tests call on each email it sends, so a regression to a
// raw-link email fails the deploy instead of reaching a customer.
//
// The CODE leads the sign-in mail (subject + body, mirroring Meta's OTP shape so Gmail's
// "Copy code" detector fires) while the magic link is the instant path.

import { DEFAULT_AUTH_CONFIG } from './config.js';
import { escapeHtml } from './core.js';

// ---------------------------------------------------------------------------------------
// Locale

/** Locales with built-in copy. Anything else falls back to 'en'. */
export type EmailLocale = 'en' | 'zh-Hant';

/** Map an app language tag ('zh-HK', 'zh_TW', 'en-GB', …) to a built-in email locale. */
export function resolveEmailLocale(tag?: string | null): EmailLocale {
	const t = String(tag ?? '').trim().toLowerCase().replace(/_/g, '-');
	// Every Chinese tag gets Traditional (HK) copy: Dawn ships no Simplified copy yet.
	if (t === 'zh' || t.startsWith('zh-')) return 'zh-Hant';
	return 'en';
}

/** '15 minutes' / '1 hour' / '30 days' — from a TTL in ms, for the email copy. */
export function ttlText(ms: number, locale: EmailLocale = 'en'): string {
	const mins = Math.round(ms / 60000);
	const hours = Math.round(mins / 60);
	const days = Math.round(hours / 24);
	if (locale === 'zh-Hant') {
		if (mins < 60) return `${mins} 分鐘`;
		if (hours < 48) return `${hours} 小時`;
		return `${days} 日`;
	}
	if (mins < 60) return `${mins} minute${mins === 1 ? '' : 's'}`;
	if (hours < 48) return `${hours} hour${hours === 1 ? '' : 's'}`;
	return `${days} day${days === 1 ? '' : 's'}`;
}

// ---------------------------------------------------------------------------------------
// Theme

/** Per-app theme tokens. Only `brandColor` is required; the rest are house defaults. */
export interface EmailTheme {
	/** Accent: CTA fill, code-card border, header dot and bar. Hex, e.g. '#00c2b8'. */
	brandColor: string;
	/** Text colour ON the brand fill. Default: whichever of white / near-black reads better (WCAG). */
	brandInk?: string;
}

interface Palette {
	bg: string;
	card: string;
	border: string;
	text: string;
	muted: string;
	faint: string;
	codeBg: string;
}

// Body text contrast on the card, both modes: text ≥ 15:1, muted ≥ 7:1, faint ≥ 4.5:1.
const LIGHT: Palette = {
	bg: '#f4f4f5',
	card: '#ffffff',
	border: '#e4e4e7',
	text: '#18181b',
	muted: '#3f3f46',
	faint: '#5f5f68',
	codeBg: '#fafafa'
};
const DARK: Palette = {
	bg: '#0a0a0a',
	card: '#141414',
	border: '#2a2a2a',
	text: '#ffffff',
	muted: '#c4c4c4',
	faint: '#9a9a9a',
	codeBg: '#0a0a0a'
};
/** The house palettes, exported so tests (and apps) can check contrast. */
export const EMAIL_PALETTES = { light: LIGHT, dark: DARK } as const;

const HEX_RE = /^#([0-9a-f]{3}|[0-9a-f]{6})$/i;

function hexToRgb(hex: string): [number, number, number] {
	let h = hex.replace('#', '');
	if (h.length === 3) h = h.split('').map((c) => c + c).join('');
	const n = parseInt(h, 16);
	return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
}

/** WCAG 2.x relative luminance of a hex colour. */
export function relativeLuminance(hex: string): number {
	const [r, g, b] = hexToRgb(hex).map((v) => {
		const c = v / 255;
		return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
	}) as [number, number, number];
	return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

/** WCAG contrast ratio between two hex colours (1–21). */
export function contrastRatio(a: string, b: string): number {
	const la = relativeLuminance(a);
	const lb = relativeLuminance(b);
	return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05);
}

/** The text colour that reads best on `brandColor`: '#ffffff' or '#0a0a0a'. */
export function inkOn(brandColor: string): string {
	return contrastRatio('#ffffff', brandColor) >= contrastRatio('#0a0a0a', brandColor)
		? '#ffffff'
		: '#0a0a0a';
}

/** Validated theme: a malformed colour never breaks the layout or injects CSS (falls back to Dawn teal). */
export function resolveEmailTheme(t: EmailTheme): Required<EmailTheme> {
	const brandColor = HEX_RE.test(t.brandColor) ? t.brandColor : DEFAULT_AUTH_CONFIG.brandColor;
	const brandInk = t.brandInk && HEX_RE.test(t.brandInk) ? t.brandInk : inkOn(brandColor);
	return { brandColor, brandInk };
}

// ---------------------------------------------------------------------------------------
// Generic layout

export interface DawnEmailLayout {
	/** e.g. 'HuntSteals' — the header wordmark and the schema.org publisher. */
	appName: string;
	/** e.g. 'huntsteals.com' — footer line and publisher URL. */
	domain: string;
	theme: EmailTheme;
	locale?: EmailLocale;
	/** The inbox preview line (hidden in the body). */
	preheader: string;
	/** Short description: <title> and schema.org description. */
	description: string;
	/** Paragraphs above the code / action (plain text, escaped). The first is the greeting. */
	intro: string[];
	/** Optional copyable code card. */
	code?: { label: string; value: string; note?: string };
	/** The primary 1-click action. Required: every Dawn email has one primary path. */
	action: { label: string; url: string; intro?: string; note?: string };
	/** Footer lines (plain text, escaped). The last one is the brand line. */
	footer: string[];
}

const FONT =
	"-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,'Helvetica Neue',Arial,'PingFang HK','Noto Sans HK',sans-serif";
const MONO = 'ui-monospace,SFMono-Regular,Menlo,Consolas,monospace';

/** JSON for a <script> block: `<` `>` `&` escaped so a value can never close the tag. */
function safeJson(v: unknown): string {
	return JSON.stringify(v).replace(/</g, '\\u003c').replace(/>/g, '\\u003e').replace(/&/g, '\\u0026');
}

/** Render a Dawn-standard email's HTML. */
export function renderDawnEmail(o: DawnEmailLayout): string {
	const { brandColor, brandInk } = resolveEmailTheme(o.theme);
	const lang = o.locale ?? 'en';
	const L = LIGHT;
	const D = DARK;
	const e = escapeHtml;
	const ld = {
		'@context': 'http://schema.org',
		'@type': 'EmailMessage',
		description: o.description,
		potentialAction: {
			'@type': 'ViewAction',
			name: o.action.label,
			url: o.action.url,
			target: o.action.url
		},
		publisher: { '@type': 'Organization', name: o.appName, url: `https://${o.domain}` }
	};
	const p = (txt: string, cls: string, style: string) => `<p class="${cls}" style="${style}">${e(txt)}</p>`;
	const [greeting, ...rest] = o.intro;
	const introHtml = [
		greeting ? p(greeting, 'ds-text', `margin:0 0 16px;font-size:16px;line-height:1.5;color:${L.text};`) : '',
		...rest.map((t) => p(t, 'ds-muted', `margin:0 0 16px;font-size:15px;line-height:1.6;color:${L.muted};`))
	].join('\n');
	const codeHtml = o.code
		? `${p(o.code.label, 'ds-muted', `margin:0 0 8px;font-size:13px;font-weight:600;letter-spacing:0.4px;text-transform:uppercase;color:${L.muted};`)}
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="margin:0 0 8px;"><tr>
<td class="ds-code" data-dawn-code align="center" style="background-color:${L.codeBg};border:2px dashed ${brandColor};border-radius:12px;padding:20px 12px;">
<span class="ds-text" style="font-family:${MONO};font-size:32px;font-weight:700;letter-spacing:8px;color:${L.text};user-select:all;-webkit-user-select:all;white-space:nowrap;">${e(o.code.value)}</span>
</td></tr></table>
${o.code.note ? p(o.code.note, 'ds-faint', `margin:0 0 24px;font-size:13px;line-height:1.5;color:${L.faint};`) : ''}
<div class="ds-rule" style="border-top:1px solid ${L.border};margin:0 0 24px;"></div>`
		: '';
	const actionHtml = `${o.action.intro ? p(o.action.intro, 'ds-muted', `margin:0 0 16px;font-size:15px;line-height:1.6;color:${L.muted};`) : ''}
<table role="presentation" cellspacing="0" cellpadding="0" border="0" align="center" style="margin:0 auto;"><tr>
<td align="center" bgcolor="${brandColor}" style="border-radius:999px;background-color:${brandColor};">
<a data-dawn-cta href="${e(o.action.url)}" target="_blank" style="display:inline-block;min-width:200px;padding:16px 40px;font-family:${FONT};font-size:17px;font-weight:700;line-height:1.2;color:${brandInk};text-decoration:none;text-align:center;border-radius:999px;">${e(o.action.label)}</a>
</td></tr></table>
${o.action.note ? p(o.action.note, 'ds-faint', `margin:16px 0 0;font-size:13px;line-height:1.5;text-align:center;color:${L.faint};`) : ''}`;
	const footerHtml = o.footer
		.map((t, i) =>
			p(
				t,
				'ds-faint',
				`margin:0 0 6px;font-size:12px;line-height:1.6;text-align:center;color:${L.faint};${i === o.footer.length - 1 ? 'font-weight:600;' : ''}`
			).replace(/·/g, '&middot;')
		)
		.join('\n');

	return `<!doctype html>
<html lang="${lang}" xmlns="http://www.w3.org/1999/xhtml">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="x-apple-disable-message-reformatting">
<meta name="color-scheme" content="light dark">
<meta name="supported-color-schemes" content="light dark">
<title>${e(o.description)}</title>
<script type="application/ld+json">${safeJson(ld)}</script>
<style>
:root { color-scheme: light dark; supported-color-schemes: light dark; }
@media (prefers-color-scheme: dark) {
  .ds-bg { background-color: ${D.bg} !important; }
  .ds-card { background-color: ${D.card} !important; border-color: ${D.border} !important; border-top-color: ${brandColor} !important; }
  .ds-code { background-color: ${D.codeBg} !important; }
  .ds-text { color: ${D.text} !important; }
  .ds-muted { color: ${D.muted} !important; }
  .ds-faint { color: ${D.faint} !important; }
  .ds-rule { border-color: ${D.border} !important; }
}
[data-ogsc] .ds-bg { background-color: ${D.bg} !important; }
[data-ogsc] .ds-card { background-color: ${D.card} !important; border-color: ${D.border} !important; border-top-color: ${brandColor} !important; }
[data-ogsc] .ds-code { background-color: ${D.codeBg} !important; }
[data-ogsc] .ds-text { color: ${D.text} !important; }
[data-ogsc] .ds-muted { color: ${D.muted} !important; }
[data-ogsc] .ds-faint { color: ${D.faint} !important; }
@media (max-width: 520px) { .ds-pad { padding: 28px 20px !important; } }
</style>
</head>
<body class="ds-bg" style="margin:0;padding:0;background-color:${L.bg};font-family:${FONT};-webkit-text-size-adjust:100%;">
<div style="display:none;max-height:0;overflow:hidden;opacity:0;mso-hide:all;">${e(o.preheader)}&#8199;&#847;&#8199;&#847;&#8199;&#847;&#8199;&#847;&#8199;&#847;&#8199;&#847;</div>
<table role="presentation" class="ds-bg" width="100%" cellspacing="0" cellpadding="0" border="0" style="background-color:${L.bg};"><tr><td align="center" style="padding:32px 16px;">
<table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="max-width:520px;">
<tr><td data-dawn-section="header" align="center" style="padding:0 0 20px;">
<table role="presentation" cellspacing="0" cellpadding="0" border="0"><tr>
<td width="10" valign="middle" style="width:10px;"><div style="width:10px;height:10px;border-radius:999px;background-color:${brandColor};font-size:0;line-height:0;">&nbsp;</div></td>
<td class="ds-text" style="padding-left:10px;font-family:${FONT};font-size:22px;font-weight:800;letter-spacing:0.2px;color:${L.text};">${e(o.appName)}</td>
</tr></table>
</td></tr>
<tr><td data-dawn-section="content" class="ds-card ds-pad" style="background-color:${L.card};border:1px solid ${L.border};border-top:4px solid ${brandColor};border-radius:16px;padding:36px 32px;">
${introHtml}
${codeHtml}
${actionHtml}
</td></tr>
<tr><td data-dawn-section="footer" style="padding:24px 8px 0;">
${footerHtml}
</td></tr>
</table>
</td></tr></table>
</body>
</html>`;
}

// ---------------------------------------------------------------------------------------
// The render gate

export interface RenderedEmail {
	subject: string;
	html: string;
	text: string;
}

/**
 * Check one rendered email against the Dawn Email Standard. Returns the violations —
 * empty means compliant. Every repo's tests call it on every email the repo sends:
 * `expect(checkDawnEmailStandard(mail)).toEqual([])`.
 */
export function checkDawnEmailStandard(mail: RenderedEmail): string[] {
	const v: string[] = [];
	const { subject, html, text } = mail;
	const unamp = (s: string) => s.replace(/&amp;/g, '&');
	if (!subject || !subject.trim()) v.push('subject: empty');
	if (/[\r\n]/.test(subject ?? '')) v.push('subject: contains a line break');
	if (!/^<!doctype html>/i.test(html.trim())) v.push('html: missing <!doctype html>');
	if (!/<html[^>]*\slang="[^"]+"/i.test(html)) v.push('html: missing lang attribute');
	for (const s of ['header', 'content', 'footer']) {
		if (!html.includes(`data-dawn-section="${s}"`)) v.push(`structure: missing ${s} section`);
	}
	// Primary path: a bulletproof table button, https, labelled with words (not the URL).
	const cta = html.match(/<td[^>]*bgcolor="[^"]+"[^>]*>\s*<a data-dawn-cta href="([^"]+)"[^>]*>([^<]*)<\/a>/i);
	const ctaUrl = cta ? unamp(cta[1]!) : null;
	if (!cta) v.push('action: no table CTA button (data-dawn-cta inside a bgcolor cell)');
	else {
		if (!/^https:\/\//.test(ctaUrl!)) v.push('action: CTA href is not https');
		if (!cta[2]!.trim() || /https?:\/\//.test(cta[2]!)) v.push('action: CTA label is empty or a raw URL');
	}
	// No naked URL anywhere in the visible HTML body.
	const visible = html.replace(/<head>[\s\S]*?<\/head>/i, '').replace(/<[^>]+>/g, ' ');
	if (/https?:\/\/\S+/.test(visible)) v.push('action: naked URL in visible HTML text');
	// Copyable code, when the mail carries one.
	if (html.includes('data-dawn-code') && !/user-select:all/.test(html)) {
		v.push('code: code card is not user-select:all');
	}
	// Machine-readable action.
	const ldm = html.match(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/i);
	if (!ldm) v.push('schema.org: no JSON-LD block');
	else {
		try {
			const ld = JSON.parse(ldm[1]!);
			if (ld['@type'] !== 'EmailMessage') v.push('schema.org: @type is not EmailMessage');
			const act = ld.potentialAction;
			if (!act || !act.url) v.push('schema.org: potentialAction.url missing');
			else if (ctaUrl && act.url !== ctaUrl) v.push('schema.org: potentialAction.url differs from the CTA');
		} catch {
			v.push('schema.org: JSON-LD does not parse');
		}
	}
	// Light AND dark.
	if (!/<meta name="color-scheme" content="light dark">/i.test(html)) v.push('theme: no color-scheme meta');
	if (!/@media \(prefers-color-scheme: dark\)/.test(html)) v.push('theme: no dark-mode media query');
	if (!/\[data-ogsc\]/.test(html)) v.push('theme: no Outlook.com dark-mode selectors');
	// Plain-text alternative.
	if (!text || !text.trim()) v.push('text: plain-text part empty');
	else if (/<[a-z!/][^>]*>/i.test(text)) v.push('text: plain-text part contains HTML');
	else if (ctaUrl && !text.includes(ctaUrl)) v.push('text: plain-text part lacks the action URL');
	return v;
}

/**
 * Magic sign-in pair (conv-467, Dawn-App-Playbook §E): an email that sends a magic link
 * must carry the sign-in code in the same email, and an email that sends a code must carry
 * the magic link — so the reader can tap on this device or type the code on another.
 * Both must appear in the HTML (code as visible text, link as an href) AND in the plain
 * text. Returns the violations; empty means the pair is complete. Every repo that sends a
 * sign-in email calls it in a test on the rendered mail:
 * `expect(checkSignInPair(mail, { link, code })).toEqual([])`.
 */
export function checkSignInPair(
	mail: RenderedEmail,
	pair: { link: string; code: string },
	opts: { codeLength?: number } = {}
): string[] {
	const v: string[] = [];
	const n = opts.codeLength ?? 6;
	const { link, code } = pair;
	if (!new RegExp(`^\\d{${n}}$`).test(code ?? '')) v.push(`pair: code is not ${n} digits`);
	if (!/^https:\/\//.test(link ?? '')) v.push('pair: magic link is not https');
	const html = mail.html ?? '';
	const text = mail.text ?? '';
	const visible = html
		.replace(/<head>[\s\S]*?<\/head>/i, '')
		.replace(/<script[\s\S]*?<\/script>/gi, '')
		.replace(/<[^>]+>/g, ' ');
	const hrefs = [...html.matchAll(/href="([^"]*)"/gi)].map((m) => m[1]!.replace(/&amp;/g, '&'));
	const esc = (x: string) => x.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
	const has = (hay: string, needle: string) => !!needle && new RegExp(`(^|\\D)${esc(needle)}(\\D|$)`).test(hay);
	if (!code || !has(visible, code)) v.push('pair: HTML lacks the sign-in code');
	if (!link || !hrefs.includes(link)) v.push('pair: HTML lacks the magic link');
	if (!code || !has(text, code)) v.push('pair: plain text lacks the sign-in code');
	if (!link || !text.includes(link)) v.push('pair: plain text lacks the magic link');
	return v;
}

// ---------------------------------------------------------------------------------------
// The sign-in email

/**
 * Overridable sign-in copy. Placeholders: {app} {code} {email} {domain} {ttl} {attempts}.
 * Pass only the fields you want to change — the rest keep the locale's defaults.
 * (For a full redesign, pass `buildEmail` in `defineAuth()` instead.)
 */
export interface EmailCopy {
	/** Subject line. Default 'Use code {code} to sign in to {app}'. */
	subject?: string;
	/** Inbox preview line. Default '{code} is your {app} sign-in code. It expires in {ttl}.' */
	preheader?: string;
	/** 'Hi there,' */
	greeting?: string;
	/** 'You can sign in to {app} by entering the following code.' */
	codeIntro?: string;
	/** 'Sign-in code' */
	codeLabel?: string;
	/** 'The code expires in {ttl} and stops working after {attempts} wrong tries. Long-press the code to copy it.' */
	codeNote?: string;
	/** 'Or tap the button below to sign in instantly.' */
	linkIntro?: string;
	/** CTA button label. Default 'Sign in to {app}'. */
	ctaLabel?: string;
	/** 'The link expires in {ttl} and can only be used once.' */
	linkNote?: string;
	/** 'This message was sent to {email} at your request.' */
	footerSent?: string;
	/** "Didn't ask to sign in? You can safely ignore this email." */
	footerIgnore?: string;
	/** '{app} · Dawn Studio · {domain}' */
	footerBrand?: string;
}

export const DEFAULT_EMAIL_COPY: Required<EmailCopy> = {
	subject: 'Use code {code} to sign in to {app}',
	preheader: '{code} is your {app} sign-in code. It expires in {ttl}.',
	greeting: 'Hi there,',
	codeIntro: 'You can sign in to {app} by entering the following code.',
	codeLabel: 'Sign-in code',
	codeNote: 'The code expires in {ttl} and stops working after {attempts} wrong tries. Long-press the code to copy it.',
	linkIntro: 'Or tap the button below to sign in instantly.',
	ctaLabel: 'Sign in to {app}',
	linkNote: 'The link expires in {ttl} and can only be used once.',
	footerSent: 'This message was sent to {email} at your request.',
	footerIgnore: "Didn't ask to sign in? You can safely ignore this email.",
	footerBrand: '{app} · Dawn Studio · {domain}'
};

/** Built-in sign-in copy per locale. */
export const EMAIL_COPY_BY_LOCALE: Record<EmailLocale, Required<EmailCopy>> = {
	en: DEFAULT_EMAIL_COPY,
	'zh-Hant': {
		subject: '{app} 登入碼：{code}',
		preheader: '{code} 為你的 {app} 登入碼，{ttl}內有效。',
		greeting: '你好：',
		codeIntro: '輸入以下登入碼，即可登入 {app}。',
		codeLabel: '登入碼',
		codeNote: '登入碼於 {ttl}後失效，輸錯 {attempts} 次亦會失效。長按即可複製。',
		linkIntro: '或按下方按鈕即時登入。',
		ctaLabel: '登入 {app}',
		linkNote: '連結於 {ttl}後失效，只可使用一次。',
		footerSent: '此郵件應你要求寄至 {email}。',
		footerIgnore: '如非你本人要求登入，毋須理會此郵件。',
		footerBrand: '{app} · Dawn Studio · {domain}'
	}
};

/** Merge user overrides over the locale's defaults. */
export function resolveEmailCopy(overrides?: EmailCopy, locale: EmailLocale = 'en'): Required<EmailCopy> {
	return { ...EMAIL_COPY_BY_LOCALE[locale], ...(overrides ?? {}) };
}

function fill(tpl: string, vars: Record<string, string>): string {
	return tpl.replace(/\{(\w+)\}/g, (_, k) => vars[k] ?? `{${k}}`);
}

export interface SignInEmailParams {
	/** e.g. 'OpenMusic' */
	appName: string;
	/** e.g. 'openmusic.lol' — used in the footer line. */
	domain: string;
	/** e.g. '#00c2b8' (Dawn teal). The button text colour is picked for contrast automatically. */
	brandColor: string;
	/** Optional explicit text colour on the brand fill. */
	brandInk?: string;
	/** The absolute magic-link URL. */
	link: string;
	/** The sign-in code (length = cfg.codeLength). */
	code: string;
	/** Recipient address (HTML-escaped in the footer). */
	toEmail: string;
	/** The user's app language ('en', 'zh-HK', …). Default 'en'. */
	locale?: string;
	/** Copy overrides (see EmailCopy). Default: the locale's built-in copy. */
	copy?: EmailCopy;
	/** Feeds the {ttl} placeholder. Default 15 min. */
	ttlMs?: number;
	/** Feeds the {attempts} placeholder. Default 5. */
	maxAttempts?: number;
}

export type SignInEmail = RenderedEmail;

export function buildSignInEmail(p: SignInEmailParams): SignInEmail {
	const { appName, domain, link, code, toEmail } = p;
	const locale = resolveEmailLocale(p.locale);
	const copy = resolveEmailCopy(p.copy, locale);
	const vars = {
		app: appName,
		code,
		email: toEmail,
		domain,
		ttl: ttlText(p.ttlMs ?? 15 * 60 * 1000, locale),
		attempts: String(p.maxAttempts ?? 5)
	};
	const f = (k: keyof EmailCopy) => fill(copy[k], vars);
	const html = renderDawnEmail({
		appName,
		domain,
		theme: { brandColor: p.brandColor, brandInk: p.brandInk },
		locale,
		preheader: f('preheader'),
		description: f('subject'),
		intro: [f('greeting'), f('codeIntro')],
		code: { label: f('codeLabel'), value: code, note: f('codeNote') },
		action: { label: f('ctaLabel'), url: link, intro: f('linkIntro'), note: f('linkNote') },
		footer: [f('footerSent'), f('footerIgnore'), f('footerBrand')]
	});
	const text = `${f('greeting')}

${f('codeIntro')}

${f('codeLabel')}: ${code}

${f('codeNote')}

${f('linkIntro')} (${f('linkNote')})
${link}

--
${f('footerSent')}
${f('footerIgnore')}
${f('footerBrand')}`;
	return { subject: f('subject'), html, text };
}
