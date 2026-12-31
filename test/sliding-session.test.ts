// Sliding sessions with an absolute cap (0.5.0), on a real SQLite.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { defineAuth } from '../src/config.js';
import { destroySession, getSession, getSessionUser, issueSessionForEmail } from '../src/service.js';
import type { AuthStore } from '../src/store.js';
import { memStore, req } from './helpers.js';
import { file, open } from './sqlite.js';

const SCHEMA = file('schema.sql');
const MIGRATION = file('migrations/0002_sessions_created_at.sql');
// sessions exactly as 0.1.0–0.4.0 shipped it.
const OLD_SESSIONS =
	'CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id), expires_at INTEGER NOT NULL);';

const TEXT_CREATED_AT =
	"CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires_at INTEGER NOT NULL, created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')));";

const DAY = 86_400_000;
const T0 = Date.UTC(2027, 0, 1);
const cfg = defineAuth({ appName: 'T', domain: 't.test', from: 'T <a@t.test>' });
const bearer = (token: string) => req(undefined, { headers: { Authorization: `Bearer ${token}` } });
const cookies = (...tokens: string[]) => req(undefined, { headers: { cookie: tokens.map((t) => `t_session=${t}`).join('; ') } });
const day = (n: number) => vi.setSystemTime(T0 + n * DAY);
const signIn = (store: AuthStore) => issueSessionForEmail(store, 'a@t.test', cfg.sessionTtlMs);
const expiryDay = (db: any) => (db.prepare('SELECT expires_at AS e FROM sessions').get().e - T0) / DAY;

beforeEach(() => {
	vi.useFakeTimers();
	day(0);
});
afterEach(() => {
	vi.useRealTimers();
});

describe('sliding refresh', () => {
	it('someone who comes back every 20 days stays signed in until day 180, then signs in again', async () => {
		const { store } = open(SCHEMA);
		const { token } = await signIn(store);
		for (let d = 20; d < 180; d += 20) {
			day(d);
			expect(await getSessionUser(store, cfg, bearer(token)), `day ${d}`).toMatchObject({ email: 'a@t.test' });
		}
		day(179.9);
		expect(await getSessionUser(store, cfg, bearer(token))).not.toBeNull();
		day(180);
		expect(await getSessionUser(store, cfg, bearer(token))).toBeNull();
	});

	it('an unused session still dies on day 30', async () => {
		const { store } = open(SCHEMA);
		const { token } = await signIn(store);
		day(30);
		expect(await getSessionUser(store, cfg, bearer(token))).toBeNull();
	});

	it('writes once per half-life, and not at all once the cap is reached', async () => {
		const { db, store } = open(SCHEMA);
		const { token } = await signIn(store);
		const extend = vi.spyOn(store, 'extendSession');
		day(14);
		await getSessionUser(store, cfg, bearer(token));
		expect(extend).toHaveBeenCalledTimes(0);
		day(16);
		for (let i = 0; i < 5; i++) await getSessionUser(store, cfg, bearer(token));
		expect(extend).toHaveBeenCalledTimes(1);
		expect(expiryDay(db)).toBe(46);
		db.prepare('UPDATE sessions SET expires_at = ?').run(T0 + 170 * DAY);
		day(160);
		for (let i = 0; i < 5; i++) await getSessionUser(store, cfg, bearer(token));
		expect(extend).toHaveBeenCalledTimes(2);
		expect(expiryDay(db)).toBe(180);
	});

	it('a failed extension never signs anyone out', async () => {
		const { store } = open(SCHEMA);
		const { token } = await signIn(store);
		store.extendSession = async () => {
			throw new Error('D1 is read-only');
		};
		day(20);
		expect(await getSessionUser(store, cfg, bearer(token))).not.toBeNull();
	});

	it('an extension cannot bring back a session that was signed out meanwhile', async () => {
		const { db, store } = open(SCHEMA);
		const { token } = await signIn(store);
		const extend = store.extendSession!;
		store.extendSession = async (...a) => {
			await destroySession(store, cfg, bearer(token));
			await extend(...a);
		};
		day(20);
		await getSessionUser(store, cfg, bearer(token));
		expect(db.prepare('SELECT count(*) AS n FROM sessions').get().n).toBe(0);
	});

	it('sessionMaxAgeMs = sessionTtlMs turns the sliding off; a smaller cap is refused', async () => {
		const base = { appName: 'T', domain: 't.test', from: 'T <a@t.test>', sessionTtlMs: 30 * DAY };
		const fixed = defineAuth({ ...base, sessionMaxAgeMs: 30 * DAY });
		const { store } = open(SCHEMA);
		const { token } = await signIn(store);
		day(20);
		expect(await getSessionUser(store, fixed, bearer(token))).not.toBeNull();
		day(30);
		expect(await getSessionUser(store, fixed, bearer(token))).toBeNull();
		expect(() => defineAuth({ ...base, sessionMaxAgeMs: DAY })).toThrow(/sessionMaxAgeMs/);
		expect(() => defineAuth({ ...base, sessionMaxAgeMs: NaN })).toThrow(/sessionMaxAgeMs/);
		expect(defineAuth({ ...base, sessionTtlMs: 365 * DAY }).sessionMaxAgeMs).toBe(365 * DAY);
	});
});

describe('the browser cookie follows the session row', () => {
	const maxAgeDays = (c: string | null | undefined) => Number(c?.match(/Max-Age=(\d+)/)?.[1]) / 86_400;

	it('getSession renews the cookie, capped at the absolute end; a bearer gets none', async () => {
		const { db, store } = open(SCHEMA);
		const { token } = await signIn(store);
		day(20);
		const s = await getSession(store, cfg, cookies(token));
		expect(s?.setCookie).toContain(`t_session=${token}; Path=/; HttpOnly; Secure; SameSite=Lax`);
		expect(maxAgeDays(s?.setCookie)).toBe(30);
		db.prepare('UPDATE sessions SET expires_at = ?').run(T0 + 175 * DAY);
		day(170);
		expect(maxAgeDays((await getSession(store, cfg, cookies(token)))?.setCookie)).toBe(10);
		expect((await getSession(store, cfg, bearer(token)))?.setCookie).toBeNull();
	});

	it('a dead cookie beside a live one of the same name does not sign the person out', async () => {
		const { store } = open(SCHEMA);
		const { token } = await signIn(store);
		const s = await getSession(store, cfg, cookies('f'.repeat(64), token));
		expect(s?.user.email).toBe('a@t.test');
		expect(s?.setCookie).toContain(token);
	});

	it('sign-out ends every session the request carried', async () => {
		const { db, store } = open(SCHEMA);
		const [a, b] = [await signIn(store), await signIn(store)];
		await destroySession(store, cfg, cookies(a.token, b.token));
		expect(db.prepare('SELECT count(*) AS n FROM sessions').get().n).toBe(0);
	});
});

describe('databases and stores from before 0.5.0', () => {
	it('without the column: sign-in works and sessions stay fixed at 30 days', async () => {
		const { db, store } = open(OLD_SESSIONS, SCHEMA);
		const { token } = await signIn(store);
		day(20);
		expect(await getSession(store, cfg, cookies(token))).toMatchObject({ user: { email: 'a@t.test' }, setCookie: null });
		expect(expiryDay(db)).toBe(30);
	});

	it('0002 keeps the sessions, which then slide with the cap counted from their sign-in', async () => {
		const { db, store } = open(OLD_SESSIONS, SCHEMA);
		const { token } = await signIn(store);
		day(10);
		db.exec(MIGRATION);
		day(20);
		expect(await getSessionUser(store, cfg, bearer(token))).not.toBeNull();
		expect(expiryDay(db)).toBe(50);
		expect(db.prepare('SELECT created_at AS c FROM sessions').get().c).toBe(T0);
	});

	// OpenMusic's column, older than this library: a number bound to it comes back as '1798759222651.0'.
	it('a TEXT created_at column: a new session works, slides and keeps the cap', async () => {
		const { db, store } = open(TEXT_CREATED_AT, SCHEMA);
		const { token } = await signIn(store);
		expect(typeof db.prepare('SELECT created_at AS c FROM sessions').get().c).toBe('string');
		expect(await getSessionUser(store, cfg, bearer(token)), 'right after sign-in').toMatchObject({ email: 'a@t.test' });
		for (let d = 20; d < 180; d += 20) {
			day(d);
			expect(await getSessionUser(store, cfg, bearer(token)), `day ${d}`).not.toBeNull();
		}
		day(180);
		expect(await getSessionUser(store, cfg, bearer(token))).toBeNull();
	});

	it('a TEXT created_at column: ISO dates from before the library count for the cap and the cookie', async () => {
		const { db, store } = open(TEXT_CREATED_AT, SCHEMA);
		const { token } = await signIn(store);
		db.prepare('UPDATE sessions SET created_at = ?').run(new Date(T0 - 155 * DAY).toISOString());
		day(20);
		expect((await getSession(store, cfg, cookies(token)))?.setCookie).toContain(`Max-Age=${5 * 86_400}`);
		day(25);
		expect(await getSessionUser(store, cfg, bearer(token))).toBeNull();
	});

	it('a created_at that is no date counts as unknown, not as expired', async () => {
		const { db, store } = open(TEXT_CREATED_AT, SCHEMA);
		const { token } = await signIn(store);
		db.exec("UPDATE sessions SET created_at = 'x'");
		expect((await getSession(store, cfg, cookies(token)))?.setCookie).toContain(`Max-Age=${30 * 86_400}`);
	});

	it('a store without the new methods keeps working', async () => {
		const store = memStore();
		const { token } = await signIn(store);
		day(20);
		expect(await getSessionUser(store, cfg, bearer(token))).toMatchObject({ email: 'a@t.test' });
		day(30);
		expect(await getSessionUser(store, cfg, bearer(token))).toBeNull();
	});
});

describe('cookie domain default', () => {
	const domainOf = (domain: string, cookie = {}) => defineAuth({ appName: 'T', domain, from: 'T <a@t.test>', cookie }).cookie.domain;

	it('is .dawnstudio.app for apps on that domain only', () => {
		expect(domainOf('openmovies.dawnstudio.app')).toBe('.dawnstudio.app');
		expect(domainOf('dawnstudio.app')).toBe('.dawnstudio.app');
		expect(domainOf('clipbin.lol')).toBeUndefined();
		expect(domainOf('evildawnstudio.app')).toBeUndefined();
		expect(domainOf('dawnstudio.app.evil.test')).toBeUndefined();
	});

	it('an app can opt out or name its own', () => {
		expect(domainOf('x.dawnstudio.app', { domain: '' })).toBe('');
		expect(domainOf('x.dawnstudio.app', { domain: '.x.dawnstudio.app' })).toBe('.x.dawnstudio.app');
	});
});
