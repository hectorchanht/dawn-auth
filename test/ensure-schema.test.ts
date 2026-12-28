// ensureAuthSchema: an app brings its own database up to date, on a real SQLite.
import { describe, expect, it } from 'vitest';
import { defineAuth } from '../src/config.js';
import { ensureAuthSchema } from '../src/index.js';
import { getSessionUser, issueSessionForEmail } from '../src/service.js';
import { createD1Store, type D1Like } from '../src/store.js';
import { req } from './helpers.js';
import { file, open } from './sqlite.js';

const cfg = defineAuth({ appName: 'T', domain: 't.test', from: 'T <a@t.test>' });
const USERS = 'CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE);';
const OLD_SESSIONS =
	'CREATE TABLE sessions (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id), expires_at INTEGER NOT NULL);';

/** The database as D1, counting what reaches it. */
function app(...sql: string[]) {
	const { db } = open(...sql);
	const ran: string[] = [];
	const fail: { on?: RegExp } = {};
	const go = async <T>(q: string, f: () => T): Promise<T> => {
		ran.push(q);
		if (fail.on?.test(q)) throw new Error('D1_ERROR: network');
		return f();
	};
	const d1: D1Like = {
		prepare: (q) => ({
			bind: (...a) => ({
				first: () => go(q, () => db.prepare(q).get(...a) ?? null),
				run: () => go(q, () => db.prepare(q).run(...a))
			})
		})
	};
	return { db, d1, ran, fail };
}
const columns = (db: any, t: string) =>
	db.prepare(`SELECT name, type, "notnull", pk FROM pragma_table_info('${t}') ORDER BY name`).all().map((c: any) => ({ ...c }));

describe('ensureAuthSchema', () => {
	it('gives an app without sessions the same tables as schema.sql', async () => {
		const { db, d1 } = app(USERS);
		await ensureAuthSchema(d1);
		const fresh = open(file('schema.sql')).db;
		expect(columns(db, 'sessions')).toEqual(columns(fresh, 'sessions'));
		expect(columns(db, 'users')).toEqual(columns(fresh, 'users'));
		const { token } = await issueSessionForEmail(createD1Store(d1), 'a@t.test', cfg.sessionTtlMs);
		const r = req(undefined, { headers: { Authorization: `Bearer ${token}` } });
		expect(await getSessionUser(createD1Store(d1), cfg, r)).toMatchObject({ email: 'a@t.test' });
	});

	it('adds the missing columns to an old database and keeps its sessions', async () => {
		const { db, d1 } = app(USERS, OLD_SESSIONS, "INSERT INTO users VALUES ('u1', 'a@t.test'); INSERT INTO sessions VALUES ('h', 'u1', 5);");
		await ensureAuthSchema(d1);
		expect({ ...db.prepare('SELECT * FROM sessions').get() }).toEqual({ token_hash: 'h', user_id: 'u1', expires_at: 5, created_at: null });
		expect(columns(db, 'users').map((c: any) => c.name)).toContain('deleted_at');
	});

	it('runs once per database, and changes nothing on one that is up to date', async () => {
		const { d1, ran } = app(file('schema.sql'));
		await ensureAuthSchema(d1);
		await ensureAuthSchema(d1);
		expect(ran).toHaveLength(4);
		expect(ran.join()).not.toMatch(/ALTER/);
	});

	it('tries again after a failure to create the table', async () => {
		const { d1, fail } = app(USERS);
		fail.on = /CREATE TABLE/;
		await expect(ensureAuthSchema(d1)).rejects.toThrow('network');
		fail.on = undefined;
		await ensureAuthSchema(d1);
	});

	it('does not fail when a column cannot be added: the store works without it, and the next call adds it', async () => {
		const { db, d1, fail } = app(USERS, OLD_SESSIONS);
		fail.on = /ALTER/;
		await ensureAuthSchema(d1);
		expect(columns(db, 'sessions').map((c: any) => c.name)).not.toContain('created_at');
		const { token } = await issueSessionForEmail(createD1Store(d1), 'a@t.test', cfg.sessionTtlMs);
		const r = req(undefined, { headers: { Authorization: `Bearer ${token}` } });
		expect(await getSessionUser(createD1Store(d1), cfg, r)).toMatchObject({ email: 'a@t.test' });
		fail.on = undefined;
		await ensureAuthSchema(d1);
		expect(columns(db, 'sessions').map((c: any) => c.name)).toContain('created_at');
	});

	it('a request that never finishes does not hold up the next one', async () => {
		const { d1 } = app(USERS);
		let first = true;
		const dropped: D1Like = {
			prepare: (q) => {
				if (!first) return d1.prepare(q);
				first = false;
				const never = () => new Promise<never>(() => {});
				return { bind: () => ({ first: never, run: never }) };
			}
		};
		void ensureAuthSchema(dropped);
		await ensureAuthSchema(dropped);
	});
});
