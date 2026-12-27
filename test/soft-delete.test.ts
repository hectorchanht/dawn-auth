// Soft delete (R3, conv-575) on a real SQLite: the store's SQL runs against schema.sql,
// the pre-0.4.0 users table, and that table after migrations/0001.
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { defineAuth } from '../src/config.js';
import { getSessionUser, issueSessionForEmail } from '../src/service.js';
import { createD1Store, type D1Like } from '../src/store.js';
import { req } from './helpers.js';

// getBuiltinModule: vite 5 does not know node:sqlite and fails to resolve an import of it.
const { DatabaseSync } = (process as any).getBuiltinModule('node:sqlite');

const file = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');
const SCHEMA = file('schema.sql');
const MIGRATION = file('migrations/0001_users_deleted_at.sql');
// users exactly as 0.1.0–0.3.0 shipped it; the other tables have not changed.
const OLD_USERS = 'CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE);';

const cfg = defineAuth({ appName: 'T', domain: 't.test', from: 'T <a@t.test>' });
const DAY = 86_400_000;

function open(...sql: string[]) {
	const db = new DatabaseSync(':memory:');
	for (const s of sql) db.exec(s);
	const d1: D1Like = {
		prepare: (query) => ({
			bind: (...args) => ({
				first: async () => db.prepare(query).get(...args) ?? null,
				run: async () => db.prepare(query).run(...args)
			})
		})
	};
	return { db, store: createD1Store(d1) };
}

const bearer = (token: string) => req(undefined, { headers: { Authorization: `Bearer ${token}` } });
const columns = (db: any) => db.prepare('PRAGMA table_info(users)').all().map((c: any) => c.name);

describe.each([
	['new database (schema.sql)', [SCHEMA]],
	['migrated database (old users + 0001)', [OLD_USERS, SCHEMA, MIGRATION]]
])('soft delete: %s', (_name, sql) => {
	const softDelete = (db: any, id: string) =>
		db.prepare('UPDATE users SET deleted_at = ? WHERE id = ?').run(Date.now(), id);

	it('a deleted user loses the session and is not found by email', async () => {
		const { db, store } = open(...sql);
		const { user, token } = await issueSessionForEmail(store, 'a@t.test', DAY);
		expect(await getSessionUser(store, cfg, bearer(token))).toMatchObject({ id: user.id });
		softDelete(db, user.id);
		expect(await getSessionUser(store, cfg, bearer(token))).toBeNull();
		expect(await store.findUserByEmail('a@t.test')).toBeNull();
	});

	it('signing in again opens a new account; the old row and its address stay recoverable', async () => {
		const { db, store } = open(...sql);
		const old = await issueSessionForEmail(store, 'a@t.test', DAY);
		softDelete(db, old.user.id);
		const fresh = await issueSessionForEmail(store, 'a@t.test', DAY);
		expect(fresh.user.id).not.toBe(old.user.id);
		expect(await getSessionUser(store, cfg, bearer(fresh.token))).toMatchObject({ id: fresh.user.id, email: 'a@t.test' });
		expect(await getSessionUser(store, cfg, bearer(old.token))).toBeNull();
		const row = db.prepare('SELECT email, deleted_at FROM users WHERE id = ?').get(old.user.id);
		expect(row.email).toBe(`deleted:${old.user.id}:a@t.test`);
		expect(row.deleted_at).toBeGreaterThan(0);
	});

	it('the same address can be deleted and re-opened more than once', async () => {
		const { db, store } = open(...sql);
		for (let i = 0; i < 3; i++) softDelete(db, (await issueSessionForEmail(store, 'a@t.test', DAY)).user.id);
		expect(db.prepare('SELECT count(*) AS n FROM users').get().n).toBe(3);
	});

	it('a live user is untouched by another user\'s deletion', async () => {
		const { db, store } = open(...sql);
		const a = await issueSessionForEmail(store, 'a@t.test', DAY);
		const b = await issueSessionForEmail(store, 'b@t.test', DAY);
		softDelete(db, a.user.id);
		expect((await issueSessionForEmail(store, 'b@t.test', DAY)).user.id).toBe(b.user.id);
		expect(await getSessionUser(store, cfg, bearer(b.token))).toMatchObject({ id: b.user.id });
	});
});

describe('soft delete: database not migrated yet', () => {
	it('sign-up, repeat sign-in and session reads keep working without the column', async () => {
		const { db, store } = open(OLD_USERS, SCHEMA);
		expect(columns(db)).toEqual(['id', 'email']);
		const first = await issueSessionForEmail(store, 'a@t.test', DAY);
		const again = await issueSessionForEmail(store, 'a@t.test', DAY);
		expect(again.user.id).toBe(first.user.id);
		expect(await getSessionUser(store, cfg, bearer(first.token))).toMatchObject({ id: first.user.id, email: 'a@t.test' });
	});

	it('any other database error still surfaces', async () => {
		const { store } = open();
		await expect(store.findUserByEmail('a@t.test')).rejects.toThrow(/no such table/);
		await expect(store.createUser('a@t.test')).rejects.toThrow(/no such table/);
		await expect(store.findSessionUser('x', 0)).rejects.toThrow(/no such table/);
	});

	it('0001 brings an old users table to the schema.sql shape and keeps its rows', async () => {
		const { db, store } = open(OLD_USERS, SCHEMA);
		const { user, token } = await issueSessionForEmail(store, 'a@t.test', DAY);
		db.exec(MIGRATION);
		expect(columns(db)).toEqual(columns(open(SCHEMA).db));
		expect(await getSessionUser(store, cfg, bearer(token))).toMatchObject({ id: user.id });
	});
});
