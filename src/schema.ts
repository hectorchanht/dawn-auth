// @dawn-studio/auth — bring an app's D1 up to this version from inside the app.

import type { D1Like } from './store.js';

/** `sessions` as schema.sql declares it (a test compares the two). */
const SESSIONS = [
	`CREATE TABLE IF NOT EXISTS sessions (
	token_hash TEXT PRIMARY KEY,
	user_id TEXT NOT NULL REFERENCES users(id),
	expires_at INTEGER NOT NULL,
	created_at INTEGER
)`,
	'CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id)'
];

/** Nullable columns added after 0.1.0 (migrations/0001 and 0002). */
const COLUMNS = [
	['sessions', 'created_at'],
	['users', 'deleted_at']
] as const;

const ready = new WeakMap<D1Like, Promise<void>>();

/**
 * Create `sessions` if the app has none, and add the columns that migrations 0001 and 0002
 * add. For an app that cannot run a migration before its code deploys: await it before the
 * store reads or writes a session. It runs once per isolate and database, only ever adds,
 * and `users` must exist. Do not also run 0001 and 0002 by hand: they fail on a column
 * that is already there.
 *
 * Throws when `sessions` cannot be created, and tries again on the next call. A column that
 * cannot be added does not throw, because the store works without it.
 */
export function ensureAuthSchema(db: D1Like): Promise<void> {
	let p = ready.get(db);
	if (!p) {
		p = migrate(db);
		p.catch(() => ready.delete(db));
		ready.set(db, p);
	}
	return p;
}

async function migrate(db: D1Like): Promise<void> {
	for (const sql of SESSIONS) await db.prepare(sql).bind().run();
	for (const [table, column] of COLUMNS) {
		try {
			await db.prepare(`SELECT ${column} FROM ${table} LIMIT 1`).bind().first();
		} catch (e) {
			if (!/no such column/i.test(String(e))) continue;
			// Another isolate may add it first ("duplicate column name"): same result.
			await db.prepare(`ALTER TABLE ${table} ADD COLUMN ${column} INTEGER`).bind().run().catch(() => undefined);
		}
	}
}
