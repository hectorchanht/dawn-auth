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

const ready = new WeakSet<D1Like>();

/**
 * Create `sessions` if the app has none, and add the columns that migrations 0001 and 0002
 * add. For an app that cannot run a migration before its code deploys: await it before the
 * store reads or writes a session. Once it has succeeded it costs nothing more in that
 * isolate. It only ever adds, and `users` must exist. Do not also run 0001 and 0002 by hand:
 * they fail on a column that is already there.
 *
 * Throws when `sessions` cannot be created. A column that cannot be added does not throw,
 * because the store works without it. Either way the next call tries again.
 */
export async function ensureAuthSchema(db: D1Like): Promise<void> {
	// Requests that arrive together each run it. Sharing one promise would tie them to the
	// first request, and a Worker drops that request's work when its client disconnects.
	if (ready.has(db)) return;
	for (const sql of SESSIONS) await db.prepare(sql).bind().run();
	let complete = true;
	for (const [table, column] of COLUMNS) {
		if (!(await hasColumn(db, table, column))) {
			// Another isolate may add it first ("duplicate column name"), so look again.
			await db.prepare(`ALTER TABLE ${table} ADD COLUMN ${column} INTEGER`).bind().run().catch(() => undefined);
			complete = (await hasColumn(db, table, column)) && complete;
		}
	}
	if (complete) ready.add(db);
}

async function hasColumn(db: D1Like, table: string, column: string): Promise<boolean> {
	try {
		await db.prepare(`SELECT ${column} FROM ${table} LIMIT 1`).bind().first();
		return true;
	} catch {
		return false;
	}
}
