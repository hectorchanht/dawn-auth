// @dawn-studio/auth — storage layer.
//
// `AuthStore` is the seam between the auth service and the database. The lib ships
// `createD1Store()` (Cloudflare D1 — the house backend); any other backend implements
// the same interface. The service never issues SQL itself, so swapping stores never
// touches auth semantics.

import type { AccountUser } from './core.js';

/** One login intent row: the magic-link hash + the 6-digit code hash are TWO
 *  CREDENTIALS FOR ONE INTENT — burning either invalidates the other. */
export interface MagicTokenRow {
	token_hash: string;
	email: string;
	expires_at: number;
	used: number;
	scheme: string | null;
	code_hash: string | null;
	code_attempts: number;
}

export interface SessionInsert {
	token_hash: string;
	user_id: string;
	expires_at: number;
	/** Sign-in time, epoch ms: the absolute cap counts from it. */
	created_at: number;
}

/** A live session with what the sliding refresh needs. */
export interface SessionRecord {
	user: AccountUser;
	expires_at: number;
	/** Null for a session issued before the column existed. */
	created_at: number | null;
}

export interface RateRow {
	count: number;
	window_start: number;
}

export interface AuthStore {
	// -- users ---------------------------------------------------------------
	/** Null for a soft-deleted user (`deleted_at` set). */
	findUserByEmail(email: string): Promise<AccountUser | null>;
	/** Must succeed for an address whose only row is soft-deleted: that person gets a
	 *  new, empty account and the old row is kept. */
	createUser(email: string): Promise<AccountUser>;
	// -- magic tokens (login intents) ----------------------------------------
	insertMagicToken(row: Omit<MagicTokenRow, 'used' | 'code_attempts'>): Promise<void>;
	findMagicToken(tokenHash: string): Promise<MagicTokenRow | null>;
	/** Latest live (unused, unexpired) intent for an email — the code path looks the
	 *  intent up BY EMAIL because a 6-digit space is enumerable (no code→row index). */
	findLiveMagicTokenByEmail(email: string, now: number): Promise<MagicTokenRow | null>;
	/** Burn the intent: the link AND the code die together (used=1). */
	burnMagicToken(tokenHash: string): Promise<void>;
	bumpCodeAttempts(tokenHash: string): Promise<void>;
	deleteMagicToken(tokenHash: string): Promise<void>;
	// -- sessions --------------------------------------------------------------
	insertSession(s: SessionInsert): Promise<void>;
	/** Resolve a session hash to its user (null when unknown/expired, or when the user
	 *  is soft-deleted). */
	findSessionUser(tokenHash: string, now: number): Promise<AccountUser | null>;
	deleteSession(tokenHash: string): Promise<void>;
	/**
	 * Sliding refresh, both or neither. A store without them, or a `findSession` that
	 * returns 'unsupported' (the database has no created_at yet), keeps fixed sessions.
	 * `findSession` returns null in the same cases as `findSessionUser`.
	 */
	findSession?(tokenHash: string, now: number): Promise<SessionRecord | null | 'unsupported'>;
	/** Only ever move `expires_at` forward, and never insert: a session deleted by a
	 *  concurrent sign-out must stay deleted. */
	extendSession?(tokenHash: string, expiresAt: number, createdAt: number): Promise<void>;
	// -- fixed-window rate limits ----------------------------------------------
	getRate(key: string): Promise<RateRow | null>;
	resetRate(key: string, now: number): Promise<void>;
	bumpRate(key: string): Promise<void>;
}

/**
 * Fixed-window rate limiter (the Clipbin _lib.js pattern). Returns true when the call
 * is ALLOWED. The window is anchored at the first hit; once `windowMs` has passed
 * since `window_start`, the counter restarts at 1.
 */
export async function rateLimit(
	store: AuthStore,
	key: string,
	max: number,
	windowMs: number
): Promise<boolean> {
	const now = Date.now();
	const row = await store.getRate(key);
	if (!row || now - row.window_start > windowMs) {
		await store.resetRate(key, now);
		return true;
	}
	if (row.count >= max) return false;
	await store.bumpRate(key);
	return true;
}

// -- D1 implementation -----------------------------------------------------------

/** Minimal structural type for a D1 database — no @cloudflare/workers-types needed. */
export interface D1Like {
	prepare(query: string): {
		bind(...args: unknown[]): {
			first<T = Record<string, unknown>>(column?: string): Promise<T | null>;
			run(): Promise<unknown>;
		};
	};
}

function rowToMagicToken(r: Record<string, unknown>): MagicTokenRow {
	return {
		token_hash: String(r['token_hash']),
		email: String(r['email']),
		expires_at: Number(r['expires_at']),
		used: Number(r['used']),
		scheme: (r['scheme'] as string | null) ?? null,
		code_hash: (r['code_hash'] as string | null) ?? null,
		code_attempts: Number(r['code_attempts'])
	};
}

/**
 * Run a query that uses `users.deleted_at`; on a database without that column, run
 * `legacy` instead. An app can ship this version before it applies
 * migrations/0001_users_deleted_at.sql: nobody can be soft-deleted without the column,
 * so `legacy` gives the same answer. Every other error is rethrown.
 */
const withDeletedAt = <T>(query: () => Promise<T>, legacy: () => Promise<T>): Promise<T> =>
	withColumn(/no such column:\s*(\w+\.)?deleted_at/i, query, legacy);

/** The same for `sessions.created_at` (migrations/0002_sessions_created_at.sql). */
const withCreatedAt = <T>(query: () => Promise<T>, legacy: () => Promise<T>): Promise<T> =>
	withColumn(/no such column:\s*(\w+\.)?created_at|has no column named created_at/i, query, legacy);

/**
 * `sessions.created_at` as epoch ms. OpenMusic's column is older than this library and is TEXT: it holds ISO dates,
 * and D1 stores a number there as '1798759222651.0'. Unread, that text plus the cap is a string join, and every new
 * session counts as expired. Anything that is no date is "unknown" (null).
 */
function epochMs(v: unknown): number | null {
	if (v === null || v === undefined) return null;
	const n = Number(v), ms = Number.isNaN(n) ? Date.parse(String(v)) : n;
	return Number.isFinite(ms) ? ms : null;
}

async function withColumn<T>(missing: RegExp, query: () => Promise<T>, legacy: () => Promise<T>): Promise<T> {
	try {
		return await query();
	} catch (e) {
		if (!missing.test(String(e))) throw e;
		return legacy();
	}
}

/** The house backend: Cloudflare D1 over schema.sql. */
export function createD1Store(db: D1Like): AuthStore {
	return {
		async findUserByEmail(email) {
			const find = (live: string) =>
				db.prepare(`SELECT id, email FROM users WHERE email = ?${live}`).bind(email).first<AccountUser>();
			return withDeletedAt(() => find(' AND deleted_at IS NULL'), () => find(''));
		},
		async createUser(email) {
			// email is UNIQUE, so a soft-deleted row still holds the address. Rename it to
			// 'deleted:<id>:<email>': the address is free again and the old row recoverable.
			await withDeletedAt<unknown>(
				() =>
					db
						.prepare("UPDATE users SET email = 'deleted:' || id || ':' || email WHERE email = ? AND deleted_at IS NOT NULL")
						.bind(email)
						.run(),
				async () => undefined
			);
			const id = crypto.randomUUID();
			await db.prepare('INSERT INTO users (id, email) VALUES (?, ?)').bind(id, email).run();
			return { id, email };
		},
		async insertMagicToken(row) {
			await db
				.prepare(
					'INSERT INTO magic_tokens (token_hash, email, expires_at, scheme, code_hash) VALUES (?, ?, ?, ?, ?)'
				)
				.bind(row.token_hash, row.email, row.expires_at, row.scheme, row.code_hash)
				.run();
		},
		async findMagicToken(tokenHash) {
			const r = await db
				.prepare('SELECT token_hash, email, expires_at, used, scheme, code_hash, code_attempts FROM magic_tokens WHERE token_hash = ?')
				.bind(tokenHash)
				.first<Record<string, unknown>>();
			return r ? rowToMagicToken(r) : null;
		},
		async findLiveMagicTokenByEmail(email, now) {
			const r = await db
				.prepare(
					'SELECT token_hash, email, expires_at, used, scheme, code_hash, code_attempts FROM magic_tokens WHERE email = ? AND used = 0 AND expires_at > ? ORDER BY rowid DESC LIMIT 1'
				)
				.bind(email, now)
				.first<Record<string, unknown>>();
			return r ? rowToMagicToken(r) : null;
		},
		async burnMagicToken(tokenHash) {
			await db.prepare('UPDATE magic_tokens SET used = 1 WHERE token_hash = ?').bind(tokenHash).run();
		},
		async bumpCodeAttempts(tokenHash) {
			await db
				.prepare('UPDATE magic_tokens SET code_attempts = code_attempts + 1 WHERE token_hash = ?')
				.bind(tokenHash)
				.run();
		},
		async deleteMagicToken(tokenHash) {
			await db.prepare('DELETE FROM magic_tokens WHERE token_hash = ?').bind(tokenHash).run();
		},
		async insertSession(s) {
			await withCreatedAt<unknown>(
				() =>
					db
						.prepare('INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)')
						.bind(s.token_hash, s.user_id, s.expires_at, s.created_at)
						.run(),
				() =>
					db
						.prepare('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)')
						.bind(s.token_hash, s.user_id, s.expires_at)
						.run()
			);
		},
		async findSessionUser(tokenHash, now) {
			const find = (live: string) =>
				db
					.prepare(
						`SELECT s.user_id AS id, u.email FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.expires_at > ?${live}`
					)
					.bind(tokenHash, now)
					.first<AccountUser>();
			return withDeletedAt(() => find(' AND u.deleted_at IS NULL'), () => find(''));
		},
		async deleteSession(tokenHash) {
			await db.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(tokenHash).run();
		},
		async findSession(tokenHash, now) {
			type Row = { id: string; email: string; expires_at: number; created_at: unknown };
			const find = (live: string) =>
				db
					.prepare(
						`SELECT s.user_id AS id, u.email, s.expires_at, s.created_at FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ? AND s.expires_at > ?${live}`
					)
					.bind(tokenHash, now)
					.first<Row>();
			return withCreatedAt<SessionRecord | null | 'unsupported'>(
				async () => {
					const r = await withDeletedAt(() => find(' AND u.deleted_at IS NULL'), () => find(''));
					return r && { user: { id: r.id, email: r.email }, expires_at: r.expires_at, created_at: epochMs(r.created_at) };
				},
				async () => 'unsupported'
			);
		},
		async extendSession(tokenHash, expiresAt, createdAt) {
			await db
				.prepare('UPDATE sessions SET expires_at = ?, created_at = ? WHERE token_hash = ? AND expires_at < ?')
				.bind(expiresAt, createdAt, tokenHash, expiresAt)
				.run();
		},
		async getRate(key) {
			return db
				.prepare('SELECT count, window_start FROM rate_limits WHERE key = ?')
				.bind(key)
				.first<RateRow>();
		},
		async resetRate(key, now) {
			await db
				.prepare('INSERT OR REPLACE INTO rate_limits (key, count, window_start) VALUES (?, 1, ?)')
				.bind(key, now)
				.run();
		},
		async bumpRate(key) {
			await db.prepare('UPDATE rate_limits SET count = count + 1 WHERE key = ?').bind(key).run();
		}
	};
}
