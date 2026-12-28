// A real SQLite behind the D1 shape, so tests run the store's own SQL.
import { readFileSync } from 'node:fs';
import { createD1Store, type D1Like } from '../src/store.js';

// getBuiltinModule: vite 5 does not know node:sqlite and fails to resolve an import of it.
const { DatabaseSync } = (process as any).getBuiltinModule('node:sqlite');

export const file = (p: string) => readFileSync(new URL(`../${p}`, import.meta.url), 'utf8');

export function open(...sql: string[]) {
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
