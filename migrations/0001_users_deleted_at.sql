-- For a database that applied schema.sql before 0.4.0 (users without deleted_at).
-- A new database gets the column from schema.sql and must not run this file.
-- Apply once: wrangler d1 execute <DB> --remote --file=migrations/0001_users_deleted_at.sql
-- A second run fails with "duplicate column name: deleted_at" and changes nothing.
ALTER TABLE users ADD COLUMN deleted_at INTEGER;
