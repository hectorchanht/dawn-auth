-- For a database that applied schema.sql before 0.5.0 (sessions without created_at).
-- A new database gets the column from schema.sql and must not run this file.
-- Apply once: wrangler d1 execute <DB> --remote --file=migrations/0002_sessions_created_at.sql
-- A second run fails with "duplicate column name: created_at" and changes nothing.
-- Until it runs, sessions keep their fixed 30-day life; nobody is signed out.
ALTER TABLE sessions ADD COLUMN created_at INTEGER;
