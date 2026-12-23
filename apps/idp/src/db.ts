import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

export type User = {
  id: number;
  username: string;
  password_hash: string;
  email: string;
  bio: string;
  totp_secret: string | null;
  /** The last 30-second step whose code was accepted. Older or equal steps are refused. */
  totp_last_step: number;
};

export function openDatabase(path: string): DatabaseSync {
  if (path !== ':memory:') mkdirSync(dirname(path), { recursive: true });
  const db = new DatabaseSync(path);
  db.exec(`
    PRAGMA foreign_keys = ON;
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY,
      username TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      email TEXT NOT NULL,
      bio TEXT NOT NULL DEFAULT '',
      totp_secret TEXT,
      totp_last_step INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE IF NOT EXISTS sessions (
      id_hash TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id),
      stage TEXT NOT NULL CHECK (stage IN ('needs_code', 'signed_in')),
      csrf_token TEXT NOT NULL,
      pending_totp_secret TEXT,
      expires_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS recovery_codes (
      user_id INTEGER NOT NULL REFERENCES users(id),
      code_hash TEXT NOT NULL,
      PRIMARY KEY (user_id, code_hash)
    );
  `);
  return db;
}
