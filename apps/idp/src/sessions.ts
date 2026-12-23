import { createHash, randomBytes } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';

export type Session = {
  id_hash: string;
  user_id: number;
  stage: 'needs_code' | 'signed_in';
  csrf_token: string;
  pending_totp_secret: string | null;
  expires_at: number;
};

const SIGNED_IN_MS = 8 * 60 * 60 * 1000;
const NEEDS_CODE_MS = 5 * 60 * 1000;

/** Fast hashing is fine here: the input is 256 random bits, so there is nothing to guess. */
export const sha256 = (value: string) => createHash('sha256').update(value).digest('hex');
export const randomToken = () => randomBytes(32).toString('base64url');

export class Sessions {
  #db: DatabaseSync;
  #now: () => number;
  constructor(db: DatabaseSync, now: () => number) {
    this.#db = db;
    this.#now = now;
  }

  /** Returns the session ID for the cookie. The database keeps only its hash, so a leaked table is not usable. */
  create(userId: number, stage: Session['stage']): string {
    this.#db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(this.#now());
    const id = randomToken();
    const lifetime = stage === 'signed_in' ? SIGNED_IN_MS : NEEDS_CODE_MS;
    this.#db
      .prepare('INSERT INTO sessions (id_hash, user_id, stage, csrf_token, expires_at) VALUES (?, ?, ?, ?, ?)')
      .run(sha256(id), userId, stage, randomToken(), this.#now() + lifetime);
    return id;
  }

  find(id: string | undefined): Session | undefined {
    if (!id) return undefined;
    return this.#db
      .prepare('SELECT * FROM sessions WHERE id_hash = ? AND expires_at > ?')
      .get(sha256(id), this.#now()) as Session | undefined;
  }

  /** Deleting the row is what really logs someone out. Clearing the cookie alone would not stop a stolen copy. */
  revoke(session: Session): void {
    this.#db.prepare('DELETE FROM sessions WHERE id_hash = ?').run(session.id_hash);
  }

  setPendingTotp(session: Session, secret: string | null): void {
    this.#db.prepare('UPDATE sessions SET pending_totp_secret = ? WHERE id_hash = ?').run(secret, session.id_hash);
  }
}
