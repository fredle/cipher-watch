// Issued keys, one per paid Stripe Checkout session, so a repeated webhook or
// a reload of the thanks page never makes a second key, and support can find
// a buyer's key again by email.

import { DatabaseSync } from 'node:sqlite';
import { mkdirSync } from 'node:fs';
import { join } from 'node:path';

export type Issued = {
  sessionId: string;
  keyId: number;
  licence: string;
  email: string;
  name: string;
  issuedAt: string;
};

export class Store {
  private db: DatabaseSync;

  constructor(dir: string | null) {
    if (dir) mkdirSync(dir, { recursive: true });
    this.db = new DatabaseSync(dir ? join(dir, 'licences.db') : ':memory:');
    this.db.exec(`CREATE TABLE IF NOT EXISTS licences (
      session_id TEXT PRIMARY KEY,
      key_id INTEGER NOT NULL UNIQUE,
      licence TEXT NOT NULL,
      email TEXT NOT NULL,
      name TEXT NOT NULL,
      issued_at TEXT NOT NULL
    )`);
  }

  bySession(sessionId: string): Issued | undefined {
    const row = this.db.prepare('SELECT * FROM licences WHERE session_id = ?').get(sessionId);
    return row ? toIssued(row) : undefined;
  }

  byEmail(email: string): Issued[] {
    return this.db
      .prepare('SELECT * FROM licences WHERE lower(email) = lower(?) ORDER BY issued_at')
      .all(email)
      .map(toIssued);
  }

  keyIdTaken(keyId: number): boolean {
    return this.db.prepare('SELECT 1 FROM licences WHERE key_id = ?').get(keyId) !== undefined;
  }

  /** Saves unless the session already has a key; returns the stored row. */
  save(i: Issued): Issued {
    this.db
      .prepare('INSERT OR IGNORE INTO licences VALUES (?, ?, ?, ?, ?, ?)')
      .run(i.sessionId, i.keyId, i.licence, i.email, i.name, i.issuedAt);
    return this.bySession(i.sessionId)!;
  }
}

function toIssued(r: Record<string, unknown>): Issued {
  return {
    sessionId: String(r.session_id),
    keyId: Number(r.key_id),
    licence: String(r.licence),
    email: String(r.email),
    name: String(r.name),
    issuedAt: String(r.issued_at),
  };
}
