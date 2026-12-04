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

/** Someone asking about Cipher Watch for organisations. */
export type Interest = {
  email: string;
  organisation: string;
  devices: string;
  note: string;
  createdAt: string;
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
    this.db.exec(`CREATE TABLE IF NOT EXISTS interest (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT NOT NULL,
      organisation TEXT NOT NULL,
      devices TEXT NOT NULL,
      note TEXT NOT NULL,
      created_at TEXT NOT NULL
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

  licenceCount(): number {
    return Number((this.db.prepare('SELECT count(*) AS n FROM licences').get() as { n?: number } | undefined)?.n ?? 0);
  }

  allInterestCount(): number {
    return this.interestCount('');
  }

  addInterest(i: Interest): void {
    this.db
      .prepare('INSERT INTO interest (email, organisation, devices, note, created_at) VALUES (?, ?, ?, ?, ?)')
      .run(i.email, i.organisation, i.devices, i.note, i.createdAt);
  }

  interestCount(sinceIso: string): number {
    const row = this.db.prepare('SELECT count(*) AS n FROM interest WHERE created_at >= ?').get(sinceIso);
    return Number((row as { n?: number } | undefined)?.n ?? 0);
  }

  allInterest(): Interest[] {
    return this.db
      .prepare('SELECT email, organisation, devices, note, created_at FROM interest ORDER BY id')
      .all()
      .map((r) => ({
        email: String(r.email),
        organisation: String(r.organisation),
        devices: String(r.devices),
        note: String(r.note),
        createdAt: String(r.created_at),
      }));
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
