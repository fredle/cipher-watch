// Signs Cipher Watch Pro keys in exactly the format the app checks
// (src/licence.rs): "CW1-" + base32 of payload + Ed25519 signature, in
// groups of five. Payload: version 1, tier 1 (Pro), key id u32, issued day
// u32, expiry day u32 (0 = never), label length u8, label UTF-8 (<= 24 bytes).

import { createPrivateKey, sign, type KeyObject } from 'node:crypto';

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const MAX_LABEL = 24;

export type Licence = {
  keyId: number;
  issuedDay: number;
  expiresDay: number | null;
  label: string;
};

/** The private key from the 64 hex characters licence-keygen writes. */
export function signingKeyFromHex(hex: string): KeyObject {
  const seed = Buffer.from(hex.trim(), 'hex');
  if (seed.length !== 32) throw new Error('signing key must be 32 bytes of hex');
  // PKCS#8 wrapper for a raw Ed25519 seed.
  const der = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]);
  return createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
}

/** Whole days since 1970-01-01 (UTC), as the app counts them. */
export function dayOf(date: Date): number {
  return Math.floor(date.getTime() / 86_400_000);
}

/** Cuts a label to 24 bytes of UTF-8 without splitting a character. */
export function truncateLabel(label: string): string {
  let out = '';
  for (const ch of label) {
    if (Buffer.byteLength(out + ch, 'utf8') > MAX_LABEL) break;
    out += ch;
  }
  return out;
}

function payload(l: Licence): Buffer {
  const label = Buffer.from(truncateLabel(l.label), 'utf8');
  const p = Buffer.alloc(15 + label.length);
  p[0] = 1;
  p[1] = 1;
  p.writeUInt32BE(l.keyId >>> 0, 2);
  p.writeUInt32BE(l.issuedDay, 6);
  p.writeUInt32BE(l.expiresDay ?? 0, 10);
  p[14] = label.length;
  label.copy(p, 15);
  return p;
}

function base32(data: Buffer): string {
  let out = '';
  let acc = 0;
  let bits = 0;
  for (const b of data) {
    acc = ((acc << 8) | b) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += B32[(acc >> bits) & 31];
    }
  }
  if (bits > 0) out += B32[(acc << (5 - bits)) & 31];
  return out;
}

export function signLicence(key: KeyObject, l: Licence): string {
  const p = payload(l);
  const sig = sign(null, p, key);
  const text = base32(Buffer.concat([p, sig]));
  return 'CW1-' + (text.match(/.{1,5}/g) ?? []).join('-');
}
