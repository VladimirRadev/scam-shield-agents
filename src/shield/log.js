// Append-only, hash-chained log of everything Scam Shield decides (sessions, payments, verdicts, reports, anchors),
// built to support EU AI Act Article 12 record keeping. Entries hold public data and hashes only, no message text.
// The head hash is anchored on chain (audit_anchor contract), so an entry cannot be rewritten without detection.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

/** Canonical JSON: object keys sorted at every level, so the same data always hashes the same. */
export function canonical(v) {
  if (Array.isArray(v)) return `[${v.map(canonical).join(',')}]`;
  if (v && typeof v === 'object') return `{${Object.keys(v).sort().filter((k) => v[k] !== undefined).map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}`;
  return JSON.stringify(v);
}
export const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
export const GENESIS = '0'.repeat(64);
export const entryHash = (e) => sha256(canonical({ seq: e.seq, ts: e.ts, prev: e.prev, kind: e.kind, data: e.data }));

export class HashLog {
  constructor(file) {
    this.file = file;
    fs.mkdirSync(path.dirname(file), { recursive: true });
    this.entries = fs.existsSync(file) ? fs.readFileSync(file, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)) : [];
    const bad = verifyChain(this.entries);
    if (bad) throw new Error(`log ${file} is corrupt: ${bad}`);
  }

  get head() { return this.entries.at(-1) ?? { seq: 0, hash: GENESIS }; }

  append(kind, data) {
    const h = this.head;
    const e = { seq: h.seq + 1, ts: new Date().toISOString(), prev: h.hash, kind, data };
    e.hash = entryHash(e);
    fs.appendFileSync(this.file, `${JSON.stringify(e)}\n`);
    this.entries.push(e);
    return e;
  }

  find(pred) { return this.entries.find(pred); }
  slice(fromSeq, toSeq) { return this.entries.filter((e) => e.seq >= fromSeq && e.seq <= toSeq); }
}

/** Returns null when every entry links to the previous one and hashes correctly, else a description. */
export function verifyChain(entries, startPrev = entries[0]?.prev ?? GENESIS) {
  let prev = startPrev;
  for (const e of entries) {
    if (e.prev !== prev) return `entry ${e.seq} does not link to the previous entry`;
    if (entryHash(e) !== e.hash) return `entry ${e.seq} was modified`;
    prev = e.hash;
  }
  return null;
}

/**
 * Checks a receipt: the entries from the verdict's entry up to an anchored entry must form a valid chain, the first
 * must contain this verdict, and the last hash must equal the head anchored on chain at that sequence number.
 */
export function verifyReceipt(receipt, onChainAnchor) {
  const { verdict, entries } = receipt;
  if (!entries?.length) return 'no entries';
  if (entries[0].kind !== 'verdict' || canonical(entries[0].data.verdict) !== canonical(verdict)) return 'the first entry is not this verdict';
  const bad = verifyChain(entries, entries[0].prev);
  if (bad) return bad;
  if (!onChainAnchor) return 'no anchor on chain yet';
  const last = entries.at(-1);
  if (last.seq !== onChainAnchor.seq) return `receipt ends at ${last.seq} but the chain anchor is at ${onChainAnchor.seq}`;
  if (last.hash !== onChainAnchor.head) return 'the anchored head does not match: the log was rewritten';
  return null;
}
