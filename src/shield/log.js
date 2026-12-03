// Append-only, hash-chained log of everything Scam Shield decides (sessions, payments, verdicts, reports, anchors),
// built to support EU AI Act Article 12 record keeping. Entries hold public data and hashes only, no message text.
// The head hash is anchored on chain (audit_anchor contract): after that, rewriting any entry up to the anchored head
// no longer matches the anchor, which anyone holding a copy of an entry can check. Entries after the last anchor are not covered.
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
 * Checks a receipt with the AGENT'S OWN copy of a signed verdict (never the copy the service sends back):
 * the first entry must hold exactly that verdict at the log position the verdict was signed with (seq and prev),
 * the entries must form a valid chain, must not record an earlier anchor that already covered the verdict, and the
 * last one must equal an anchor read from chain ({seq, head}).
 * What this proves: Scam Shield committed on chain, by the anchor's block time, to a log holding this verdict unchanged.
 * Not proven: that the verdict was right, or that no earlier anchor exists on chain (the contract history is not scanned).
 */
export function verifyReceipt(own, entries, anchor) {
  if (!entries?.length) return 'no entries';
  const first = entries[0];
  if (first.kind !== 'verdict' || canonical(first.data.verdict) !== canonical(own)) return 'the first entry is not my copy of this verdict';
  if (first.seq !== own.log?.seq || first.prev !== own.log?.prev) return 'the entry is not at the log position the verdict was signed with';
  const bad = verifyChain(entries, first.prev);
  if (bad) return bad;
  if (entries.some((e) => e.kind === 'anchor' && e.data.seq >= first.seq)) return 'an earlier anchor already covers this verdict: the receipt must end there';
  if (!anchor) return 'no anchor on chain covers this verdict yet';
  const last = entries.at(-1);
  if (last.seq !== anchor.seq) return `receipt ends at ${last.seq} but the anchor is at ${anchor.seq}`;
  if (last.hash !== anchor.head) return 'the anchored head does not match: the log was rewritten';
  return null;
}
