// Scam reports. Only accounts that proved, in a Verify and Access session, that a verified adult stands behind
// them can report, and each account counts once per target. Limit (stated in the README): one identity can open
// several accounts (the testnet identity provider allows 200), so "one per account" is not "one per human".
import fs from 'node:fs';
import path from 'node:path';

export class Reports {
  constructor(file) {
    this.file = file;
    fs.mkdirSync(path.dirname(file), { recursive: true });
    this.items = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8')) : [];
  }

  /** Adds a report; returns false when this reporter already reported this target. */
  add(reporter, targetKey, reason) {
    if (this.items.some((r) => r.reporter === reporter && r.target === targetKey)) return false;
    this.items.push({ reporter, target: targetKey, reason: String(reason ?? '').slice(0, 500), ts: new Date().toISOString() });
    fs.writeFileSync(this.file, JSON.stringify(this.items, null, 2));
    return true;
  }

  /** Distinct reporters across all keys of one payee (its badge and its address). */
  count(keys) {
    return new Set(this.items.filter((r) => keys.includes(r.target)).map((r) => r.reporter)).size;
  }
}
