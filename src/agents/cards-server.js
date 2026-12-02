// Serves site/ (the Agent Cards) locally until they are published. `tamper(path, bytes)` makes one path serve
// different bytes, which is how the end-to-end run shows a changed Agent Card.
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { SITE_DIR } from '../config.js';

export async function startCards({ port = 8787 } = {}) {
  const overrides = new Map();
  const server = http.createServer((req, res) => {
    const p = decodeURIComponent(new URL(req.url, 'http://x').pathname);
    const file = path.join(SITE_DIR, path.normalize(p).replace(/^(\.\.[/\\])+/, ''));
    if (!file.startsWith(SITE_DIR)) { res.writeHead(403); return res.end(); }
    const bytes = overrides.get(p) ?? (fs.existsSync(file) && fs.statSync(file).isFile() ? fs.readFileSync(file) : null);
    if (!bytes) { res.writeHead(404); return res.end(); }
    res.writeHead(200, { 'content-type': file.endsWith('.json') ? 'application/json' : 'text/html' });
    res.end(bytes);
  });
  await new Promise((r) => server.listen(port, '127.0.0.1', r));
  return { server, tamper: (p, bytes) => overrides.set(p, bytes), restore: (p) => overrides.delete(p) };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const c = await startCards();
  console.log(`cards on ${c.server.address().port}`);
}
