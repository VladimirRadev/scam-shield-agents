// Agent Card fetching: only the configured card host (https, or the exact configured local origin), no redirects,
// at most 64 KB, and only fixed error categories in what we report.
import assert from 'node:assert/strict';
import http from 'node:http';
import { after, before, describe, it } from 'node:test';
import { cardUrlAllowed, fetchCard } from '../src/ccd/registry.js';

let base;
const server = http.createServer((req, res) => {
  if (req.url === '/ok.json') { res.writeHead(200, { 'content-type': 'application/json' }); return res.end('{"name":"x"}'); }
  if (req.url === '/big.json') { res.writeHead(200); return res.end(`{"pad":"${'a'.repeat(70 * 1024)}"}`); }
  if (req.url === '/redirect') { res.writeHead(302, { location: '/ok.json' }); return res.end(); }
  if (req.url === '/notjson') { res.writeHead(200); return res.end('<html>'); }
  res.writeHead(404); res.end('secret stack trace /home/x');
});
before(async () => { await new Promise((r) => server.listen(0, '127.0.0.1', r)); base = `http://127.0.0.1:${server.address().port}`; });
after(() => server.close());
const policy = () => ({ base, hosts: ['cards.example.org'] });

describe('card URL policy', () => {
  it('allows the configured origin and https on a listed host only', () => {
    assert.equal(cardUrlAllowed(`${base}/cards/a.json`, policy()), true);
    assert.equal(cardUrlAllowed('https://cards.example.org/a.json', policy()), true);
    assert.equal(cardUrlAllowed('http://cards.example.org/a.json', policy()), false, 'plain http to a listed host');
    assert.equal(cardUrlAllowed('https://evil.example.com/a.json', policy()), false);
    assert.equal(cardUrlAllowed(`http://localhost:${new URL(base).port}/a.json`, policy()), false, 'same port, other host name');
    assert.equal(cardUrlAllowed('http://169.254.169.254/latest/meta-data', policy()), false);
    assert.equal(cardUrlAllowed('file:///etc/passwd', policy()), false);
  });
});

describe('fetchCard', () => {
  it('fetches an allowed small card and hashes the exact bytes', async () => {
    const c = await fetchCard(`${base}/ok.json`, fetch, policy());
    assert.equal(c.json.name, 'x');
    assert.equal(c.sha256.length, 64);
  });
  const fails = async (url, category) => {
    await assert.rejects(() => fetchCard(url, fetch, policy()), (e) => { assert.equal(e.message, category); return true; });
  };
  it('refuses a host that is not configured', () => fails('https://evil.example.com/a.json', 'card host not allowed'));
  it('refuses redirects', () => fails(`${base}/redirect`, 'redirect refused'));
  it('refuses cards over 64 KB', () => fails(`${base}/big.json`, 'card too large'));
  it('reports only the HTTP status, never the body', () => fails(`${base}/missing`, 'card HTTP 404'));
  it('reports a body that is not JSON as a category', () => fails(`${base}/notjson`, 'card is not JSON'));
  it('reports a dead (allowed) host as a category, not the socket error', async () => {
    await assert.rejects(() => fetchCard('http://127.0.0.1:1/a.json', fetch, { base: 'http://127.0.0.1:1', hosts: [] }), (e) => { assert.equal(e.message, 'card unreachable'); return true; });
  });
});
