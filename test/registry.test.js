// Agent Card fetching: https on the configured card host only, no redirects, at most 64 KB, and only fixed error
// categories in what we report.
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { cardUrlAllowed, fetchCard } from '../src/ccd/registry.js';

const HOST = 'https://cards.example.org';
const policy = { hosts: ['cards.example.org'] };
const pages = {
  '/ok.json': () => new Response('{"name":"x"}', { status: 200, headers: { 'content-type': 'application/json' } }),
  '/big.json': () => new Response(`{"pad":"${'a'.repeat(70 * 1024)}"}`, { status: 200 }),
  '/redirect': () => new Response(null, { status: 302, headers: { location: '/ok.json' } }),
  '/notjson': () => new Response('<html>', { status: 200 }),
};
// Stands in for the network: serves the pages above for HOST and insists on redirect: 'manual'.
const fakeFetch = async (url, init) => {
  assert.equal(init.redirect, 'manual');
  const u = new URL(url);
  if (u.origin !== HOST) throw new TypeError('fetch failed: connect ECONNREFUSED 10.0.0.1:443 /home/x');
  return (pages[u.pathname] ?? (() => new Response('secret stack trace /home/x', { status: 404 })))();
};

describe('card URL policy', () => {
  it('allows https on the configured card host only', () => {
    assert.equal(cardUrlAllowed(`${HOST}/cards/a.json`, policy), true);
    assert.equal(cardUrlAllowed('http://cards.example.org/a.json', policy), false, 'plain http to the configured host');
    assert.equal(cardUrlAllowed('http://127.0.0.1:8787/cards/a.json', policy), false, 'plain http to a local origin');
    assert.equal(cardUrlAllowed('https://evil.example.com/a.json', policy), false);
    assert.equal(cardUrlAllowed('https://cards.example.org.evil.com/a.json', policy), false);
    assert.equal(cardUrlAllowed('http://169.254.169.254/latest/meta-data', policy), false);
    assert.equal(cardUrlAllowed('file:///etc/passwd', policy), false);
    assert.equal(cardUrlAllowed('not a url', policy), false);
  });
});

describe('fetchCard', () => {
  it('fetches an allowed small card and hashes the exact bytes', async () => {
    const c = await fetchCard(`${HOST}/ok.json`, fakeFetch, policy);
    assert.equal(c.json.name, 'x');
    assert.equal(c.sha256.length, 64);
  });
  const fails = async (url, category) => {
    await assert.rejects(() => fetchCard(url, fakeFetch, policy), (e) => { assert.equal(e.message, category); return true; });
  };
  it('refuses a host that is not configured', () => fails('https://evil.example.com/a.json', 'card host not allowed'));
  it('refuses plain http even to the configured host', () => fails('http://cards.example.org/ok.json', 'card host not allowed'));
  it('refuses redirects', () => fails(`${HOST}/redirect`, 'redirect refused'));
  it('refuses cards over 64 KB', () => fails(`${HOST}/big.json`, 'card too large'));
  it('reports only the HTTP status, never the body', () => fails(`${HOST}/missing`, 'card HTTP 404'));
  it('reports a body that is not JSON as a category', () => fails(`${HOST}/notjson`, 'card is not JSON'));
  it('reports a dead (allowed) host as a category, not the socket error', async () => {
    await assert.rejects(() => fetchCard('https://down.example.org/a.json', fakeFetch, { hosts: ['down.example.org'] }), (e) => { assert.equal(e.message, 'card unreachable'); return true; });
  });
});
