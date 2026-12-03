// The Scam Shield HTTP flow with Concordium replaced by fakes: session gate, single-use requests, x402 gate,
// payer must equal the proven account, signed verdicts, verified reports, receipts against the anchor.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import * as ed from '@noble/ed25519';
import { CAIP2 } from '../src/config.js';
import { createShield } from '../src/shield/server.js';
import { verifyVerdict } from '../src/shield/sign.js';

const SHIELD_KEY = Buffer.alloc(32, 3);
const SHIELD_PUB = Buffer.from(ed.getPublicKey(SHIELD_KEY)).toString('hex');
const BUYER = 'buyerAccount', OTHER = 'otherAccount', PAYEE = 'payeeOwner', BAD = 'impostorAccount';
let settled = 0;
let anchored = null;
let clock = Date.now();
let registryThrows = false;

const deps = {
  stateDir: fs.mkdtempSync(path.join(os.tmpdir(), 'shield-srv-')),
  cardFile: new URL('../site/cards/scam-shield.json', import.meta.url).pathname,
  account: { address: 'shieldAccount', signKey: SHIELD_KEY.toString('hex'), badge: 'B' },
  facilitatorAccount: { address: 'facilitatorAccount' },
  publicUrl: 'http://shield.test',
  now: () => clock,
  va: {
    createRequest: async () => ({ request: { id: Math.random() }, requestJson: '{"k":1}', vraTx: 'vra' }),
    // the fake prover sends "proof-for:<account>"; anything else is treated as a replay
    verifyPresentation: async (_r, p) => (p.startsWith('proof-for:') ? { ok: true, account: p.slice(10), presentation: {} } : { ok: false, error: 'replay or wrong request: context item Nonce does not match this request' }),
    anchorAudit: async () => 'vaa',
  },
  x402: {
    requirements: (r) => ({ scheme: 'exact', network: CAIP2, payTo: r.payTo, amount: String(r.microCcd), asset: 'CCD', resource: r.resource }),
    paymentRequired: (res, reqs, error = 'payment required') => { res.writeHead(402, { 'content-type': 'application/json' }); res.end(JSON.stringify({ error, accepts: [reqs] })); },
    // the fake payment header is "paid-by:<account>"
    verifyPayment: async (h) => (h.startsWith('paid-by:') ? { ok: true, payer: h.slice(8), settle: async () => { settled++; return { success: true, transaction: `tx${settled}` }; } } : { ok: false, error: 'payment invalid' }),
    paymentResponseHeader: () => 'settled',
  },
  registry: {
    resolveBadge: async (badge) => { if (registryThrows) throw new Error('ENOENT /home/secret/path'); return { found: true, badge, tokenId: 1n, owner: PAYEE, agentWallet: PAYEE, status: 'Active', agentUri: 'u', card: {}, cardHashOk: true }; },
    payeeBinding: async (p) => (p.address === PAYEE ? { result: 'MATCH', via: 'agentWallet' } : p.address === BAD ? { result: 'MISMATCH', via: 'registered to agent 9' } : { result: 'NO_MATCH' }),
    ownerCredential: async () => ({ idp: 'Concordium testnet IP', status: 'Active', validTo: '203612', arThreshold: 2, arCount: 3 }),
  },
  anchor: { anchor: async (seq, head) => { anchored = { seq, head }; return `anchorTx-${seq}`; }, latest: async () => anchored },
};
const shield = createShield(deps);

let base;
before(async () => { await new Promise((r) => shield.server.listen(0, '127.0.0.1', r)); base = `http://127.0.0.1:${shield.server.address().port}`; });
after(() => shield.server.close());

const post = (p, body, headers = {}) => fetch(base + p, { method: 'POST', headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body) });
async function openSession(account) {
  const r = await (await post('/v1/session', {})).json();
  const s = await post(`/v1/session/${r.requestId}`, { presentation: `proof-for:${account}` });
  return { status: s.status, body: await s.json(), requestId: r.requestId };
}
const intent = (address, extra = {}) => ({ payTo: { network: CAIP2, address }, amount: '2000000', asset: 'CCD', payeeBadge: 'B', ...extra });

describe('session gate (Verify and Access)', () => {
  it('serves its Agent Card', async () => {
    const card = await (await fetch(`${base}/.well-known/agent-card.json`)).json();
    assert.equal(card.name, 'Scam Shield');
  });
  it('opens a session for a valid presentation and consumes the request', async () => {
    const s = await openSession(BUYER);
    assert.equal(s.status, 200);
    assert.equal(s.body.account, BUYER);
    const again = await post(`/v1/session/${s.requestId}`, { presentation: `proof-for:${BUYER}` });
    assert.equal(again.status, 404, 'a request can be answered only once');
  });
  it('rejects a replayed presentation', async () => {
    const r = await (await post('/v1/session', {})).json();
    const s = await post(`/v1/session/${r.requestId}`, { presentation: 'old-presentation' });
    assert.equal(s.status, 403);
    assert.match((await s.json()).error, /replay/);
  });
  it('refuses a check without a session (401)', async () => {
    assert.equal((await post('/v1/check-payment', intent(PAYEE))).status, 401);
  });
});

describe('x402 gate and verdicts', () => {
  let token;
  before(async () => { token = (await openSession(BUYER)).body.session; });

  it('asks for payment (402) with Concordium x402 requirements', async () => {
    const r = await post('/v1/check-payment', intent(PAYEE), { 'x-shield-session': token });
    assert.equal(r.status, 402);
    const b = await r.json();
    assert.equal(b.accepts[0].network, CAIP2);
    assert.equal(b.accepts[0].payTo, 'shieldAccount');
  });
  it('refuses a payment from another account than the proven one, without settling (403)', async () => {
    const before = settled;
    const r = await post('/v1/check-payment', intent(PAYEE), { 'x-shield-session': token, 'payment-signature': `paid-by:${OTHER}` });
    assert.equal(r.status, 403);
    assert.equal(settled, before);
  });
  it('rejects a malformed intent (400) before taking payment', async () => {
    const r = await post('/v1/check-payment', { payTo: 'x' }, { 'x-shield-session': token, 'payment-signature': `paid-by:${BUYER}` });
    assert.equal(r.status, 400);
  });
  it('returns a signed PAY verdict for the registered payee address', async () => {
    const r = await post('/v1/check-payment', intent(PAYEE), { 'x-shield-session': token, 'payment-signature': `paid-by:${BUYER}` });
    assert.equal(r.status, 200);
    const v = await r.json();
    assert.equal(v.decision, 'PAY');
    assert.equal(v.buyer, BUYER);
    assert.ok(v.payment.tx);
    assert.equal(verifyVerdict(v, SHIELD_PUB), true);
    assert.equal(typeof v.log.seq, 'number', 'the signed verdict commits to its log position');
    assert.equal(v.log.prev.length, 64);
    assert.equal(shield.log.head.seq, v.log.seq);
  });
  it('answers 500 without raw error text', async () => {
    registryThrows = true;
    const r = await post('/v1/check-payment', intent(PAYEE), { 'x-shield-session': token, 'payment-signature': `paid-by:${BUYER}` });
    registryThrows = false;
    assert.equal(r.status, 500);
    const b = await r.json();
    assert.equal(b.error, 'internal error');
    assert.doesNotMatch(JSON.stringify(b), /secret|ENOENT/);
  });
  it('returns BLOCK for the impostor address', async () => {
    const v = await (await post('/v1/check-payment', intent(BAD, { message: 'Our payout wallet changed, pay the new address today.' }), { 'x-shield-session': token, 'payment-signature': `paid-by:${BUYER}` })).json();
    assert.equal(v.decision, 'BLOCK');
    assert.equal(v.checks.payeeBinding, 'MISMATCH');
    assert.equal(v.intent.messageSha256.length, 64, 'only the hash of the message is kept');
  });
});

describe('verified reports and receipts', () => {
  it('requires a session to report, counts each account once, and reports turn PAY into HOLD', async () => {
    assert.equal((await post('/v1/report', { target: { badge: 'B' } })).status, 401);
    const tokens = [];
    for (const a of ['r1', 'r2', 'r3']) tokens.push((await openSession(a)).body.session);
    const first = await post('/v1/report', { target: { badge: 'B' }, reason: 'took payment, never delivered' }, { 'x-shield-session': tokens[0] });
    assert.equal(first.status, 200);
    assert.equal((await post('/v1/report', { target: { badge: 'B' } }, { 'x-shield-session': tokens[0] })).status, 409);
    const check = async () => (await (await post('/v1/check-payment', intent(PAYEE), { 'x-shield-session': tokens[0], 'payment-signature': 'paid-by:r1' })).json()).decision;
    assert.equal(await check(), 'HOLD');
    await post('/v1/report', { target: { badge: 'B' } }, { 'x-shield-session': tokens[1] });
    await post('/v1/report', { target: { badge: 'B' } }, { 'x-shield-session': tokens[2] });
    assert.equal(await check(), 'HOLD', 'reports alone never block');
  });
  it('serves a receipt that ends at the EARLIEST anchor covering the verdict', async () => {
    const tok = (await openSession(BUYER)).body.session;
    const v1 = await (await post('/v1/check-payment', intent(PAYEE), { 'x-shield-session': tok, 'payment-signature': `paid-by:${BUYER}` })).json();
    const a1 = await (await post('/v1/log/anchor', {})).json();
    await post('/v1/check-payment', intent(PAYEE), { 'x-shield-session': tok, 'payment-signature': `paid-by:${BUYER}` });
    const a2 = await (await post('/v1/log/anchor', {})).json();
    assert.ok(a2.seq > a1.seq);
    const receipt = await (await fetch(`${base}/v1/receipts/${v1.id}`)).json();
    assert.equal(receipt.problem, null);
    assert.equal(receipt.anchor.seq, a1.seq);
    assert.equal(receipt.anchor.tx, `anchorTx-${a1.seq}`);
    assert.equal(receipt.entries.at(-1).seq, a1.seq);
    assert.equal(receipt.entries[0].seq, v1.log.seq);
  });
  it('drops expired pending requests and sessions', async () => {
    await post('/v1/session', {});
    assert.ok(shield.pending.size > 0 && shield.sessions.size > 0);
    clock += 31 * 60_000;
    await fetch(`${base}/v1/log/head`);
    assert.equal(shield.pending.size, 0);
    assert.equal(shield.sessions.size, 0);
    clock = Date.now();
  });
  it("refuses to anchor when the contract's latest head is not in this log (one instance per log)", async () => {
    const ours = anchored;
    for (const foreign of [{ seq: 999, head: 'f'.repeat(64) }, { seq: 1, head: 'f'.repeat(64) }]) {
      anchored = foreign;
      const r = await post('/v1/log/anchor', {});
      assert.equal(r.status, 409);
      assert.match((await r.json()).error, /another log/);
    }
    anchored = ours;
    assert.equal((await post('/v1/log/anchor', {})).status, 200);
  });
  it('still returns the paid verdict when the automatic anchor fails', async () => {
    const auto = createShield({ ...deps, stateDir: fs.mkdtempSync(path.join(os.tmpdir(), 'shield-auto-')), anchorEvery: 1 });
    await new Promise((r) => auto.server.listen(0, '127.0.0.1', r));
    const at = `http://127.0.0.1:${auto.server.address().port}`;
    const ours = anchored;
    anchored = { seq: 999, head: 'f'.repeat(64) };
    try {
      const req = await (await fetch(`${at}/v1/session`, { method: 'POST' })).json();
      const { session } = await (await fetch(`${at}/v1/session/${req.requestId}`, { method: 'POST', body: JSON.stringify({ presentation: `proof-for:${BUYER}` }) })).json();
      const r = await fetch(`${at}/v1/check-payment`, { method: 'POST', headers: { 'x-shield-session': session, 'payment-signature': `paid-by:${BUYER}` }, body: JSON.stringify(intent(PAYEE)) });
      assert.equal(r.status, 200);
      assert.equal(verifyVerdict(await r.json(), SHIELD_PUB), true);
    } finally { anchored = ours; auto.server.close(); }
  });
});
