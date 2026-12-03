// The hash-chained log, receipts against an on-chain anchor, verdict signatures, and the replay/context check.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import * as ed from '@noble/ed25519';
import '../src/shield/sign.js'; // sets the sha512 hook @noble/ed25519 needs
import { contextMismatch } from '../src/ccd/va.js';
import { HashLog, canonical, verifyChain, verifyReceipt } from '../src/shield/log.js';
import { signVerdict, verifyVerdict } from '../src/shield/sign.js';

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'shield-'));

describe('hash-chained log', () => {
  it('links entries and detects a modified entry', () => {
    const log = new HashLog(path.join(tmp(), 'log.jsonl'));
    log.append('verdict', { verdict: { id: 'a', decision: 'PAY' } });
    log.append('report', { target: 'x' });
    assert.equal(verifyChain(log.entries), null);
    const forged = structuredClone(log.entries);
    forged[0].data.verdict.decision = 'BLOCK';
    assert.match(verifyChain(forged), /entry 1 was modified/);
  });
  it('refuses to load a log file that was edited on disk', () => {
    const file = path.join(tmp(), 'log.jsonl');
    const log = new HashLog(file);
    log.append('verdict', { verdict: { id: 'a', decision: 'PAY' } });
    fs.writeFileSync(file, fs.readFileSync(file, 'utf8').replace('PAY', 'BLOCK'));
    assert.throws(() => new HashLog(file), /corrupt/);
  });
  it("verifies the agent's OWN copy of a verdict up to an anchored head", () => {
    const log = new HashLog(path.join(tmp(), 'log.jsonl'));
    log.append('session', { account: 'acc' });
    const own = { id: 'v1', decision: 'BLOCK', log: { seq: log.head.seq + 1, prev: log.head.hash } };
    const e = log.append('verdict', { verdict: own });
    log.append('session', { account: 'acc2' });
    const anchor = { seq: log.head.seq, head: log.head.hash };
    const entries = log.slice(e.seq, anchor.seq);
    assert.equal(verifyReceipt(own, entries, anchor), null);
    assert.match(verifyReceipt(own, entries, { ...anchor, head: 'f'.repeat(64) }), /rewritten/);
    assert.match(verifyReceipt({ ...own, decision: 'PAY' }, entries, anchor), /not my copy/);
    assert.match(verifyReceipt(own, entries, null), /no anchor/);
  });
  it('refuses a receipt that ends at a later anchor when its own entries record an earlier covering one', () => {
    const log = new HashLog(path.join(tmp(), 'log.jsonl'));
    const own = { id: 'v1', decision: 'PAY', log: { seq: 1, prev: log.head.hash } };
    const e = log.append('verdict', { verdict: own });
    log.append('anchor', { seq: e.seq, head: e.hash, tx: 'earlier' }); // an anchor already covered the verdict
    log.append('session', { account: 'acc' });
    const later = { seq: log.head.seq, head: log.head.hash };
    assert.match(verifyReceipt(own, log.slice(e.seq, later.seq), later), /earlier anchor/);
    assert.equal(verifyReceipt(own, [e], { seq: e.seq, head: e.hash }), null);
  });
  it('detects a verdict moved to another log position', () => {
    const log = new HashLog(path.join(tmp(), 'log.jsonl'));
    const own = { id: 'v1', decision: 'PAY', log: { seq: 5, prev: '0'.repeat(64) } }; // signed for seq 5
    const e = log.append('verdict', { verdict: own }); // but logged at seq 1
    assert.match(verifyReceipt(own, [e], { seq: e.seq, head: e.hash }), /log position/);
  });
});

describe('verdict signature', () => {
  it('verifies with the signer public key and fails after any change', () => {
    const priv = Buffer.alloc(32, 5);
    const pub = Buffer.from(ed.getPublicKey(priv)).toString('hex');
    const v = signVerdict({ id: 'x', decision: 'HOLD', reasons: [] }, priv.toString('hex'));
    assert.equal(verifyVerdict(v, pub), true);
    assert.equal(verifyVerdict({ ...v, decision: 'PAY' }, pub), false);
  });
  it('signs with a domain prefix, so a bare signature over the same JSON does not verify', () => {
    const priv = Buffer.alloc(32, 6);
    const pub = Buffer.from(ed.getPublicKey(priv)).toString('hex');
    const v = { id: 'y', decision: 'PAY' };
    const bare = Buffer.from(ed.sign(Buffer.from(canonical(v)), priv)).toString('hex');
    assert.equal(verifyVerdict({ ...v, signature: bare }, pub), false);
    assert.equal(verifyVerdict(signVerdict(v, priv.toString('hex')), pub), true);
  });
});

describe('replay and context check (done in the service, not by the SDK)', () => {
  // Shapes as produced by SDK 12.1.0 (VerificationRequestV1 / VerifiablePresentationV1 JSON).
  const request = { context: { type: 'ConcordiumUnfilledContextInformationV1', given: [
    { label: 'Nonce', context: 'aa'.repeat(32) }, { label: 'ConnectionID', context: 'c1' }, { label: 'ResourceID', context: 'http://shield' }, { label: 'ContextString', context: 'session' },
  ], requested: ['BlockHash'] } };
  const presentationFor = (nonce, block) => ({ presentationContext: { type: 'ConcordiumContextInformationV1', given: [
    { label: 'Nonce', context: nonce }, { label: 'ConnectionID', context: 'c1' }, { label: 'ResourceID', context: 'http://shield' }, { label: 'ContextString', context: 'session' },
  ], requested: [{ label: 'BlockHash', context: block }] } });
  const BLOCK = 'bb'.repeat(32);

  it('accepts a presentation made for this request', () => {
    assert.equal(contextMismatch(request, presentationFor('aa'.repeat(32), BLOCK), BLOCK), null);
  });
  it('rejects a presentation replayed from another request (different nonce)', () => {
    assert.match(contextMismatch(request, presentationFor('cc'.repeat(32), BLOCK), BLOCK), /Nonce does not match/);
  });
  it('rejects a presentation that names another anchor block', () => {
    assert.match(contextMismatch(request, presentationFor('aa'.repeat(32), 'dd'.repeat(32)), BLOCK), /block hash/);
  });
  it('rejects a presentation without the requested block hash', () => {
    const p = presentationFor('aa'.repeat(32), BLOCK);
    p.presentationContext.requested = [];
    assert.match(contextMismatch(request, p, BLOCK), /BlockHash not provided/);
  });
});
