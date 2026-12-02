// The hash-chained log, receipts against an on-chain anchor, verdict signatures, and the replay/context check.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, it } from 'node:test';
import * as ed from '@noble/ed25519';
import { contextMismatch } from '../src/ccd/va.js';
import { HashLog, verifyChain, verifyReceipt } from '../src/shield/log.js';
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
  it('verifies a receipt up to the anchored head, and fails when the log was rewritten', () => {
    const log = new HashLog(path.join(tmp(), 'log.jsonl'));
    const verdict = { id: 'v1', decision: 'BLOCK' };
    const e = log.append('verdict', { verdict });
    log.append('session', { account: 'acc' });
    const anchor = { seq: log.head.seq, head: log.head.hash };
    const receipt = { verdict, entries: log.slice(e.seq, anchor.seq) };
    assert.equal(verifyReceipt(receipt, anchor), null);
    assert.match(verifyReceipt(receipt, { ...anchor, head: 'f'.repeat(64) }), /rewritten/);
    assert.match(verifyReceipt({ verdict: { ...verdict, decision: 'PAY' }, entries: receipt.entries }, anchor), /not this verdict/);
    assert.match(verifyReceipt(receipt, null), /no anchor/);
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
