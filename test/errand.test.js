// The buyer's own guards: what it pays Scam Shield, when it pays a merchant, and how it checks a receipt.
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import * as ed from '@noble/ed25519';
import { CAIP2 } from '../src/config.js';
import { Errand, approveMerchantPayment, approveServiceFee, checkReceipt } from '../src/agents/errand.js';
import { HashLog } from '../src/shield/log.js';
import { signVerdict } from '../src/shield/sign.js';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const SHIELD = '3xPbQqY26brzR9sdqV5KaSnxv8eWagKho3unLgTotnntLTv4t2';
const MERCHANT = '3h1LgwUy3q3DDVmZWtP5fehKvJLfBC7sEw6X4G3wa4eXVapqSY';
const KEY = Buffer.alloc(32, 4);
const PUB = Buffer.from(ed.getPublicKey(KEY)).toString('hex');
const fee = { scheme: 'exact', network: CAIP2, payTo: SHIELD, amount: '50000', asset: 'CCD' };
const sale = { scheme: 'exact', network: CAIP2, payTo: MERCHANT, amount: '2000000', asset: 'CCD' };
const signed = (over = {}) => signVerdict({ id: 'v', decision: 'PAY', reasons: [], intent: { payTo: { network: CAIP2, address: MERCHANT }, amount: '2000000', asset: 'CCD' }, buyer: 'me', ...over }, KEY.toString('hex'));

describe('paying Scam Shield', () => {
  it('pays only the deployment-file service address, exactly 50,000 microCCD in CCD on testnet', () => {
    assert.equal(approveServiceFee(fee, SHIELD), true);
    assert.match(approveServiceFee({ ...fee, payTo: MERCHANT }, SHIELD), /not the Scam Shield account/);
    assert.match(approveServiceFee({ ...fee, amount: '50001' }, SHIELD), /50000/);
    assert.match(approveServiceFee({ ...fee, asset: 'EURR' }, SHIELD), /CCD/);
    assert.match(approveServiceFee({ ...fee, network: 'ccd:other' }, SHIELD), /network/);
  });
});

describe('paying a merchant', () => {
  const base = { reqs: sale, maxMicroCcd: 2_000_000n, shieldPub: PUB };
  it('pays on a correctly signed PAY verdict for exactly this address and amount', () => {
    assert.equal(approveMerchantPayment({ ...base, verdict: signed() }), true);
  });
  it('refuses when the seller asks for more than max_amount', () => {
    assert.match(approveMerchantPayment({ ...base, maxMicroCcd: 1_999_999n, verdict: signed() }), /more than the allowed maximum/);
  });
  it('refuses anything but CCD on testnet', () => {
    assert.match(approveMerchantPayment({ ...base, reqs: { ...sale, asset: 'EURR' }, verdict: signed() }), /CCD/);
  });
  it('refuses HOLD and BLOCK', () => {
    assert.match(approveMerchantPayment({ ...base, verdict: signed({ decision: 'HOLD' }) }), /HOLD/);
    assert.match(approveMerchantPayment({ ...base, verdict: signed({ decision: 'BLOCK' }) }), /BLOCK/);
  });
  it('refuses a verdict with a bad signature', () => {
    assert.match(approveMerchantPayment({ ...base, verdict: { ...signed(), decision: 'PAY', id: 'other' } }), /signature/);
  });
  it('refuses a PAY verdict that was about a different address or amount', () => {
    assert.match(approveMerchantPayment({ ...base, verdict: signed({ intent: { payTo: { network: CAIP2, address: SHIELD }, amount: '2000000' } }) }), /different address/);
    assert.match(approveMerchantPayment({ ...base, verdict: signed({ intent: { payTo: { network: CAIP2, address: MERCHANT }, amount: '1' } }) }), /different amount/);
  });
  it('payInvoice cannot be called without a maximum amount', async () => {
    const e = new Errand({ account: { address: 'x' }, stateDir: fs.mkdtempSync(path.join(os.tmpdir(), 'errand-')) });
    await assert.rejects(() => e.payInvoice('http://127.0.0.1:1/invoice'), /maxMicroCcd/);
  });
});

describe('checking a receipt with my own copy', () => {
  const log = new HashLog(path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'rc-')), 'log.jsonl'));
  log.append('session', { account: 'a' });
  const own = signVerdict({ id: 'r1', decision: 'BLOCK', log: { seq: log.head.seq + 1, prev: log.head.hash } }, KEY.toString('hex'));
  const e = log.append('verdict', { verdict: own });
  log.append('anchor-target', {});
  const anchorEvent = { seq: log.head.seq, head: log.head.hash };
  const receipt = { verdict: own, entries: log.slice(e.seq, anchorEvent.seq) };
  it('passes with my copy, the on-chain key and the on-chain anchor event', () => {
    assert.deepEqual(checkReceipt({ own, receipt, anchorEvent, shieldPub: PUB }), { signatureValid: true, problem: null });
  });
  it('uses my copy, not the one Scam Shield sends back', () => {
    const swapped = { ...receipt, verdict: { ...own, decision: 'PAY' } };
    assert.equal(checkReceipt({ own, receipt: swapped, anchorEvent, shieldPub: PUB }).problem, null);
    assert.match(checkReceipt({ own: { ...own, decision: 'PAY' }, receipt, anchorEvent, shieldPub: PUB }).problem, /not my copy/);
  });
  it('fails when I hold no copy', () => {
    assert.match(checkReceipt({ own: null, receipt, anchorEvent, shieldPub: PUB }).problem, /no copy/);
  });
});
