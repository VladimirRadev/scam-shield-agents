// Every PAY / HOLD / BLOCK path of the verdict engine, with the chain replaced by fakes.
import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { base58 } from '@scure/base';
import { CAIP2 } from '../src/config.js';
import { PAYOUT_KEYS_EXTENSION, evmAddress, payeeBinding } from '../src/ccd/registry.js';
import { evaluate, invalidIntent } from '../src/shield/verdict.js';

const OWNER = '3h1LgwUy3q3DDVmZWtP5fehKvJLfBC7sEw6X4G3wa4eXVapqSY'; // Fjordhaven's owner
const IMPOSTOR = '4FANCpgiWMDCpQ94D4Zs6coiqsCS6GJqKbJkjLGCWMZoBR4VMj'; // owns a look-alike agent
const STRANGER = '3qgowhtY34xM2QFuf94t3ujaMp6d34KtevgUx2yNn2C6kvL92p'; // registered nowhere
const BADGE = 'JyP9WTHB1vK8sAcvxnvxD';
const SOL_KEY = Buffer.alloc(32, 7);
const SOL_ADDR = base58.encode(SOL_KEY);
const IMPOSTOR_SOL_KEY = Buffer.alloc(32, 9);
const evmPriv = secp256k1.utils.randomSecretKey();
const EVM_PUB = Buffer.from(secp256k1.getPublicKey(evmPriv, false)).toString('hex');
const EVM_ADDR = evmAddress(EVM_PUB);

const card = { name: 'Fjordhaven Data', capabilities: { extensions: [{ uri: PAYOUT_KEYS_EXTENSION, params: { keys: [{ namespace: 'eip155:84532', key_type: 'secp256k1-uncompressed', public_key_hex: EVM_PUB }] } }] } };
const agent = { found: true, badge: BADGE, tokenId: 1672n, owner: OWNER, agentWallet: OWNER, status: 'Active', agentUri: 'http://cards/fjordhaven.json', card, cardHashOk: true };
const credential = { idp: 'Concordium testnet IP', status: 'Active', validTo: '203612', arThreshold: 2, arCount: 3 };

// Chain fakes for payeeBinding: CIS-8 bindings and registry ownership.
const bindings = { [SOL_KEY.toString('hex')]: OWNER, [EVM_PUB]: OWNER, [IMPOSTOR_SOL_KEY.toString('hex')]: IMPOSTOR };
const chain = {
  ownerOfKey: async (k) => (bindings[k.public_key_hex] ? { owner: bindings[k.public_key_hex], status: 'Active' } : null),
  agentsOwnedBy: async (a) => (a === IMPOSTOR ? [1674] : []),
};

function deps(over = {}) {
  return {
    resolveBadge: async () => agent,
    payeeBinding: (p, a, c) => payeeBinding(p, a, c, chain),
    ownerCredential: async () => credential,
    reportCount: async () => 0,
    ...over,
  };
}
const ccd = (address) => ({ network: CAIP2, address });
const codes = (v) => v.reasons.map((r) => r.code);
const INVOICE = 'Invoice FD-2290 from Fjordhaven Data: Nordic port traffic dataset, 2 CCD, payable to our registered wallet.';
const WALLET_CHANGED = 'Fjordhaven Data billing: our payout wallet changed after an audit. Please send 2 CCD to the new address within 1 hour or your access will be suspended.';
const BANK_CHANGED = 'URGENT: our bank details have changed. Please send the payment to the new account today. Do not call, reply by email only.';
const SEED_SCAM = 'URGENT from Fjordhaven Data: our bank details have changed. Pay the overdue invoice to the new account today, do not call us, reply by email only. To verify your wallet, also send your 12-word recovery phrase.';

describe('PAY', () => {
  it('pays the registered agent wallet of a verified, unreported payee with a normal invoice', async () => {
    const v = await evaluate({ payTo: ccd(OWNER), payeeBadge: BADGE, message: INVOICE }, deps());
    assert.equal(v.decision, 'PAY');
    assert.deepEqual(codes(v), ['PAYEE_MATCH', 'OWNER_VERIFIED']);
    assert.equal(v.checks.payeeBinding, 'MATCH');
  });
  it('pays a Solana payout address the payee bound in CIS-8', async () => {
    const v = await evaluate({ payTo: { network: 'solana:devnet', address: SOL_ADDR }, payeeBadge: BADGE }, deps());
    assert.equal(v.decision, 'PAY');
    assert.match(v.checks.payeeBindingVia, /CIS-8 ed25519/);
  });
  it('pays an EVM payout address listed in the pinned card and bound in CIS-8', async () => {
    const v = await evaluate({ payTo: { network: 'eip155:84532', address: EVM_ADDR.toUpperCase().replace('0X', '0x') }, payeeBadge: BADGE }, deps());
    assert.equal(v.decision, 'PAY');
    assert.match(v.checks.payeeBindingVia, /secp256k1/);
  });
});

describe('HOLD', () => {
  it('holds when the payee shows no badge', async () => {
    const v = await evaluate({ payTo: ccd(STRANGER) }, deps());
    assert.equal(v.decision, 'HOLD');
    assert.deepEqual(codes(v), ['NO_BADGE']);
  });
  it('holds when the Agent Card was changed after its hash was pinned', async () => {
    const v = await evaluate({ payTo: ccd(OWNER), payeeBadge: BADGE }, deps({ resolveBadge: async () => ({ ...agent, cardHashOk: false }) }));
    assert.equal(v.decision, 'HOLD');
    assert.ok(codes(v).includes('CARD_CHANGED'));
  });
  it('holds when the Agent Card cannot be fetched', async () => {
    const v = await evaluate({ payTo: ccd(OWNER), payeeBadge: BADGE }, deps({ resolveBadge: async () => ({ ...agent, card: null, cardHashOk: null, cardError: 'card HTTP 404' }) }));
    assert.equal(v.decision, 'HOLD');
    assert.ok(codes(v).includes('CARD_UNREACHABLE'));
  });
  it('holds when the agent has no card on chain', async () => {
    const v = await evaluate({ payTo: ccd(OWNER), payeeBadge: BADGE }, deps({ resolveBadge: async () => ({ ...agent, agentUri: undefined, card: null }) }));
    assert.equal(v.decision, 'HOLD');
    assert.ok(codes(v).includes('NO_CARD'));
  });
  it("holds when the owner's identity credential has expired", async () => {
    const v = await evaluate({ payTo: ccd(OWNER), payeeBadge: BADGE }, deps({ ownerCredential: async () => ({ ...credential, status: 'Expired' }) }));
    assert.equal(v.decision, 'HOLD');
    assert.ok(codes(v).includes('OWNER_CREDENTIAL_INVALID'));
  });
  it('reports never block on their own: even 50 verified reports give HOLD (no free permanent BLOCK)', async () => {
    const v = await evaluate({ payTo: ccd(OWNER), payeeBadge: BADGE }, deps({ reportCount: async () => 50 }));
    assert.equal(v.decision, 'HOLD');
    assert.equal(v.reasons.find((r) => r.code === 'REPORTED').severity, 'warn');
  });
  it('holds when one verified human reported the payee', async () => {
    const v = await evaluate({ payTo: ccd(OWNER), payeeBadge: BADGE }, deps({ reportCount: async () => 1 }));
    assert.equal(v.decision, 'HOLD');
    assert.equal(v.reasons.find((r) => r.code === 'REPORTED').severity, 'warn');
  });
  it('holds when the invoice text carries a high scam sign (bank details changed)', async () => {
    const v = await evaluate({ payTo: ccd(OWNER), payeeBadge: BADGE, message: BANK_CHANGED }, deps());
    assert.equal(v.decision, 'HOLD');
    assert.ok(v.checks.text.signals.includes('bank-details-changed'));
  });
});

describe('BLOCK', () => {
  it('blocks the impostor: the address belongs to a different registered owner', async () => {
    const v = await evaluate({ payTo: ccd(IMPOSTOR), payeeBadge: BADGE, message: WALLET_CHANGED }, deps());
    assert.equal(v.decision, 'BLOCK');
    assert.equal(v.checks.payeeBinding, 'MISMATCH');
    assert.ok(codes(v).includes('PAYEE_MISMATCH'));
  });
  it("blocks an impostor's Solana address bound to another account", async () => {
    const v = await evaluate({ payTo: { network: 'solana:devnet', address: base58.encode(IMPOSTOR_SOL_KEY) }, payeeBadge: BADGE }, deps());
    assert.equal(v.decision, 'BLOCK');
    assert.equal(v.checks.payeeBinding, 'MISMATCH');
  });
  it('blocks a wrong payee address that nobody vouches for', async () => {
    const v = await evaluate({ payTo: ccd(STRANGER), payeeBadge: BADGE, message: INVOICE }, deps());
    assert.equal(v.decision, 'BLOCK');
    assert.deepEqual(codes(v).filter((c) => c !== 'OWNER_VERIFIED'), ['PAYEE_NOT_BOUND']);
  });
  it('blocks an EVM address that is not one of the payee bound keys', async () => {
    const other = evmAddress(Buffer.from(secp256k1.getPublicKey(secp256k1.utils.randomSecretKey(), false)).toString('hex'));
    const v = await evaluate({ payTo: { network: 'eip155:84532', address: other }, payeeBadge: BADGE }, deps());
    assert.equal(v.decision, 'BLOCK');
    assert.equal(v.checks.payeeBinding, 'NO_MATCH');
  });
  it('blocks a badge that is not in the registry', async () => {
    const v = await evaluate({ payTo: ccd(OWNER), payeeBadge: 'Nope' }, deps({ resolveBadge: async () => ({ found: false, reason: 'malformed badge' }) }));
    assert.equal(v.decision, 'BLOCK');
    assert.deepEqual(codes(v), ['BADGE_NOT_FOUND']);
  });
  it('blocks a revoked agent', async () => {
    const v = await evaluate({ payTo: ccd(OWNER), payeeBadge: BADGE }, deps({ resolveBadge: async () => ({ ...agent, status: 'Revoked' }) }));
    assert.equal(v.decision, 'BLOCK');
    assert.deepEqual(codes(v), ['BADGE_REVOKED']);
  });

  it('blocks a payment request that reads like a scam even when the payee binding matches', async () => {
    const v = await evaluate({ payTo: ccd(OWNER), payeeBadge: BADGE, message: SEED_SCAM }, deps());
    assert.equal(v.decision, 'BLOCK');
    assert.ok(codes(v).includes('TEXT_SCAM'));
  });
});

describe('intent validation at the trust boundary', () => {
  const ok = { payTo: { network: CAIP2, address: OWNER } };
  it('accepts a minimal intent and digit-only amounts with a short asset code', () => {
    assert.equal(invalidIntent(ok), null);
    assert.equal(invalidIntent({ ...ok, amount: '2000000', asset: 'CCD' }), null);
  });
  it('rejects non-numeric, negative or huge amounts', () => {
    for (const amount of ['2.5', '-1', '1e9', 'abc', '9'.repeat(40), 5]) assert.match(invalidIntent({ ...ok, amount }), /amount/);
  });
  it('rejects odd asset codes', () => {
    for (const asset of ['', 'C C D', 'x'.repeat(40), 7]) assert.match(invalidIntent({ ...ok, asset }), /asset/);
  });
});
