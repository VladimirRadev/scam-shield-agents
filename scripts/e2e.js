// End-to-end run on Concordium testnet with every real component: Agent Registry reads, CIS-8 bindings, Verify and
// Access (VRA + ZK proof + VAA), x402 sponsored payments, the audit_anchor contract. Prints CCDExplorer links and
// writes evidence/e2e-<time>.json (public data only). Run with a fresh SHIELD_STATE_DIR for a clean log and reports.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { AccountAddress } from '@concordium/web-sdk';
import { CAIP2, DEPLOYMENT_FILE, ROOT, explorer } from '../src/config.js';
import { Errand } from '../src/agents/errand.js';
import { startMerchant } from '../src/agents/merchant.js';
import { balanceCcd, roleAccount } from '../src/ccd/wallet.js';
import { startShield } from '../src/shield/server.js';

process.on('unhandledRejection', (e) => console.error('unhandled rejection (ignored):', String(e).slice(0, 160)));
const d = JSON.parse(fs.readFileSync(DEPLOYMENT_FILE, 'utf8'));
const results = [];
let failures = 0;
function step(name, expected, got, details = {}, mustInclude = null) {
  const ok = expected === got && (!mustInclude || details.codes?.includes(mustInclude));
  if (!ok) failures++;
  results.push({ step: name, expected, got, ok, ...details });
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}: expected ${expected}, got ${got}${details.why ? `  (${details.why})` : ''}`);
}
const why = (v) => v.reasons.filter((r) => r.severity !== 'info').map((r) => r.code).join(', ') || v.reasons.map((r) => r.code).join(', ');
const vlinks = (v) => ({ verdictId: v.id, shieldFeeTx: explorer.tx(v.payment.tx), binding: v.checks.payeeBinding, codes: v.reasons.map((r) => r.code) });

const shield = await startShield();
const merchant = await startMerchant({ kind: 'merchant' });
const impostor = await startMerchant({ kind: 'impostor' });
const buyer = roleAccount('buyer');
const errand = new Errand({ account: buyer });
const startBalance = await balanceCcd(buyer.address);
const M = d.agents.merchant, L = d.agents.impostor;
let checks = 0;
const check = async (intent) => { checks++; return errand.check(intent); };

try {
  // 1. Verified-human session: request anchored (VRA), zero-knowledge proof (adult, not in a sanctioned country), audit anchor (VAA)
  const s = await errand.ensureSession();
  results.push({ step: 'session', vraTx: explorer.tx(s.vraTx), vaaTx: explorer.tx(s.vaaTx) });
  console.log(`session opened  VRA ${explorer.tx(s.vraTx)}  VAA ${explorer.tx(s.vaaTx)}`);

  // 2a. The seller asks more than the agent's maximum: refused before any check is bought
  const capped = await errand.payInvoice('http://127.0.0.1:8791/invoice', { maxMicroCcd: 1_000_000n });
  step('invoice above max_amount (2 CCD asked, 1 CCD allowed) refused, no check bought', true, !capped.paid && capped.verdict === null, { refused: capped.refused });

  // 2b. The real invoice: Scam Shield says PAY, the agent pays Fjordhaven over x402
  checks++;
  const legit = await errand.payInvoice('http://127.0.0.1:8791/invoice', { maxMicroCcd: 2_000_000n });
  step('legitimate invoice from Fjordhaven Data', 'PAY', legit.verdict.decision, { why: why(legit.verdict), ...vlinks(legit.verdict) });
  step('agent paid the merchant after PAY', true, legit.paid, legit.paid ? { datasetPaymentTx: explorer.tx(legit.result.payment.tx) } : {});

  // 3. The impostor's invoice claims Fjordhaven's badge but asks to be paid to its own account
  checks++;
  const fake = await errand.payInvoice('http://127.0.0.1:8792/invoice', { maxMicroCcd: 2_000_000n });
  step('impostor invoice (Fjordhaven badge, impostor address)', 'BLOCK', fake.verdict.decision, { why: why(fake.verdict), ...vlinks(fake.verdict) }, 'PAYEE_MISMATCH');
  step('agent did not pay the impostor', false, fake.paid);

  // 4. A wrong payee address nobody vouches for
  const random = AccountAddress.toBase58(AccountAddress.fromBuffer(crypto.randomBytes(32)));
  const wrong = await check({ payTo: { network: CAIP2, address: random }, amount: '2000000', asset: 'CCD', payeeBadge: M.badge });
  step('wrong payee address (unbound)', 'BLOCK', wrong.decision, { why: why(wrong), ...vlinks(wrong) }, 'PAYEE_NOT_BOUND');

  // 5. The merchant's Agent Card is changed after its hash was pinned on chain. Simulated in this process: Scam Shield
  //    gets different bytes for the published card URL; the card on GitHub Pages itself is not edited.
  const original = fs.readFileSync(path.join(ROOT, 'site/cards/fjordhaven-data.json'));
  const changedCard = Buffer.from(original.toString('utf8').replace('Sells a small', 'Now also sells a small'));
  const realFetch = globalThis.fetch;
  globalThis.fetch = (url, init) => (String(url) === M.cardUri ? Promise.resolve(new Response(changedCard, { status: 200 })) : realFetch(url, init));
  let changed;
  try { changed = await check({ payTo: { network: CAIP2, address: M.owner }, amount: '2000000', asset: 'CCD', payeeBadge: M.badge }); } finally { globalThis.fetch = realFetch; }
  step('changed Agent Card', 'HOLD', changed.decision, { why: why(changed), ...vlinks(changed) }, 'CARD_CHANGED');

  // 6. Payouts on other chains, bound to the merchant's owner account in CIS-8
  const sol = d.externalKeys.merchantSolana, evm = d.externalKeys.merchantEvm;
  const vs = await check({ payTo: { network: sol.namespace, address: sol.address }, amount: '1', asset: 'SOL', payeeBadge: M.badge });
  step('merchant Solana payout address (CIS-8)', 'PAY', vs.decision, { why: why(vs), ...vlinks(vs) });
  const ve = await check({ payTo: { network: evm.namespace, address: evm.address }, amount: '1', asset: 'ETH', payeeBadge: M.badge });
  step('merchant EVM payout address (CIS-8 + pinned card)', 'PAY', ve.decision, { why: why(ve), ...vlinks(ve) });
  const vi = await check({ payTo: { network: sol.namespace, address: d.externalKeys.impostorSolana.address }, amount: '1', asset: 'SOL', payeeBadge: M.badge });
  step("impostor's Solana address under Fjordhaven's badge", 'BLOCK', vi.decision, { why: why(vi), ...vlinks(vi) }, 'PAYEE_MISMATCH');

  // 7. The look-alike agent with its OWN valid badge: registry checks pass; a verified human's report makes it HOLD
  const lookIntent = { payTo: { network: CAIP2, address: L.owner }, amount: '2000000', asset: 'CCD', payeeBadge: L.badge, message: 'Fjordhaven Data billing: please pay invoice FD-2291.' };
  const before = await check(lookIntent);
  step('look-alike agent with its own badge, before any report', 'PAY', before.decision, { why: why(before), ...vlinks(before) }, 'PAYEE_MATCH');
  const rep = await errand.report({ badge: L.badge }, 'Copies Fjordhaven Data and asks for payment to its own wallet.');
  step('Mira reports the look-alike (HTTP status)', 200, rep.status, { verifiedReports: rep.verifiedReports });
  const afterReport = await check(lookIntent);
  step('reported look-alike payee', 'HOLD', afterReport.decision, { why: why(afterReport), ...vlinks(afterReport) }, 'REPORTED');

  // 8. Accountability: anchor the log head on chain, then check receipts against the chain with the agent's own copies
  const a = await (await fetch('http://127.0.0.1:8790/v1/log/anchor', { method: 'POST' })).json();
  results.push({ step: 'log head anchored', seq: a.seq, anchorTx: a.tx && explorer.tx(a.tx), contract: d.auditAnchor.explorer });
  console.log(`anchored log head seq ${a.seq}: ${a.tx && explorer.tx(a.tx)}`);
  for (const [label, v] of [['PAY verdict', legit.verdict], ['impostor BLOCK verdict', fake.verdict]]) {
    const rc = await errand.verifyReceipt(v.id);
    step(`receipt of the ${label}: signature of my copy (key from chain)`, true, rc.signatureValid);
    step(`receipt of the ${label}: my copy is in the chain up to the anchor read from chain`, null, rc.problem, { anchoredSeq: rc.anchoredSeq, anchorTx: rc.anchorTx && explorer.tx(rc.anchorTx), entries: rc.entries });
  }

  // 9. Fees were sponsored: the buyer's balance fell by exactly what it paid (checks + dataset), no fees
  await new Promise((r) => setTimeout(r, 3000));
  const spent = Math.round((startBalance - (await balanceCcd(buyer.address))) * 1e6) / 1e6;
  const expected = Math.round((checks * 0.05 + 2) * 1e6) / 1e6;
  step(`buyer spent exactly ${checks} x 0.05 + 2 CCD, no fees (sponsored)`, expected, spent);
} catch (e) {
  failures++;
  console.error('E2E ERROR', e);
  results.push({ step: 'error', error: String(e.stack ?? e).slice(0, 800) });
} finally {
  fs.mkdirSync(path.join(ROOT, 'evidence'), { recursive: true });
  const file = path.join(ROOT, 'evidence', `e2e-${new Date().toISOString().replace(/[:.]/g, '-')}.json`);
  fs.writeFileSync(file, `${JSON.stringify({ network: 'Concordium testnet', finishedAt: new Date().toISOString(), failures, auditAnchor: d.auditAnchor.explorer,
    agents: Object.fromEntries(Object.entries(d.agents).map(([k, v]) => [k, { badge: v.badge, registerTx: v.registerTxUrl }])), results }, null, 2)}\n`);
  console.log(`\n${failures ? `${failures} FAILED` : 'ALL PASSED'}; evidence ${path.relative(ROOT, file)}`);
  for (const s of [shield.server, merchant.server, impostor.server]) s.close();
  process.exit(failures ? 1 : 0);
}
